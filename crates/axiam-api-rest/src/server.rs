//! Actix-Web application factory — composable route and middleware builders.

use actix_cors::Cors;
use actix_governor::Governor;
use actix_governor::GovernorConfig;
use actix_governor::GovernorConfigBuilder;
use actix_governor::KeyExtractor;
use actix_governor::governor::clock::QuantaInstant;
use actix_governor::governor::middleware::NoOpMiddleware;
use actix_governor::governor::middleware::RateLimitingMiddleware;
use actix_web::http::header;
use actix_web::web;
use axiam_core::limiter_sweep::{self, SweepOutcome};
use axiam_db::DbClient;
use std::sync::Arc;
use utoipa_swagger_ui::SwaggerUi;

use crate::config::RateLimitConfig;
use crate::config::rate_limit::RateLimitKeyMode;
use crate::extractors::rate_limit::{ClientAwareKeyExtractor, XForwardedForKeyExtractor};
use crate::handlers;
use crate::middleware::authz::AuthzMiddleware;
use crate::middleware::csrf::CsrfMiddleware;
use crate::middleware::rate_limit_shared::RateLimitShared;
use crate::middleware::tenant_path::TenantPathScope;
use crate::openapi::api_doc;

/// R101W3-04: how many times the per-user allowance of the CIBA pending list
/// (`ciba_approval_per_min`) its per-address backstop admits. The backstop only
/// has to stop an unauthenticated flood, so it is sized for an office behind
/// one NAT.
const CIBA_LIST_BACKSTOP_FACTOR: u32 = 10;

/// R110W2-01: how many times the per-principal allowance of the five
/// authenticated federation flow routes (`end_session_per_min`) their
/// per-address backstop admits.
///
/// #633 keyed those routes on the verified principal, which dropped every
/// per-address bound for a caller holding a valid token: one address holding
/// *K* principals (self-registration, service accounts) would get *K* x the
/// allowance. The backstop restores a bound on the address, sized like
/// [`CIBA_LIST_BACKSTOP_FACTOR`] for the same reason: NAT-sized, so an
/// application relaying ten users at full speed (and far more at human speed)
/// never meets it, while a party holding hundreds of principals behind one
/// address does. A separate constant, not a shared one, because each factor
/// scales a different knob and the two are tuned apart.
const FEDERATION_FLOW_BACKSTOP_FACTOR: u32 = 10;

/// RADIUS Live profile (W6.4): how many times the per-caller allowance of the decision
/// route (`network_decide_per_min`) its per-address backstop admits. Sized so
/// that several FreeRADIUS servers behind one address never meet it, while a
/// burst of calls with a token that does not authenticate does.
pub const NETWORK_DECIDE_BACKSTOP_FACTOR: u32 = 10;

/// #673 (R110W2-05): wrap `config` in its middleware and register its map with
/// the sweeper (`axiam_core::limiter_sweep`).
///
/// `actix-governor` evicts nothing, so a map grows by one cell per key it has
/// seen — an address an IPv6 sender rotates at will, or a principal. Every
/// in-process governor of this crate is finished here, so every one is swept by
/// the one interval task the composition root spawns. The registry holds the
/// limiter weakly: it never outlives the app that built it.
fn governor_swept<K, M>(config: GovernorConfig<K, M>) -> Governor<K, M>
where
    K: KeyExtractor,
    K::Key: Send + Sync + 'static,
    M: RateLimitingMiddleware<QuantaInstant> + Send + Sync + 'static,
{
    let weak = Arc::downgrade(&config.limiter());
    limiter_sweep::register(move || match weak.upgrade() {
        Some(limiter) => {
            limiter.retain_recent();
            limiter.shrink_to_fit();
            SweepOutcome::Swept {
                remaining: limiter.len(),
            }
        }
        None => SweepOutcome::Dropped,
    });
    Governor::new(&config)
}

/// Build a per-endpoint Governor middleware instance from a requests-per-minute
/// limit.
///
/// Each call creates an independent in-memory store — never share configs
/// between endpoints with different limits (that would merge their counters).
///
/// **Public for cross-crate route modules only** (R5.2): `axiam-scim` mounts
/// `/scim/v2` from its own crate but must be limited by the SAME two layers
/// as every family wired here — this per-replica governor plus
/// [`crate::middleware::rate_limit_shared::RateLimitShared`] as the outer
/// wrap. Exporting the constructor is what lets it reuse the wiring instead
/// of inventing a parallel one. It stays IP-keyed; use
/// `build_client_aware_governor` only for the three OAuth2 endpoints that
/// carry a form-encoded `client_id`.
pub fn build_governor(
    requests_per_min: u32,
) -> Governor<XForwardedForKeyExtractor, NoOpMiddleware> {
    // SEC-048: trusted_hops=0 default, overridden via
    // AXIAM__RATE_LIMIT__TRUSTED_HOPS. 0 is CORRECT behind a single appending
    // proxy — both shipped topologies (k8s/ingress.yml, the Compose/Pi stack)
    // put exactly one in front, and a proxy appends the address it received
    // from, so the nearest one is the socket peer and never an XFF entry.
    // Setting 1 here behind one proxy would discard the header and key every
    // client on the internet to that proxy's address. The rule is
    // `trusted_hops = proxies - 1`; the derivation and the table live on
    // `extractors::rate_limit`.
    //
    // #711: and only from a peer `AXIAM__RATE_LIMIT__TRUSTED_PROXIES` names,
    // when it names any; every other peer is keyed on itself.
    let config = GovernorConfigBuilder::default()
        .requests_per_minute(requests_per_min as u64)
        .burst_size(requests_per_min)
        .key_extractor(XForwardedForKeyExtractor::configured())
        .finish()
        .expect("valid governor config");
    governor_swept(config)
}

/// D8: build a per-endpoint Governor middleware instance for the three
/// endpoints where an OAuth2 client identity (`client_id`) is available —
/// `/oauth2/token`, `/oauth2/revoke`, `/oauth2/introspect` ONLY.
///
/// `key_mode` (`AXIAM__RATE_LIMIT__KEY`, from [`RateLimitConfig::key`])
/// controls whether the bucket key is IP alone (default, unchanged
/// behavior), the OAuth2 `client_id` alone, or the `(ip, client_id)` pair —
/// see [`crate::config::rate_limit::RateLimitKeyMode`] for the full
/// NAT'd-fleet rationale. The `client_id` itself is read from request
/// extensions populated by `middleware::rate_limit_shared::RateLimitShared`
/// (wired as the OUTER `.wrap()` on the same resource, so it always runs
/// first — see that middleware's docs).
///
/// **Never call this for `/auth/login`** (or any other endpoint without a
/// client identity) — use [`build_governor`] there instead, unconditionally.
/// Its one other caller is [`build_principal_governor`] (#633).
fn build_client_aware_governor(
    requests_per_min: u32,
    key_mode: RateLimitKeyMode,
) -> Governor<ClientAwareKeyExtractor, NoOpMiddleware> {
    let config = GovernorConfigBuilder::default()
        .requests_per_minute(requests_per_min as u64)
        .burst_size(requests_per_min)
        .key_extractor(ClientAwareKeyExtractor::new(
            XForwardedForKeyExtractor::configured(),
            key_mode,
        ))
        .finish()
        .expect("valid governor config");
    governor_swept(config)
}

/// #633: the in-process governor for a route keyed on its **verified**
/// principal `(tenant, sub)`, with the address as the pre-authentication
/// fallback — the five authenticated federation flow routes.
///
/// The partner of [`RateLimitShared::keyed_on_principal`] on the same
/// resource: both derive their key through
/// `extractors::rate_limit::bucket_key_part` from the identity the audit
/// middleware verified, so the route keys the same way whether the shared
/// counter is on or off (`AXIAM__RATE_LIMIT__SHARED`).
///
/// It has no refund, so it relies on the shared layer outside it to have
/// confirmed the token's session live before it charges (#786,
/// `extractors::rate_limit::confirm_principal_session`); without that verdict
/// it keys on the address. Always wrap it **before** (inside) the
/// `keyed_on_principal` shared layer.
fn build_principal_governor(
    requests_per_min: u32,
) -> Governor<ClientAwareKeyExtractor, NoOpMiddleware> {
    build_client_aware_governor(requests_per_min, RateLimitKeyMode::Principal)
}

/// R110W2-01: the outermost layer of each authenticated federation flow route,
/// an **address**-keyed governor at [`FEDERATION_FLOW_BACKSTOP_FACTOR`] times
/// the principal's allowance (`requests_per_min`).
///
/// It is an in-process governor and nothing else, exactly as the CIBA list's
/// backstop is: it runs the same whether `AXIAM__RATE_LIMIT__SHARED` is on or
/// off, carries no shared-counter bucket (so it takes no name for
/// `rate_limit_bucket_names_test.rs` to check), and is per replica. The
/// principal layers beneath it are the ones that go cross-replica; this one
/// only has to bound how many principals one address can spend at once.
fn build_federation_flow_backstop(
    requests_per_min: u32,
) -> Governor<XForwardedForKeyExtractor, NoOpMiddleware> {
    build_governor(requests_per_min.saturating_mul(FEDERATION_FLOW_BACKSTOP_FACTOR))
}

/// Register health and readiness routes.
///
/// Generic over `C` (QUAL-01) since `/ready` now extracts
/// `web::Data<AppState<C>>` for its `HealthChecker`.
pub fn health_routes<C: surrealdb::Connection + Clone>(cfg: &mut web::ServiceConfig) {
    cfg.route("/health", web::get().to(crate::health::health::<C>))
        .route("/ready", web::get().to(crate::health::ready::<C>))
        // T-129. Unauthenticated like the other two probes: it reports
        // whether background sweeps are running and when they last
        // succeeded, which is operational metadata about this server, not
        // tenant data — the same category as `/ready` disclosing that the
        // database is reachable.
        .route("/health/jobs", web::get().to(crate::health::jobs::<C>));
}

/// Register Swagger UI and OpenAPI JSON spec routes.
pub fn openapi_routes(cfg: &mut web::ServiceConfig) {
    cfg.service(SwaggerUi::new("/api/docs/{_:.*}").url("/api/docs/openapi.json", api_doc()));
}

/// Register the API v1 scope with all domain endpoints (production DbClient).
pub fn api_v1_routes(cfg: &mut web::ServiceConfig) {
    register_api_v1_routes::<DbClient>(cfg, &RateLimitConfig::default());
}

/// Per-deployment choices that change which routes exist at all.
///
/// A struct rather than a parameter list so that adding the next one does not
/// touch the forty-odd test files that call [`register_api_v1_routes`]. Its
/// `Default` is "every optional route off", which is what that function passes
/// — so an existing caller gets exactly the route table it got before this
/// type existed.
#[derive(Debug, Clone, Copy, Default)]
pub struct RouteOptions {
    /// T21.6: mount the `/t/{tenant_id}` per-tenant issuer scope and the three
    /// tenant discovery routes (`AXIAM__AUTH__TENANT_ISSUER_PATHS`).
    ///
    /// `false` — the default — means none of them exists. Not "exists and
    /// answers 404", for the reason the field below gives: an off-by-default
    /// feature that leaves traces is not off.
    pub tenant_issuer_paths: bool,
    /// T-39/T-143: mount `GET /oauth2/revocations`.
    ///
    /// `false` — the default — means the route does not exist. Not "exists and
    /// answers 404": a route that exists is one an operator finds in a log, a
    /// proxy is configured for and a scanner reports on, and an off-by-default
    /// feature that leaves traces is not off.
    pub revocation_feed_enabled: bool,
}

/// Register the API v1 scope, generic over the SurrealDB connection type.
///
/// This allows tests to use an in-memory DB while production uses WebSocket.
/// The `rate_limit_cfg` parameter controls per-endpoint rate limits.
///
/// Every optional route is **off**; the composition root calls
/// [`register_api_v1_routes_with`] to turn one on.
pub fn register_api_v1_routes<C: surrealdb::Connection + Clone>(
    cfg: &mut web::ServiceConfig,
    rate_limit_cfg: &RateLimitConfig,
) {
    register_api_v1_routes_with::<C>(cfg, rate_limit_cfg, RouteOptions::default());
}

/// [`register_api_v1_routes`], with the deployment's optional routes.
pub fn register_api_v1_routes_with<C: surrealdb::Connection + Clone>(
    cfg: &mut web::ServiceConfig,
    rate_limit_cfg: &RateLimitConfig,
    options: RouteOptions,
) {
    let revocation_feed_enabled = options.revocation_feed_enabled;
    let auth_scope = web::scope("/api/v1/auth")
            .wrap(AuthzMiddleware)
            .wrap(CsrfMiddleware)
            .app_data(web::JsonConfig::default().limit(65_536))
            .service(
                // D8: `/auth/login` ALWAYS keys per-IP, regardless of
                // `AXIAM__RATE_LIMIT__KEY`. Login authenticates a *user* via
                // username/password — there is no OAuth2 `client_id` (or any
                // other client identity) anywhere in this request to key
                // on, so `build_governor`/`RateLimitShared::new` (the
                // IP-only constructors) are used unconditionally here, never
                // the client-identity-aware variants. See
                // `crate::config::rate_limit::RateLimitKeyMode` docs.
                web::resource("/login")
                    .wrap(build_governor(rate_limit_cfg.login_per_min))
                    .wrap(RateLimitShared::<C>::new("login", rate_limit_cfg.login_per_min))
                    .route(web::post().to(handlers::auth::login::<C>)),
            )
            // OPAQUE shares `/login`'s per-IP budget policy for the same
            // reason: both are unauthenticated, both take a user identifier,
            // and neither carries a client identity to key on. Every one of
            // the three is rate-limited, not just the finish — each performs
            // elliptic-curve work per call, so leaving any of them open would
            // hand an attacker a cheap way to burn server CPU. `register/start`
            // in particular is unauthenticated by necessity (it is used while
            // creating a user who does not exist yet), which makes it the one
            // most worth a budget.
            .service(
                web::resource("/opaque/register/start")
                    .wrap(build_governor(rate_limit_cfg.login_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "opaque_register_start",
                        rate_limit_cfg.login_per_min,
                    ))
                    .route(web::post().to(handlers::opaque::opaque_register_start::<C>)),
            )
            .service(
                web::resource("/opaque/login/start")
                    .wrap(build_governor(rate_limit_cfg.login_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "opaque_login_start",
                        rate_limit_cfg.login_per_min,
                    ))
                    .route(web::post().to(handlers::opaque::opaque_login_start::<C>)),
            )
            .service(
                web::resource("/opaque/login/finish")
                    .wrap(build_governor(rate_limit_cfg.login_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "opaque_login_finish",
                        rate_limit_cfg.login_per_min,
                    ))
                    .route(web::post().to(handlers::opaque::opaque_login_finish::<C>)),
            )
            .route("/logout", web::post().to(handlers::auth::logout::<C>))
            .route("/refresh", web::post().to(handlers::auth::refresh::<C>))
            .route("/me", web::get().to(handlers::auth::me::<C>))
            // SEC-020: MFA endpoints rate-limited to prevent brute-force/enumeration.
            .service(
                web::resource("/mfa/enroll")
                    .wrap(build_governor(rate_limit_cfg.mfa_per_min))
                    .wrap(RateLimitShared::<C>::new("mfa_enroll", rate_limit_cfg.mfa_per_min))
                    .route(web::post().to(handlers::auth::enroll_mfa::<C>)),
            )
            .service(
                web::resource("/mfa/confirm")
                    .wrap(build_governor(rate_limit_cfg.mfa_per_min))
                    .wrap(RateLimitShared::<C>::new("mfa_confirm", rate_limit_cfg.mfa_per_min))
                    .route(web::post().to(handlers::auth::confirm_mfa::<C>)),
            )
            .service(
                web::resource("/mfa/verify")
                    .wrap(build_governor(rate_limit_cfg.mfa_per_min))
                    .wrap(RateLimitShared::<C>::new("mfa_verify", rate_limit_cfg.mfa_per_min))
                    .route(web::post().to(handlers::auth::verify_mfa::<C>)),
            )
            .service(
                web::resource("/mfa/setup/enroll")
                    .wrap(build_governor(rate_limit_cfg.mfa_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "mfa_setup_enroll",
                        rate_limit_cfg.mfa_per_min,
                    ))
                    .route(web::post().to(handlers::auth::setup_enroll_mfa::<C>)),
            )
            .service(
                web::resource("/mfa/setup/confirm")
                    .wrap(build_governor(rate_limit_cfg.mfa_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "mfa_setup_confirm",
                        rate_limit_cfg.mfa_per_min,
                    ))
                    .route(web::post().to(handlers::auth::setup_confirm_mfa::<C>)),
            )
            // S-2 / DF-028. This route was bare — no governor, no shared
            // store — while every neighbour above and below it was wrapped. A
            // TLS handshake carrying a client certificate is the most
            // expensive thing an unauthenticated caller can make this server
            // do, and it is the only auth endpoint that performs one. Both
            // layers, as on `/auth/login`: the governor is per-process and the
            // shared store is what makes the limit hold across replicas.
            //
            // Per-IP unconditionally, like `/login` and for the same reason:
            // the identity here is a certificate presented in the handshake,
            // and there is no `client_id` in the request to key on. A fleet
            // behind one NAT is why `device_login_per_min` sits in the machine
            // family, where a posture preset can raise it.
            .service(
                web::resource("/device")
                    .wrap(build_governor(rate_limit_cfg.device_login_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "device_login",
                        rate_limit_cfg.device_login_per_min,
                    ))
                    .route(web::post().to(handlers::auth::device_auth::<C>)),
            )
            // All six WebAuthn ceremony routes take their limit from
            // `webauthn_per_min`, the way the five MFA routes above take theirs
            // from `mfa_per_min`. Each route still gets its OWN bucket —
            // `RateLimitShared` keys `"{endpoint}:{ip}"` — so the value is the
            // allowance each route carries, not one pool they divide. That is
            // why it equals `login_per_min` rather than doubling it: a ceremony
            // spends one from `start` and one from `finish`.
            //
            // They carried NO limiter at all until this change — neither
            // `build_governor` nor `RateLimitShared` — while the MFA routes
            // directly above and the OPAQUE routes directly below each carried
            // one, which is what made it an omission rather than a decision.
            //
            // D8 applies here for the same reason it applies to `/auth/login`:
            // a ceremony authenticates a USER and carries no OAuth2 client
            // identity to key on, so the IP-only constructors are used
            // unconditionally, never the client-identity-aware variants.
            .service(
                web::resource("/webauthn/register/start")
                    .wrap(build_governor(rate_limit_cfg.webauthn_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "webauthn_register_start",
                        rate_limit_cfg.webauthn_per_min,
                    ))
                    .route(web::post().to(handlers::webauthn::start_registration::<C>)),
            )
            .service(
                web::resource("/webauthn/register/finish")
                    .wrap(build_governor(rate_limit_cfg.webauthn_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "webauthn_register_finish",
                        rate_limit_cfg.webauthn_per_min,
                    ))
                    .route(web::post().to(handlers::webauthn::finish_registration::<C>)),
            )
            // M-3: the setup-token twins of the two above, for a forced
            // first-login enrolment that has no session yet. Same rate-limit
            // buckets and the same D8 reasoning: a ceremony authenticates a
            // user and carries no OAuth2 client identity to key on. Separate
            // bucket names so a burst against the session-less pair is
            // distinguishable in the counters from one against the profile
            // page's.
            .service(
                web::resource("/webauthn/setup/register/start")
                    .wrap(build_governor(rate_limit_cfg.webauthn_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "webauthn_setup_register_start",
                        rate_limit_cfg.webauthn_per_min,
                    ))
                    .route(web::post().to(handlers::webauthn::setup_start_registration::<C>)),
            )
            .service(
                web::resource("/webauthn/setup/register/finish")
                    .wrap(build_governor(rate_limit_cfg.webauthn_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "webauthn_setup_register_finish",
                        rate_limit_cfg.webauthn_per_min,
                    ))
                    .route(web::post().to(handlers::webauthn::setup_finish_registration::<C>)),
            )
            .service(
                web::resource("/webauthn/authenticate/start")
                    .wrap(build_governor(rate_limit_cfg.webauthn_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "webauthn_authenticate_start",
                        rate_limit_cfg.webauthn_per_min,
                    ))
                    .route(web::post().to(handlers::webauthn::start_authentication::<C>)),
            )
            .service(
                web::resource("/webauthn/authenticate/finish")
                    .wrap(build_governor(rate_limit_cfg.webauthn_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "webauthn_authenticate_finish",
                        rate_limit_cfg.webauthn_per_min,
                    ))
                    .route(web::post().to(handlers::webauthn::finish_authentication::<C>)),
            )
            // Usernameless (discoverable-credential) sign-in. Separate from the
            // pair above because the ceremonies differ in what identifies the
            // user: those continue a login that already named one, these
            // discover it from the assertion.
            //
            // These two are UNAUTHENTICATED — no session, no username — which
            // makes them the pair whose missing limiter mattered most, and the
            // reason this bucket could not wait for a capacity measurement.
            .service(
                web::resource("/webauthn/authenticate/discoverable/start")
                    .wrap(build_governor(rate_limit_cfg.webauthn_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "webauthn_discoverable_start",
                        rate_limit_cfg.webauthn_per_min,
                    ))
                    .route(
                        web::post().to(handlers::webauthn::start_discoverable_authentication::<C>),
                    ),
            )
            .service(
                web::resource("/webauthn/authenticate/discoverable/finish")
                    .wrap(build_governor(rate_limit_cfg.webauthn_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "webauthn_discoverable_finish",
                        rate_limit_cfg.webauthn_per_min,
                    ))
                    .route(
                        web::post().to(handlers::webauthn::finish_discoverable_authentication::<C>),
                    ),
            )
            .route(
                "/verify-email",
                web::post().to(handlers::email_verification::verify_email::<C>),
            )
            .route(
                "/resend-verification",
                web::post().to(handlers::email_verification::resend_verification::<C>),
            )
            .service(
                web::resource("/reset")
                    .wrap(build_governor(rate_limit_cfg.password_reset_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "password_reset",
                        rate_limit_cfg.password_reset_per_min,
                    ))
                    .route(web::post().to(handlers::password_reset::request_reset::<C>)),
            )
            .route(
                "/reset/confirm",
                web::post().to(handlers::password_reset::confirm_reset::<C>),
            )
            // Token-gated lookup that lets an unauthenticated reset page compute
            // an OPAQUE record. Shares `/reset`'s budget: it is unauthenticated
            // and takes a token, so it must not be a cheaper probe than the
            // endpoint it supports.
            .service(
                web::resource("/reset/context")
                    .wrap(build_governor(rate_limit_cfg.password_reset_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "password_reset_context",
                        rate_limit_cfg.password_reset_per_min,
                    ))
                    .route(web::get().to(handlers::password_reset::reset_context::<C>)),
            )
            // --- GDPR delete-cancel (public — emailed single-use token, D-09) ---
            // Listed in PUBLIC_PATHS so AuthzMiddleware lets it through without a JWT.
            .service(
                web::resource("/account/delete/cancel")
                    .wrap(build_governor(rate_limit_cfg.login_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "account_delete_cancel",
                        rate_limit_cfg.login_per_min,
                    ))
                    .route(
                        web::get()
                            .to(handlers::gdpr::cancel_account_delete::<C>),
                    ),
            )
            // O-7: the email-change notice's "this wasn't me" link, POSTed by
            // its confirmation page. Public (PUBLIC_PATHS, CSRF-exempt), gated
            // by the link's secret, limited as the other emailed-link route.
            .service(
                web::resource("/email-change/report")
                    .wrap(build_governor(rate_limit_cfg.login_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "email_change_report",
                        rate_limit_cfg.login_per_min,
                    ))
                    .route(
                        web::post()
                            .to(handlers::account_lock_reports::report_email_change::<C>),
                    ),
            )
            .service(
                web::resource("/password/change")
                    .wrap(build_governor(rate_limit_cfg.password_reset_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "password_change",
                        rate_limit_cfg.password_reset_per_min,
                    ))
                    .route(web::post().to(handlers::auth::change_password::<C>)),
            )
            // --- First-time SSO — public (Phase 4 D-22) ---
            // These routes are listed in PUBLIC_PATHS (permissions.rs) so the
            // AuthzMiddleware lets them through without a JWT.
            .service(
                web::resource("/federation/oidc/start")
                    .wrap(build_governor(rate_limit_cfg.login_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "federation_oidc_start",
                        rate_limit_cfg.login_per_min,
                    ))
                    .route(
                        web::post()
                            .to(handlers::federation::oidc_start_public::<C>),
                    ),
            )
            .service(
                web::resource("/federation/oidc/callback")
                    .wrap(build_governor(rate_limit_cfg.login_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "federation_oidc_callback",
                        rate_limit_cfg.login_per_min,
                    ))
                    .route(
                        web::post()
                            .to(handlers::federation::oidc_callback_public::<C>),
                    ),
            )
            // The `response_mode=form_post` return (Apple). A cross-site form
            // POST performed by the IdP, so it answers 303 with a handoff code
            // rather than setting SameSite=Strict cookies the browser would
            // then refuse to send.
            .service(
                web::resource("/federation/oidc/callback/form")
                    .wrap(build_governor(rate_limit_cfg.login_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "federation_oidc_callback_form",
                        rate_limit_cfg.login_per_min,
                    ))
                    .route(
                        web::post()
                            .to(handlers::federation_login::oidc_form_callback_public::<C>),
                    ),
            )
            // The plain-OAuth2 variant (GitHub, Facebook, generic_oauth2).
            .service(
                web::resource("/federation/oauth2/start")
                    .wrap(build_governor(rate_limit_cfg.login_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "federation_oauth2_start",
                        rate_limit_cfg.login_per_min,
                    ))
                    .route(
                        web::post()
                            .to(handlers::federation_login::oauth2_start_public::<C>),
                    ),
            )
            .service(
                web::resource("/federation/oauth2/callback")
                    .wrap(build_governor(rate_limit_cfg.login_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "federation_oauth2_callback",
                        rate_limit_cfg.login_per_min,
                    ))
                    .route(
                        web::post()
                            .to(handlers::federation_login::oauth2_callback_public::<C>),
                    ),
            )
            // Redeem a handoff code for session cookies. Same-origin, which is
            // the whole point: this is the response that may set them.
            .service(
                web::resource("/federation/handoff")
                    .wrap(build_governor(rate_limit_cfg.login_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "federation_handoff",
                        rate_limit_cfg.login_per_min,
                    ))
                    .route(
                        web::post()
                            .to(handlers::federation_login::sso_handoff_public::<C>),
                    ),
            )
            // LINK-AT-SIGN-IN: what a link offer is about. The page reads it on
            // arrival and again before it accepts, so its budget is its own and
            // takes nothing from the sign-ins'.
            .service(
                web::resource("/federation/link-offer")
                    .wrap(build_governor(rate_limit_cfg.login_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "federation_link_offer",
                        rate_limit_cfg.login_per_min,
                    ))
                    .route(
                        web::post()
                            .to(handlers::federation_link_offer::describe_offer::<C>),
                    ),
            )
            .service(
                web::resource("/federation/link-offer/decline")
                    .wrap(build_governor(rate_limit_cfg.login_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "federation_link_offer_decline",
                        rate_limit_cfg.login_per_min,
                    ))
                    .route(
                        web::post()
                            .to(handlers::federation_link_offer::decline_offer::<C>),
                    ),
            )
            // Which sign-in buttons to render. Unauthenticated by necessity —
            // the caller is at a login page — and rate-limited on the login
            // budget, which is what bounds organization-slug guessing.
            .service(
                web::resource("/federation/providers")
                    .wrap(build_governor(rate_limit_cfg.login_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "federation_providers",
                        rate_limit_cfg.login_per_min,
                    ))
                    .route(
                        web::get()
                            .to(handlers::federation_login::list_providers_public::<C>),
                    ),
            );
    // First-time SSO SAML public routes — only when the `saml` feature is on.
    #[cfg(feature = "saml")]
    let auth_scope = auth_scope
        .service(
            web::resource("/federation/saml/login")
                .wrap(build_governor(rate_limit_cfg.login_per_min))
                .wrap(RateLimitShared::<C>::new(
                    "federation_saml_login",
                    rate_limit_cfg.login_per_min,
                ))
                .route(web::post().to(handlers::federation::saml_login_public::<C>)),
        )
        .service(
            web::resource("/federation/saml/acs")
                .wrap(build_governor(rate_limit_cfg.login_per_min))
                .wrap(RateLimitShared::<C>::new(
                    "federation_saml_acs",
                    rate_limit_cfg.login_per_min,
                ))
                .route(web::post().to(handlers::federation::saml_acs_public::<C>)),
        )
        // The ACS a real IdP posts to: form-encoded per the HTTP-POST binding,
        // where the JSON sibling above takes a JSON body no IdP will ever send.
        // Kept as two routes rather than one content-negotiating route because
        // they answer differently — the JSON one sets cookies for an SDK
        // caller, this one 303s with a handoff code for a browser.
        .service(
            web::resource("/federation/saml/acs/form")
                .wrap(build_governor(rate_limit_cfg.login_per_min))
                .wrap(RateLimitShared::<C>::new(
                    "federation_saml_acs_form",
                    rate_limit_cfg.login_per_min,
                ))
                .route(web::post().to(handlers::federation_login::saml_acs_form_public::<C>)),
        );
    cfg.service(auth_scope);
    // T23.2.3 (G-2) — the SAML 2.0 IdP's SSO endpoint, per tenant. Only in a
    // build with `saml`; a build without it mounts nothing here, and every
    // route below answers the same empty `404` for a tenant whose effective
    // `saml_idp_enabled` is off (D-20). See `saml_idp_scope`.
    #[cfg(feature = "saml")]
    cfg.service(saml_idp_scope::<C>(rate_limit_cfg));
    // OIDC Discovery (must be outside /oauth2 scope per spec)
    cfg.route(
        "/.well-known/openid-configuration",
        web::get().to(handlers::oauth2::discovery::<C>),
    );
    // RFC 8414 §3 authorization-server metadata (T21.1). MCP clients probe this
    // path before falling back to the OIDC one, and several client libraries
    // never implement the fallback. Routed to the exact same handler — with the
    // same optional `?tenant_id=` — rather than a copy, so the two documents
    // can never drift apart (I1): there is one discovery document, served at
    // two conventional paths.
    cfg.route(
        "/.well-known/oauth-authorization-server",
        web::get().to(handlers::oauth2::discovery::<C>),
    );
    // X2 / UMA 2.0 §2. Outside the `/oauth2` scope for the same reason as OIDC
    // discovery: the spec fixes the path at the host root.
    cfg.route(
        "/.well-known/uma2-configuration",
        web::get().to(handlers::uma::uma2_configuration),
    );
    // X2 — the UMA Protection API. Its own scope rather than a route under
    // `/oauth2`, because UMA 2.0 §3.2 fixes the path and because these
    // endpoints are PAT-protected bearer routes, not client-credential form
    // posts like the token endpoint family.
    cfg.service(
        web::scope("/uma2")
            .wrap(AuthzMiddleware)
            .service(
                web::resource("/perm")
                    .wrap(build_governor(rate_limit_cfg.uma_perm_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "uma_perm",
                        rate_limit_cfg.uma_perm_per_min,
                    ))
                    .route(web::post().to(handlers::uma::permission_request::<C>)),
            )
            // FedAuthz §2.2. Shares the `uma_perm` bucket sizing but gets its
            // own counter name: registration is administrative traffic (a
            // resource server registers at deploy time, not per request), so
            // letting it consume the permission endpoint's allowance would let
            // a registration loop starve live authorization.
            .service(
                web::resource("/rreg/resource_set")
                    .wrap(build_governor(rate_limit_cfg.uma_perm_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "uma_rreg",
                        rate_limit_cfg.uma_perm_per_min,
                    ))
                    .route(web::post().to(handlers::uma::register_resource_set::<C>))
                    .route(web::get().to(handlers::uma::list_resource_sets::<C>)),
            )
            .service(
                web::resource("/rreg/resource_set/{id}")
                    .wrap(build_governor(rate_limit_cfg.uma_perm_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "uma_rreg",
                        rate_limit_cfg.uma_perm_per_min,
                    ))
                    .route(web::get().to(handlers::uma::read_resource_set::<C>))
                    .route(web::put().to(handlers::uma::update_resource_set::<C>))
                    .route(web::delete().to(handlers::uma::delete_resource_set::<C>)),
            ),
    );
    // #565 (T-102) — each issuing CA's certificate revocation list. Public and
    // outside every `AuthzMiddleware` scope: a relying party fetches it with no
    // AXIAM credential, from the URL a certificate's distribution point names.
    // A bucket of its own from the first commit (plan §7 rule 6), per IP.
    cfg.service(
        web::resource("/pki/v1/{org_id}/ca/{ca_id}/crl")
            .wrap(build_governor(rate_limit_cfg.crl_per_min))
            .wrap(RateLimitShared::<C>::new("crl", rate_limit_cfg.crl_per_min))
            .route(web::get().to(handlers::crl::get_crl::<C>))
            .route(web::head().to(handlers::crl::get_crl::<C>)),
    );
    // G-5 / T23.5.2 — SSF 1.0 §7 transmitter metadata, at the host root like
    // every `.well-known` document, and the stream management API (§8) under
    // `/ssf/v1`. Every route has a bucket of its own (plan §7 rule 6), under
    // `ssf_per_min`; the stream API is behind `AuthzMiddleware` (a token is
    // required) and its handlers take the receiver token, as the UMA
    // protection API does. `.to()` before `.wrap()` on a route, so the limiter
    // is not dropped.
    cfg.service(
        web::resource("/.well-known/ssf-configuration")
            .wrap(build_governor(rate_limit_cfg.ssf_per_min))
            .wrap(RateLimitShared::<C>::new(
                "ssf_configuration",
                rate_limit_cfg.ssf_per_min,
            ))
            .route(web::get().to(handlers::ssf::ssf_configuration::<C>)),
    );
    cfg.service(
        web::scope("/ssf/v1")
            .wrap(AuthzMiddleware)
            .app_data(web::JsonConfig::default().limit(32_768))
            .service(
                web::resource("/stream")
                    .wrap(build_governor(rate_limit_cfg.ssf_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "ssf_stream",
                        rate_limit_cfg.ssf_per_min,
                    ))
                    .route(web::get().to(handlers::ssf::get_stream_configuration::<C>))
                    .route(web::post().to(handlers::ssf::create_stream_refused))
                    .route(web::patch().to(handlers::ssf::patch_stream_configuration::<C>))
                    .route(web::put().to(handlers::ssf::replace_stream_configuration::<C>))
                    .route(web::delete().to(handlers::ssf::delete_stream_refused::<C>)),
            )
            .service(
                web::resource("/status")
                    .wrap(build_governor(rate_limit_cfg.ssf_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "ssf_status",
                        rate_limit_cfg.ssf_per_min,
                    ))
                    .route(web::get().to(handlers::ssf::get_stream_status::<C>))
                    .route(web::post().to(handlers::ssf::update_stream_status::<C>)),
            )
            .service(
                web::resource("/verify")
                    .wrap(build_governor(rate_limit_cfg.ssf_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "ssf_verify",
                        rate_limit_cfg.ssf_per_min,
                    ))
                    .route(web::post().to(handlers::ssf::request_verification::<C>)),
            )
            // T23.5.3 — RFC 8936 poll delivery. One stream per path, so one bucket
            // for the route (`ssf_poll`) under `ssf_per_min`: a long poll holds a
            // request for up to 30 s, so an honest receiver makes two a minute.
            .service(
                web::resource("/poll/{stream_id}")
                    .app_data(web::PayloadConfig::new(handlers::ssf::POLL_MAX_BODY_BYTES))
                    .wrap(build_governor(rate_limit_cfg.ssf_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "ssf_poll",
                        rate_limit_cfg.ssf_per_min,
                    ))
                    .route(web::post().to(handlers::ssf::poll_events::<C>)),
            ),
    );
    cfg.service(oauth2_scope::<C>(rate_limit_cfg, revocation_feed_enabled));
    // T21.6 — the per-tenant path issuer form, mounted only where
    // `AXIAM__AUTH__TENANT_ISSUER_PATHS` is set. Everything under `/t/` is the
    // scope above, re-based: `TenantPathScope` turns the path segment into the
    // `tenant_id` the handlers already read, and records the issuer the four
    // `iss`-stamping sites use. See `middleware::tenant_path`.
    if options.tenant_issuer_paths {
        cfg.service(
            web::scope("/t/{tenant_id}")
                .wrap(TenantPathScope)
                // OpenID Connect Discovery 1.0 §4 — the form a client builds by
                // APPENDING `/.well-known/openid-configuration` to the issuer.
                // Outside the `/oauth2` scope for the same reason its root twin
                // is: the specification fixes the path relative to the issuer.
                .route(
                    "/.well-known/openid-configuration",
                    web::get().to(handlers::oauth2::discovery_oidc_tenant_appended::<C>),
                )
                .service(oauth2_scope::<C>(rate_limit_cfg, revocation_feed_enabled)),
        );
        // RFC 8414 §3.1 — the form a client builds by INSERTING the well-known
        // segment between the host and the issuer's path. Both spellings,
        // because clients disagree about which to derive and a client that
        // picked either must find the same document.
        cfg.route(
            "/.well-known/oauth-authorization-server/t/{tenant_id}",
            web::get().to(handlers::oauth2::discovery_rfc8414_tenant_path::<C>),
        );
        cfg.route(
            "/.well-known/openid-configuration/t/{tenant_id}",
            web::get().to(handlers::oauth2::discovery_oidc_tenant_path::<C>),
        );
        // G-5 / T23.5.2 — SSF 1.0 §7.2: the well-known segment inserted
        // between the host and the tenant issuer's path.
        cfg.service(
            web::resource("/.well-known/ssf-configuration/t/{tenant_id}")
                .wrap(build_governor(rate_limit_cfg.ssf_per_min))
                .wrap(RateLimitShared::<C>::new(
                    "ssf_configuration_tenant",
                    rate_limit_cfg.ssf_per_min,
                ))
                .route(web::get().to(handlers::ssf::ssf_configuration_tenant_path::<C>)),
        );
    }
    let api_scope = web::scope("/api/v1")
            .wrap(AuthzMiddleware)
            .wrap(CsrfMiddleware) // SEC-046: CSRF protection on all /api/v1 CRUD routes
            .app_data(web::JsonConfig::default().limit(65_536)) // CQ-B21: body size limit
            // B2 — the human half of RFC 8628, deliberately inside /api/v1
            // rather than under /oauth2. Two properties come from that
            // placement and both are load-bearing:
            //
            //   * AuthzMiddleware: approving a device grant records the
            //     approver as the subject the eventual token is minted for,
            //     so the caller must be an authenticated human.
            //   * CsrfMiddleware: a user code is short and typed, so another
            //     origin can plausibly know one. Double-submit is what stops
            //     an attacker's page silently POSTing an approval on a
            //     victim's session — the device-code phishing shape RFC 8628
            //     §5.4 warns about, from the other direction.
            //
            // Their shared bucket is the user-code brute-force bound; see
            // `RateLimitConfig::device_verify_per_min`, whose `validate()`
            // asserts the OWASP arithmetic rather than trusting the comment.
            .service(
                web::resource("/device/verify")
                    .wrap(build_governor(rate_limit_cfg.device_verify_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "device_verify",
                        rate_limit_cfg.device_verify_per_min,
                    ))
                    .route(web::get().to(handlers::device::verify::<C>)),
            )
            .service(
                web::resource("/device/decide")
                    .wrap(build_governor(rate_limit_cfg.device_verify_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "device_decide",
                        rate_limit_cfg.device_verify_per_min,
                    ))
                    .route(web::post().to(handlers::device::decide::<C>)),
            )
            // G-7 / T23.7.2 — the signed-in user's half of a CIBA request, the
            // device routes' neighbours with the same two properties of the
            // /api/v1 placement (a human session, a CSRF token). One bucket
            // per route under `ciba_approval_per_min`, so a flood of reads
            // cannot spend the allowance a decision needs; a request id is a
            // handle, not a secret (D-68), and every id that is not the
            // caller's own answers 404.
            // The list is for the account the approval mail never reaches
            // (D-74, #566), and a bucket of its own under the same allowance.
            // D-4 (#599): that bucket is the signed-in user's, not the
            // address's, and an IP-keyed layer would put thirty tabs behind one
            // egress address back into one bucket — so the route carries no
            // `RateLimitShared` and no per-address governor at the route's own
            // size: the principal exists only once the handler's extractor has
            // authenticated it, and the handler spends
            // `ciba_approval_list:{tenant}:{user}` from the shared counter
            // (or, with `AXIAM__RATE_LIMIT__SHARED=off`, which admits
            // everything, from an in-process keyed limiter in `AppState`)
            // before anything is read.
            // R101W3-04: the per-user check is unreachable for a request whose
            // token fails authentication, and the route must carry a limiter
            // from its first commit, so a per-address governor ten times the
            // per-user allowance stays as the backstop — NAT-sized, so thirty
            // tabs (and an office of them) behind one address never meet it,
            // while a burst of calls with a token that does not authenticate
            // does. (A call with no credential at all never gets this far:
            // the scope's `AuthzMiddleware` answers it `401` for the price of a
            // header lookup.)
            .service(
                web::resource("/ciba/requests")
                    .wrap(build_governor(
                        rate_limit_cfg
                            .ciba_approval_per_min
                            .saturating_mul(CIBA_LIST_BACKSTOP_FACTOR),
                    ))
                    .route(web::get().to(handlers::ciba_approval::list_requests::<C>)),
            )
            .service(
                web::resource("/ciba/requests/{request_id}")
                    .wrap(build_governor(rate_limit_cfg.ciba_approval_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "ciba_approval_get",
                        rate_limit_cfg.ciba_approval_per_min,
                    ))
                    .route(web::get().to(handlers::ciba_approval::get_request::<C>)),
            )
            .service(
                web::resource("/ciba/requests/{request_id}/approve")
                    .wrap(build_governor(rate_limit_cfg.ciba_approval_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "ciba_approval_approve",
                        rate_limit_cfg.ciba_approval_per_min,
                    ))
                    .route(web::post().to(handlers::ciba_approval::approve::<C>)),
            )
            .service(
                web::resource("/ciba/requests/{request_id}/deny")
                    .wrap(build_governor(rate_limit_cfg.ciba_approval_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "ciba_approval_deny",
                        rate_limit_cfg.ciba_approval_per_min,
                    ))
                    .route(web::post().to(handlers::ciba_approval::deny::<C>)),
            )
            .service(
                web::resource("/organizations")
                    .route(web::post().to(handlers::organizations::create::<C>))
                    .route(web::get().to(handlers::organizations::list::<C>)),
            )
            .service(
                web::resource("/organizations/{org_id}")
                    .route(web::get().to(handlers::organizations::get::<C>))
                    .route(web::put().to(handlers::organizations::update::<C>))
                    .route(web::delete().to(handlers::organizations::delete::<C>)),
            )
            // --- Organization Settings ---
            .service(
                web::resource("/organizations/{org_id}/settings")
                    .route(web::get().to(
                        handlers::settings::get_org_settings::<C>,
                    ))
                    .route(web::put().to(
                        handlers::settings::set_org_settings::<C>,
                    )),
            )
            // --- Organization Email Config (FUNC-03 / D-13) ---
            .service(
                web::resource("/organizations/{org_id}/email-config")
                    .route(web::get().to(
                        handlers::email_config::get_org_email_config::<C>,
                    ))
                    .route(web::put().to(
                        handlers::email_config::set_org_email_config::<C>,
                    ))
                    .route(web::delete().to(
                        handlers::email_config::delete_org_email_config::<C>,
                    )),
            )
            .service(
                // #529 (T-473): the self-test connects to the provider, so it
                // carries its own limiter, one bucket per route, per IP.
                web::resource("/organizations/{org_id}/email-config/test")
                    .wrap(build_governor(rate_limit_cfg.email_test_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "email_test_org",
                        rate_limit_cfg.email_test_per_min,
                    ))
                    .route(web::post().to(
                        handlers::email_config::test_org_email_config::<C>,
                    )),
            )
            .service(
                web::resource("/organizations/{org_id}/tenants")
                    .route(web::post().to(handlers::tenants::create::<C>))
                    .route(web::get().to(handlers::tenants::list::<C>)),
            )
            .service(
                // Registered BEFORE the bare `/tenants/{tenant_id}` resource:
                // a literal trailing segment is a different resource, and
                // actix matches in registration order.
                web::resource("/organizations/{org_id}/tenants/{tenant_id}/audit-export")
                    .route(web::post().to(handlers::tenants::export_audit::<C>)),
            )
            .service(
                web::resource("/organizations/{org_id}/tenants/{tenant_id}")
                    .route(web::get().to(handlers::tenants::get::<C>))
                    .route(web::put().to(handlers::tenants::update::<C>))
                    .route(web::delete().to(handlers::tenants::delete::<C>)),
            )
            // --- CA Certificates (nested under organizations) ---
            .service(
                web::resource("/organizations/{org_id}/ca-certificates")
                    .route(web::post().to(handlers::ca_certificates::generate::<C>))
                    .route(web::get().to(handlers::ca_certificates::list::<C>)),
            )
            .service(
                web::resource("/organizations/{org_id}/ca-certificates/import")
                    .route(web::post().to(handlers::ca_certificates::import::<C>)),
            )
            .service(
                web::resource("/organizations/{org_id}/ca-certificates/{id}")
                    .route(web::get().to(handlers::ca_certificates::get::<C>)),
            )
            .service(
                web::resource("/organizations/{org_id}/ca-certificates/{id}/revoke")
                    .route(web::post().to(handlers::ca_certificates::revoke::<C>)),
            )
            .service(
                web::resource(
                    "/organizations/{org_id}/ca-certificates/{id}/mtls-trust-anchor",
                )
                .route(
                    web::put().to(handlers::ca_certificates::set_mtls_trust_anchor::<C>),
                ),
            )
            .service(
                web::resource(
                    "/organizations/{org_id}/ca-certificates/{id}/migrate-custody",
                )
                .route(web::post().to(handlers::ca_certificates::migrate_custody::<C>)),
            )
            .service(
                // Registered before the two-segment tenant routes would shadow
                // it: actix matches in registration order, and
                // `/tenants/{tenant_id}` with a trailing literal is a different
                // resource from `/tenants/{tenant_id}` alone, so order is what
                // keeps `signing-cas` from being read as a tenant id.
                web::resource("/organizations/{org_id}/tenants/{tenant_id}/signing-cas")
                    .route(web::post().to(handlers::ca_certificates::generate_intermediate::<C>))
                    .route(web::get().to(handlers::ca_certificates::list_intermediates::<C>)),
            )
            .service(
                web::resource(
                    "/organizations/{org_id}/tenants/{tenant_id}/signing-cas/sign-csr",
                )
                .route(web::post().to(handlers::ca_certificates::sign_intermediate_csr::<C>)),
            )
            // --- Users ---
            //
            // `/users` is deliberately registered as TWO resources, method-
            // guarded, instead of one resource with both routes.
            //
            // An actix `Resource`-level `.wrap()` applies to EVERY method on
            // that resource, so the single-resource form charged `GET /users`
            // (an admin *list*) to the `users_create` registration bucket at
            // `register_per_min` — 5/min per IP in the production posture, so
            // an admin UI listing users started getting 429s after five reads
            // a minute. It also put the shared-store rate-limit pre-check on
            // the list path, which measured 60-65 ms vs 11-12 ms for its
            // structurally identical siblings `GET /roles` / `GET /resources`
            // (see `claude_dev/postseed-transient-investigation.md` §2.1, §7
            // ask 1).
            //
            // Actix tries registered services in order and falls through to
            // the next one when a resource's guards reject, so the guarded
            // POST resource MUST come first; the unguarded `/users` below it
            // then serves the GET (and returns the usual 405 for any other
            // method). Regression test:
            // `tests/users_rate_limit_split_test.rs`.
            .service(
                web::resource("/users")
                    .guard(actix_web::guard::Post())
                    .wrap(build_governor(rate_limit_cfg.register_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "users_create",
                        rate_limit_cfg.register_per_min,
                    ))
                    .route(web::post().to(handlers::users::create::<C>)),
            )
            .service(
                // Unlimited, matching the posture of its sibling list
                // endpoints `/roles` and `/resources`.
                web::resource("/users").route(web::get().to(handlers::users::list::<C>)),
            )
            .service(
                // Registered BEFORE `/users/{user_id}`: actix matches routes in
                // registration order, and `me` would otherwise be captured as a
                // user id and fail to parse as a UUID.
                //
                // Rate-limited on the same governor as the public resend, since
                // it mints the same token and enqueues the same mail — being
                // authenticated is not a reason to be allowed to send more of
                // them.
                web::resource("/users/me/resend-verification")
                    .wrap(build_governor(rate_limit_cfg.register_per_min))
                    .route(
                        web::post()
                            .to(handlers::email_verification::resend_own_verification::<C>),
                    ),
            )
            // U-2b — linking a federated identity to the caller's own account.
            // Registered before `/users/{user_id}` for the reason the resend
            // route above gives. The ones that reach a provider or verify a
            // token carry the authenticated federation routes' limiter
            // (principal-keyed, with the address backstop); the list and the
            // unlink are ordinary self-service reads and writes.
            .service(
                web::resource("/users/me/federation-links")
                    .route(web::get().to(handlers::federation_account_links::list_my_links::<C>)),
            )
            .service(
                web::resource("/users/me/federation-links/start")
                    .wrap(build_principal_governor(rate_limit_cfg.end_session_per_min))
                    .wrap(build_federation_flow_backstop(rate_limit_cfg.end_session_per_min))
                    .route(web::post().to(handlers::federation_account_links::start_link::<C>)),
            )
            .service(
                web::resource("/users/me/federation-links/complete")
                    .wrap(build_principal_governor(rate_limit_cfg.end_session_per_min))
                    .wrap(build_federation_flow_backstop(rate_limit_cfg.end_session_per_min))
                    .route(web::post().to(handlers::federation_account_links::complete_link::<C>)),
            )
            .service(
                web::resource("/users/me/federation-links/native")
                    .wrap(build_principal_governor(rate_limit_cfg.end_session_per_min))
                    .wrap(build_federation_flow_backstop(rate_limit_cfg.end_session_per_min))
                    .route(web::post().to(handlers::federation_account_links::native_link::<C>)),
            )
            .service(
                web::resource("/users/me/federation-links/native/start")
                    .wrap(build_principal_governor(rate_limit_cfg.end_session_per_min))
                    .wrap(build_federation_flow_backstop(rate_limit_cfg.end_session_per_min))
                    .route(
                        web::post().to(handlers::federation_account_links::start_native_link::<C>),
                    ),
            )
            .service(
                web::resource("/users/me/federation-links/step-up/start")
                    .wrap(build_principal_governor(rate_limit_cfg.end_session_per_min))
                    .wrap(build_federation_flow_backstop(rate_limit_cfg.end_session_per_min))
                    .route(web::post().to(handlers::federation_link_step_up::start_step_up::<C>)),
            )
            .service(
                web::resource("/users/me/federation-links/step-up/complete")
                    .wrap(build_principal_governor(rate_limit_cfg.end_session_per_min))
                    .wrap(build_federation_flow_backstop(rate_limit_cfg.end_session_per_min))
                    .route(web::post().to(handlers::federation_link_step_up::complete_step_up::<C>)),
            )
            .service(
                web::resource("/users/me/federation-links/offer/complete")
                    .wrap(build_principal_governor(rate_limit_cfg.end_session_per_min))
                    .wrap(build_federation_flow_backstop(rate_limit_cfg.end_session_per_min))
                    .route(web::post().to(handlers::federation_link_offer::complete_offer::<C>)),
            )
            .service(
                web::resource("/users/me/federation-links/{link_id}")
                    .route(web::delete().to(handlers::federation_account_links::unlink::<C>)),
            )
            .service(
                web::resource("/users/{user_id}/federation-link-invitations").route(
                    web::post().to(handlers::federation_account_links::create_invitation::<C>),
                ),
            )
            .service(
                web::resource("/users/{user_id}")
                    .route(web::get().to(handlers::users::get::<C>))
                    .route(web::put().to(handlers::users::update::<C>))
                    .route(web::delete().to(handlers::users::delete::<C>)),
            )
            .service(
                web::resource("/users/{user_id}/unlock")
                    .route(web::post().to(handlers::users::unlock::<C>)),
            )
            .service(
                web::resource("/users/{user_id}/reset-mfa")
                    .route(web::post().to(handlers::auth::reset_mfa::<C>)),
            )
            // O-7: account-lock reports filed through an email-change notice.
            .service(
                web::resource("/account-lock-reports")
                    .route(web::get().to(handlers::account_lock_reports::list::<C>)),
            )
            .service(
                web::resource("/account-lock-reports/{report_id}")
                    .route(web::get().to(handlers::account_lock_reports::get::<C>)),
            )
            .service(
                web::resource("/account-lock-reports/{report_id}/unlock")
                    .route(web::post().to(handlers::account_lock_reports::unlock::<C>)),
            )
            .service(
                web::resource("/users/{user_id}/mfa-methods")
                    .route(web::get().to(
                        handlers::mfa_methods::list_mfa_methods::<C>,
                    )),
            )
            .service(
                // T-254 — the sessions a user holds, each carrying the
                // refresh-replay marker. Registered beside the other
                // `/users/{user_id}/…` sub-resources and gated the same way.
                web::resource("/users/{user_id}/sessions")
                    .route(web::get().to(handlers::sessions::list_sessions::<C>)),
            )
            .service(
                web::resource("/users/{user_id}/mfa-methods/{method_id}")
                    .route(web::delete().to(
                        handlers::mfa_methods::delete_mfa_method::<C>,
                    )),
            )
            .service(
                web::resource("/groups")
                    .route(web::post().to(handlers::groups::create::<C>))
                    .route(web::get().to(handlers::groups::list::<C>)),
            )
            .service(
                web::resource("/groups/{group_id}")
                    .route(web::get().to(handlers::groups::get::<C>))
                    .route(web::put().to(handlers::groups::update::<C>))
                    .route(web::delete().to(handlers::groups::delete::<C>)),
            )
            .service(
                web::resource("/groups/{group_id}/members")
                    .route(web::post().to(handlers::groups::add_member::<C>))
                    .route(web::get().to(handlers::groups::list_members::<C>)),
            )
            .service(
                web::resource("/groups/{group_id}/members/{user_id}")
                    .route(web::delete().to(handlers::groups::remove_member::<C>)),
            )
            // The group's and the user's side of the role-assignment edge. They
            // live in `handlers::roles` with the rest of that edge's endpoints,
            // and are the read surface that carries `resource_id` — without
            // which a scoped assignment is indistinguishable from a global one.
            .service(
                web::resource("/groups/{group_id}/roles")
                    .route(web::get().to(handlers::roles::list_group_roles::<C>)),
            )
            .service(
                web::resource("/users/{user_id}/roles")
                    .route(web::get().to(handlers::roles::list_user_roles::<C>)),
            )
            // --- Roles ---
            .service(
                web::resource("/roles")
                    .route(web::post().to(handlers::roles::create::<C>))
                    .route(web::get().to(handlers::roles::list::<C>)),
            )
            .service(
                web::resource("/roles/{role_id}")
                    .route(web::get().to(handlers::roles::get::<C>))
                    .route(web::put().to(handlers::roles::update::<C>))
                    .route(web::delete().to(handlers::roles::delete::<C>)),
            )
            .service(
                web::resource("/roles/{role_id}/users")
                    .route(web::get().to(handlers::roles::list_users::<C>))
                    .route(web::post().to(handlers::roles::assign_to_user::<C>)),
            )
            .service(
                web::resource("/roles/{role_id}/users/{user_id}")
                    .route(web::delete().to(handlers::roles::unassign_from_user::<C>)),
            )
            .service(
                web::resource("/roles/{role_id}/groups")
                    .route(web::get().to(handlers::roles::list_groups::<C>))
                    .route(web::post().to(handlers::roles::assign_to_group::<C>)),
            )
            .service(
                web::resource("/roles/{role_id}/groups/{group_id}")
                    .route(web::delete().to(handlers::roles::unassign_from_group::<C>)),
            )
            // A service account is a principal like any other: the engine has
            // always applied RBAC to it identically, and `has_role` has always
            // been declared `User/ServiceAccount/Group -> Role`. These are the
            // routes that were missing, without which a machine identity could
            // authenticate and then do nothing at all.
            .service(
                web::resource("/roles/{role_id}/service-accounts")
                    .route(web::get().to(handlers::roles::list_service_accounts::<C>))
                    .route(web::post().to(handlers::roles::assign_to_service_account::<C>)),
            )
            .service(
                web::resource("/roles/{role_id}/service-accounts/{service_account_id}")
                    .route(web::delete().to(handlers::roles::unassign_from_service_account::<C>)),
            )
            .service(
                web::resource("/service-accounts/{service_account_id}/roles")
                    .route(web::get().to(handlers::roles::list_service_account_roles::<C>)),
            )
            .service(
                web::resource("/groups/{group_id}/service-accounts")
                    .route(web::get().to(handlers::groups::list_service_account_members::<C>))
                    .route(web::post().to(handlers::groups::add_service_account_member::<C>)),
            )
            .service(
                web::resource("/groups/{group_id}/service-accounts/{service_account_id}")
                    .route(web::delete().to(handlers::groups::remove_service_account_member::<C>)),
            )
            .service(
                web::resource("/service-accounts/{service_account_id}/groups")
                    .route(web::get().to(handlers::groups::list_service_account_groups::<C>)),
            )
            // --- Permissions ---
            .service(
                web::resource("/permissions")
                    .route(web::post().to(handlers::permissions::create::<C>))
                    .route(web::get().to(handlers::permissions::list::<C>)),
            )
            .service(
                web::resource("/permissions/{permission_id}")
                    .route(web::get().to(handlers::permissions::get::<C>))
                    .route(web::put().to(handlers::permissions::update::<C>))
                    .route(web::delete().to(handlers::permissions::delete::<C>)),
            )
            .service(
                web::resource("/roles/{role_id}/permissions")
                    .route(web::post().to(handlers::permissions::grant_to_role::<C>))
                    .route(web::get().to(handlers::permissions::list_role_permissions::<C>)),
            )
            .service(
                web::resource("/roles/{role_id}/permissions/{permission_id}")
                    .route(
                        web::delete().to(handlers::permissions::revoke_from_role::<C>),
                    ),
            )
            // --- Resources ---
            .service(
                web::resource("/resources")
                    .route(web::post().to(handlers::resources::create::<C>))
                    .route(web::get().to(handlers::resources::list::<C>)),
            )
            .service(
                web::resource("/resources/{resource_id}")
                    .route(web::get().to(handlers::resources::get::<C>))
                    .route(web::put().to(handlers::resources::update::<C>))
                    .route(web::delete().to(handlers::resources::delete::<C>)),
            )
            .service(
                web::resource("/resources/{resource_id}/children")
                    .route(web::get().to(handlers::resources::list_children::<C>)),
            )
            .service(
                web::resource("/resources/{resource_id}/ancestors")
                    .route(web::get().to(handlers::resources::list_ancestors::<C>)),
            )
            // --- Scopes (nested under resources) ---
            .service(
                web::resource("/resources/{resource_id}/scopes")
                    .route(web::post().to(handlers::scopes::create::<C>))
                    .route(web::get().to(handlers::scopes::list::<C>)),
            )
            .service(
                web::resource("/resources/{resource_id}/scopes/{scope_id}")
                    .route(web::get().to(handlers::scopes::get::<C>))
                    .route(web::put().to(handlers::scopes::update::<C>))
                    .route(web::delete().to(handlers::scopes::delete::<C>)),
            )
            // --- Certificates (tenant scope) ---
            .service(
                web::resource("/certificates")
                    .route(web::post().to(handlers::certificates::generate::<C>))
                    .route(web::get().to(handlers::certificates::list::<C>)),
            )
            // Before `/certificates/{id}`: a literal segment registered after a
            // path parameter that would also match it is a route actix never
            // reaches. `sign-csr` is not a UUID, so `{id}` would answer it with
            // a parse failure rather than a 404 — which is a confusing way to
            // learn the route is in the wrong place.
            .service(
                web::resource("/certificates/sign-csr")
                    .route(web::post().to(handlers::certificates::sign_csr::<C>)),
            )
            .service(
                web::resource("/certificates/{id}")
                    .route(web::get().to(handlers::certificates::get::<C>)),
            )
            .service(
                web::resource("/certificates/{id}/revoke")
                    .route(web::post().to(handlers::certificates::revoke::<C>)),
            )
            // --- Audit Logs ---
            .service(
                web::resource("/audit-logs")
                    .route(web::get().to(handlers::audit::list::<C>)),
            )
            .service(
                web::resource("/audit-logs/system")
                    .route(web::get().to(handlers::audit::list_system::<C>)),
            )
            // --- SCIM provisioning tokens ---
            .service(
                web::resource("/scim-tokens")
                    .route(web::post().to(handlers::scim_tokens::create::<C>))
                    .route(web::get().to(handlers::scim_tokens::list::<C>)),
            )
            .service(
                web::resource("/scim-tokens/{id}")
                    .route(web::delete().to(handlers::scim_tokens::revoke::<C>)),
            )
            // --- Service Accounts ---
            .service(
                web::resource("/service-accounts")
                    .route(web::post().to(handlers::service_accounts::create::<C>))
                    .route(web::get().to(handlers::service_accounts::list::<C>)),
            )
            .service(
                web::resource("/service-accounts/{sa_id}")
                    .route(web::get().to(handlers::service_accounts::get::<C>))
                    .route(web::put().to(handlers::service_accounts::update::<C>))
                    .route(web::delete().to(handlers::service_accounts::delete::<C>)),
            )
            .service(
                web::resource("/service-accounts/{sa_id}/rotate-secret")
                    .route(web::post().to(handlers::service_accounts::rotate_secret::<C>)),
            )
            .service(
                web::resource("/service-accounts/{sa_id}/bind-certificate")
                    .route(web::post().to(handlers::certificates::bind::<C>)),
            )
            // --- PGP Keys ---
            .service(
                web::resource("/pgp-keys/sign-audit-batch")
                    .route(web::post().to(handlers::pgp_keys::sign_audit_batch::<C>)),
            )
            .service(
                web::resource("/pgp-keys")
                    .route(web::post().to(handlers::pgp_keys::generate::<C>))
                    .route(web::get().to(handlers::pgp_keys::list::<C>)),
            )
            .service(
                web::resource("/pgp-keys/{id}")
                    .route(web::get().to(handlers::pgp_keys::get::<C>)),
            )
            .service(
                web::resource("/pgp-keys/{id}/revoke")
                    .route(web::post().to(handlers::pgp_keys::revoke::<C>)),
            )
            .service(
                web::resource("/pgp-keys/{id}/encrypt")
                    .route(web::post().to(handlers::pgp_keys::encrypt::<C>)),
            )
            // --- Notification Rules ---
            .service(
                web::resource("/notification-rules")
                    .route(
                        web::post().to(
                            handlers::notification_rules::create::<C>,
                        ),
                    )
                    .route(
                        web::get().to(
                            handlers::notification_rules::list::<C>,
                        ),
                    ),
            )
            .service(
                web::resource("/notification-rules/{id}")
                    .route(
                        web::get().to(
                            handlers::notification_rules::get::<C>,
                        ),
                    )
                    .route(
                        web::put().to(
                            handlers::notification_rules::update::<C>,
                        ),
                    )
                    .route(
                        web::delete().to(
                            handlers::notification_rules::delete::<C>,
                        ),
                    ),
            )
            // --- Reactors (X1) ---
            //
            // `/reactors/events` is registered BEFORE `/reactors/{id}`:
            // actix matches in registration order, and `{id}` would otherwise
            // swallow `events` and fail as an invalid UUID.
            .service(
                web::resource("/reactors/events")
                    .route(web::get().to(handlers::reactors::list_events::<C>)),
            )
            .service(
                web::resource("/reactors")
                    .route(web::post().to(handlers::reactors::create::<C>))
                    .route(web::get().to(handlers::reactors::list::<C>)),
            )
            .service(
                web::resource("/reactors/{id}")
                    .route(web::get().to(handlers::reactors::get::<C>))
                    .route(web::put().to(handlers::reactors::update::<C>))
                    .route(web::delete().to(handlers::reactors::delete::<C>)),
            )
            // --- Webhooks ---
            .service(
                web::resource("/webhooks")
                    .route(web::post().to(handlers::webhooks::create::<C>))
                    .route(web::get().to(handlers::webhooks::list::<C>)),
            )
            .service(
                web::resource("/webhooks/{id}")
                    .route(web::get().to(handlers::webhooks::get::<C>))
                    .route(web::put().to(handlers::webhooks::update::<C>))
                    .route(
                        web::delete().to(handlers::webhooks::delete::<C>),
                    ),
            )
            // --- OAuth2 Clients ---
            .service(
                web::resource("/oauth2-clients")
                    .route(web::post().to(handlers::oauth2_clients::create::<C>))
                    .route(web::get().to(handlers::oauth2_clients::list::<C>)),
            )
            // T21.4 — RFC 7591 initial access tokens. **Before**
            // `/oauth2-clients/{id}`, because actix matches in registration
            // order and `registration-tokens` would otherwise be captured as
            // an `{id}` that is not a UUID.
            .service(
                web::resource("/oauth2-clients/registration-tokens")
                    .route(web::post().to(handlers::dcr::create_registration_token::<C>))
                    .route(web::get().to(handlers::dcr::list_registration_tokens::<C>)),
            )
            .service(
                web::resource("/oauth2-clients/registration-tokens/{token_id}")
                    .route(web::delete().to(handlers::dcr::revoke_registration_token::<C>)),
            )
            .service(
                web::resource("/oauth2-clients/{id}")
                    .route(web::get().to(handlers::oauth2_clients::get::<C>))
                    .route(web::put().to(handlers::oauth2_clients::update::<C>))
                    .route(
                        web::delete().to(handlers::oauth2_clients::delete::<C>),
                    ),
            )
            // --- Federation Configs ---
            .service(
                web::resource("/federation-configs")
                    .route(web::post().to(handlers::federation::create::<C>))
                    .route(web::get().to(handlers::federation::list::<C>)),
            )
            // Registered before `{id}`, which would capture it.
            .service(
                web::resource("/federation-configs/callback-urls")
                    .route(web::get().to(handlers::federation_login::federation_callback_urls::<C>)),
            )
            .service(
                web::resource("/federation-configs/{id}")
                    .route(web::get().to(handlers::federation::get::<C>))
                    .route(web::put().to(handlers::federation::update::<C>))
                    .route(
                        web::delete().to(handlers::federation::delete::<C>),
                    ),
            )
            // --- Federation OIDC Flow ---
            //
            // #614 (D-3): the five authenticated federation flow routes — these
            // two and the three SAML ones registered at the end — carry the
            // browser-endpoint preset (`end_session_per_min`), each
            // under a bucket of its own (`federation_oidc_authorize`,
            // `federation_link_oidc_callback`, `federation_saml_authn_request`,
            // `federation_link_saml_acs`, `federation_saml_metadata`), so one
            // route's exhaustion never spends another's allowance. The two
            // callback buckets carry `link` because the public first-time SSO
            // routes above already own `federation_oidc_callback` and
            // `federation_saml_acs`; the shared counter keys `{endpoint}:{ip}`,
            // so a repeated name is one counter with two limits (R101W2-03).
            // `tests/rate_limit_bucket_names_test.rs` fails on any repeat. A person's
            // sign-in drives them, relayed by the application that holds the
            // bearer token; none is an IdP back-channel (the IdP sends the
            // *browser* to the application, which then calls these). No new
            // knob, so `rl_prod_check.py` needs no row.
            //
            // #633 (R101W2-05): each bucket is keyed on the caller's verified
            // principal `(tenant, sub)`, not its address — one token used from
            // many addresses shares one allowance, and an application relaying
            // many users gives each their own. A request whose token does not
            // verify is keyed on its address. Both layers key alike:
            // `build_principal_governor` and `keyed_on_principal`, through one
            // key function; neither verifies a signature (the audit middleware
            // already did, and they read its result). #786: the shared layer
            // also asks the session store whether the token's session is live
            // before either layer charges, and both key a revoked or expired
            // session's token on its address — the governor has no refund.
            //
            // R110W2-01: that key dropped every per-address bound for a caller
            // with a valid token (one address holding K principals got K x the
            // allowance), so each of the five resources also carries, outermost,
            // `build_federation_flow_backstop`: an address-keyed in-process
            // governor at `FEDERATION_FLOW_BACKSTOP_FACTOR` (10) times the
            // allowance, the CIBA list's precedent. It is a governor only, so it
            // applies with `AXIAM__RATE_LIMIT__SHARED` on or off, takes no
            // shared-counter bucket name, and is per replica.
            .service(
                web::resource("/federation/oidc/authorize")
                    .wrap(build_principal_governor(rate_limit_cfg.end_session_per_min))
                    .wrap(RateLimitShared::<C>::browser_preset(
                        "federation_oidc_authorize",
                        rate_limit_cfg,
                    ).keyed_on_principal())
                    .wrap(build_federation_flow_backstop(
                        rate_limit_cfg.end_session_per_min,
                    ))
                    .route(
                        web::post().to(handlers::federation::oidc_authorize::<C>),
                    ),
            )
            .service(
                web::resource("/federation/oidc/callback")
                    .wrap(build_principal_governor(rate_limit_cfg.end_session_per_min))
                    .wrap(RateLimitShared::<C>::browser_preset(
                        "federation_link_oidc_callback",
                        rate_limit_cfg,
                    ).keyed_on_principal())
                    .wrap(build_federation_flow_backstop(
                        rate_limit_cfg.end_session_per_min,
                    ))
                    .route(
                        web::post().to(handlers::federation::oidc_callback::<C>),
                    ),
            )
            // --- Federation SAML Flow: registered at the end, feature-gated ---
            // --- Tenant Settings (from JWT context) ---
            .service(
                web::resource("/settings")
                    .route(web::get().to(
                        handlers::settings::get_tenant_settings::<C>,
                    ))
                    .route(web::put().to(
                        handlers::settings::set_tenant_settings::<C>,
                    )),
            )
            // --- Tenant Email Config (explicit {tenant_id} path segment, D-13) ---
            .service(
                web::resource("/tenants/{tenant_id}/email-config")
                    .route(web::get().to(
                        handlers::email_config::get_tenant_email_config::<C>,
                    ))
                    .route(web::put().to(
                        handlers::email_config::set_tenant_email_config::<C>,
                    ))
                    .route(web::delete().to(
                        handlers::email_config::delete_tenant_email_config::<C>,
                    )),
            )
            .service(
                // #529 (T-473): the self-test connects to the provider, so it
                // carries its own limiter, one bucket per route, per IP.
                web::resource("/tenants/{tenant_id}/email-config/test")
                    .wrap(build_governor(rate_limit_cfg.email_test_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "email_test_tenant",
                        rate_limit_cfg.email_test_per_min,
                    ))
                    .route(web::post().to(
                        handlers::email_config::test_tenant_email_config::<C>,
                    )),
            )
            // --- Tenant directory (LDAP / Active Directory, G-3, T23.3.8,
            // CONTRACT §30). Reads are unlimited; the four writes — `PUT`,
            // `PATCH`, `DELETE` and the link `POST` — are each wrapped, since
            // each resolves a tenant-chosen host name or opens directory
            // connections (plan §7 rule 6). The three methods of the
            // configuration resource count in one shared bucket
            // (`directory_config`), the link route in its own
            // (`directory_link`). The resource carries its own JSON config:
            // a body whose `bind_secret` has the wrong type must not be echoed
            // back in the `400`.
            .service(
                web::resource("/tenants/{tenant_id}/directory")
                    .app_data(handlers::directory::directory_json_config())
                    .route(web::get().to(handlers::directory::get_directory::<C>))
                    .route(
                        // `.to()` first: `Route::to` after `.wrap()` would
                        // replace the wrapped service and drop the limiter.
                        web::put()
                            .to(handlers::directory::set_directory::<C>)
                            .wrap(build_governor(rate_limit_cfg.directory_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "directory_config",
                                rate_limit_cfg.directory_admin_per_min,
                            )),
                    )
                    .route(
                        // `.to()` first: `Route::to` after `.wrap()` would
                        // replace the wrapped service and drop the limiter.
                        web::patch()
                            .to(handlers::directory::update_directory::<C>)
                            .wrap(build_governor(rate_limit_cfg.directory_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "directory_config",
                                rate_limit_cfg.directory_admin_per_min,
                            )),
                    )
                    .route(
                        // `.to()` first: `Route::to` after `.wrap()` would
                        // replace the wrapped service and drop the limiter.
                        web::delete()
                            .to(handlers::directory::delete_directory::<C>)
                            .wrap(build_governor(rate_limit_cfg.directory_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "directory_config",
                                rate_limit_cfg.directory_admin_per_min,
                            )),
                    ),
            )
            .service(
                web::resource("/tenants/{tenant_id}/directory/links")
                    .app_data(handlers::directory::directory_json_config())
                    .wrap(build_governor(rate_limit_cfg.directory_admin_per_min))
                    .wrap(RateLimitShared::<C>::admin_preset(
                        "directory_link",
                        rate_limit_cfg.directory_admin_per_min,
                    ))
                    .route(web::post().to(handlers::directory::link_account::<C>)),
            )
            .service(
                web::resource("/tenants/{tenant_id}/directory/sync-status")
                    .route(web::get().to(handlers::directory::get_sync_status::<C>)),
            )
            // --- SAML 2.0 identity provider: service-provider registry and
            // signing credential (G-2, T23.2.5, CONTRACT §29). Compiled into
            // **every** build (D-42): only `parse-sp-metadata` needs `samael` and
            // answers 503 without it. Reads are unlimited; each of the seven
            // writes has a bucket of its own (plan §7 rule 6), under
            // `saml_admin_per_min` — issuing generates an RSA-4096 key and parsing
            // metadata makes an outbound request. `.to()` first: `Route::to` after
            // `.wrap()` would replace the wrapped service and drop the limiter.
            .service(
                web::resource("/tenants/{tenant_id}/saml/idp")
                    .route(web::get().to(handlers::saml_admin::get_idp::<C>)),
            )
            .service(
                web::resource("/tenants/{tenant_id}/saml/service-providers")
                    .app_data(handlers::saml_admin::registry_json_config())
                    .route(web::get().to(handlers::saml_admin::list_service_providers::<C>))
                    .route(
                        web::post()
                            .to(handlers::saml_admin::create_service_provider::<C>)
                            .wrap(build_governor(rate_limit_cfg.saml_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "saml_sp_create",
                                rate_limit_cfg.saml_admin_per_min,
                            )),
                    ),
            )
            .service(
                web::resource("/tenants/{tenant_id}/saml/service-providers/{sp_id}")
                    .app_data(handlers::saml_admin::registry_json_config())
                    .route(web::get().to(handlers::saml_admin::get_service_provider::<C>))
                    .route(
                        web::put()
                            .to(handlers::saml_admin::update_service_provider::<C>)
                            .wrap(build_governor(rate_limit_cfg.saml_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "saml_sp_update",
                                rate_limit_cfg.saml_admin_per_min,
                            )),
                    )
                    .route(
                        web::delete()
                            .to(handlers::saml_admin::delete_service_provider::<C>)
                            .wrap(build_governor(rate_limit_cfg.saml_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "saml_sp_delete",
                                rate_limit_cfg.saml_admin_per_min,
                            )),
                    ),
            )
            .service(
                web::resource("/tenants/{tenant_id}/saml/parse-sp-metadata")
                    .app_data(handlers::saml_admin::parse_json_config())
                    .wrap(build_governor(rate_limit_cfg.saml_admin_per_min))
                    .wrap(RateLimitShared::<C>::admin_preset(
                        "saml_sp_parse",
                        rate_limit_cfg.saml_admin_per_min,
                    ))
                    .route(web::post().to(handlers::saml_admin::parse_sp_metadata::<C>)),
            )
            .service(
                web::resource("/tenants/{tenant_id}/saml/idp-credentials")
                    .app_data(handlers::saml_admin::registry_json_config())
                    .route(web::get().to(handlers::saml_admin::list_idp_credentials::<C>))
                    .route(
                        web::post()
                            .to(handlers::saml_admin::issue_idp_credential::<C>)
                            .wrap(build_governor(rate_limit_cfg.saml_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "saml_idp_credential_issue",
                                rate_limit_cfg.saml_admin_per_min,
                            )),
                    ),
            )
            .service(
                web::resource("/tenants/{tenant_id}/saml/idp-credentials/{credential_id}/promote")
                    .wrap(build_governor(rate_limit_cfg.saml_admin_per_min))
                    .wrap(RateLimitShared::<C>::admin_preset(
                        "saml_idp_credential_promote",
                        rate_limit_cfg.saml_admin_per_min,
                    ))
                    .route(web::post().to(handlers::saml_admin::promote_idp_credential::<C>)),
            )
            .service(
                web::resource("/tenants/{tenant_id}/saml/idp-credentials/{credential_id}/retire")
                    .wrap(build_governor(rate_limit_cfg.saml_admin_per_min))
                    .wrap(RateLimitShared::<C>::admin_preset(
                        "saml_idp_credential_retire",
                        rate_limit_cfg.saml_admin_per_min,
                    ))
                    .route(web::post().to(handlers::saml_admin::retire_idp_credential::<C>)),
            )
            // --- SSF stream registry (G-5, T23.5.2, CONTRACT §32). Works
            // whatever the tenant's `ssf_enabled` says (D-45). Reads are
            // unlimited; each of the three writes has a bucket of its own under
            // `ssf_admin_per_min`. `.to()` first, then `.wrap()`.
            .service(
                web::resource("/tenants/{tenant_id}/ssf/streams")
                    .app_data(handlers::ssf_admin::json_config())
                    .route(web::get().to(handlers::ssf_admin::list_streams::<C>))
                    .route(
                        web::post()
                            .to(handlers::ssf_admin::create_stream::<C>)
                            .wrap(build_governor(rate_limit_cfg.ssf_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "ssf_stream_create",
                                rate_limit_cfg.ssf_admin_per_min,
                            )),
                    ),
            )
            .service(
                web::resource("/tenants/{tenant_id}/ssf/streams/{stream_id}")
                    .app_data(handlers::ssf_admin::json_config())
                    .route(web::get().to(handlers::ssf_admin::get_stream::<C>))
                    .route(
                        web::put()
                            .to(handlers::ssf_admin::update_stream::<C>)
                            .wrap(build_governor(rate_limit_cfg.ssf_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "ssf_stream_update",
                                rate_limit_cfg.ssf_admin_per_min,
                            )),
                    )
                    .route(
                        web::delete()
                            .to(handlers::ssf_admin::delete_stream::<C>)
                            .wrap(build_governor(rate_limit_cfg.ssf_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "ssf_stream_delete",
                                rate_limit_cfg.ssf_admin_per_min,
                            )),
                    ),
            )
            // --- Outbound SCIM target registry (G-6, T23.6.4, CONTRACT §31).
            // The tenant is the token's, as for webhooks. Reads are unlimited;
            // each of the four writes (create, update, delete, reconcile now)
            // has a bucket of its own under `scim_target_admin_per_min`.
            // `.to()` first, then `.wrap()`.
            .service(
                web::resource("/scim-targets")
                    .app_data(handlers::scim_targets::json_config())
                    .route(web::get().to(handlers::scim_targets::list_targets::<C>))
                    .route(
                        web::post()
                            .to(handlers::scim_targets::create_target::<C>)
                            .wrap(build_governor(rate_limit_cfg.scim_target_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "scim_target_create",
                                rate_limit_cfg.scim_target_admin_per_min,
                            )),
                    ),
            )
            .service(
                web::resource("/scim-targets/{id}")
                    .app_data(handlers::scim_targets::json_config())
                    .route(web::get().to(handlers::scim_targets::get_target::<C>))
                    .route(
                        web::put()
                            .to(handlers::scim_targets::update_target::<C>)
                            .wrap(build_governor(rate_limit_cfg.scim_target_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "scim_target_update",
                                rate_limit_cfg.scim_target_admin_per_min,
                            )),
                    )
                    .route(
                        web::delete()
                            .to(handlers::scim_targets::delete_target::<C>)
                            .wrap(build_governor(rate_limit_cfg.scim_target_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "scim_target_delete",
                                rate_limit_cfg.scim_target_admin_per_min,
                            )),
                    ),
            )
            .service(
                web::resource("/scim-targets/{id}/reconcile")
                    .route(
                        web::post()
                            .to(handlers::scim_targets::reconcile_target::<C>)
                            .wrap(build_governor(rate_limit_cfg.scim_target_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "scim_target_reconcile",
                                rate_limit_cfg.scim_target_admin_per_min,
                            )),
                    ),
            )
            // --- Network segments and RADIUS reply profiles (RADIUS Live profile, W6.3;
            // `claude_dev/radius-reply-profile-design.md` §5.1). The tenant is
            // the token's. Reads are unlimited; each of the six writes has a
            // bucket of its own under `network_admin_per_min`, named
            // `network_*`. `.to()` first, then `.wrap()`. Each write passes the
            // write gate (`crate::network_gate`) before it reaches a repository.
            .service(
                web::resource("/network/segments")
                    .app_data(handlers::network::json_config())
                    .app_data(handlers::network::query_config())
                    .route(web::get().to(handlers::network::list_segments::<C>))
                    .route(
                        web::post()
                            .to(handlers::network::create_segment::<C>)
                            .wrap(build_governor(rate_limit_cfg.network_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "network_segment_create",
                                rate_limit_cfg.network_admin_per_min,
                            )),
                    )
            )
            .service(
                web::resource("/network/segments/{id}")
                    .app_data(handlers::network::json_config())
                    .app_data(handlers::network::query_config())
                    .route(web::get().to(handlers::network::get_segment::<C>))
                    .route(
                        web::put()
                            .to(handlers::network::replace_segment::<C>)
                            .wrap(build_governor(rate_limit_cfg.network_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "network_segment_replace",
                                rate_limit_cfg.network_admin_per_min,
                            )),
                    )
                    .route(
                        web::delete()
                            .to(handlers::network::delete_segment::<C>)
                            .wrap(build_governor(rate_limit_cfg.network_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "network_segment_delete",
                                rate_limit_cfg.network_admin_per_min,
                            )),
                    )
            )
            .service(
                web::resource("/network/profiles")
                    .app_data(handlers::network::json_config())
                    .app_data(handlers::network::query_config())
                    .route(web::get().to(handlers::network::list_profiles::<C>))
                    .route(
                        web::post()
                            .to(handlers::network::create_profile::<C>)
                            .wrap(build_governor(rate_limit_cfg.network_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "network_profile_create",
                                rate_limit_cfg.network_admin_per_min,
                            )),
                    )
            )
            .service(
                web::resource("/network/profiles/{segment_id}")
                    .app_data(handlers::network::json_config())
                    .app_data(handlers::network::query_config())
                    .route(web::get().to(handlers::network::get_profile::<C>))
                    .route(
                        web::put()
                            .to(handlers::network::replace_profile::<C>)
                            .wrap(build_governor(rate_limit_cfg.network_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "network_profile_replace",
                                rate_limit_cfg.network_admin_per_min,
                            )),
                    )
                    .route(
                        web::delete()
                            .to(handlers::network::delete_profile::<C>)
                            .wrap(build_governor(rate_limit_cfg.network_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "network_profile_delete",
                                rate_limit_cfg.network_admin_per_min,
                            )),
                    )
            )
            // The tenant's `Session-Timeout` cap: a read, and one write in a
            // bucket of its own, `network_policy_replace`, under the same
            // `network_admin_per_min` (plan §13.6).
            .service(
                web::resource("/network/policy")
                    .app_data(handlers::network::json_config())
                    .route(web::get().to(handlers::network::get_policy::<C>))
                    .route(
                        web::put()
                            .to(handlers::network::replace_policy::<C>)
                            .wrap(build_governor(rate_limit_cfg.network_admin_per_min))
                            .wrap(RateLimitShared::<C>::admin_preset(
                                "network_policy_replace",
                                rate_limit_cfg.network_admin_per_min,
                            )),
                    ),
            )
            // --- The RADIUS placement decision (RADIUS Live profile, W6.4; design note
            // §6.3, T-468). The caller is FreeRADIUS's service account with a
            // certificate-bound token, so its bucket is the caller's `sub`
            // (`network_decide_per_min`, D-6), spent by the handler once the
            // token has authenticated: the key does not exist before that, as
            // for the CIBA pending list. The route's limiter from its first
            // commit is therefore a per-address backstop ten times the per-caller
            // allowance, for a token that does not authenticate; two callers
            // behind one address keep a bucket each.
            .service(
                web::resource("/network/decide")
                    .route(
                        web::post()
                            .to(handlers::network_decide::decide::<C>)
                            .wrap(build_governor(
                                rate_limit_cfg
                                    .network_decide_per_min
                                    .saturating_mul(NETWORK_DECIDE_BACKSTOP_FACTOR),
                            )),
                    ),
            )
            // --- Tenant security overrides (explicit {tenant_id} path segment,
            // same convention as the email-config trio above) ---
            .service(
                web::resource("/tenants/{tenant_id}/settings")
                    .route(web::get().to(
                        handlers::settings::get_tenant_override::<C>,
                    ))
                    .route(web::put().to(
                        handlers::settings::set_tenant_override::<C>,
                    ))
                    .route(web::delete().to(
                        handlers::settings::delete_tenant_override::<C>,
                    )),
            )
            // --- Tenant WebAuthn Attestation Policy (X3 wave 3, explicit
            // {tenant_id} path segment, same convention as email-config above) ---
            .service(
                web::resource("/tenants/{tenant_id}/webauthn/attestation-policy")
                    .route(web::get().to(
                        handlers::webauthn_policy::get_policy::<C>,
                    ))
                    .route(web::put().to(
                        handlers::webauthn_policy::set_policy::<C>,
                    )),
            )
            .service(
                web::resource("/tenants/{tenant_id}/webauthn/compliance-report")
                    .route(web::get().to(
                        handlers::webauthn_policy::compliance_report::<C>,
                    )),
            )
            // --- FIDO MDS3 (X3 wave 3) — server-global, no {tenant_id} ---
            .service(
                web::resource("/mds/status")
                    .route(web::get().to(handlers::mds::status::<C>)),
            )
            .service(
                web::resource("/mds/refresh")
                    .route(web::post().to(handlers::mds::refresh::<C>)),
            )
            // --- Federation Links ---
            .service(
                web::resource("/federation-links/user/{user_id}")
                    .route(
                        web::get().to(handlers::federation::list_user_links::<C>),
                    ),
            )
            .service(
                web::resource("/federation-links/{id}")
                    .route(
                        web::delete().to(handlers::federation::delete_link::<C>),
                    ),
            )
            // --- Admin Bootstrap (public — no auth required) ---
            .service(
                web::resource("/admin/bootstrap")
                    .route(web::post().to(handlers::bootstrap::bootstrap::<C>)),
            )
            // --- GDPR Art. 15 Export ---
            .service(
                web::resource("/account/export")
                    .wrap(build_governor(rate_limit_cfg.register_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "account_export",
                        rate_limit_cfg.register_per_min,
                    ))
                    .route(
                        web::post()
                            .to(handlers::gdpr::request_account_export::<C>),
                    ),
            )
            .service(
                web::resource("/account/export/{token}")
                    .route(
                        web::get()
                            .to(handlers::gdpr::download_account_export::<C>),
                    ),
            )
            // --- GDPR Art. 17 Delete ---
            .service(
                web::resource("/account/delete")
                    .wrap(build_governor(rate_limit_cfg.register_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "account_delete",
                        rate_limit_cfg.register_per_min,
                    ))
                    .route(
                        web::post()
                            .to(handlers::gdpr::request_account_delete::<C>),
                    ),
            )
            // --- GDPR Art. 7 consent (X7 G8 / W7) ---
            //
            // Self-service only, and inside the `/api/v1` scope so that the
            // CSRF middleware applies: recording a consent from a cross-site
            // POST would be recording somebody else's answer to a question
            // they were never asked.
            .service(
                web::resource("/account/consents")
                    .route(web::get().to(handlers::gdpr::list_own_consents::<C>)),
            )
            .service(
                web::resource("/account/consents/oidc-scopes")
                    .route(web::post().to(handlers::gdpr::grant_oidc_scope_consent::<C>)),
            )
            .service(
                web::resource("/account/consents/oidc-scopes/{client_id}")
                    .route(web::delete().to(handlers::gdpr::withdraw_oidc_scope_consent::<C>)),
            )
            // --- Authz check (FND-04) — dedicated higher rate-limit tier (D-07) ---
            // AuthzMiddleware and CsrfMiddleware are inherited from the /api/v1 scope.
            .service(
                web::resource("/authz/check")
                    .wrap(build_governor(rate_limit_cfg.authz_check_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "authz_check",
                        rate_limit_cfg.authz_check_per_min,
                    ))
                    .route(web::post().to(handlers::authz_check::check_access::<C>)),
            )
            .service(
                web::resource("/authz/check/batch")
                    .wrap(build_governor(rate_limit_cfg.authz_check_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "authz_check_batch",
                        rate_limit_cfg.authz_check_per_min,
                    ))
                    .route(web::post().to(handlers::authz_check::batch_check_access::<C>)),
            );
    // Authenticated SAML SP routes — only when the `saml` feature is on.
    #[cfg(feature = "saml")]
    let api_scope = api_scope
        // #614 (D-3): the browser-endpoint preset, a bucket per route — see the
        // note on the OIDC flow routes above.
        .service(
            web::resource("/federation/saml/authn-request")
                .wrap(build_principal_governor(rate_limit_cfg.end_session_per_min))
                .wrap(RateLimitShared::<C>::browser_preset(
                    "federation_saml_authn_request",
                    rate_limit_cfg,
                ).keyed_on_principal())
                .wrap(build_federation_flow_backstop(
                    rate_limit_cfg.end_session_per_min,
                ))
                .route(web::post().to(handlers::federation::saml_authn_request::<C>)),
        )
        .service(
            web::resource("/federation/saml/acs")
                .wrap(build_principal_governor(rate_limit_cfg.end_session_per_min))
                .wrap(RateLimitShared::<C>::browser_preset(
                    "federation_link_saml_acs",
                    rate_limit_cfg,
                ).keyed_on_principal())
                .wrap(build_federation_flow_backstop(
                    rate_limit_cfg.end_session_per_min,
                ))
                .route(web::post().to(handlers::federation::saml_acs::<C>)),
        )
        .service(
            web::resource("/federation/saml/metadata")
                .wrap(build_principal_governor(rate_limit_cfg.end_session_per_min))
                .wrap(RateLimitShared::<C>::browser_preset(
                    "federation_saml_metadata",
                    rate_limit_cfg,
                ).keyed_on_principal())
                .wrap(build_federation_flow_backstop(
                    rate_limit_cfg.end_session_per_min,
                ))
                .route(web::get().to(handlers::federation::saml_metadata::<C>)),
        );
    cfg.service(api_scope);
}

/// Build CORS middleware from configuration.
///
/// An empty `allowed_origins` slice yields a restrictive default policy
/// (denying cross-origin requests). A populated slice restricts CORS to the
/// specified origins.
pub fn build_cors(allowed_origins: &[String]) -> Cors {
    let mut cors = Cors::default()
        .allowed_methods(vec!["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
        .allowed_headers(vec![
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
        ])
        .allowed_header("X-CSRF-Token")
        .max_age(3600);

    for origin in allowed_origins {
        cors = cors.allowed_origin(origin);
    }
    cors
}

/// The SAML 2.0 IdP's routes (T23.2.3, T23.2.4, T23.2.5, G-2):
/// `/saml/v2/{tenant_id}/sso` (both bindings), `/sso/continue`,
/// `/sso/idp-initiated`, `/sso/logout`, `/slo` (both bindings) and `/metadata`.
///
/// **Rate limited (§7 rule 6)** with the browser-endpoint preset
/// `end_session_per_min` — human-driven, unauthenticated, 30 per minute per
/// address by default — under buckets of their own (`saml_idp_sso`,
/// `saml_idp_sso_continue`, `saml_idp_sso_idp_initiated`, `saml_idp_metadata`,
/// `saml_idp_slo`, `saml_idp_sso_logout`), so a flood here cannot spend
/// `/oauth2/end_session`'s allowance or the reverse. Every route allocates state
/// (a pending row, a logout run) or does XML and signature work, which is what is
/// being bounded.
///
/// **D-20.** Any other method on these paths, and any other path under the
/// scope, answers [`handlers::saml_idp::not_found`] — the same empty `404` a
/// path that is not mounted at all answers — so a `405` cannot tell a build
/// with SAML from one without.
#[cfg(feature = "saml")]
fn saml_idp_scope<C: surrealdb::Connection + Clone>(
    rate_limit_cfg: &RateLimitConfig,
) -> impl actix_web::dev::HttpServiceFactory + 'static {
    use handlers::{saml_idp, saml_idp_slo};
    let per_min = rate_limit_cfg.end_session_per_min;
    web::scope("/saml/v2/{tenant_id}")
        // T23.2.5, D-40: the IdP metadata. The same browser-endpoint preset, a
        // bucket of its own, and the D-20 `404` for every other method.
        .service(
            web::resource("/metadata")
                .wrap(build_governor(per_min))
                .wrap(RateLimitShared::<C>::browser_preset("saml_idp_metadata", rate_limit_cfg))
                .route(web::get().to(saml_idp::metadata::<C>))
                .route(web::head().to(saml_idp::metadata::<C>))
                .default_service(web::to(saml_idp::not_found)),
        )
        .service(
            web::resource("/sso")
                .wrap(build_governor(per_min))
                .wrap(RateLimitShared::<C>::browser_preset("saml_idp_sso", rate_limit_cfg))
                .route(web::get().to(saml_idp::sso_redirect::<C>))
                .route(web::post().to(saml_idp::sso_post::<C>))
                .default_service(web::to(saml_idp::not_found)),
        )
        .service(
            web::resource("/sso/continue")
                .wrap(build_governor(per_min))
                .wrap(RateLimitShared::<C>::browser_preset("saml_idp_sso_continue", rate_limit_cfg))
                .route(web::get().to(saml_idp::sso_continue::<C>))
                .default_service(web::to(saml_idp::not_found)),
        )
        .service(
            web::resource("/sso/idp-initiated")
                .wrap(build_governor(per_min))
                .wrap(RateLimitShared::<C>::browser_preset(
                    "saml_idp_sso_idp_initiated",
                    rate_limit_cfg,
                ))
                .route(web::get().to(saml_idp::sso_idp_initiated::<C>))
                .default_service(web::to(saml_idp::not_found)),
        )
        // T23.2.4, D-39: the IdP-initiated logout trigger. Under the SSO path, so
        // the OP cookie reaches it; the browser-endpoint preset in a bucket of its
        // own; the D-20 `404` for every other method.
        .service(
            web::resource("/sso/logout")
                .wrap(build_governor(per_min))
                .wrap(RateLimitShared::<C>::browser_preset("saml_idp_sso_logout", rate_limit_cfg))
                .route(web::get().to(saml_idp_slo::sso_logout::<C>))
                .default_service(web::to(saml_idp::not_found)),
        )
        // T23.2.4, D-38: single logout, both bindings, the one shared bucket.
        .service(
            web::resource("/slo")
                .wrap(build_governor(per_min))
                .wrap(RateLimitShared::<C>::browser_preset("saml_idp_slo", rate_limit_cfg))
                .route(web::get().to(saml_idp_slo::slo_redirect::<C>))
                .route(web::post().to(saml_idp_slo::slo_post::<C>))
                .default_service(web::to(saml_idp::not_found)),
        )
        .default_service(web::to(saml_idp::not_found))
}

/// The `/oauth2` scope, as a factory.
///
/// A function rather than a `let` because T21.6 mounts this scope **twice**: at
/// the deployment root, and again under `/t/{tenant_id}` for a deployment that
/// serves per-tenant path issuers. `Scope` is not `Clone` and the tenant form
/// must be the same eleven endpoints, served by the same handlers, with the
/// same rate limits — so it is built from one piece of code rather than copied.
///
/// One thing the second mount does duplicate: the in-memory `build_governor`
/// buckets, which are per-instance. The shared, name-keyed `RateLimitShared`
/// counters are not duplicated — both mounts register the same names, which is
/// what binds a caller alternating between the two paths to one allowance
/// wherever a shared store is configured.
fn oauth2_scope<C: surrealdb::Connection + Clone>(
    rate_limit_cfg: &RateLimitConfig,
    revocation_feed_enabled: bool,
) -> impl actix_web::dev::HttpServiceFactory + 'static {
    // T-39/T-143: the revocation feed is mounted only where a deployment has
    // asked for it. Not "mounted and answering 404": a route that exists is a
    // route an operator can find in a log, a proxy can be configured for and a
    // scanner can report on, and an off-by-default feature that leaves traces
    // is not off. With the setting unset this scope is byte-identical to the
    // one built before the feed existed, 404 included.
    let mut oauth2_scope = web::scope("/oauth2")
            .wrap(AuthzMiddleware)
            // T21.3 / D1 — a repeated `resource` is answered `invalid_target`
            // rather than with actix's deserializer prose. Every other query
            // this extractor cannot read keeps the response it has always
            // had; see `handlers::oauth2::authorize_query_error`.
            //
            // #532 (P23W3-09, §7 rule 6): the browser-endpoint preset
            // `end_session_per_min`, per IP, under a bucket of its own
            // (`oauth2_authorize`) — the one the SAML SSO routes use. Every
            // request reads the client, one carrying the sign-in cookie also
            // reads the session and the account, and on a CIMD tenant a new
            // URL-shaped `client_id` costs an outbound fetch. Both mounts
            // register the one name, so alternating paths buys nothing.
            .service(
                web::resource("/authorize")
                    .wrap(build_governor(rate_limit_cfg.end_session_per_min))
                    .wrap(RateLimitShared::<C>::browser_preset(
                        "oauth2_authorize",
                        rate_limit_cfg,
                    ))
                    .app_data(
                        web::QueryConfig::default()
                            .error_handler(handlers::oauth2::authorize_query_error),
                    )
                    .route(web::get().to(handlers::oauth2::authorize::<C>)),
            )
            // D8: `/token`, `/revoke`, `/introspect` are the ONLY three
            // endpoints with an OAuth2 `client_id` to key on, in the form
            // (`client_secret_post`, RFC 6749 §2.3.1) or the `Authorization:
            // Basic` header (`client_secret_basic`, T23.1.5) — the client-aware
            // governor/`RateLimitShared` constructors honor
            // `rate_limit_cfg.key` (`AXIAM__RATE_LIMIT__KEY`) here so a
            // NAT'd fleet of distinct OAuth2 clients no longer collides into
            // one shared per-IP bucket. `key` defaults to `ip`, which is
            // byte-for-byte the pre-D8 behavior.
            .service(
                web::resource("/token")
                    .wrap(build_client_aware_governor(
                        rate_limit_cfg.token_per_min,
                        rate_limit_cfg.key,
                    ))
                    .wrap(RateLimitShared::<C>::new_client_identity_aware(
                        "oauth2_token",
                        rate_limit_cfg.token_per_min,
                        rate_limit_cfg.key,
                    ))
                    // T21.3 / D1 — as on `/authorize`. Only a repeated
                    // `resource` is answered differently; every other body
                    // actix cannot deserialize keeps today's response.
                    .app_data(
                        web::FormConfig::default()
                            .error_handler(handlers::oauth2::token_form_error),
                    )
                    .route(web::post().to(handlers::oauth2::token::<C>)),
            )
            // SEC-020: revoke and introspect rate-limited to prevent DoS via token flooding
            // and token probing attacks.
            .service(
                web::resource("/revoke")
                    .wrap(build_client_aware_governor(
                        rate_limit_cfg.revoke_per_min,
                        rate_limit_cfg.key,
                    ))
                    .wrap(RateLimitShared::<C>::new_client_identity_aware(
                        "oauth2_revoke",
                        rate_limit_cfg.revoke_per_min,
                        rate_limit_cfg.key,
                    ))
                    .route(web::post().to(handlers::oauth2::revoke::<C>)),
            )
            .service(
                web::resource("/introspect")
                    .wrap(build_client_aware_governor(
                        rate_limit_cfg.introspect_per_min,
                        rate_limit_cfg.key,
                    ))
                    .wrap(RateLimitShared::<C>::new_client_identity_aware(
                        "oauth2_introspect",
                        rate_limit_cfg.introspect_per_min,
                        rate_limit_cfg.key,
                    ))
                    .route(web::post().to(handlers::oauth2::introspect::<C>)),
            )
            // B2 / RFC 8628 §3.1. Its own bucket rather than the token
            // endpoint's: this one is unauthenticated AND every accepted
            // request allocates state (a pending grant plus a user code drawn
            // from a deliberately small, human-typable space). Sharing the
            // token bucket would let ordinary token traffic pay for — or mask
            // — an attempt to exhaust that space. Per-IP, never client-keyed:
            // Callers are unauthenticated until the handler, so `client_id`
            // is caller-supplied and worthless as a bucket key here.
            .service(
                web::resource("/device_authorization")
                    .wrap(build_governor(rate_limit_cfg.device_authorization_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "oauth2_device_authorization",
                        rate_limit_cfg.device_authorization_per_min,
                    ))
                    // #683 — a body `web::Form` cannot read is answered as the
                    // token endpoint's errors are: a JSON object, not actix's
                    // `text/plain`. See `handlers::oauth2::par_form_error`.
                    .app_data(web::FormConfig::default().error_handler(
                        handlers::oauth2::par_form_error,
                    ))
                    .route(web::post().to(handlers::oauth2::device_authorization::<C>)),
            )
            // G-7 / CIBA Core §7 — the backchannel authentication endpoint.
            //
            // Its own bucket and preset (`bc_authorize_per_min`), never the
            // token endpoint's: every accepted request allocates a pending
            // request and may push a sign-in prompt at a person, so a flood
            // here costs storage and attention, and sharing `/token`'s bucket
            // would let ordinary token traffic pay for it or mask it. Keyed
            // like `/token` (it carries a `client_id` in the form or the Basic
            // header, so `AXIAM__RATE_LIMIT__KEY` applies), with a per-client
            // bucket inside the handler after authentication, as PAR has. Plan
            // §7 rule 6: the limiter that forgets this route is the Keycloak
            // 26.7 lesson, which `ciba_test` pins with a 429.
            .service(
                web::resource("/bc-authorize")
                    .wrap(build_client_aware_governor(
                        rate_limit_cfg.bc_authorize_per_min,
                        rate_limit_cfg.key,
                    ))
                    .wrap(RateLimitShared::<C>::new_client_identity_aware(
                        "oauth2_bc_authorize",
                        rate_limit_cfg.bc_authorize_per_min,
                        rate_limit_cfg.key,
                    ))
                    // A body `web::Form` cannot read is answered as the token
                    // endpoint's errors are: a JSON object (CIBA Core §13).
                    .app_data(web::FormConfig::default().error_handler(
                        handlers::oauth2::par_form_error,
                    ))
                    .route(web::post().to(handlers::ciba::bc_authorize::<C>)),
            )
            // B5 / RFC 9126. Its own bucket, and unlike
            // `/device_authorization` this one is client-keyed: PAR always
            // carries client credentials, so there is a real identity to key
            // on, and the per-client check happens inside the handler after
            // authentication so an unauthenticated caller cannot burn a real
            // client's allowance. The governor here is the per-IP floor that
            // keeps unauthenticated flooding off the authentication path.
            .service(
                web::resource("/par")
                    .wrap(build_governor(rate_limit_cfg.par_per_min))
                    // RFC 9126 §2.3 — a body `web::Form` cannot deserialize is
                    // rejected before the handler runs, and actix's default
                    // rendering is `text/plain`. The PAR endpoint's errors are
                    // the token endpoint's: a JSON object. See
                    // `handlers::oauth2::par_form_error`.
                    .app_data(web::FormConfig::default().error_handler(
                        handlers::oauth2::par_form_error,
                    ))
                    .route(
                        web::post().to(handlers::oauth2::pushed_authorization_request::<C>),
                    ),
            )
            // B5 / RP-Initiated Logout 1.0. GET and POST both, because §2
            // permits either and browsers reach it by navigation. Its own
            // bucket, per-IP: like `/device_authorization` it is
            // unauthenticated and it TERMINATES state, which is a different
            // abuse profile from the token endpoint's.
            .service(
                web::resource("/end_session")
                    .wrap(build_governor(rate_limit_cfg.end_session_per_min))
                    .wrap(RateLimitShared::<C>::browser_preset(
                        "oauth2_end_session",
                        rate_limit_cfg,
                    ))
                    .route(web::get().to(handlers::oauth2::end_session::<C>))
                    .route(web::post().to(handlers::oauth2::end_session::<C>)),
            )
            // T23.1.8 / P23W1-10 — the cookie-reading half of RP-initiated
            // logout. Under the authorization endpoint's path because that is
            // where RFC 6265 path-match sends the `axiam_op_session` copy, and
            // nowhere else a logout is handled. `end_session` bounces here when
            // no `id_token_hint` named a session. GET only: it is a navigation
            // target. The `end_session` preset, under its own bucket name so a
            // logout that takes the hop spends one unit of each rather than two
            // of one.
            .service(
                web::resource("/authorize/logout")
                    .wrap(build_governor(rate_limit_cfg.end_session_per_min))
                    .wrap(RateLimitShared::<C>::browser_preset(
                        "oauth2_end_session_cookie",
                        rate_limit_cfg,
                    ))
                    .route(web::get().to(handlers::oauth2::end_session_at_cookie_path::<C>)),
            )
            // T21.4 / RFC 7591 §3.1 — dynamic client registration.
            //
            // Its own bucket, per-IP, and the smallest in the file. Unlike
            // every other endpoint in this scope this one is unauthenticated
            // AND it **writes**: each accepted request creates a client row
            // that counts against the tenant's `dcr_max_clients`. The nearest
            // neighbour is `/device_authorization` — unauthenticated and
            // state-allocating — and this is the stricter case, because the
            // state it allocates outlives the request. Never client-keyed: a
            // registration has no client identity, obtaining one is the point.
            //
            // The route is mounted unconditionally, on every deployment. A
            // tenant that has not enabled registration is answered `403` by
            // the handler, so the path exists and the feature does not — which
            // is the plan's item 2, and the reason it is phrased that way is
            // that a route mounted only where a feature is on is a route a
            // scanner can use to discover which tenants have it.
            .service(
                web::resource("/register")
                    // A 16 KiB body limit, set explicitly because this route
                    // is outside the `/api/v1` scope that carries one. Without
                    // it the endpoint would inherit actix's 2 MiB default —
                    // on the one route in AXIAM that accepts a JSON body from
                    // a caller holding no credential. RFC 7591 §2 metadata is
                    // a few hundred bytes; the largest legitimate member is an
                    // inline `jwks`, which is a few kilobytes for a key set
                    // nobody would call small. 16 KiB leaves room for that and
                    // refuses a megabyte of anything else before the handler,
                    // the policy read or the audit row exist.
                    .app_data(web::JsonConfig::default().limit(16 * 1024))
                    .wrap(build_governor(rate_limit_cfg.dcr_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "oauth2_register",
                        rate_limit_cfg.dcr_per_min,
                    ))
                    .route(web::post().to(handlers::dcr::register::<C>)),
            )
            // T23.4.1 / RFC 7592 — the client configuration endpoint, the
            // `registration_client_uri` a registration returns.
            //
            // Rate-limited by the registration limiter's **preset**
            // (`dcr_per_min`, per IP), in a bucket of its own: `build_governor`
            // keys per route instance, and a separate shared-counter name keeps
            // a client managing its registration from spending the allowance
            // that bounds anonymous registration, and the reverse. Plan §7
            // rule 6: no new inbound surface without a limiter — the three
            // methods share this one, so a caller alternating between them is
            // counted once. Like `/register` it is unauthenticated to the
            // middleware (the token is checked by the handler), and every
            // accepted `PUT` writes, so it gets the same smallest-in-the-file
            // posture and the same explicit body limit.
            .service(
                web::resource("/register/{client_id}")
                    .app_data(web::PayloadConfig::new(16 * 1024))
                    .wrap(build_governor(rate_limit_cfg.dcr_per_min))
                    .wrap(RateLimitShared::<C>::new(
                        "oauth2_register_client",
                        rate_limit_cfg.dcr_per_min,
                    ))
                    .route(web::get().to(handlers::dcr::read_registration::<C>))
                    .route(web::put().to(handlers::dcr::update_registration::<C>))
                    .route(web::delete().to(handlers::dcr::delete_registration::<C>)),
            )
            .route("/jwks", web::get().to(handlers::oauth2::jwks::<C>))
            // W6 / OIDC Core §5.3: the UserInfo endpoint MUST accept both
            // methods. Same shape as `/end_session` above — one resource, two
            // routes — but deliberately **without** the rate-limit wraps those
            // endpoints carry, for two reasons.
            //
            //   * Every one of the wrapped endpoints (`/end_session`,
            //     `/device_authorization`, `/par`, `/token`) is reachable
            //     unauthenticated, and each accepted request either allocates
            //     state or terminates it. UserInfo does neither: it requires a
            //     valid access token, so its abuse ceiling is already the token
            //     endpoint's own bucket, and it reads one row.
            //   * Adding one would change what `GET /oauth2/userinfo` does
            //     under load, which is exactly the byte-identical behaviour
            //     invariant 4 protects — rows 17-20 of
            //     `docs/compliance/oidc-conformance.md` are its twin. A wave
            //     that adds a method must not also add a 429.
            //
            // GET keeps taking `AuthenticatedUser`, so an unauthenticated GET
            // is the same 401 it was, produced in the same order. POST resolves
            // its own token because RFC 6750 §2.2 puts one carrier in the body.
            .service(
                web::resource("/userinfo")
                    // The handler reads the principal's own account; let the
                    // session check read it in the same round trip.
                    .app_data(crate::extractors::auth::PrefetchAccount)
                    .route(web::get().to(handlers::oauth2::userinfo::<C>))
                    .route(web::post().to(handlers::oauth2::userinfo_post::<C>)),
            );
    if revocation_feed_enabled {
        // Beside the JWKS, and served exactly as the JWKS is: a plain route
        // with `Cache-Control` and an `ETag`, and **no** rate-limit wrap.
        //
        // The plan for this item said "rate-limited like `jwks`", and checking
        // what that meant is the reason this comment exists: `/oauth2/jwks`
        // carries no limiter. Nor should this. Every wrapped endpoint in this
        // scope is unauthenticated AND allocates or terminates state; the feed
        // does neither, it answers one indexed read of a set bounded by the
        // revocation rate over one access-token lifetime, and the caching
        // headers are what a conformant poller actually costs. Adding a
        // limiter would also make the feed fail *differently* under load, and
        // a guard that gets a 429 must behave as though the feed were
        // unreachable — which it does, but that is a subtlety worth not
        // introducing for an endpoint shaped like the JWKS.
        oauth2_scope = oauth2_scope.route(
            "/revocations",
            web::get().to(handlers::oauth2::revocations::<C>),
        );
    }
    oauth2_scope
}
