//! #633 (R101W2-05) — the authenticated federation flow routes key their
//! limiter on the caller's **verified** principal `(tenant, sub)`, with the
//! address as the pre-authentication fallback.
//!
//! The production composition is reproduced: the audit middleware wraps the
//! application (it is what verifies the token once and caches the identity
//! both limiter layers read), and `register_api_v1_routes` mounts the routes
//! with their real limiters. Proves:
//!
//! - one token used from many addresses shares one allowance;
//! - one address relaying many users gives each user their own allowance;
//! - a forged or expired token naming a principal is keyed on its address: it
//!   is still limited, and it never spends (or is refused by) the named
//!   principal's bucket;
//! - a sender-constrained token is keyed on its address and principal
//!   together, so a replayed copy never spends its principal's bucket;
//! - each layer keys the same way alone: the in-process governor with the
//!   shared counter off (`AXIAM__RATE_LIMIT__SHARED=off`), and the shared
//!   counter with no governor;
//! - the limiter verifies nothing itself: without the audit middleware's
//!   verified identity a valid token is keyed on its address;
//! - (SAML builds) all five routes are keyed this way;
//! - R110W2-01: keying on the principal does not remove the per-address bound.
//!   Every route also carries an address-keyed backstop at ten times the
//!   principal's allowance (`FEDERATION_FLOW_BACKSTOP_FACTOR`), so one address
//!   holding many principals is refused at the backstop, with the shared
//!   counter on or off, while fewer principals than that each keep their own
//!   allowance.
//!
//! - #754 (R111-04): only a token the session extractor would admit spends the
//!   principal's bucket. A device-grant token and a resource-audience token
//!   for a user are keyed on their address, so whoever holds one cannot drain
//!   that user's allowance from many addresses; a token refused only after the
//!   datastore read (a session revoked while the request was in flight) and a
//!   client's token at a console-only route (`403`) are refunded by the shared
//!   counter; and neither a handler's own `401` nor an address-keyed refusal is
//!   refunded, so the refund cannot be farmed.
//! - #786 (R112W2-01): a token whose session is already revoked is keyed on its
//!   address in both layers — the limiter asks the session store before either
//!   charges — so in the production composition, with the in-process governor
//!   (which has no refund) present and the shared counter on or off, it cannot
//!   spend its user's allowance, and it is still limited on its address.
//!
//! The requests are ones the handler refuses (`400` for an empty
//! `redirect_uri`, `401` for a token that does not verify) without touching
//! the network, so what is measured is the limiter.

use std::collections::HashSet;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use actix_web::middleware::Condition;
use actix_web::{App, HttpResponse, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::middleware::rate_limit_shared::RateLimitShared;
use axiam_api_rest::state::AppState;
use axiam_api_rest::{AuthenticatedUser, ConsoleSignIn, SessionValidator, register_api_v1_routes};
use axiam_audit::middleware::AuditMiddleware;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{
    AUD_USER, AccessTokenSpec, CnfClaim, issue_access_token, issue_access_token_bound,
    validate_access_token,
};
use axiam_db::repository::{SurrealAuditLogRepository, SurrealRateLimitBucketRepository};
use axiam_db::{SharedRateLimitConfig, SharedRateLimitCounter};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

type TestDb = Db;

/// Every bucket's allowance in these tests.
const PER_MIN: u32 = 3;
const CSRF_TOKEN: &str = "rate-limit-principal-test-csrf";

fn test_keypair() -> (String, String) {
    // Ed25519 test-only fixture — NOT secret (the same fixture
    // `federation_test.rs` uses); split with concat! to satisfy static-analysis
    // rules that reject inline PEM blocks (CWE-798 guard).
    let private_key = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5",
        "R75FOv/nC4+o+HHPfM\n",
        "-----END PRIVATE KEY-----"
    );
    let public_key = concat!(
        "-----BEGIN PUBLIC KEY-----\n",
        "MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n",
        "-----END PUBLIC KEY-----"
    );
    (private_key.into(), public_key.into())
}

fn auth_config() -> AuthConfig {
    let (jwt_private_key_pem, jwt_public_key_pem) = test_keypair();
    AuthConfig {
        jwt_private_key_pem,
        jwt_public_key_pem,
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        ..AuthConfig::default()
    }
}

/// A principal of the test tenant.
#[derive(Clone, Copy)]
struct Principal {
    user_id: Uuid,
    tenant_id: Uuid,
    org_id: Uuid,
}

impl Principal {
    fn new(tenant_id: Uuid, org_id: Uuid) -> Self {
        Self {
            user_id: Uuid::new_v4(),
            tenant_id,
            org_id,
        }
    }

    fn token(&self, auth: &AuthConfig) -> String {
        issue_access_token(
            self.user_id,
            self.tenant_id,
            self.org_id,
            &[],
            auth,
            Uuid::new_v4().to_string(),
            AUD_USER,
        )
        .unwrap()
    }

    /// A certificate-bound token (RFC 8705): its holder must also present the
    /// certificate, which the extractor checks after the limiter.
    fn bound_token(&self, auth: &AuthConfig) -> String {
        issue_access_token_bound(
            self.user_id,
            self.tenant_id,
            self.org_id,
            &[],
            auth,
            Uuid::new_v4().to_string(),
            AUD_USER,
            Some(CnfClaim {
                x5t_s256: Some("bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2".into()),
                ..CnfClaim::default()
            }),
        )
        .unwrap()
    }

    /// A DPoP-bound token (RFC 9449 `cnf.jkt`): its holder must also sign a
    /// proof for each request, which the extractor checks after the limiter.
    fn dpop_token(&self, auth: &AuthConfig) -> String {
        issue_access_token_bound(
            self.user_id,
            self.tenant_id,
            self.org_id,
            &[],
            auth,
            Uuid::new_v4().to_string(),
            AUD_USER,
            Some(CnfClaim {
                jkt: Some("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I".into()),
                ..CnfClaim::default()
            }),
        )
        .unwrap()
    }

    /// A console sign-in's token for `session`: no `client_id`, the session in
    /// `jti`, as the login path mints it.
    fn session_token(&self, auth: &AuthConfig, session: Uuid) -> String {
        AccessTokenSpec::user(
            self.user_id,
            self.tenant_id,
            self.org_id,
            session.to_string(),
        )
        .issue(auth)
        .unwrap()
    }

    /// A device-grant token (#681): the device's `client_id`, no `sid`, a
    /// fresh `jti` — it names no session.
    fn device_token(&self, auth: &AuthConfig) -> String {
        AccessTokenSpec::user(
            self.user_id,
            self.tenant_id,
            self.org_id,
            Uuid::new_v4().to_string(),
        )
        .client_id(Some("device-client"))
        .issue(auth)
        .unwrap()
    }

    /// An authorization-code token a relying party holds: its `client_id`
    /// and the user's `session` in `sid`. `AuthenticatedUser` admits it;
    /// `ConsoleSignIn` refuses it `403`.
    fn client_token(&self, auth: &AuthConfig, session: Uuid) -> String {
        AccessTokenSpec::user(
            self.user_id,
            self.tenant_id,
            self.org_id,
            Uuid::new_v4().to_string(),
        )
        .client_id(Some("relying-party"))
        .session(Some(session))
        .issue(auth)
        .unwrap()
    }

    /// The same, minted for a resource server (RFC 8707): its audience is the
    /// resource, not `axiam:user`, and AXIAM's own routes refuse it.
    fn resource_token(&self, auth: &AuthConfig, session: Uuid) -> String {
        AccessTokenSpec::user(
            self.user_id,
            self.tenant_id,
            self.org_id,
            Uuid::new_v4().to_string(),
        )
        .aud("https://api.example.test/")
        .client_id(Some("relying-party"))
        .session(Some(session))
        .issue(auth)
        .unwrap()
    }

    /// The same claims, expired an hour ago (past the decoder's 60 s leeway)
    /// and signed with the real key: a token that once verified.
    fn expired_token(&self, auth: &AuthConfig) -> String {
        let mut claims = validate_access_token(&self.token(auth), auth).unwrap().0;
        let now = chrono::Utc::now().timestamp();
        claims.iat = now - 4_000;
        claims.exp = now - 3_600;
        // Typed as an access token (SA-03), so the expiry is what refuses it.
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        header.typ = Some(axiam_auth::token::TYP_ACCESS_TOKEN.into());
        jsonwebtoken::encode(
            &header,
            &claims,
            &jsonwebtoken::EncodingKey::from_ed_pem(auth.jwt_private_key_pem.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    /// Two forgeries naming this principal: its own claims under another
    /// token's signature, and its claims MAC'd under a secret of the forger's
    /// choosing (`alg` confusion).
    fn forged_tokens(&self, auth: &AuthConfig, someone_else: &Principal) -> [String; 2] {
        let own = self.token(auth);
        let other = someone_else.token(auth);
        let (own_signed_part, _) = own.rsplit_once('.').unwrap();
        let (_, other_signature) = other.rsplit_once('.').unwrap();
        let spliced = format!("{own_signed_part}.{other_signature}");

        let claims = validate_access_token(&own, auth).unwrap().0;
        let hs256 = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(b"the forger's own secret")
                .expect("non-empty HMAC key"),
        )
        .unwrap();
        [spliced, hs256]
    }
}

async fn fresh_db() -> Surreal<TestDb> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

fn enabled_counter(db: &Surreal<TestDb>) -> SharedRateLimitCounter {
    SharedRateLimitCounter::without_flusher(
        SharedRateLimitConfig::default(),
        Arc::new(SurrealRateLimitBucketRepository::new(db.clone())),
    )
}

fn disabled_counter() -> SharedRateLimitCounter {
    SharedRateLimitCounter::disabled(SharedRateLimitConfig {
        enabled: false,
        ..SharedRateLimitConfig::default()
    })
}

/// The sessions a test declares live; every other session id is revoked or
/// never existed, which is what the server's validator answers for both.
struct LiveSessions(HashSet<Uuid>);

impl SessionValidator for LiveSessions {
    fn is_session_active<'a>(
        &'a self,
        _tenant_id: Uuid,
        session_id: Uuid,
        _user_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        let live = self.0.contains(&session_id);
        Box::pin(async move { live })
    }
}

fn live_sessions(sessions: &[Uuid]) -> Arc<dyn SessionValidator> {
    Arc::new(LiveSessions(sessions.iter().copied().collect()))
}

/// `session` is revoked while every request is in flight: the limiter's
/// liveness check (each request's first question) finds it live, the
/// extractor's (its second) finds it gone. Every other session is live.
struct RevokedInFlight {
    session: Uuid,
    asked: std::sync::atomic::AtomicUsize,
}

impl SessionValidator for RevokedInFlight {
    fn is_session_active<'a>(
        &'a self,
        _tenant_id: Uuid,
        session_id: Uuid,
        _user_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        let live = session_id != self.session
            || self
                .asked
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .is_multiple_of(2);
        Box::pin(async move { live })
    }
}

/// The production composition: the audit middleware (when `$audit`) around
/// `register_api_v1_routes`, with `end_session_per_min = PER_MIN` and the
/// shared counter `$counter`.
macro_rules! routes_app {
    ($db:expr, $auth:expr, $counter:expr, audit: $audit:expr) => {{
        routes_app!($db, $auth, $counter, audit: $audit, sessions: None)
    }};
    ($db:expr, $auth:expr, $counter:expr, audit: $audit:expr, sessions: $sessions:expr) => {{
        let sessions: Option<Arc<dyn SessionValidator>> = $sessions;
        let mut state = AppState::for_test($db.clone(), $auth.clone());
        state.shared_rate_limit = $counter;
        let rate_limit = RateLimitConfig {
            end_session_per_min: PER_MIN,
            ..RateLimitConfig::default()
        };
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new(state))
                .configure(|cfg| {
                    if let Some(sessions) = sessions {
                        cfg.app_data(web::Data::new(sessions));
                    }
                })
                .wrap(Condition::new(
                    $audit,
                    AuditMiddleware::spawn(SurrealAuditLogRepository::new($db.clone())),
                ))
                .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &rate_limit)),
        )
        .await
    }};
}

fn peer(n: u8) -> SocketAddr {
    format!("203.0.113.{n}:4000").parse().unwrap()
}

/// `POST /api/v1/federation/oidc/authorize` with an empty `redirect_uri`: the
/// handler answers `400` to a verified caller and `401` to any other.
fn oidc_authorize(token: &str, from: SocketAddr) -> actix_http::Request {
    test::TestRequest::post()
        .uri("/api/v1/federation/oidc/authorize")
        .peer_addr(from)
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": Uuid::new_v4(),
            "redirect_uri": "",
            "state": "some-state",
            "nonce": "some-nonce"
        }))
        .to_request()
}

/// `oidc_authorize` under the `DPoP` authorization scheme, with no proof.
fn oidc_authorize_dpop(token: &str, from: SocketAddr) -> actix_http::Request {
    test::TestRequest::post()
        .uri("/api/v1/federation/oidc/authorize")
        .peer_addr(from)
        .insert_header(("Authorization", format!("DPoP {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": Uuid::new_v4(),
            "redirect_uri": "",
            "state": "some-state",
            "nonce": "some-nonce"
        }))
        .to_request()
}

async fn status<S, B>(app: &S, req: actix_http::Request) -> u16
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse<B>,
            Error = actix_web::Error,
        >,
{
    test::call_service(app, req).await.status().as_u16()
}

/// A request to one of the authenticated federation flow routes, one the
/// handler refuses without touching the network.
fn flow_request(
    route: &str,
    token: &str,
    config_id: &str,
    from: SocketAddr,
) -> actix_http::Request {
    let base = |builder: test::TestRequest, uri: &str| {
        builder
            .uri(uri)
            .peer_addr(from)
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
    };
    match route {
        "saml/authn-request" => base(
            test::TestRequest::post(),
            "/api/v1/federation/saml/authn-request",
        )
        .set_json(serde_json::json!({ "config_id": config_id, "acs_url": "" })),
        "saml/acs" => base(test::TestRequest::post(), "/api/v1/federation/saml/acs").set_json(
            serde_json::json!({
                "config_id": config_id,
                "saml_response": "",
                "acs_url": "https://sp.example.com/acs"
            }),
        ),
        "saml/metadata" => base(
            test::TestRequest::get(),
            &format!("/api/v1/federation/saml/metadata?config_id={config_id}&acs_url="),
        ),
        "oidc/authorize" => base(
            test::TestRequest::post(),
            "/api/v1/federation/oidc/authorize",
        )
        .set_json(serde_json::json!({
            "config_id": config_id,
            "redirect_uri": "",
            "state": "some-state",
            "nonce": "some-nonce"
        })),
        "oidc/callback" => base(
            test::TestRequest::post(),
            "/api/v1/federation/oidc/callback",
        )
        .set_json(serde_json::json!({
            "config_id": config_id,
            "code": "",
            "redirect_uri": "https://example.com/cb",
            "state": "some-state",
            "nonce": "some-nonce"
        })),
        other => panic!("not a federation flow route: {other}"),
    }
    .to_request()
}

/// The per-address backstop is this many times the principal's allowance
/// (`FEDERATION_FLOW_BACKSTOP_FACTOR` in `server.rs`; R110W2-01).
const BACKSTOP: u32 = PER_MIN * 10;

/// R110W2-01: principals from one address, each well within their own
/// allowance, are served until the address has spent `BACKSTOP` requests, and
/// the next — from a principal who has spent nothing — is refused. The
/// refusal is the address's: the same principal from another address is
/// served, and so is the first principal to be refused, from there.
async fn assert_backstop_bounds_one_address<S, B>(
    app: &S,
    auth: &AuthConfig,
    route: &str,
    from: SocketAddr,
    elsewhere: SocketAddr,
) where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse<B>,
            Error = actix_web::Error,
        >,
{
    let config_id = Uuid::new_v4().to_string();
    let (tenant, org) = (Uuid::new_v4(), Uuid::new_v4());
    let mut served = 0;
    while served < BACKSTOP {
        // `PER_MIN` requests per principal: never more than their allowance.
        let token = Principal::new(tenant, org).token(auth);
        for _ in 0..PER_MIN.min(BACKSTOP - served) {
            let got = status(app, flow_request(route, &token, &config_id, from)).await;
            assert_ne!(
                got, 429,
                "{route}: request {served} from one address is under the backstop and the \
                 principal's own allowance"
            );
            served += 1;
        }
    }

    let fresh = Principal::new(tenant, org).token(auth);
    let got = status(app, flow_request(route, &fresh, &config_id, from)).await;
    assert_eq!(
        got, 429,
        "{route}: a principal with an untouched allowance is refused once their address has \
         spent {BACKSTOP} requests"
    );

    let got = status(app, flow_request(route, &fresh, &config_id, elsewhere)).await;
    assert_ne!(
        got, 429,
        "{route}: the backstop is the address's: the same principal from another address is served"
    );
}

/// The one-token-many-addresses and relay checks, against whatever layers
/// `app` carries. `PER_MIN` requests of one token from as many addresses are
/// served; the next, from yet another address, is refused. Then a second
/// user behind the first address has a whole allowance of their own.
async fn assert_keyed_on_the_principal<S, B>(app: &S, auth: &AuthConfig, tenant: Uuid, org: Uuid)
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse<B>,
            Error = actix_web::Error,
        >,
{
    let alice = Principal::new(tenant, org).token(auth);
    for i in 0..PER_MIN {
        let got = status(app, oidc_authorize(&alice, peer(10 + i as u8))).await;
        assert_eq!(
            got, 400,
            "alice's request {i}, from its own address, is served"
        );
    }
    let got = status(app, oidc_authorize(&alice, peer(99))).await;
    assert_eq!(
        got, 429,
        "one token from many addresses shares one allowance: a fresh address is refused"
    );

    // The relay: the address alice first used, now carrying another user.
    let bob = Principal::new(tenant, org).token(auth);
    for i in 0..PER_MIN {
        let got = status(app, oidc_authorize(&bob, peer(10))).await;
        assert_eq!(got, 400, "bob's request {i} through the relay is his own");
    }
    let got = status(app, oidc_authorize(&bob, peer(10))).await;
    assert_eq!(got, 429, "and bob's allowance ends on his own count");
}

/// #633: one token used from many addresses is bounded by one allowance, and
/// a relay with many users is not throttled as one — both limiter layers on.
#[actix_rt::test]
async fn one_token_from_many_addresses_shares_one_allowance_and_a_relay_is_not_one_user() {
    let db = fresh_db().await;
    let auth = auth_config();
    let app = routes_app!(db, auth, enabled_counter(&db), audit: true);
    assert_keyed_on_the_principal(&app, &auth, Uuid::new_v4(), Uuid::new_v4()).await;
}

/// #633: many users behind one address — the relaying application — each get
/// the whole allowance, however many there are.
#[actix_rt::test]
async fn a_relay_with_many_users_gives_each_user_their_own_allowance() {
    let db = fresh_db().await;
    let auth = auth_config();
    let app = routes_app!(db, auth, enabled_counter(&db), audit: true);
    let (tenant, org) = (Uuid::new_v4(), Uuid::new_v4());
    let relay = peer(20);

    for user in 0..(PER_MIN * 3) {
        let token = Principal::new(tenant, org).token(&auth);
        for i in 0..PER_MIN {
            let got = status(&app, oidc_authorize(&token, relay)).await;
            assert_eq!(got, 400, "user {user}, request {i}, through one address");
        }
    }
}

/// #633: a token that does not verify — forged two ways, or expired — names a
/// principal but is keyed on its address. It is still limited (by the
/// address), it cannot exhaust the principal's bucket, and the principal's
/// exhausted bucket does not refuse it.
#[actix_rt::test]
async fn a_forged_or_expired_token_is_keyed_on_its_address_and_never_on_the_named_principal() {
    let db = fresh_db().await;
    let auth = auth_config();
    let app = routes_app!(db, auth, enabled_counter(&db), audit: true);
    let (tenant, org) = (Uuid::new_v4(), Uuid::new_v4());
    let victim = Principal::new(tenant, org);
    let someone = Principal::new(tenant, org);
    let [spliced, hs256] = victim.forged_tokens(&auth, &someone);
    let expired = victim.expired_token(&auth);

    for (n, (label, token)) in [
        ("spliced", &spliced),
        ("hs256", &hs256),
        ("expired", &expired),
    ]
    .into_iter()
    .enumerate()
    {
        let from = peer(30 + n as u8);
        for i in 0..PER_MIN {
            let got = status(&app, oidc_authorize(token, from)).await;
            assert_eq!(
                got, 401,
                "{label} request {i}: refused by the extractor, not the limiter"
            );
        }
        let got = status(&app, oidc_authorize(token, from)).await;
        assert_eq!(got, 429, "{label}: still limited, by its address");
    }

    // Nine requests named the victim; none was charged to the victim. The
    // victim, from an address the forger exhausted, has the whole allowance.
    let token = victim.token(&auth);
    for i in 0..PER_MIN {
        let got = status(&app, oidc_authorize(&token, peer(30))).await;
        assert_eq!(got, 400, "the victim's request {i} is served");
    }
    assert_eq!(status(&app, oidc_authorize(&token, peer(30))).await, 429);

    // And with the victim's bucket now spent, a forgery from a fresh address
    // is not refused by it: it is on its address's count.
    let got = status(&app, oidc_authorize(&spliced, peer(39))).await;
    assert_eq!(
        got, 401,
        "an exhausted principal bucket does not reach a forgery"
    );
}

/// #633: a sender-constrained token's possession is proved after the limiter,
/// so the limiter keys it on its address and principal together. A copy
/// replayed from another address has a bucket of its own, and neither touches
/// the bearer principal's bucket.
#[actix_rt::test]
async fn a_sender_constrained_token_is_keyed_on_its_address_and_principal_together() {
    let db = fresh_db().await;
    let auth = auth_config();
    let app = routes_app!(db, auth, enabled_counter(&db), audit: true);
    let alice = Principal::new(Uuid::new_v4(), Uuid::new_v4());
    let bound = alice.bound_token(&auth);

    for from in [peer(40), peer(41)] {
        for i in 0..PER_MIN {
            let got = status(&app, oidc_authorize(&bound, from)).await;
            assert_ne!(got, 429, "the bound token's request {i} from {from}");
        }
        let got = status(&app, oidc_authorize(&bound, from)).await;
        assert_eq!(got, 429, "the bound token from {from} is limited there");
    }

    let bearer = alice.token(&auth);
    for i in 0..PER_MIN {
        let got = status(&app, oidc_authorize(&bearer, peer(40))).await;
        assert_eq!(got, 400, "alice's bearer request {i} has her own bucket");
    }
}

/// #670: a DPoP-scheme request is attributed by the audit middleware, so its
/// bound token is keyed on `(ip, principal)`: two users behind one address each
/// have an allowance of their own, where keyed on the address alone they would
/// share one. Without a proof the extractor still refuses it (`401`, never the
/// `400` a verified caller gets).
#[actix_rt::test]
async fn a_dpop_scheme_token_is_keyed_on_its_address_and_principal_together() {
    let db = fresh_db().await;
    let auth = auth_config();
    let app = routes_app!(db, auth, enabled_counter(&db), audit: true);
    let tenant = Uuid::new_v4();
    let org = Uuid::new_v4();
    let alice = Principal::new(tenant, org).dpop_token(&auth);
    let bob = Principal::new(tenant, org).dpop_token(&auth);

    for (who, token) in [("alice", &alice), ("bob", &bob)] {
        for i in 0..PER_MIN {
            let got = status(&app, oidc_authorize_dpop(token, peer(50))).await;
            assert_eq!(
                got, 401,
                "{who}'s proofless request {i} is refused, not limited"
            );
        }
        let got = status(&app, oidc_authorize_dpop(token, peer(50))).await;
        assert_eq!(got, 429, "{who}'s allowance ends on their own count");
    }
}

/// #633: with the shared counter off (`AXIAM__RATE_LIMIT__SHARED=off`) the
/// in-process governor alone keys on the principal.
#[actix_rt::test]
async fn the_in_process_governor_alone_keys_on_the_principal() {
    let db = fresh_db().await;
    let auth = auth_config();
    let app = routes_app!(db, auth, disabled_counter(), audit: true);
    assert_keyed_on_the_principal(&app, &auth, Uuid::new_v4(), Uuid::new_v4()).await;
}

/// #633: the shared counter alone — no governor on the route — keys on the
/// principal, and falls back to the address for a forgery.
#[actix_rt::test]
async fn the_shared_counter_alone_keys_on_the_principal() {
    let db = fresh_db().await;
    let auth = auth_config();
    let counter = enabled_counter(&db);
    let mut state = AppState::for_test(db.clone(), auth.clone());
    state.shared_rate_limit = counter.clone();
    let rate_limit = RateLimitConfig {
        end_session_per_min: PER_MIN,
        ..RateLimitConfig::default()
    };
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(auth.clone()))
            .app_data(web::Data::new(state))
            .wrap(AuditMiddleware::spawn(SurrealAuditLogRepository::new(
                db.clone(),
            )))
            .service(
                web::resource("/api/v1/federation/oidc/authorize")
                    .wrap(
                        RateLimitShared::<TestDb>::browser_preset(
                            "shared_only_principal_test",
                            &rate_limit,
                        )
                        .keyed_on_principal(),
                    )
                    .route(web::post().to(|| async { HttpResponse::BadRequest().finish() })),
            ),
    )
    .await;

    assert_keyed_on_the_principal(&app, &auth, Uuid::new_v4(), Uuid::new_v4()).await;

    let (tenant, org) = (Uuid::new_v4(), Uuid::new_v4());
    let victim = Principal::new(tenant, org);
    let [spliced, _] = victim.forged_tokens(&auth, &Principal::new(tenant, org));
    for _ in 0..PER_MIN {
        assert_eq!(status(&app, oidc_authorize(&spliced, peer(50))).await, 400);
    }
    assert_eq!(status(&app, oidc_authorize(&spliced, peer(50))).await, 429);
    assert_eq!(
        status(&app, oidc_authorize(&victim.token(&auth), peer(50))).await,
        400,
        "the forgery spent its address's bucket, not the victim's"
    );
}

/// #633: neither limiter layer verifies a signature — each reads the identity
/// the audit middleware verified. Without it, a perfectly valid token is keyed
/// on its address (the pre-#633 key), so no request ever costs the limiter a
/// verification and a refused credential costs exactly what it did before.
#[actix_rt::test]
async fn the_limiter_verifies_nothing_itself_so_without_the_audit_identity_it_keys_on_the_address()
{
    let db = fresh_db().await;
    let auth = auth_config();
    let app = routes_app!(db, auth, enabled_counter(&db), audit: false);
    let token = Principal::new(Uuid::new_v4(), Uuid::new_v4()).token(&auth);

    for i in 0..PER_MIN {
        assert_eq!(
            status(&app, oidc_authorize(&token, peer(60))).await,
            400,
            "{i}"
        );
    }
    assert_eq!(status(&app, oidc_authorize(&token, peer(60))).await, 429);
    assert_eq!(
        status(&app, oidc_authorize(&token, peer(61))).await,
        400,
        "with no verified identity the same token from another address is another bucket"
    );
}

/// #633: all five authenticated federation flow routes are keyed on the
/// principal — SAML `authn-request`, `acs`, `metadata` and OIDC `authorize`,
/// `callback`. Each is spent by one token from `PER_MIN` addresses, and a
/// fresh address is then refused on that route.
#[cfg(feature = "saml")]
#[actix_rt::test]
async fn every_authenticated_federation_flow_route_keys_on_the_principal() {
    let db = fresh_db().await;
    let auth = auth_config();
    let app = routes_app!(db, auth, enabled_counter(&db), audit: true);
    let token = Principal::new(Uuid::new_v4(), Uuid::new_v4()).token(&auth);
    let config_id = Uuid::new_v4().to_string();
    let request = |route: &str, from: SocketAddr| flow_request(route, &token, &config_id, from);

    for route in [
        "saml/authn-request",
        "saml/acs",
        "saml/metadata",
        "oidc/authorize",
        "oidc/callback",
    ] {
        for i in 0..PER_MIN {
            let got = status(&app, request(route, peer(70 + i as u8))).await;
            assert_ne!(
                got, 429,
                "{route} request {i} is within the principal's bucket"
            );
        }
        let got = status(&app, request(route, peer(79))).await;
        assert_eq!(
            got, 429,
            "{route}: a fresh address is refused on the principal's count"
        );
    }
}

/// R110W2-01: keying on the principal must not leave a caller with a valid
/// token unbounded per address. One address holding many principals is refused
/// at ten times the principal's allowance — both limiter layers on, and
/// nothing about the principal layers changed (a relay below the backstop is
/// `a_relay_with_many_users_gives_each_user_their_own_allowance`).
#[actix_rt::test]
async fn one_address_holding_many_principals_meets_the_backstop() {
    let db = fresh_db().await;
    let auth = auth_config();
    let app = routes_app!(db, auth, enabled_counter(&db), audit: true);
    assert_backstop_bounds_one_address(&app, &auth, "oidc/authorize", peer(100), peer(101)).await;
}

/// R110W2-01: the backstop is an in-process governor, so it holds with the
/// shared counter off (`AXIAM__RATE_LIMIT__SHARED=off`), where the principal
/// layer is in-process too.
#[actix_rt::test]
async fn the_backstop_holds_with_the_shared_counter_off() {
    let db = fresh_db().await;
    let auth = auth_config();
    let app = routes_app!(db, auth, disabled_counter(), audit: true);
    assert_backstop_bounds_one_address(&app, &auth, "oidc/authorize", peer(110), peer(111)).await;
}

/// R110W2-01: the backstop does not reach across addresses — one token from
/// many addresses is still one bucket — and a refused address does not spend
/// another's: the existing principal tests stay green with the backstop
/// wrapped on, and this one pins the combination. Exhausting the backstop of
/// one address leaves a token's own count untouched.
#[actix_rt::test]
async fn one_token_from_many_addresses_is_still_one_bucket_beside_the_backstop() {
    let db = fresh_db().await;
    let auth = auth_config();
    let app = routes_app!(db, auth, enabled_counter(&db), audit: true);
    let (tenant, org) = (Uuid::new_v4(), Uuid::new_v4());

    // Spend one address's backstop.
    assert_backstop_bounds_one_address(&app, &auth, "oidc/authorize", peer(120), peer(121)).await;

    // A token that was never seen: PER_MIN requests from as many addresses
    // are served, and the next, from another address, meets the principal.
    let alice = Principal::new(tenant, org).token(&auth);
    for i in 0..PER_MIN {
        let got = status(&app, oidc_authorize(&alice, peer(130 + i as u8))).await;
        assert_eq!(got, 400, "alice's request {i} from its own address");
    }
    assert_eq!(status(&app, oidc_authorize(&alice, peer(139))).await, 429);
}

/// R110W2-01: every one of the five routes carries its own backstop, each
/// with a counter of its own (the OIDC pair always, the SAML three when the
/// feature is on).
#[actix_rt::test]
async fn every_authenticated_federation_flow_route_carries_the_backstop() {
    let db = fresh_db().await;
    let auth = auth_config();
    let app = routes_app!(db, auth, enabled_counter(&db), audit: true);
    let mut routes = vec!["oidc/authorize", "oidc/callback"];
    if cfg!(feature = "saml") {
        routes.extend(["saml/authn-request", "saml/acs", "saml/metadata"]);
    }
    for (n, route) in routes.into_iter().enumerate() {
        // One address for all the routes: each route's backstop is its own, so
        // the address spent on one is whole on the next.
        assert_backstop_bounds_one_address(&app, &auth, route, peer(150), peer(151 + n as u8))
            .await;
    }
}

// ---------------------------------------------------------------------------
// #754 (R111-04) — which tokens may spend a principal's bucket
// ---------------------------------------------------------------------------

/// #754: a device-grant token for user X — validly signed, refused `401` by
/// the session extractor because it names no session — is keyed on its
/// address. Sent `PER_MIN + 1` times from as many addresses it is refused
/// `401` every time (never `429`: no address spends more than one), and X's
/// own session token then has its whole allowance. Keyed on X, the last of
/// those requests and all of X's would have met X's spent bucket.
#[actix_rt::test]
async fn a_device_grant_token_never_spends_its_users_bucket() {
    let db = fresh_db().await;
    let auth = auth_config();
    let session = Uuid::new_v4();
    let app = routes_app!(
        db, auth, enabled_counter(&db), audit: true,
        sessions: Some(live_sessions(&[session]))
    );
    let x = Principal::new(Uuid::new_v4(), Uuid::new_v4());
    let device = x.device_token(&auth);

    // Refused `403` since the U-bundle review (H1): the legacy link pair takes
    // a console sign-in only, and a device-grant token names a client. Before
    // it, the session extractor refused it `401`. Either way: refused, never
    // limited, never keyed on X.
    for i in 0..=PER_MIN {
        let got = status(&app, oidc_authorize(&device, peer(160 + i as u8))).await;
        assert_eq!(
            got, 403,
            "the device token's request {i} is refused, not limited"
        );
    }

    let own = x.session_token(&auth, session);
    for i in 0..PER_MIN {
        let got = status(&app, oidc_authorize(&own, peer(170 + i as u8))).await;
        assert_eq!(got, 400, "X's own request {i} is served");
    }
    assert_eq!(
        status(&app, oidc_authorize(&own, peer(179))).await,
        429,
        "and X's allowance is X's, whole and still bounded"
    );
}

/// #754: the same for a resource-audience token a relying party holds for X
/// (RFC 8707) — a live session in `sid`, but an audience AXIAM's own routes
/// refuse — with the shared counter on, and with it off, where the in-process
/// governor alone keys (it has no refund, so the key is all that protects X).
#[actix_rt::test]
async fn a_resource_audience_token_never_spends_its_users_bucket() {
    for counter_on in [true, false] {
        let db = fresh_db().await;
        let auth = auth_config();
        let session = Uuid::new_v4();
        let counter = if counter_on {
            enabled_counter(&db)
        } else {
            disabled_counter()
        };
        let app = routes_app!(
            db, auth, counter, audit: true,
            sessions: Some(live_sessions(&[session]))
        );
        let x = Principal::new(Uuid::new_v4(), Uuid::new_v4());
        let resource = x.resource_token(&auth, session);

        for i in 0..=PER_MIN {
            let got = status(&app, oidc_authorize(&resource, peer(180 + i as u8))).await;
            assert_eq!(
                got, 401,
                "shared counter on: {counter_on}; the resource token's request {i} is refused"
            );
        }
        let own = x.session_token(&auth, session);
        for i in 0..PER_MIN {
            let got = status(&app, oidc_authorize(&own, peer(190 + i as u8))).await;
            assert_eq!(got, 400, "shared counter on: {counter_on}; X's request {i}");
        }
    }
}

/// #754: a relying party's authorization-code token with a live session is
/// one `AuthenticatedUser` admits, so it is X acting through the relying party
/// and spends X's bucket — the relay #633 keys on the principal for.
#[actix_rt::test]
async fn a_client_token_with_a_live_session_spends_its_users_bucket() {
    let db = fresh_db().await;
    let auth = auth_config();
    let session = Uuid::new_v4();
    let app = routes_app!(
        db, auth, enabled_counter(&db), audit: true,
        sessions: Some(live_sessions(&[session]))
    );
    let x = Principal::new(Uuid::new_v4(), Uuid::new_v4());
    let relayed = x.client_token(&auth, session);
    // Since the U-bundle review (H1) the legacy link pair refuses a token
    // minted for an OAuth2 client (`403`): a relying party cannot link an
    // identity to X. The limiter still sees X acting through it, so the
    // refusals spend X's bucket exactly as the served requests did.
    for i in 0..PER_MIN {
        let got = status(&app, oidc_authorize(&relayed, peer(200 + i as u8))).await;
        assert_eq!(
            got, 403,
            "the relying party's request {i} for X is refused: not a console sign-in"
        );
    }
    assert_eq!(
        status(
            &app,
            oidc_authorize(&x.session_token(&auth, session), peer(209))
        )
        .await,
        429,
        "X and the relying party acting for X share X's allowance"
    );
}

/// #786 (R112W2-01), the review's probe B: the production composition, with
/// the in-process governor — which has no refund — beneath the shared counter,
/// on and off. `PER_MIN + 1` requests with X's revoked session's token, each
/// from its own address, are refused `401`; X's live session then has its whole
/// allowance, and is limited on it. Keyed on X, the governor would have
/// refused X after the stale token's `PER_MIN`th request.
#[actix_rt::test]
async fn a_revoked_sessions_token_never_spends_its_users_bucket() {
    for counter_on in [true, false] {
        let db = fresh_db().await;
        let auth = auth_config();
        let (live, revoked) = (Uuid::new_v4(), Uuid::new_v4());
        let counter = if counter_on {
            enabled_counter(&db)
        } else {
            disabled_counter()
        };
        let app = routes_app!(
            db, auth, counter, audit: true,
            sessions: Some(live_sessions(&[live]))
        );
        let x = Principal::new(Uuid::new_v4(), Uuid::new_v4());
        let stale = x.session_token(&auth, revoked);

        for i in 0..=PER_MIN {
            let got = status(&app, oidc_authorize(&stale, peer(100 + i as u8))).await;
            assert_eq!(
                got, 401,
                "shared counter on: {counter_on}; the revoked session's request {i} is refused, \
                 not limited"
            );
        }
        let own = x.session_token(&auth, live);
        for i in 0..PER_MIN {
            let got = status(&app, oidc_authorize(&own, peer(110 + i as u8))).await;
            assert_eq!(
                got, 400,
                "shared counter on: {counter_on}; X's live session's request {i} is served"
            );
        }
        assert_eq!(
            status(&app, oidc_authorize(&own, peer(119))).await,
            429,
            "shared counter on: {counter_on}; X's allowance is X's, whole and still bounded"
        );
    }
}

/// #786: the farming bound. A revoked session's token is keyed on its address,
/// where nothing is refunded, so one address gets `PER_MIN` refusals and then
/// `429` — with the shared counter on (whose address charge is kept) and off
/// (the governor alone) — and X's live session is untouched by it.
#[actix_rt::test]
async fn a_revoked_sessions_token_is_limited_on_its_address() {
    for counter_on in [true, false] {
        let db = fresh_db().await;
        let auth = auth_config();
        let (live, revoked) = (Uuid::new_v4(), Uuid::new_v4());
        let counter = if counter_on {
            enabled_counter(&db)
        } else {
            disabled_counter()
        };
        let app = routes_app!(
            db, auth, counter, audit: true,
            sessions: Some(live_sessions(&[live]))
        );
        let x = Principal::new(Uuid::new_v4(), Uuid::new_v4());
        let stale = x.session_token(&auth, revoked);

        for i in 0..PER_MIN {
            let got = status(&app, oidc_authorize(&stale, peer(120))).await;
            assert_eq!(
                got, 401,
                "shared counter on: {counter_on}; the revoked session's refusal {i}"
            );
        }
        assert_eq!(
            status(&app, oidc_authorize(&stale, peer(120))).await,
            429,
            "shared counter on: {counter_on}; the address's allowance ends"
        );
        assert_eq!(
            status(
                &app,
                oidc_authorize(&x.session_token(&auth, live), peer(121))
            )
            .await,
            400,
            "shared counter on: {counter_on}; X's live session is served"
        );
    }
}

/// The shared counter alone on one principal-keyed resource, whose handler is
/// `handler` — so what is observed is the shared layer's charge and refund,
/// with no governor beside it.
macro_rules! shared_only_app {
    ($db:expr, $auth:expr, $sessions:expr, $bucket:expr, $handler:expr) => {{
        let mut state = AppState::for_test($db.clone(), $auth.clone());
        state.shared_rate_limit = enabled_counter(&$db);
        let rate_limit = RateLimitConfig {
            end_session_per_min: PER_MIN,
            ..RateLimitConfig::default()
        };
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new(state))
                .app_data(web::Data::new($sessions))
                .wrap(AuditMiddleware::spawn(SurrealAuditLogRepository::new(
                    $db.clone(),
                )))
                .service(
                    web::resource("/api/v1/federation/oidc/authorize")
                        .wrap(
                            RateLimitShared::<TestDb>::browser_preset($bucket, &rate_limit)
                                .keyed_on_principal(),
                        )
                        .route(web::post().to($handler)),
                ),
        )
        .await
    }};
}

/// #754, as amended by #786: X's revoked session's token is keyed on its
/// address by the shared counter alone too (the liveness check is the shared
/// layer's). Three allowances' worth from many addresses are all refused `401`,
/// none `429`, and X's live session then has the whole allowance.
#[actix_rt::test]
async fn the_shared_counter_alone_keys_a_revoked_sessions_token_on_its_address() {
    let db = fresh_db().await;
    let auth = auth_config();
    let (live, revoked) = (Uuid::new_v4(), Uuid::new_v4());
    let app = shared_only_app!(
        db,
        auth,
        live_sessions(&[live]),
        "refund_401_principal_test",
        |_: AuthenticatedUser| async { HttpResponse::BadRequest().finish() }
    );
    let x = Principal::new(Uuid::new_v4(), Uuid::new_v4());
    let stale = x.session_token(&auth, revoked);

    for i in 0..PER_MIN * 3 {
        let got = status(&app, oidc_authorize(&stale, peer(210 + i as u8))).await;
        assert_eq!(
            got, 401,
            "the revoked session's request {i} is refused on its own address"
        );
    }
    let own = x.session_token(&auth, live);
    for i in 0..PER_MIN {
        let got = status(&app, oidc_authorize(&own, peer(230))).await;
        assert_eq!(got, 400, "X's live session's request {i} is served");
    }
    assert_eq!(status(&app, oidc_authorize(&own, peer(230))).await, 429);
}

/// #754: the refund on `401`. A session revoked between the limiter's liveness
/// check and the extractor's is keyed on X, and the extractor's `401` is
/// refunded: three allowances' worth from many addresses are all refused
/// `401`, none `429`, and X's live session then has the whole allowance.
#[actix_rt::test]
async fn the_shared_counter_refunds_a_session_revoked_in_flight() {
    let db = fresh_db().await;
    let auth = auth_config();
    let (live, revoked) = (Uuid::new_v4(), Uuid::new_v4());
    let sessions: Arc<dyn SessionValidator> = Arc::new(RevokedInFlight {
        session: revoked,
        asked: Default::default(),
    });
    let app = shared_only_app!(
        db,
        auth,
        sessions,
        "refund_in_flight_principal_test",
        |_: AuthenticatedUser| async { HttpResponse::BadRequest().finish() }
    );
    let x = Principal::new(Uuid::new_v4(), Uuid::new_v4());
    let stale = x.session_token(&auth, revoked);

    for i in 0..PER_MIN * 3 {
        let got = status(&app, oidc_authorize(&stale, peer(220 + i as u8))).await;
        assert_eq!(
            got, 401,
            "the in-flight revocation's request {i} is refused and refunded"
        );
    }
    let own = x.session_token(&auth, live);
    for i in 0..PER_MIN {
        let got = status(&app, oidc_authorize(&own, peer(235))).await;
        assert_eq!(got, 400, "X's live session's request {i} is served");
    }
    assert_eq!(status(&app, oidc_authorize(&own, peer(235))).await, 429);
}

/// #754: the refund on `403` — a relying party's token at a console-only route
/// (`ConsoleSignIn`, T-447) is refused for what it is, and the charge to X's
/// bucket is refunded; X's console sign-in then has the whole allowance.
#[actix_rt::test]
async fn the_shared_counter_refunds_a_console_only_routes_403() {
    let db = fresh_db().await;
    let auth = auth_config();
    let session = Uuid::new_v4();
    let app = shared_only_app!(
        db,
        auth,
        live_sessions(&[session]),
        "refund_403_principal_test",
        |_: ConsoleSignIn| async { HttpResponse::BadRequest().finish() }
    );
    let x = Principal::new(Uuid::new_v4(), Uuid::new_v4());
    let relayed = x.client_token(&auth, session);

    for i in 0..PER_MIN * 3 {
        let got = status(&app, oidc_authorize(&relayed, peer(240))).await;
        assert_eq!(
            got, 403,
            "the client token's request {i} is refused and refunded"
        );
    }
    let own = x.session_token(&auth, session);
    for i in 0..PER_MIN {
        let got = status(&app, oidc_authorize(&own, peer(241))).await;
        assert_eq!(got, 400, "X's console request {i} is served");
    }
    assert_eq!(status(&app, oidc_authorize(&own, peer(241))).await, 429);
}

/// #754: the refund cannot be farmed. A `401` the handler returns — the
/// request reached what the bucket protects — is never refunded, even to an
/// admitted principal; and a refusal charged to an address (a device-grant
/// token, keyed there) is never refunded either. Each meets `429` on its
/// allowance's next request.
#[actix_rt::test]
async fn the_refund_is_bound_to_the_extractors_refusal_of_a_principal() {
    let db = fresh_db().await;
    let auth = auth_config();
    let session = Uuid::new_v4();
    let app = shared_only_app!(
        db,
        auth,
        live_sessions(&[session]),
        "refund_bound_principal_test",
        |_: AuthenticatedUser| async { HttpResponse::Unauthorized().finish() }
    );
    let x = Principal::new(Uuid::new_v4(), Uuid::new_v4());

    let own = x.session_token(&auth, session);
    for i in 0..PER_MIN {
        let got = status(&app, oidc_authorize(&own, peer(250 + i as u8))).await;
        assert_eq!(got, 401, "the handler's own refusal {i}");
    }
    assert_eq!(
        status(&app, oidc_authorize(&own, peer(254))).await,
        429,
        "a handler's 401 is charged: the principal's allowance ends"
    );

    let device = x.device_token(&auth);
    for i in 0..PER_MIN {
        let got = status(&app, oidc_authorize(&device, peer(255))).await;
        assert_eq!(got, 401, "the device token's refusal {i}, on its address");
    }
    assert_eq!(
        status(&app, oidc_authorize(&device, peer(255))).await,
        429,
        "an address-keyed refusal is charged: the address's allowance ends"
    );
}
