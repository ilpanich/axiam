//! The public "Sign in with X" surface.
//!
//! Everything an unauthenticated browser touches during a federated login that
//! is not already in [`super::federation`]: which providers to render, the
//! OAuth2 variant's two halves, the two cross-site form-POST returns, and the
//! handoff exchange those returns need. What a callback answers when the address
//! already has an account is in [`super::federation_link_offer`].
//!
//! It is a separate module from `federation.rs` because the two have different
//! audiences. `federation.rs` is the tenant-admin CRUD surface, gated on
//! `federation:*` permissions. Everything here is reachable with no credential
//! at all, and every one of these routes therefore appears in **both**
//! `PUBLIC_PATHS` and `CSRF_EXEMPT_PATHS` and carries a rate limit.
//!
//! See `claude_dev/federation-sso-login-design.md` §5.

use actix_web::{HttpResponse, web};
use axiam_core::error::AxiamError;
use axiam_core::models::federation::{FederationConfig, FederationProtocol};
use axiam_core::models::notification_rule::NotificationEventType;
use axiam_core::repository::{
    FederationConfigRepository, FederationLoginState, FederationLoginStateRepository,
    LOGIN_STATE_LINK_STEP_UP, OrganizationRepository, SSO_HANDOFF_TTL_SECS, SsoHandoffCode,
    SsoHandoffCodeRepository, TenantRepository, UserRepository,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use surrealdb::Connection;
use tracing::{info, warn};
use uuid::Uuid;

use crate::error::AxiamApiError;
use crate::state::AppState;

use super::federation::{
    SsoLoginSuccessResponse, random_base64url, sso_login_post_auth, sso_new_account_gate,
    validate_redirect_uri, validation_err,
};
use super::federation_callback::{ProviderAnswer, check_provider_answer, ends_in};
use super::federation_link_offer::{Door, LinkOfferConflictResponse, refuse_with_offer};

/// How long a federation login state row lives.
///
/// Ten minutes, unchanged: a human is reading an IdP consent screen in the
/// middle of it.
const LOGIN_STATE_TTL_MINUTES: i64 = 10;

/// Server-side path Apple posts its authorization response to.
const OIDC_FORM_CALLBACK_PATH: &str = "/api/v1/auth/federation/oidc/callback/form";

/// Server-side path a SAML IdP posts its assertion to.
#[cfg(feature = "saml")]
const SAML_FORM_ACS_PATH: &str = "/api/v1/auth/federation/saml/acs/form";

/// The SPA route every OIDC / OAuth2 provider's redirect lands on.
const SPA_SSO_CALLBACK_PATH: &str = "/auth/sso/callback";

/// Query parameter carrying a handoff code back into the SPA.
const HANDOFF_QUERY_PARAM: &str = "axiam_handoff";

/// Query parameter carrying a link offer into the SPA on a cross-site return
/// (LINK-AT-SIGN-IN), beside `error=account_exists`.
const LINK_OFFER_QUERY_PARAM: &str = "axiam_link_offer";

/// Query parameter carrying the sign-in's own `state` back into the SPA on a
/// cross-site return (#835, D-N29).
///
/// The OIDC and OAuth2 redirects already bring the browser back with the
/// `state` the start endpoint returned. The two cross-site returns — a SAML
/// IdP's form POST and Apple's `form_post` — end on this server, which
/// redirects with a handoff code instead, so without this the SPA could not
/// tell its own sign-in from somebody else's. It needs to: a login hop the
/// SPA remembered for a sign-in is resumed only by the callback of **that**
/// sign-in, never by a foreign one (a login CSRF) or a stale one.
///
/// The value is the login-state key the start endpoint returned (`state`, or
/// SAML's `relay_state`), already **consumed** by the time it is echoed: it
/// can complete nothing, and the SPA only compares it. The handoff code in the
/// same URL is the credential, and it is protected as before.
const START_STATE_QUERY_PARAM: &str = "state";

/// The SPA URL a cross-site return redirects to: `spa_redirect_uri` with the
/// given pairs appended, then the consumed start `state` (D-N29).
fn spa_return_target(
    spa_redirect_uri: &str,
    pairs: &[(&str, &str)],
    start_state: &str,
) -> Result<String, AxiamApiError> {
    let mut target = url::Url::parse(spa_redirect_uri).map_err(|_| {
        AxiamApiError(AxiamError::Validation {
            message: "stored redirect_uri is not a valid URL".into(),
        })
    })?;
    {
        let mut q = target.query_pairs_mut();
        for (k, v) in pairs {
            q.append_pair(k, v);
        }
        q.append_pair(START_STATE_QUERY_PARAM, start_state);
    }
    Ok(target.to_string())
}

// ---------------------------------------------------------------------------
// Workspace resolution
// ---------------------------------------------------------------------------

/// Which organization and tenant a public federation request is for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Workspace {
    pub organization_id: Uuid,
    pub tenant_id: Uuid,
}

/// Resolve `(org, tenant)` from slugs or ids.
///
/// An omitted tenant means the **organization scope**, matching the login
/// page's "leave blank to sign in at organization level". That is a real tenant
/// row (`TenantKind::Organization`), so everything downstream treats it
/// uniformly.
///
/// Two failure modes, kept apart because they are different mistakes:
///
/// * [`WorkspaceError::Missing`] — the request named no organization at all.
///   That is a malformed request, and answering `401` would tell a client with
///   a bug that their credentials were wrong.
/// * [`WorkspaceError::Unresolved`] — an organization or tenant that does not
///   resolve. The caller decides what that means: `401` on the start endpoints,
///   which must not become a slug oracle, or an empty list on the providers
///   endpoint (§5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WorkspaceError {
    /// No `org_id` and no `org_slug`.
    Missing,
    /// A slug or id that names nothing.
    Unresolved,
}

pub(crate) async fn resolve_workspace<C: Connection + Clone>(
    state: &AppState<C>,
    org_id: Option<Uuid>,
    org_slug: Option<&str>,
    tenant_id: Option<Uuid>,
    tenant_slug: Option<&str>,
) -> Result<Workspace, WorkspaceError> {
    let organization_id = match (org_id, org_slug.map(str::trim).filter(|s| !s.is_empty())) {
        (Some(id), _) => id,
        (None, Some(slug)) => {
            state
                .org_repo
                .get_by_slug(slug)
                .await
                .map_err(|_| WorkspaceError::Unresolved)?
                .id
        }
        (None, None) => return Err(WorkspaceError::Missing),
    };

    let tenant_id = match (
        tenant_id,
        tenant_slug.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        // H-065: the tenant must be the named organization's own. Another
        // organization's is answered as an unknown one.
        (Some(id), _) => {
            state
                .tenant_repo
                .get_by_id(id)
                .await
                .ok()
                .filter(|tenant| tenant.organization_id == organization_id)
                .ok_or(WorkspaceError::Unresolved)?
                .id
        }
        (None, Some(slug)) => {
            state
                .tenant_repo
                .get_by_slug(organization_id, slug)
                .await
                .map_err(|_| WorkspaceError::Unresolved)?
                .id
        }
        // No tenant named ⇒ the organization's own scope. This is what the
        // login page's blank tenant field means, and the providers endpoint
        // resolves it the same way — if `start` demanded a tenant here, the
        // buttons an organization-level user sees could not be clicked.
        (None, None) => {
            state
                .tenant_repo
                .get_organization_tenant(organization_id)
                .await
                .map_err(|_| WorkspaceError::Unresolved)?
                .id
        }
    };

    Ok(Workspace {
        organization_id,
        tenant_id,
    })
}

// ---------------------------------------------------------------------------
// Inheritance resolution
// ---------------------------------------------------------------------------

/// A provider that is effective for a tenant, and where it came from.
///
/// The rule lives in `axiam-federation` since G-A (#816), so native sign-in
/// reaches exactly the providers the browser login does.
pub(crate) use axiam_federation::provider_resolution::EffectiveProvider;

/// Every provider a tenant may sign in with — see
/// [`axiam_federation::provider_resolution::effective_providers`] for the rule
/// (own enabled configs, plus the organization's enabled, inheritable,
/// unshadowed ones; a disabled own config still shadows).
pub(crate) async fn effective_providers<C: Connection + Clone>(
    state: &AppState<C>,
    workspace: Workspace,
) -> Result<Vec<EffectiveProvider>, AxiamApiError> {
    Ok(axiam_federation::provider_resolution::effective_providers(
        &state.federation.federation_config_repo,
        &state.tenant_repo,
        workspace.organization_id,
        workspace.tenant_id,
    )
    .await?)
}

/// Resolve one config id for a login, honouring inheritance.
///
/// Two steps on purpose. Visibility is decided by [`effective_providers`], so
/// the set of providers a login can use is *exactly* the set the buttons were
/// rendered from — a config that is disabled, not inheritable, or shadowed
/// cannot be reached by posting its id. Only then is the full row loaded, from
/// the tenant that owns it, because the callback needs the encrypted secret
/// columns that the listing projection deliberately omits.
pub(crate) async fn resolve_config_for_login<C: Connection + Clone>(
    state: &AppState<C>,
    workspace: Workspace,
    config_id: Uuid,
) -> Result<EffectiveProvider, AxiamApiError> {
    let effective = effective_providers(state, workspace).await?;
    let Some(found) = effective.into_iter().find(|p| p.config.id == config_id) else {
        // Uniform with `oidc_start_public`'s slug miss: a caller learns that
        // the request failed, not whether the config exists somewhere they
        // cannot use it.
        return Err(AxiamApiError(AxiamError::AuthenticationFailed {
            reason: "invalid federation request".into(),
        }));
    };

    let full = state
        .federation
        .federation_config_repo
        .get_by_id(found.config.tenant_id, config_id)
        .await?;

    Ok(EffectiveProvider {
        config: full,
        inherited: found.inherited,
    })
}

// ---------------------------------------------------------------------------
// GET /api/v1/auth/federation/providers
// ---------------------------------------------------------------------------

/// Query for the public providers listing.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ProvidersQuery {
    /// Organization UUID. Alternative to `org_slug`.
    pub org_id: Option<Uuid>,
    /// Organization slug, as typed on the login page.
    pub org_slug: Option<String>,
    /// Tenant UUID. Alternative to `tenant_slug`.
    pub tenant_id: Option<Uuid>,
    /// Tenant slug. Omitted or blank means the organization's own scope.
    pub tenant_slug: Option<String>,
}

/// One sign-in button.
///
/// A dedicated struct rather than a narrowed [`super::federation::FederationConfigResponse`]:
/// this is an **unauthenticated** response, and a field added to the admin
/// response must not be able to reach it by inheritance. What is here is what a
/// button needs and nothing else; `client_id`, `metadata_url`, the OAuth2
/// endpoints and every secret column are absent by construction, not by
/// filtering.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PublicFederationProvider {
    /// Config id, to be echoed back to the matching start endpoint.
    pub id: Uuid,
    /// Which provider this is, for the button's branding.
    pub provider_kind: String,
    /// The operator's display name for the provider.
    pub display_name: String,
    /// `OidcConnect`, `Saml` or `OAuth2` — selects which start endpoint the
    /// client calls.
    pub protocol: String,
    /// Whether AXIAM ships this provider's own sign-in mark.
    ///
    /// `true` for the branded kinds, whose buttons must use it. `false` for the
    /// generic kinds, whose buttons read "Sign in with <display_name>" and use
    /// `button_icon` when the operator uploaded one.
    pub has_bundled_mark: bool,
    /// The operator's uploaded button icon, as a bounded raster data URL.
    ///
    /// Present only for generic providers that have one. It is branding rather
    /// than configuration — nothing about the provider's identity, endpoints or
    /// credentials is derivable from a picture — which is why it is the one
    /// additional field this unauthenticated response carries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub button_icon: Option<String>,
    /// `true` when the provider is inherited from the organization.
    ///
    /// Not needed to sign in, and returned because the admin UI reuses this
    /// endpoint's shape and a tenant administrator must be able to see that a
    /// provider is not theirs to edit.
    pub inherited: bool,
}

/// Response body for the public providers listing.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PublicFederationProvidersResponse {
    /// Providers to offer, in a stable order.
    pub providers: Vec<PublicFederationProvider>,
}

/// `GET /api/v1/auth/federation/providers`
///
/// Which "Sign in with X" buttons to render for a workspace.
///
/// # Why an unknown organization gets `200 []` and not `401`
///
/// `oidc_start_public` answers `401` for a slug miss, deliberately, so it does
/// not enumerate tenants — and there that works, because *every* failure on
/// that endpoint is a `401` and the answer carries no information.
///
/// This endpoint's answer is a **list**, so the two shapes are distinguishable:
/// `401` for an unknown organization against `200 []` for a known one with no
/// providers would be a two-valued oracle and a perfect organization-slug
/// enumerator. `200 []` for both leaks nothing, and it is also the only shape
/// the login page can render without a special case. What bounds the guessing
/// rate is the rate limit, which is the same login budget the start endpoints
/// use.
#[utoipa::path(
    get,
    path = "/api/v1/auth/federation/providers",
    tag = "federation-sso",
    params(ProvidersQuery),
    responses(
        (status = 200, description = "Providers configured for this workspace \
            (empty for an unknown organization or tenant)",
         body = PublicFederationProvidersResponse),
    )
)]
pub async fn list_providers_public<C: Connection + Clone>(
    state: web::Data<AppState<C>>,
    query: web::Query<ProvidersQuery>,
) -> Result<HttpResponse, AxiamApiError> {
    let q = query.into_inner();

    let Ok(workspace) = resolve_workspace(
        &state,
        q.org_id,
        q.org_slug.as_deref(),
        q.tenant_id,
        q.tenant_slug.as_deref(),
    )
    .await
    else {
        // Both failure modes answer the same way here. A malformed query and an
        // unknown organization must be indistinguishable, or the difference is
        // itself the oracle this endpoint is shaped to avoid.
        return Ok(HttpResponse::Ok().json(PublicFederationProvidersResponse {
            providers: Vec::new(),
        }));
    };

    let providers = effective_providers(&state, workspace)
        .await?
        .into_iter()
        .map(|p| PublicFederationProvider {
            id: p.config.id,
            provider_kind: p.config.provider_kind.as_str().to_owned(),
            display_name: p.config.provider,
            protocol: p.config.protocol.as_str().to_owned(),
            has_bundled_mark: p.config.provider_kind.has_bundled_mark(),
            button_icon: p.config.button_icon.clone(),
            inherited: p.inherited,
        })
        .collect();

    Ok(HttpResponse::Ok().json(PublicFederationProvidersResponse { providers }))
}

// ---------------------------------------------------------------------------
// Handoff codes
// ---------------------------------------------------------------------------

/// The origin part of a URL — scheme, host and port — or `None` if it has none.
///
/// `url::Origin::ascii_serialization` is what makes the comparison total: it
/// normalises the default port away, so `https://app.example.com` and
/// `https://app.example.com:443/` are the same origin, and a path or query
/// cannot smuggle a second host past a string compare.
pub(crate) fn origin_of(uri: &str) -> Option<String> {
    let parsed = url::Url::parse(uri).ok()?;
    let origin = parsed.origin();
    origin.is_tuple().then(|| origin.ascii_serialization())
}

/// Refuse a federated-login redirect target that is not an origin this
/// deployment owns.
///
/// Applied by **all four** start operations — SAML, Apple, OIDC and OAuth2 —
/// and again at each mint. It was scoped to the two cross-site flows when it
/// was written at beta08; R-3 generalised it
/// (`claude_dev/remediation-plan-2026-09-04.md` §4).
///
/// # Why this is not `validate_redirect_uri`
///
/// [`validate_redirect_uri`] checks the *scheme* only — any `https://` host on
/// the internet passes it. That is the cheap first check, not the rule.
///
/// # Why it applies to every flow, not only the cross-site two
///
/// The two cross-site flows have no provider-side backstop **by construction**:
/// a SAML IdP is pointed at [`saml_acs_url`] and Apple at
/// [`server_form_callback_url`], both AXIAM's own endpoints, so the provider
/// never sees the SPA URI and never validates it. AXIAM alone decides where the
/// browser goes next — and it goes there carrying a handoff code, which
/// [`sso_handoff_public`] will exchange for session cookies for whoever
/// presents it.
///
/// On the OIDC and OAuth2 paths the provider *is* handed the same
/// `redirect_uri` and does compare it against its registered set. The argument
/// for leaving those paths on the scheme-only check was that this backstops
/// them. It does — but only as strictly as each provider's registration hygiene
/// allows, and several providers accept wildcard or prefix registrations. More
/// to the point, it is a control AXIAM does not own and cannot inspect: nothing
/// on this side can tell whether a given tenant's provider was registered
/// tightly. The rule the server *does* own is uniform across the four flows,
/// and the provider's check is then a second, independent layer rather than the
/// only one.
///
/// Without this check on the cross-site flows, anyone could call the
/// unauthenticated login-start endpoint with
/// `redirect_uri = https://attacker.example/`, lure a victim through their own
/// real IdP, and read a working session credential out of their access log. The
/// 60-second TTL, the single use, the hash-only storage and
/// `Referrer-Policy: no-referrer` are all irrelevant when the attacker *is* the
/// redirect destination. This is the same rule the OAuth2 authorization server
/// already applies to its own `redirect_uri` (threat model T-52), and threat
/// model T-219 for the handoff mechanism.
///
/// # What is deliberately not here
///
/// A per-`FederationConfig` registered-redirect allowlist — the original
/// `TODO(T19.14)`. The deployment-origin rule already says where a code may go,
/// and a second list to keep in sync is a second place to get wrong.
///
/// The allowed set is the origin of `AuthConfig::effective_issuer()` — which
/// the ACS and form-callback URLs are themselves built from, so it cannot be
/// wrong in a deployment where these flows work at all — plus anything the
/// operator adds in [`AuthConfig::sso_spa_origins`], for a deployment that
/// serves the SPA from a different host than the API. Comparison is by
/// **origin**, so `https://app.example.com` and `https://app.example.com:8443`
/// are different targets: a port is part of who you are talking to.
pub(crate) fn require_deployment_spa_origin<C: Connection + Clone>(
    state: &AppState<C>,
    redirect_uri: &str,
) -> Result<(), AxiamApiError> {
    require_spa_origin(
        state.auth_config.effective_issuer(),
        &state.auth_config.sso_spa_origins,
        redirect_uri,
    )
}

/// The decision [`require_deployment_spa_origin`] makes, over the two
/// configuration values it reads and nothing else — so it can be tested without
/// standing up an `AppState`.
fn require_spa_origin(
    issuer: &str,
    extra_origins: &[String],
    redirect_uri: &str,
) -> Result<(), AxiamApiError> {
    let Some(target) = origin_of(redirect_uri) else {
        return Err(validation_err("redirect_uri is not a valid absolute URL"));
    };

    if origin_of(issuer).as_deref() == Some(target.as_str())
        || extra_origins
            .iter()
            .filter_map(|o| origin_of(o))
            .any(|o| o == target)
    {
        return Ok(());
    }

    // Named in the message because the operator, not the caller, is the one who
    // can fix it — and because the alternative is a sign-in that fails at its
    // last hop with nothing to go on.
    Err(validation_err(
        "redirect_uri must be on an origin this deployment owns; add the SPA's \
         origin to AXIAM__AUTH__SSO_SPA_ORIGINS (comma-separated) if it is served \
         from a different host than the API",
    ))
}

/// SHA-256, lowercase hex. The stored form of a handoff code.
pub(crate) fn hash_handoff_code(code: &str) -> String {
    hex::encode(Sha256::digest(code.as_bytes()))
}

// ---------------------------------------------------------------------------
// Browser binding (#837 — login CSRF)
// ---------------------------------------------------------------------------

/// The browser-binding cookie's name when cookies are `Secure` (production).
///
/// The `__Host-` prefix is the point: a browser accepts a cookie of this name
/// only if it is `Secure`, has `Path=/` and names no `Domain`, so a sibling
/// subdomain cannot plant one for this origin ("cookie tossing") and a
/// plaintext response cannot overwrite it. Without that, an attacker who can
/// set a cookie for the victim's browser could set *their own* binding value
/// and the check below would compare two values the attacker chose.
pub(crate) const BROWSER_BINDING_COOKIE: &str = "__Host-axiam_fed_bind";

/// The cookie's name when `AuthConfig::cookie_secure` is off (local HTTP
/// development, D-18).
///
/// The `__Host-` prefix requires `Secure`, so it cannot be kept there; the
/// other session cookies drop `Secure` in that mode for the same reason, and
/// this one follows them rather than refusing to exist on `http://`. The
/// protection against a planted cookie is correspondingly weaker in that mode
/// only, which is the mode's documented purpose.
pub(crate) const BROWSER_BINDING_COOKIE_INSECURE: &str = "axiam_fed_bind";

/// How long the binding cookie lives: the login state's ten minutes, plus the
/// handoff code's sixty seconds, plus slack for a browser that sat on the
/// provider's page until the last moment.
const BROWSER_BINDING_MAX_AGE_SECS: i64 = 15 * 60;

/// The cookie name in force for this deployment.
pub(crate) fn browser_binding_cookie_name(cookie_secure: bool) -> &'static str {
    if cookie_secure {
        BROWSER_BINDING_COOKIE
    } else {
        BROWSER_BINDING_COOKIE_INSECURE
    }
}

/// Whether a presented cookie value has the shape [`random_base64url`]
/// produces: 43 characters of the URL-safe alphabet (256 bits, unpadded).
///
/// Checked before a value is reused or hashed, so a cookie that was not
/// minted here — or was truncated, or is somebody's experiment — is replaced
/// rather than adopted as this browser's identity.
fn is_well_formed_binding(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The binding a start endpoint records on the login state row, and the
/// cookie that carries it to the browser.
pub(crate) struct BrowserBinding {
    /// What goes in `federation_login_state.browser_binding_hash`.
    pub hash: String,
    /// The `Set-Cookie` for the start response.
    pub cookie: actix_web::cookie_0_18::Cookie<'static>,
}

/// Bind a sign-in that is starting to the browser starting it (#837).
///
/// # One value per browser, not per sign-in
///
/// The cookie a browser already holds is **reused** when it is well formed;
/// a fresh 256-bit value is minted only when there is none. A per-sign-in
/// value would be overwritten by the next start, so a person who opened two
/// sign-ins in two tabs — or clicked one provider, came back, and clicked
/// another — would have every sign-in but the last refused at its callback.
/// Reuse costs nothing in strength: what the check establishes is *this is the
/// browser that started the sign-in*, and that is a property of the browser,
/// not of the attempt. An attacker learns nothing from their own browser's
/// value and cannot read or write the victim's (`HttpOnly`, `__Host-`).
///
/// # Attributes
///
/// `HttpOnly` (script never needs it), `SameSite=Strict` and `Path=/`. Every
/// check happens on a **same-origin** request from the SPA — the JSON
/// callbacks and the handoff redemption — so `Strict` costs nothing, and it is
/// never sent on the identity provider's cross-site POST, which is exactly the
/// request that cannot be trusted to have come from this browser. `Path=/` is
/// required by the `__Host-` prefix. The `Max-Age` is renewed on every start.
pub(crate) fn browser_binding_for_start(
    req: &actix_web::HttpRequest,
    cookie_secure: bool,
) -> BrowserBinding {
    let name = browser_binding_cookie_name(cookie_secure);
    let value = req
        .cookie_0_18(name)
        .map(|c| c.value().to_owned())
        .filter(|v| is_well_formed_binding(v))
        .unwrap_or_else(random_base64url);
    let cookie = actix_web::cookie_0_18::Cookie::build((name, value.clone()))
        .http_only(true)
        .secure(cookie_secure)
        .same_site(actix_web::cookie_0_18::SameSite::Strict)
        .path("/")
        .max_age(actix_web::cookie_0_18::time::Duration::seconds(
            BROWSER_BINDING_MAX_AGE_SECS,
        ))
        .build();
    BrowserBinding {
        hash: hash_handoff_code(&value),
        cookie,
    }
}

/// Refuse a completion whose request does not come from the browser that
/// started the sign-in (#837).
///
/// Called by every **same-origin** completion — the OIDC, OAuth2 and SAML
/// JSON callbacks and the handoff redemption — immediately after the login
/// state (or handoff) row is consumed and **before** anything is done with
/// it: no code is redeemed at the provider, no assertion is verified and no
/// session or handoff code is issued for a sign-in this browser did not start.
/// Consuming first is deliberate: a mismatch burns the row, so an attacker's
/// state planted in a victim's browser is spent rather than left for a retry.
///
/// A row that records no binding is refused too. Rows written before schema
/// v114 are minutes old at any upgrade; and the authenticated account-linking
/// path (`/api/v1/federation/oidc/authorize`) writes rows without one, under a
/// `state` its caller chose — if those were accepted here, an attacker could
/// mint an unbound row with their own account and complete it in the victim's
/// browser, which is the attack this exists to stop.
///
/// The refusal is the uniform federation `401`. It says what happened in
/// words a person can act on (start the sign-in again, in this browser) and
/// names nothing about the row.
pub(crate) fn require_browser_binding(
    req: &actix_web::HttpRequest,
    cookie_secure: bool,
    stored_hash: Option<&str>,
) -> Result<(), AxiamApiError> {
    use subtle::ConstantTimeEq;

    let presented = req
        .cookie_0_18(browser_binding_cookie_name(cookie_secure))
        .map(|c| c.value().to_owned())
        .filter(|v| is_well_formed_binding(v));
    let matches = match (presented, stored_hash) {
        (Some(value), Some(stored)) => bool::from(
            hash_handoff_code(&value)
                .as_bytes()
                .ct_eq(stored.as_bytes()),
        ),
        _ => false,
    };
    if matches {
        return Ok(());
    }
    warn!(
        cookie_present = req
            .cookie_0_18(browser_binding_cookie_name(cookie_secure))
            .is_some(),
        row_bound = stored_hash.is_some(),
        "refused a federated sign-in completion from a browser that did not start it (#837)"
    );
    Err(AxiamApiError(AxiamError::AuthenticationFailed {
        reason: "this sign-in was not started in this browser; start it again".into(),
    }))
}

/// Refuse a re-authentication sign-in the upstream provider answered from an
/// SSO session it already held (#838).
///
/// `reauthenticate_after` is the login state row's; `upstream_auth_time` is
/// the provider's instant as the callback bounded it
/// ([`super::federation::verified_upstream_auth_time`]). The rule, and why an
/// absent instant passes, is [`axiam_federation::reauth::check_fresh`].
///
/// Answers the instant to date the session with, which is not the provider's
/// when its clock is behind ([`axiam_federation::reauth::dated`]).
pub(crate) fn require_fresh_upstream(
    config: &FederationConfig,
    reauthenticate_after: Option<chrono::DateTime<chrono::Utc>>,
    upstream_auth_time: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, AxiamApiError> {
    if reauthenticate_after.is_some() && upstream_auth_time.is_none() {
        // The documented residual: nothing to compare. Logged so an operator
        // can see which providers re-authenticate on request alone.
        info!(
            federation_config_id = %config.id,
            provider_kind = %config.provider_kind.as_str(),
            "re-authentication sign-in: the provider asserted no authentication instant; \
             accepted on the strength of the upstream request (#838)"
        );
    }
    axiam_federation::reauth::check_fresh(reauthenticate_after, upstream_auth_time).map_err(
        |stale| {
            warn!(
                federation_config_id = %config.id,
                idp = %config.provider,
                upstream_auth_time = %stale.upstream_auth_time,
                not_before = %stale.not_before,
                "refused a re-authentication sign-in: the identity provider answered from \
                 an earlier session (#838)"
            );
            AxiamApiError(AxiamError::AuthenticationFailed {
                reason: "the identity provider did not authenticate the user again; \
                         sign in at the provider and retry"
                    .into(),
            })
        },
    )?;
    Ok(axiam_federation::reauth::dated(
        reauthenticate_after,
        upstream_auth_time,
    ))
}

/// Mint a handoff code and `303` the browser back into the SPA with it.
///
/// Used by the two **cross-site** returns — a SAML IdP's form POST, and Apple's
/// `response_mode=form_post`. Setting `SameSite=Strict` session cookies on
/// those responses is permitted but useless: the browser will not send them on
/// the navigation that follows, so the user lands in the SPA signed out.
///
/// So no cookies are set here. A single-use, 60-second code goes into the URL,
/// the SPA posts it back **same-origin**, and that response sets the cookies.
///
/// The residual risk is stated rather than hidden: the code is in a URL, and
/// URLs reach history and `Referer`. That is why the TTL is sixty seconds, why
/// it is single-use, why only its hash is stored, why the SPA strips it on
/// arrival, and why the redirect target is confined to an origin this
/// deployment owns — see [`require_deployment_spa_origin`], which is the check
/// that makes the target trustworthy at all.
#[allow(clippy::too_many_arguments)] // one row, and what its two callers know
pub(crate) async fn mint_handoff_and_redirect<C: Connection + Clone>(
    state: &web::Data<AppState<C>>,
    http_req: &actix_web::HttpRequest,
    tenant_id: Uuid,
    user: &axiam_core::models::user::User,
    spa_redirect_uri: &str,
    start_state: &str,
    upstream_auth_time: Option<chrono::DateTime<chrono::Utc>>,
    browser_binding_hash: Option<String>,
    newly_provisioned: bool,
) -> Result<HttpResponse, AxiamApiError> {
    // Checked again here, not only at login start: this is the single point
    // every handoff passes through, and a state row written before the check
    // existed must not be honoured by a newer binary.
    require_deployment_spa_origin(state, spa_redirect_uri)?;

    // The reactor gate fires here, where the IdP has just verified the
    // credentials and no session exists — the contract `login.post_auth`
    // states. A veto therefore prevents the code from being minted at all,
    // rather than being asked about a session that already exists. A new
    // account's sign-in was judged before the account was created (PC-1).
    sso_login_post_auth(state, http_req, tenant_id, user, newly_provisioned).await?;

    let code = random_base64url();
    let row = SsoHandoffCode {
        code_hash: hash_handoff_code(&code),
        tenant_id,
        user_id: user.id,
        redirect_uri: spa_redirect_uri.to_string(),
        expires_at: chrono::Utc::now() + chrono::Duration::seconds(SSO_HANDOFF_TTL_SECS),
        // X7.2 — recorded here rather than at redemption. The session is
        // created on the *next* request, by a handler that never saw the
        // assertion; without this the provider's authentication instant would
        // be replaced by AXIAM's clock a minute later.
        authenticated_at: upstream_auth_time,
        // #837 — carried to the redemption, where it is checked.
        browser_binding_hash,
    };
    state.federation.sso_handoff_code_repo.insert(&row).await?;

    // #835 (D-N29) — the consumed start `state` rides along, so the SPA can
    // tell this return from a foreign one; see `START_STATE_QUERY_PARAM`.
    let target = spa_return_target(
        spa_redirect_uri,
        &[(HANDOFF_QUERY_PARAM, code.as_str())],
        start_state,
    )?;

    info!(
        tenant_id = %tenant_id,
        user_id = %user.id,
        "minted an SSO handoff code for a cross-site federation return"
    );

    Ok(HttpResponse::SeeOther()
        .insert_header((actix_web::http::header::LOCATION, target))
        // A URL carrying a credential must not be cached anywhere, and must not
        // travel onward as a referrer.
        .insert_header((actix_web::http::header::CACHE_CONTROL, "no-store"))
        .insert_header(("Referrer-Policy", "no-referrer"))
        .finish())
}

/// Request body for `POST /api/v1/auth/federation/handoff`.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct SsoHandoffRequest {
    /// The single-use code the SPA received on its callback route.
    pub code: String,
}
axiam_core::redacted_debug!(SsoHandoffRequest);

/// `POST /api/v1/auth/federation/handoff`
///
/// Exchange a handoff code for session cookies.
///
/// This is the same-origin half of the mechanism described on
/// [`mint_handoff_and_redirect`]: the SPA posts the code it was redirected
/// with, and *this* response is the one that carries `Set-Cookie`, on a
/// same-site request, where `SameSite=Strict` behaves as intended.
///
/// The session is created **here**, from the row's `user_id` and `tenant_id` —
/// no token material was ever stored — so a code that is never redeemed leaves
/// no session behind.
#[utoipa::path(
    post,
    path = "/api/v1/auth/federation/handoff",
    tag = "federation-sso",
    request_body = SsoHandoffRequest,
    responses(
        (status = 200, description = "Session issued; cookies set",
         body = SsoLoginSuccessResponse),
        (status = 400, description = "`code` is empty"),
        (status = 401, description = "Code not found, expired or already used, sent by \
                                      another browser than the one that signed in, or \
                                      the account may no longer sign in"),
    )
)]
pub async fn sso_handoff_public<C: Connection + Clone>(
    http_req: actix_web::HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<SsoHandoffRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let code = body.into_inner().code;
    if code.trim().is_empty() {
        return Err(validation_err("code must not be empty"));
    }

    let row = state
        .federation
        .sso_handoff_code_repo
        .consume_by_hash(&hash_handoff_code(&code))
        .await?
        .ok_or_else(|| {
            AxiamApiError(AxiamError::AuthenticationFailed {
                // One message for "unknown", "expired" and "already used".
                // Distinguishing them would tell a holder of a stolen code
                // whether they were merely too late.
                reason: "handoff code not found or expired".into(),
            })
        })?;

    crate::handlers::auth::attribute_sign_in_tenant(&state, &http_req, row.tenant_id).await;

    // #837 — the cross-site return that minted this code could not check the
    // browser (the IdP's POST carries no `Strict` cookie); this same-origin
    // redemption can, and it is the moment the code becomes a session.
    require_browser_binding(
        &http_req,
        state.auth_config.cookie_secure,
        row.browser_binding_hash.as_deref(),
    )?;

    let user = state
        .user_repo
        .get_by_id(row.tenant_id, row.user_id)
        .await
        .map_err(|_| AxiamError::AuthenticationFailed {
            reason: "user not found after federation login".into(),
        })?;

    // Wave-4 review of SB-14 (L3): the account may have been locked,
    // deactivated or deleted in the minute since the code was minted; the
    // redemption asks what every federated sign-in asks. A refusal is recorded
    // (U-5: the status goes to the audit trail) and answered as a spent code.
    if state
        .auth_service
        .admit_federated_account(
            &user,
            "federation_handoff",
            crate::extractors::client_info::client_ip(&http_req).as_deref(),
        )
        .await
        .is_err()
    {
        return Err(AxiamError::AuthenticationFailed {
            reason: "handoff code not found or expired".into(),
        }
        .into());
    }

    // The `login.post_auth` gate already fired when the code was minted — the
    // moment the IdP verified the credentials. Firing it again here would ask
    // a reactor to adjudicate the same sign-in twice.
    super::federation::issue_sso_session(
        &state,
        row.tenant_id,
        &user,
        row.redirect_uri,
        // Recorded when the code was minted, one redirect ago. `None` (a
        // provider that asserted no instant, or a row written before schema
        // v55) falls back to the redemption moment, which is at most the
        // 60-second handoff window later.
        row.authenticated_at,
    )
    .await
}

// ---------------------------------------------------------------------------
// OAuth2 variant
// ---------------------------------------------------------------------------

/// Request body for `POST /api/v1/auth/federation/oauth2/start`.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct OAuth2StartRequest {
    /// Organization UUID. Alternative to `org_slug`.
    pub org_id: Option<Uuid>,
    /// Organization slug.
    pub org_slug: Option<String>,
    /// Tenant UUID. Alternative to `tenant_slug`.
    pub tenant_id: Option<Uuid>,
    /// Tenant slug. Omitted means the organization's own scope.
    pub tenant_slug: Option<String>,
    /// Which provider to use, from the providers endpoint.
    pub federation_config_id: Uuid,
    /// The SPA callback route. Sent to the provider verbatim, so it must match
    /// what is registered there byte for byte.
    pub redirect_uri: String,
    /// #838 — `true` when the sign-in page is answering a re-authentication
    /// hop (`fresh=1` or `reauth=1` on `/login`): a relying party asked for
    /// `prompt=login`, a `max_age` the current session cannot meet, a step-up,
    /// or a different user.
    ///
    /// The upstream request then asks the provider to authenticate the user
    /// again — `prompt=login` and/or `max_age=0` for OpenID Connect,
    /// `ForceAuthn="true"` for SAML, the provider's own parameter for a
    /// plain-OAuth2 provider that has one — and the callback refuses an
    /// assertion whose authentication instant predates this start. Omitted or
    /// `false`: an ordinary sign-in, exactly as before.
    #[serde(default)]
    pub reauthenticate: bool,
}

/// Response body for `POST /api/v1/auth/federation/oauth2/start`.
///
/// The PKCE verifier is **not** here. It stays server-side in the login state
/// row for the same reason the OIDC `nonce` does: a value the client can supply
/// is a value an attacker can supply.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct OAuth2StartResponse {
    /// The provider's authorization URL to navigate to.
    pub authorize_url: String,
    /// CSRF state, round-tripped through the provider.
    pub state: String,
    /// Remaining TTL in seconds.
    pub expires_in_secs: i64,
}

/// Request body for `POST /api/v1/auth/federation/oauth2/callback`.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct OAuth2CallbackRequest {
    /// The `state` returned by the provider.
    pub state: String,
    /// The authorization code returned by the provider.
    pub code: String,
    /// The provider id at the end of the callback path the browser came back
    /// to (T-65). Required when the provider has a callback URL of its own.
    #[serde(default)]
    pub callback_config_id: Option<Uuid>,
    /// The `iss` parameter of the provider's answer (RFC 9207), as received.
    /// Required when the provider announces that it sends it.
    #[serde(default)]
    pub iss: Option<String>,
}
axiam_core::redacted_debug!(OAuth2CallbackRequest);

/// `POST /api/v1/auth/federation/oauth2/start`
///
/// Begin a login through a plain-OAuth2 provider (GitHub, Facebook, or any
/// configured `generic_oauth2`).
///
/// PKCE is generated unconditionally here — on this path there is no ID token
/// and therefore no `nonce`, so the verifier is what binds the code to this
/// browser. See `axiam_federation::pkce`.
#[utoipa::path(
    post,
    path = "/api/v1/auth/federation/oauth2/start",
    tag = "federation-sso",
    request_body = OAuth2StartRequest,
    responses(
        (status = 200, description = "Authorize URL returned", body = OAuth2StartResponse),
        (status = 401, description = "Unknown workspace or provider"),
        (status = 400, description = "Validation error"),
    )
)]
pub async fn oauth2_start_public<C: Connection + Clone>(
    app_state: web::Data<AppState<C>>,
    http_req: actix_web::HttpRequest,
    body: web::Json<OAuth2StartRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let b = body.into_inner();

    if b.redirect_uri.is_empty() {
        return Err(validation_err("redirect_uri must not be empty"));
    }
    validate_redirect_uri(&b.redirect_uri)?;

    let workspace = resolve_workspace(
        &app_state,
        b.org_id,
        b.org_slug.as_deref(),
        b.tenant_id,
        b.tenant_slug.as_deref(),
    )
    .await
    .map_err(workspace_error)?;

    let resolved = resolve_config_for_login(&app_state, workspace, b.federation_config_id).await?;
    if resolved.config.protocol != FederationProtocol::OAuth2 {
        return Err(validation_err(
            "this provider does not use the OAuth2 protocol; \
             start the flow at the endpoint its protocol names",
        ));
    }

    // R-3: the same deployment-origin rule the SAML and Apple paths apply.
    // See `require_deployment_spa_origin` for why the provider's own
    // registered-redirect check is a second layer rather than the only one.
    // After resolution, so an unknown slug still answers the uniform 401.
    require_deployment_spa_origin(&app_state, &b.redirect_uri)?;

    let service = oidc_service(&app_state)?;
    let state = random_base64url();
    let pkce = axiam_federation::pkce::generate();

    let (sent_redirect_uri, idp_redirect_uri) =
        idp_redirect_uri_for(&app_state, &resolved.config, &b.redirect_uri)?;
    let auth_url = service
        .build_oauth2_authorization_url(
            &resolved.config,
            &sent_redirect_uri,
            &state,
            &pkce.challenge,
            b.reauthenticate,
        )
        .await
        .map_err(AxiamError::from)?;

    // #837 — bind the sign-in to this browser.
    let binding = browser_binding_for_start(&http_req, app_state.auth_config.cookie_secure);

    app_state
        .federation
        .federation_login_state_repo
        .insert(&FederationLoginState {
            state: state.clone(),
            // No ID token on this path, so no nonce to store.
            nonce: String::new(),
            tenant_id: workspace.tenant_id,
            federation_config_id: b.federation_config_id,
            redirect_uri: b.redirect_uri,
            expires_at: chrono::Utc::now() + chrono::Duration::minutes(LOGIN_STATE_TTL_MINUTES),
            request_id: String::new(),
            code_verifier: Some(pkce.verifier),
            idp_redirect_uri,
            browser_binding_hash: Some(binding.hash),
            // #838 — recorded for symmetry; a plain-OAuth2 provider asserts no
            // instant, so `check_fresh` has nothing to compare on this path.
            reauthenticate_after: b.reauthenticate.then(chrono::Utc::now),
            link_user_id: None,
            purpose: None,
            step_up_link_id: None,
            lineage_id: None,
        })
        .await?;

    Ok(HttpResponse::Ok()
        .cookie_0_18(binding.cookie)
        .json(OAuth2StartResponse {
            authorize_url: auth_url.url,
            state,
            expires_in_secs: LOGIN_STATE_TTL_MINUTES * 60,
        }))
}

/// `POST /api/v1/auth/federation/oauth2/callback`
///
/// Complete a plain-OAuth2 login. Called by the SPA, same-origin, so the
/// session cookies are set directly rather than through a handoff code.
#[utoipa::path(
    post,
    path = "/api/v1/auth/federation/oauth2/callback",
    tag = "federation-sso",
    request_body = OAuth2CallbackRequest,
    responses(
        (status = 200, description = "Session issued; cookies set",
         body = SsoLoginSuccessResponse),
        (status = 401, description = "State not found or expired, or the provider \
            returned no verified email"),
        (status = 409, description = "The address already has an account that is not linked to \
         this provider; `link_offer`, when present, offers to link it",
         body = LinkOfferConflictResponse),
        (status = 503, description = "`service_unavailable`: the first sign-in creates the account, and the password-hash gate gave no permit within the bounded wait. Start the sign-in again later"),
    )
)]
pub async fn oauth2_callback_public<C: Connection + Clone>(
    http_req: actix_web::HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<OAuth2CallbackRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let b = body.into_inner();
    if b.state.is_empty() {
        return Err(validation_err("state must not be empty"));
    }
    if b.code.is_empty() {
        return Err(validation_err("code must not be empty"));
    }

    check_provider_answer(
        &state,
        &http_req,
        &b.state,
        ProviderAnswer {
            callback_config_id: b.callback_config_id,
            iss: b.iss.as_deref(),
        },
    )
    .await?;
    let login_state = consume_login_state(&state, &b.state).await?;
    crate::handlers::auth::attribute_sign_in_tenant(&state, &http_req, login_state.tenant_id).await;
    // #837 — before the code is redeemed at the provider.
    require_browser_binding(
        &http_req,
        state.auth_config.cookie_secure,
        login_state.browser_binding_hash.as_deref(),
    )?;
    let workspace = workspace_for_tenant(&state, login_state.tenant_id).await?;
    let resolved =
        resolve_config_for_login(&state, workspace, login_state.federation_config_id).await?;

    let service = oidc_service(&state)?;
    let result = match service
        .handle_oauth2_callback(
            &resolved.config,
            login_state.tenant_id,
            &b.code,
            login_state.token_exchange_redirect_uri(),
            login_state.code_verifier.as_deref().unwrap_or_default(),
            &sso_new_account_gate(&state, &http_req),
        )
        .await
    {
        Ok(result) => result,
        Err(e) => {
            return refuse_with_offer(&state, &http_req, &login_state, e, Door::Json).await;
        }
    };
    let upstream_auth_time = require_fresh_upstream(
        &resolved.config,
        login_state.reauthenticate_after,
        result.upstream_auth_time,
    )?;

    sso_login_post_auth(
        &state,
        &http_req,
        login_state.tenant_id,
        &result.user,
        result.newly_provisioned,
    )
    .await?;
    super::federation::issue_sso_session(
        &state,
        login_state.tenant_id,
        &result.user,
        login_state.redirect_uri,
        // A plain OAuth2 provider issues no ID token and therefore asserts no
        // authentication instant; the fallback is this moment, which is when
        // AXIAM verified the provider's answer.
        upstream_auth_time,
    )
    .await
}

// ---------------------------------------------------------------------------
// Cross-site form-POST returns
// ---------------------------------------------------------------------------

/// Form body Apple posts to the OIDC form callback.
///
/// `application/x-www-form-urlencoded`, not JSON: this is a browser form
/// submission performed by the IdP, not an API call.
#[derive(Deserialize)]
pub struct OidcFormCallbackForm {
    /// The `state` AXIAM generated at start.
    pub state: String,
    /// The authorization code, when the user approved.
    pub code: Option<String>,
    /// Apple's one-shot user record, a JSON string. Sent on the **first**
    /// authorization only, and never again.
    pub user: Option<String>,
    /// Present instead of `code` when the user cancelled or the provider
    /// refused.
    pub error: Option<String>,
    /// The provider's `iss` parameter (RFC 9207).
    pub iss: Option<String>,
}
axiam_core::redacted_debug!(OidcFormCallbackForm);

/// `POST /api/v1/auth/federation/oidc/callback/form`
///
/// The `response_mode=form_post` return, which Apple uses whenever `name` or
/// `email` is requested.
///
/// This is a **cross-site** POST performed by the IdP, so it answers `303` with
/// a handoff code rather than setting cookies — see
/// [`mint_handoff_and_redirect`]. It is also where Apple's `user` field is
/// read: the display name arrives there once, in an unsigned form field, and
/// never in the ID token.
#[utoipa::path(
    post,
    path = "/api/v1/auth/federation/oidc/callback/form",
    tag = "federation-sso",
    request_body(content = String, description = "application/x-www-form-urlencoded \
        with `state`, `code`, and optionally Apple's `user`",
        content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 303, description = "Redirect to the SPA with a single-use handoff code; with \
         `error=account_exists`, `state` and, when the provider can be linked to the existing \
         account, `axiam_link_offer`; for a step-up at a linked provider, to its redirect URI \
         with `state` and `code`, or with `state` and `error`"),
        (status = 401, description = "State not found or expired"),
    )
)]
pub async fn oidc_form_callback_public<C: Connection + Clone>(
    http_req: actix_web::HttpRequest,
    state: web::Data<AppState<C>>,
    form: web::Form<OidcFormCallbackForm>,
) -> Result<HttpResponse, AxiamApiError> {
    finish_form_callback(http_req, state, form.into_inner(), None).await
}

/// `POST /api/v1/auth/federation/oidc/callback/form/{config_id}`
///
/// [`oidc_form_callback_public`] at the URL a provider has for itself (T-65).
#[utoipa::path(
    post,
    path = "/api/v1/auth/federation/oidc/callback/form/{config_id}",
    tag = "federation-sso",
    params(("config_id" = Uuid, Path, description = "The provider this URL is registered at")),
    request_body(content = String, description = "application/x-www-form-urlencoded \
        with `state`, `code`, and optionally `iss` and Apple's `user`",
        content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 303, description = "As at the shared form callback; with \
         `error=provider_mismatch` when the answer is not from the provider the sign-in was \
         started at, which can then still be finished"),
        (status = 401, description = "State not found or expired"),
    )
)]
pub async fn oidc_provider_form_callback_public<C: Connection + Clone>(
    http_req: actix_web::HttpRequest,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    form: web::Form<OidcFormCallbackForm>,
) -> Result<HttpResponse, AxiamApiError> {
    let came_to = Some(path.into_inner());
    finish_form_callback(http_req, state, form.into_inner(), came_to).await
}

async fn finish_form_callback<C: Connection + Clone>(
    http_req: actix_web::HttpRequest,
    state: web::Data<AppState<C>>,
    f: OidcFormCallbackForm,
    callback_config_id: Option<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    if f.state.is_empty() {
        return Err(validation_err("state must not be empty"));
    }

    // First of all: an answer of another provider, a refusal included, is not
    // the end of this sign-in.
    let answer = ProviderAnswer {
        callback_config_id,
        iss: f.iss.as_deref(),
    };
    if let Err(refused) = check_provider_answer(&state, &http_req, &f.state, answer).await {
        return match &refused.redirect_uri {
            Some(uri) => redirect_with_error(&state, uri, refused.code, &f.state),
            None => Err(refused.into()),
        };
    }

    // The state row is consumed whatever the outcome. A cancelled sign-in must
    // not leave a live state row behind for someone else to complete.
    let login_state = consume_form_state(&state, &f.state).await?;
    if login_state.purpose.is_none() {
        crate::handlers::auth::attribute_sign_in_tenant(&state, &http_req, login_state.tenant_id)
            .await;
    }

    if let Some(err) = f.error.as_deref().filter(|e| !e.is_empty()) {
        // The user cancelled, or the provider refused. Route them back to the
        // SPA with the reason rather than rendering an API error page at a URL
        // they did not navigate to.
        warn!(idp_error = %err, "federation form-post callback carried an error");
        if login_state.purpose.is_none() {
            // A redirect, so the status does not say the sign-in failed.
            axiam_audit::raise_notification(&http_req, NotificationEventType::LoginFailure);
        }
        return redirect_with_error(&state, &login_state.redirect_uri, err, &f.state);
    }

    let code = f
        .code
        .as_deref()
        .filter(|c| !c.is_empty())
        .ok_or_else(|| validation_err("code must not be empty"))?;

    // H-134 — not a sign-in: nothing below, which provisions and hands a
    // session over, is for it.
    if login_state.purpose.is_some() {
        return super::federation_link_step_up::return_oidc(&state, &http_req, &login_state, code)
            .await;
    }

    let workspace = workspace_for_tenant(&state, login_state.tenant_id).await?;
    let resolved =
        resolve_config_for_login(&state, workspace, login_state.federation_config_id).await?;

    let extra = f.user.as_deref().and_then(parse_apple_user_field);

    let service = oidc_service(&state)?;
    let result = match service
        .handle_callback_for(
            &resolved.config,
            login_state.tenant_id,
            code,
            login_state.token_exchange_redirect_uri(),
            &login_state.nonce,
            login_state.code_verifier.as_deref(),
            extra.as_ref(),
            &sso_new_account_gate(&state, &http_req),
        )
        .await
    {
        Ok(result) => result,
        Err(e) => {
            let door = Door::Form {
                start_state: &f.state,
            };
            return refuse_with_offer(&state, &http_req, &login_state, e, door).await;
        }
    };

    let upstream_auth_time =
        super::federation::verified_upstream_auth_time(&resolved.config, result.upstream_auth_time);
    // #838 — refused before a handoff code exists.
    let upstream_auth_time = require_fresh_upstream(
        &resolved.config,
        login_state.reauthenticate_after,
        upstream_auth_time,
    )?;

    mint_handoff_and_redirect(
        &state,
        &http_req,
        login_state.tenant_id,
        &result.user,
        &login_state.redirect_uri,
        &f.state,
        // X7.2 — the ID token's `auth_time`, carried onto the handoff row so
        // that the session issued one redirect later is still dated by the
        // provider. Bounded by the verification moment (T23.1.2, D-10) here,
        // before the hop, so the row never holds an instant later than the
        // assertion was checked.
        upstream_auth_time,
        // #837 — no cookie arrives on this cross-site POST; the binding is
        // carried to the same-origin redemption and checked there.
        login_state.browser_binding_hash.clone(),
        result.newly_provisioned,
    )
    .await
}

/// The name in Apple's one-shot `user` form field, as a `name` claim.
///
/// Apple sends `{"name":{"firstName":"Ada","lastName":"Lovelace"},"email":"…"}`
/// as a **JSON string** inside a form field. Returns `None` for anything that
/// does not parse: this is unsigned, provider-supplied text on an unauthenticated
/// endpoint, so it is best-effort by construction. Its `email` is not read
/// (H-066): the browser that posts the form chooses it, and an address comes
/// from the signed ID token or not at all.
fn parse_apple_user_field(raw: &str) -> Option<serde_json::Value> {
    let parsed: serde_json::Value = serde_json::from_str(raw).ok()?;
    let mut out = serde_json::Map::new();

    if let Some(name) = parsed.get("name") {
        let first = name.get("firstName").and_then(|v| v.as_str()).unwrap_or("");
        let last = name.get("lastName").and_then(|v| v.as_str()).unwrap_or("");
        let full = format!("{first} {last}");
        let full = full.trim();
        if !full.is_empty() {
            out.insert(
                "name".to_string(),
                serde_json::Value::String(full.to_string()),
            );
        }
    }
    (!out.is_empty()).then_some(serde_json::Value::Object(out))
}

/// Form body a SAML IdP posts to the ACS.
#[cfg(feature = "saml")]
#[derive(Deserialize)]
pub struct SamlAcsForm {
    /// Base64-encoded `<samlp:Response>`, per the HTTP-POST binding.
    #[serde(rename = "SAMLResponse")]
    pub saml_response: String,
    /// The `RelayState` AXIAM set at login start.
    #[serde(rename = "RelayState")]
    pub relay_state: Option<String>,
}
#[cfg(feature = "saml")]
axiam_core::redacted_debug!(SamlAcsForm);

/// `POST /api/v1/auth/federation/saml/acs/form`
///
/// The Assertion Consumer Service a real SAML IdP posts to.
///
/// The JSON sibling (`/saml/acs`) is kept and unchanged — it is published SDK
/// surface and it is how a non-browser client drives the flow — but no IdP can
/// call it: the HTTP-POST binding is `application/x-www-form-urlencoded` with
/// `SAMLResponse` and `RelayState`. A deployment points its IdP at this path.
///
/// Answers `303` with a handoff code, because the IdP's POST is cross-site and
/// `SameSite=Strict` cookies set on it would not be sent afterwards.
#[cfg(feature = "saml")]
#[utoipa::path(
    post,
    path = "/api/v1/auth/federation/saml/acs/form",
    tag = "federation-sso",
    request_body(content = String, description = "application/x-www-form-urlencoded \
        with `SAMLResponse` and `RelayState`",
        content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 303, description = "Redirect to the SPA with a single-use handoff code; with \
         `error=account_exists`, `state` and, when the provider can be linked to the existing \
         account, `axiam_link_offer`; for a step-up at a linked provider, to its redirect URI \
         with `state` and `code`, or with `state` and `error`"),
        (status = 401, description = "RelayState not found or expired"),
    )
)]
pub async fn saml_acs_form_public<C: Connection + Clone>(
    http_req: actix_web::HttpRequest,
    state: web::Data<AppState<C>>,
    form: web::Form<SamlAcsForm>,
) -> Result<HttpResponse, AxiamApiError> {
    let f = form.into_inner();
    let relay_state = f
        .relay_state
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| validation_err("RelayState must not be empty"))?;
    if f.saml_response.is_empty() {
        return Err(validation_err("SAMLResponse must not be empty"));
    }

    let login_state = consume_form_state(&state, relay_state).await?;
    if login_state.purpose.is_none() {
        crate::handlers::auth::attribute_sign_in_tenant(&state, &http_req, login_state.tenant_id)
            .await;
    }
    // H-134 — as in the OIDC form callback.
    if login_state.purpose.is_some() {
        return super::federation_link_step_up::return_saml(
            &state,
            &http_req,
            &login_state,
            &f.saml_response,
        )
        .await;
    }

    // The config may be inherited from the organization, in which case it is
    // not reachable by a `get_by_id` scoped to `login_state.tenant_id`. Resolve
    // it the same way the start endpoint did, and hand the resolved config to
    // the service: the assertion-replay row is recorded under the config's
    // tenant and the user is provisioned under the requesting one (T-224).
    let workspace = workspace_for_tenant(&state, login_state.tenant_id).await?;
    let resolved =
        resolve_config_for_login(&state, workspace, login_state.federation_config_id).await?;

    let callback_result = match state
        .federation
        .saml_federation_service
        .handle_saml_response_for(
            &resolved.config,
            login_state.tenant_id,
            &f.saml_response,
            Some(relay_state),
            Some(login_state.request_id.as_str()),
            // SA-11/N21: the ACS URL the sign-in was started with is stored on
            // the login-state row, so the Response @Destination and the signed
            // SubjectConfirmationData @Recipient are both compared to it.
            login_state.idp_redirect_uri.as_deref(),
            false,
            &sso_new_account_gate(&state, &http_req),
        )
        .await
    {
        Ok(result) => result,
        Err(e) => {
            let door = Door::Form {
                start_state: relay_state,
            };
            return refuse_with_offer(&state, &http_req, &login_state, e, door).await;
        }
    };

    // X7.2 — the assertion's `AuthnInstant`, carried for the same reason.
    let upstream_auth_time = super::federation::verified_upstream_auth_time(
        &resolved.config,
        callback_result.upstream_auth_time,
    );
    // #838 — `ForceAuthn` was asked for; refused before a handoff code exists.
    let upstream_auth_time = require_fresh_upstream(
        &resolved.config,
        login_state.reauthenticate_after,
        upstream_auth_time,
    )?;

    mint_handoff_and_redirect(
        &state,
        &http_req,
        login_state.tenant_id,
        &callback_result.user,
        &login_state.redirect_uri,
        relay_state,
        upstream_auth_time,
        // #837 — checked at the same-origin redemption.
        login_state.browser_binding_hash.clone(),
        callback_result.newly_provisioned,
    )
    .await
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// The hoisted OIDC/OAuth2 federation service, or the one error its absence
/// produces.
pub(crate) fn oidc_service<C: Connection + Clone>(
    state: &AppState<C>,
) -> Result<&crate::state::OidcFederationServiceT<C>, AxiamApiError> {
    state
        .federation
        .oidc_federation_service
        .as_ref()
        .ok_or_else(|| {
            AxiamApiError(AxiamError::Validation {
                message: "federation encryption key not configured".into(),
            })
        })
}

/// Atomically consume a login state row, mapping both "missing" and "expired"
/// onto the same `401`.
pub(crate) async fn consume_login_state<C: Connection + Clone>(
    state: &AppState<C>,
    value: &str,
) -> Result<FederationLoginState, AxiamApiError> {
    let row = take_login_state(state, value).await?;
    // U-2b — a row an account-linking start wrote is never a sign-in. It is
    // consumed (burned) and refused, as an unknown state is: whoever holds a
    // link's `state` and `code` must not be able to sign in with them, nor
    // spend another account's link here.
    if row.link_user_id.is_some() || row.purpose.is_some() {
        warn!("refused to complete a sign-in with an account-linking state row (U-2b)");
        return Err(unknown_state());
    }
    Ok(row)
}

/// [`consume_login_state`] for the two cross-site form returns, which also
/// serve a step-up at a linked provider (H-134). The caller branches on
/// `purpose`: `None` is a sign-in, anything else a step-up.
async fn consume_form_state<C: Connection + Clone>(
    state: &AppState<C>,
    value: &str,
) -> Result<FederationLoginState, AxiamApiError> {
    let row = take_login_state(state, value).await?;
    let sign_in = row.link_user_id.is_none() && row.purpose.is_none();
    let step_up =
        row.link_user_id.is_some() && row.purpose.as_deref() == Some(LOGIN_STATE_LINK_STEP_UP);
    if !sign_in && !step_up {
        warn!("refused to complete a sign-in with an account-linking state row (U-2b)");
        return Err(unknown_state());
    }
    Ok(row)
}

async fn take_login_state<C: Connection + Clone>(
    state: &AppState<C>,
    value: &str,
) -> Result<FederationLoginState, AxiamApiError> {
    state
        .federation
        .federation_login_state_repo
        .consume_by_state(value)
        .await?
        .ok_or_else(unknown_state)
}

fn unknown_state() -> AxiamApiError {
    AxiamApiError(AxiamError::AuthenticationFailed {
        reason: "state not found or expired".into(),
    })
}

/// Recover the `(organization, tenant)` pair for a stored login state row.
///
/// The state row records the tenant the login is for; inheritance resolution
/// needs the organization it belongs to as well, and looking it up here keeps
/// the row's shape unchanged.
pub(crate) async fn workspace_for_tenant<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
) -> Result<Workspace, AxiamApiError> {
    // Only a tenant that is not there refuses the request. A datastore failure
    // is the server's own, and is answered as one.
    let tenant = state
        .tenant_repo
        .get_by_id(tenant_id)
        .await
        .map_err(|e| match e {
            AxiamError::NotFound { .. } => AxiamError::AuthenticationFailed {
                reason: "invalid federation request".into(),
            },
            other => other,
        })?;
    Ok(Workspace {
        organization_id: tenant.organization_id,
        tenant_id,
    })
}

/// Map a workspace-resolution failure onto the answer a *start* endpoint gives.
///
/// A missing organization identifier is a malformed request and says so; an
/// unresolvable one is a uniform `401`, so the endpoint cannot be used to
/// enumerate organizations or tenants (D-22).
pub(crate) fn workspace_error(e: WorkspaceError) -> AxiamApiError {
    match e {
        WorkspaceError::Missing => AxiamApiError(AxiamError::Validation {
            message: "must provide org_id or org_slug".into(),
        }),
        WorkspaceError::Unresolved => AxiamApiError(AxiamError::AuthenticationFailed {
            reason: "invalid federation request".into(),
        }),
    }
}

/// Send the browser back to the SPA with an error code in the query string.
///
/// Used only on the form-POST paths, where the IdP navigated the browser to an
/// AXIAM endpoint: rendering a JSON error there leaves the person staring at a
/// payload on a URL they never chose. The SPA's callback route has real error
/// UI for each case.
pub(crate) fn redirect_with_error<C: Connection + Clone>(
    state: &AppState<C>,
    redirect_uri: &str,
    error: &str,
    start_state: &str,
) -> Result<HttpResponse, AxiamApiError> {
    // Same confinement as the success path: this is still AXIAM navigating a
    // browser to a caller-supplied URL on an unauthenticated endpoint, and an
    // open redirect on the API origin is worth closing even when it carries no
    // credential.
    require_deployment_spa_origin(state, redirect_uri)?;

    // Bounded and sanitised: the value comes from the IdP, and it is going into
    // a URL the browser will follow. Only the OAuth error-code shape is passed
    // through; anything else becomes a generic code the SPA can still render.
    let safe = if error.len() <= 64
        && error
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        error
    } else {
        "provider_error"
    };
    // #835 (D-N29) — with the consumed start `state`, as on the success path,
    // so the SPA's "Back to sign in" can keep the hop of *this* sign-in.
    let target = spa_return_target(redirect_uri, &[("error", safe)], start_state)?;
    // #836 (F4-W3-19) — the same two headers as the success exit of this
    // endpoint. Nothing in this URL is live (a sanitised code and the spent
    // `state`), but one endpoint's two exits should not differ in what they
    // let travel onward as a referrer.
    Ok(see_other(target))
}

/// Send the browser back to the page that started a step-up, with its `state`
/// and the code [`super::federation_link_step_up::complete_step_up`] redeems
/// (H-134): what every other provider's own redirect brings.
pub(crate) fn redirect_with_code<C: Connection + Clone>(
    state: &AppState<C>,
    redirect_uri: &str,
    code: &str,
    start_state: &str,
) -> Result<HttpResponse, AxiamApiError> {
    require_deployment_spa_origin(state, redirect_uri)?;
    let target = spa_return_target(redirect_uri, &[("code", code)], start_state)?;
    Ok(see_other(target))
}

/// Send the browser back to the SPA because the address already has an account,
/// with the offer to link the provider to it, if one was made
/// ([`super::federation_link_offer`]). The exit of [`redirect_with_error`],
/// under the same rules.
pub(crate) fn redirect_with_link_offer<C: Connection + Clone>(
    state: &AppState<C>,
    redirect_uri: &str,
    offer: Option<&str>,
    start_state: &str,
) -> Result<HttpResponse, AxiamApiError> {
    require_deployment_spa_origin(state, redirect_uri)?;
    let mut pairs = vec![("error", "account_exists")];
    pairs.extend(offer.map(|offer| (LINK_OFFER_QUERY_PARAM, offer)));
    let target = spa_return_target(redirect_uri, &pairs, start_state)?;
    Ok(see_other(target))
}

fn see_other(target: String) -> HttpResponse {
    HttpResponse::SeeOther()
        .insert_header((actix_web::http::header::LOCATION, target))
        .insert_header((actix_web::http::header::CACHE_CONTROL, "no-store"))
        .insert_header(("Referrer-Policy", "no-referrer"))
        .finish()
}

/// The absolute URL an IdP that uses `response_mode=form_post` must be pointed
/// at.
///
/// Derived from `AuthConfig::effective_issuer()` rather than a new
/// configuration key: that value already has to be the deployment's public
/// origin for OIDC discovery to be correct, and it is already validated as a
/// URL at startup. A deployment that has it wrong has a broken OIDC provider
/// already — this adds a second thing that notices, not a new way to be wrong.
pub(crate) fn server_form_callback_url<C: Connection + Clone>(
    state: &AppState<C>,
    path: &str,
) -> Result<String, AxiamApiError> {
    let issuer = state.auth_config.effective_issuer().trim_end_matches('/');
    let url = format!("{issuer}{path}");
    validate_redirect_uri(&url).map_err(|_| {
        AxiamApiError(AxiamError::Validation {
            message: format!(
                "AXIAM__AUTH__OAUTH2_ISSUER_URL must be this deployment's public HTTPS \
                 origin for form-post providers; '{issuer}' does not yield a usable \
                 callback URL"
            ),
        })
    })?;
    Ok(url)
}

/// The `redirect_uri` a sign-in, link or step-up sends to the provider, and what
/// the state row stores of it for the token request and the callback.
///
/// Apple posts its response cross-site rather than redirecting the browser to
/// it, so the URI it is given must be an AXIAM **server** endpoint. Everyone
/// else gets the SPA route the caller asked for.
///
/// Either way the provider's id ends the path, so that only this provider's
/// answers arrive there (T-65), unless the provider still uses the shared URL.
/// [`callback_urls_for`] shows an operator the same URLs.
pub(crate) fn idp_redirect_uri_for<C: Connection + Clone>(
    state: &AppState<C>,
    config: &FederationConfig,
    spa_redirect_uri: &str,
) -> Result<(String, Option<String>), AxiamApiError> {
    if config.provider_kind == axiam_core::models::federation::ProviderKind::Apple {
        // Apple posts its response to AXIAM rather than redirecting the browser
        // to `spa_redirect_uri`, so Apple never validates that URI and AXIAM
        // must. Refusing at start, rather than only at the handoff mint, is the
        // difference between a 400 the caller can read and a sign-in that dies
        // at its last hop.
        require_deployment_spa_origin(state, spa_redirect_uri)?;
        let path = if config.callback_url_mode.is_shared() {
            OIDC_FORM_CALLBACK_PATH.to_owned()
        } else {
            format!("{OIDC_FORM_CALLBACK_PATH}/{}", config.id)
        };
        let server = server_form_callback_url(state, &path)?;
        // Returned as `Some` so the state row records it: the token exchange
        // must echo the exact string the authorize request carried, and
        // reconstructing it later is how the two drift apart.
        return Ok((server.clone(), Some(server)));
    }
    if config.callback_url_mode.is_shared() {
        return Ok((spa_redirect_uri.to_string(), None));
    }
    let own = own_callback_url(spa_redirect_uri, config.id)?;
    Ok((own.clone(), Some(own)))
}

/// `uri` with the provider's id as the last segment of its path. A caller that
/// names the provider's own URL already gets it back.
fn own_callback_url(uri: &str, config_id: Uuid) -> Result<String, AxiamApiError> {
    let unusable = || validation_err("redirect_uri cannot be made the provider's own callback URL");
    let mut url = url::Url::parse(uri).map_err(|_| unusable())?;
    if !ends_in(&url, config_id) {
        url.path_segments_mut()
            .map_err(|()| unusable())?
            .pop_if_empty()
            .push(&config_id.to_string());
    }
    Ok(url.into())
}

/// The URLs an operator registers at an identity provider (U-2a).
///
/// `GET /api/v1/federation-configs/callback-urls`. Built by the server from the
/// same two values that decide where a sign-in may return —
/// `AuthConfig::effective_issuer()` and `AXIAM__AUTH__SSO_SPA_ORIGINS` — so what
/// the admin UI shows is by construction what [`require_deployment_spa_origin`]
/// will accept. Contains no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct FederationCallbackUrlsResponse {
    /// The SPA callback route on the issuer's origin first, then on each
    /// origin in `AXIAM__AUTH__SSO_SPA_ORIGINS`. OIDC and OAuth2 providers
    /// from before 1.10.0 use it while their `shared_callback_url` is on.
    pub spa_callback_urls: Vec<String>,
    /// The same for Sign in with Apple (`response_mode=form_post`): the server
    /// endpoint Apple posts to. `null` when the issuer is not a usable HTTPS
    /// origin.
    pub oidc_form_post_url: Option<String>,
    /// With `config_id`: what that OIDC or OAuth2 provider (Google, Microsoft,
    /// GitHub, Facebook, generic) registers, on the same origins. Register the
    /// one for the address users sign in from. Empty without `config_id`.
    pub provider_spa_callback_urls: Vec<String>,
    /// With `config_id`: what that Sign in with Apple provider registers.
    pub provider_oidc_form_post_url: Option<String>,
    /// SAML providers: the assertion consumer service URL. `null` when the
    /// issuer is not a usable HTTPS origin, or this build has no SAML.
    pub saml_acs_url: Option<String>,
}

/// The response over the two configuration values it reads, so it can be tested
/// without an `AppState`.
fn callback_urls_for(
    issuer: &str,
    extra_origins: &[String],
    config_id: Option<Uuid>,
) -> FederationCallbackUrlsResponse {
    let mut origins: Vec<String> = Vec::new();
    for origin in std::iter::once(issuer)
        .chain(extra_origins.iter().map(String::as_str))
        .filter_map(origin_of)
    {
        if !origins.contains(&origin) {
            origins.push(origin);
        }
    }
    let server_url = |path: &str| {
        let url = format!("{}{path}", issuer.trim_end_matches('/'));
        validate_redirect_uri(&url).ok().map(|_| url)
    };
    let spa_callback_urls: Vec<String> = origins
        .into_iter()
        .map(|o| format!("{o}{SPA_SSO_CALLBACK_PATH}"))
        .collect();
    FederationCallbackUrlsResponse {
        provider_spa_callback_urls: config_id
            .into_iter()
            .flat_map(|id| {
                spa_callback_urls
                    .iter()
                    .filter_map(move |u| own_callback_url(u, id).ok())
            })
            .collect(),
        provider_oidc_form_post_url: config_id
            .and_then(|id| server_url(&format!("{OIDC_FORM_CALLBACK_PATH}/{id}"))),
        spa_callback_urls,
        oidc_form_post_url: server_url(OIDC_FORM_CALLBACK_PATH),
        #[cfg(feature = "saml")]
        saml_acs_url: server_url(SAML_FORM_ACS_PATH),
        #[cfg(not(feature = "saml"))]
        saml_acs_url: None,
    }
}

/// Query of `GET /api/v1/federation-configs/callback-urls`.
#[derive(Debug, Deserialize)]
pub struct CallbackUrlsQuery {
    /// The provider to name the own URLs of.
    pub config_id: Option<Uuid>,
}

/// `GET /api/v1/federation-configs/callback-urls`
#[utoipa::path(
    get,
    path = "/api/v1/federation-configs/callback-urls",
    tag = "federation",
    params(("config_id" = Option<Uuid>, Query,
        description = "Also answer the callback URLs this provider has for itself")),
    responses(
        (status = 200, description = "The redirect / callback URLs to register at an \
            identity provider, built from this deployment's issuer and SPA origins",
         body = FederationCallbackUrlsResponse),
    ),
    security(("bearer" = []))
)]
pub async fn federation_callback_urls<C: Connection + Clone>(
    user: crate::extractors::auth::AuthenticatedUser,
    authz: crate::authz::AuthzData,
    state: web::Data<AppState<C>>,
    query: web::Query<CallbackUrlsQuery>,
) -> Result<HttpResponse, AxiamApiError> {
    // The audience of the forms that show it: whoever can create a provider or
    // edit one. A caller with neither gets the create refusal.
    if crate::authz::RequirePermission::new("federation:create", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await
        .is_err()
    {
        crate::authz::RequirePermission::new("federation:update", Uuid::nil())
            .check(&user, authz.get_ref().as_ref())
            .await
            .map_err(|_| {
                AxiamApiError(AxiamError::AuthorizationDenied {
                    reason: "missing permission federation:create".into(),
                    action: Some("federation:create".into()),
                    resource_id: None,
                })
            })?;
    }
    Ok(HttpResponse::Ok().json(callback_urls_for(
        state.auth_config.effective_issuer(),
        &state.auth_config.sso_spa_origins,
        query.config_id,
    )))
}

/// The ACS URL a SAML IdP should be pointed at for this deployment.
#[cfg(feature = "saml")]
pub(crate) fn saml_acs_url<C: Connection + Clone>(
    state: &AppState<C>,
) -> Result<String, AxiamApiError> {
    server_form_callback_url(state, SAML_FORM_ACS_PATH)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #835 (D-N29) — a cross-site return carries the consumed start `state`
    /// after its own parameters, so the SPA can match it to the sign-in it
    /// started; the redirect URI's own query is kept.
    #[test]
    fn callback_urls_list_the_issuer_origin_then_each_configured_spa_origin() {
        let urls = callback_urls_for(
            "https://iam.example.com/",
            &[
                "https://spa.example.com".into(),
                "https://iam.example.com:443/".into(),
            ],
            None,
        );
        assert_eq!(
            urls.spa_callback_urls,
            vec![
                "https://iam.example.com/auth/sso/callback",
                "https://spa.example.com/auth/sso/callback",
            ]
        );
        assert_eq!(
            urls.oidc_form_post_url.as_deref(),
            Some("https://iam.example.com/api/v1/auth/federation/oidc/callback/form")
        );
        assert!(urls.provider_spa_callback_urls.is_empty());
        assert_eq!(urls.provider_oidc_form_post_url, None);
    }

    /// T-65 — what the operator is shown for one provider is what a sign-in at
    /// it is sent with.
    #[test]
    fn a_provider_has_the_callback_url_its_sign_ins_are_sent_to() {
        let id = Uuid::new_v4();
        let urls = callback_urls_for("https://iam.example.com/", &[], Some(id));
        assert_eq!(
            urls.provider_spa_callback_urls,
            [format!("https://iam.example.com/auth/sso/callback/{id}")]
        );
        assert_eq!(
            urls.provider_oidc_form_post_url,
            Some(format!(
                "https://iam.example.com/api/v1/auth/federation/oidc/callback/form/{id}"
            ))
        );
        let own = &urls.provider_spa_callback_urls[0];
        for sent in [
            &urls.spa_callback_urls[0],
            own,
            &format!("{}/", urls.spa_callback_urls[0]),
        ] {
            assert_eq!(&own_callback_url(sent, id).unwrap(), own, "{sent}");
        }
        assert_eq!(
            own_callback_url("https://a.example/cb?x=1", id).unwrap(),
            format!("https://a.example/cb/{id}?x=1")
        );
        assert!(own_callback_url("mailto:a@example.com", id).is_err());
    }

    #[test]
    fn an_issuer_that_cannot_receive_a_form_post_yields_no_server_urls() {
        let urls = callback_urls_for("not a url", &[], Some(Uuid::new_v4()));
        assert!(urls.spa_callback_urls.is_empty());
        assert_eq!(urls.oidc_form_post_url, None);
        assert_eq!(urls.saml_acs_url, None);
    }

    #[test]
    fn a_cross_site_return_carries_the_start_state() {
        let target = spa_return_target(
            "https://axiam.example.com/auth/sso/callback?keep=1",
            &[(HANDOFF_QUERY_PARAM, "the-code")],
            "the-start-state",
        )
        .unwrap();
        assert_eq!(
            target,
            "https://axiam.example.com/auth/sso/callback?keep=1&axiam_handoff=the-code&state=the-start-state"
        );
        let error = spa_return_target(
            "https://axiam.example.com/auth/sso/callback",
            &[("error", "access_denied")],
            "s&t=1",
        )
        .unwrap();
        assert_eq!(
            error,
            "https://axiam.example.com/auth/sso/callback?error=access_denied&state=s%26t%3D1",
            "the value is encoded, never spliced"
        );
        assert!(spa_return_target("not a url", &[], "s").is_err());
    }

    #[test]
    fn a_handoff_code_is_stored_only_as_a_hash() {
        let code = "a-code-nobody-should-find-in-the-database";
        let hashed = hash_handoff_code(code);
        assert_ne!(hashed, code);
        assert_eq!(hashed.len(), 64, "SHA-256, lowercase hex");
        assert!(hashed.bytes().all(|b| b.is_ascii_hexdigit()));
        // Deterministic, or redemption could never find the row.
        assert_eq!(hashed, hash_handoff_code(code));
        assert_ne!(hashed, hash_handoff_code("a-different-code"));
    }

    #[test]
    fn apples_one_shot_user_field_becomes_a_name_claim_and_nothing_else() {
        let raw = r#"{"name":{"firstName":"Ada","lastName":"Lovelace"},"email":"ada@example.com"}"#;
        let got = parse_apple_user_field(raw).unwrap();
        assert_eq!(got, serde_json::json!({ "name": "Ada Lovelace" }));
    }

    #[test]
    fn a_partial_apple_user_field_contributes_what_it_has() {
        let got = parse_apple_user_field(r#"{"name":{"firstName":"Ada"}}"#).unwrap();
        assert_eq!(got["name"], "Ada");
        assert!(got.get("email").is_none());
    }

    /// Unsigned, provider-supplied text on an unauthenticated endpoint: it must
    /// never be able to fail the request, only to contribute nothing.
    #[test]
    fn a_malformed_apple_user_field_contributes_nothing() {
        for raw in [
            "",
            "not json",
            "[]",
            "{}",
            r#"{"name":{}}"#,
            r#"{"email":"ada@example.com"}"#,
            "null",
        ] {
            assert!(parse_apple_user_field(raw).is_none(), "{raw}");
        }
    }

    const ISSUER: &str = "https://axiam.example.com";

    /// The whole point: a handoff code is a bearer credential for a session,
    /// and the SAML and Apple flows are the two where no identity provider ever
    /// sees — or validates — the SPA `redirect_uri`. If an attacker could name
    /// the redirect target on the unauthenticated start endpoint, they could
    /// lure a victim through the victim's own real IdP and read a working
    /// session credential out of their own access log.
    #[test]
    fn a_foreign_origin_may_not_receive_a_handoff_code() {
        for uri in [
            "https://attacker.example/catch",
            "https://axiam.example.com.attacker.example/catch",
            "https://evil.example.com",
            // A userinfo prefix is the classic way to make a URL *look* like it
            // is on the right host. `Url::origin` is not fooled; a string
            // `starts_with` would have been.
            "https://axiam.example.com@attacker.example/catch",
            // Same host, different scheme and port: still a different origin,
            // and http would put the code on the wire in clear.
            "http://axiam.example.com/cb",
            "https://axiam.example.com:8443/cb",
        ] {
            assert!(
                require_spa_origin(ISSUER, &[], uri).is_err(),
                "must refuse {uri}"
            );
        }
    }

    #[test]
    fn the_deployments_own_origin_is_allowed_without_configuration() {
        // The default: no `sso_spa_origins` at all, because the endpoint the
        // IdP posts to is built from this same issuer, so a same-origin SPA —
        // the only shape in which SameSite=Strict cookies work — needs no
        // entry.
        for uri in [
            "https://axiam.example.com/auth/sso/callback",
            "https://axiam.example.com",
            // The default port, spelled out, is the same origin.
            "https://axiam.example.com:443/auth/sso/callback",
        ] {
            assert!(require_spa_origin(ISSUER, &[], uri).is_ok(), "{uri}");
        }
    }

    #[test]
    fn an_operator_may_name_a_separately_hosted_spa() {
        let extra = vec!["https://app.example.com".to_string()];
        assert!(
            require_spa_origin(ISSUER, &extra, "https://app.example.com/auth/sso/callback").is_ok()
        );
        // Configuring one origin does not open the next one along.
        assert!(require_spa_origin(ISSUER, &extra, "https://other.example.com/cb").is_err());
    }

    /// A configured value is compared as an origin, so a trailing slash or a
    /// path on it neither breaks the match nor widens it.
    #[test]
    fn a_configured_origin_is_compared_as_an_origin() {
        let extra = vec!["https://app.example.com/ignored/path/".to_string()];
        assert!(
            require_spa_origin(ISSUER, &extra, "https://app.example.com/auth/sso/callback").is_ok()
        );
    }

    /// An issuer that is a bare identifier rather than a URL has no origin, so
    /// nothing matches it. That is not a new deployment requirement: the ACS
    /// and form-callback URLs are built from the same value, and
    /// `server_form_callback_url` already refuses when it does not yield a
    /// usable HTTPS URL.
    #[test]
    fn an_issuer_that_is_not_a_url_allows_nothing() {
        assert!(require_spa_origin("axiam-test", &[], "https://anything.example/cb").is_err());
    }

    #[test]
    fn a_redirect_uri_that_is_not_a_url_is_refused() {
        for uri in [
            "",
            "not a url at all",
            "/relative/only",
            "javascript:alert(1)",
        ] {
            assert!(require_spa_origin(ISSUER, &[], uri).is_err(), "{uri}");
        }
    }
}

/// This file and the registry agree (CA-05).
#[cfg(test)]
mod crypto_policy_tests {
    use super::*;
    use axiam_core::crypto_policy::{Alg, find};

    /// The digest the registry names for `id`.
    fn digest(id: &str, input: &[u8]) -> Vec<u8> {
        match find(id).unwrap().current {
            Alg::Sha256 => Sha256::digest(input).to_vec(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_registry_names_the_stored_digest() {
        assert_eq!(
            hash_handoff_code("value"),
            hex::encode(digest("stored-token-digest", b"value"))
        );
    }
}
