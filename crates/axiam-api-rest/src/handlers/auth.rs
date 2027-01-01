//! Authentication endpoints — login, logout, refresh, and MFA.

use actix_web::http::header;
use actix_web::{HttpMessage, HttpRequest, HttpResponse, web};
use axiam_auth::carrier::{Carrier, access_token_carrier};
use axiam_auth::config::AuthConfig;
use axiam_auth::service::{LoginInput, LoginOutput, RefreshInput, VerifyMfaInput};
use axiam_auth::token::{AccessTokenSpec, CnfClaim, validate_access_token};
use axiam_core::error::AxiamError;
use axiam_core::models::certificate::DeviceAuthResponse;
use axiam_core::models::service_account::ServiceAccount;
use axiam_core::models::settings::LockoutPolicy;
use axiam_core::models::tenant::Tenant;
use axiam_core::models::user::UserStatus;
use axiam_core::repository::{
    OrganizationRepository, PermissionRepository, RoleRepository, ServiceAccountRepository,
    SettingsRepository, TenantRepository, UserRepository,
};
use axiam_db::{SurrealOrganizationRepository, SurrealTenantRepository, SurrealUserRepository};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use surrealdb::Connection;
use uuid::Uuid;

use crate::authz::{AuthzData, RequirePermission, is_own_resource, user_scope_tenant};
use crate::error::AxiamApiError;
use crate::extractors::auth::{AuthenticatedUser, ConsoleSignIn};
use crate::extractors::body::DeferredJson;
use crate::extractors::cert_auth::CertificateAuthenticated;
use crate::extractors::client_info::{client_ip, user_agent};
use crate::handlers::factor_notice::{FactorChange, FactorChangedBy, mail_factor_changed};
use crate::handlers::factor_proof::{self, FactorProof, SentProof};
use crate::handlers::password_notice::{PasswordChangedBy, mail_password_changed};
use crate::middleware::csrf::{
    COOKIE_ACCESS, COOKIE_CSRF, HEADER_CSRF, access_cookie, clear_access_cookie, clear_csrf_cookie,
    clear_op_session_cookies, clear_refresh_cookie, csrf_cookie, generate_csrf_token,
    is_csrf_token, refresh_cookie,
};
use crate::ssf_emitter::{CredentialDetail, with_cause};
use crate::state::AppState;
use crate::{read_optional_or_return, read_or_return};
use axiam_oauth2::ssf::{ChangeType, CredentialType, InitiatingEntity};

/// Read a blank slug as "not named".
///
/// Shared with the OPAQUE login path so both ways of signing in agree on what
/// naming a workspace means. Nothing can have an empty slug, so the literal
/// reading only ever produced a `401`; for `tenant_slug` it also hid the
/// organization-level branch from any client that posts an empty form field
/// rather than omitting the key — which is what every browser sign-in after a
/// first-run bootstrap does, that administrator being organization-level.
pub(crate) fn blank_is_unnamed(slug: Option<&str>) -> Option<&str> {
    slug.map(str::trim).filter(|s| !s.is_empty())
}

// -----------------------------------------------------------------------
// Request / response types
// -----------------------------------------------------------------------

#[derive(Deserialize, utoipa::ToSchema)]
pub struct LoginRequest {
    /// Tenant UUID. See `tenant_slug` for what naming neither means.
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
    #[serde(default)]
    pub org_id: Option<Uuid>,
    /// Tenant slug. Naming no tenant — neither this nor `tenant_id` — signs in
    /// at organization level, against the organization's own reserved scope.
    /// An empty string is read as naming none.
    #[serde(default)]
    pub tenant_slug: Option<String>,
    #[serde(default)]
    pub org_slug: Option<String>,
    #[serde(alias = "username")]
    pub username_or_email: String,
    pub password: String,
}
axiam_core::redacted_debug!(LoginRequest);

/// User info included in login/me responses.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LoginUserInfo {
    pub id: Uuid,
    pub username: String,
    pub email: String,
    /// 23-06: exposes the caller's raw tenant_id UUID so the frontend can
    /// carry it into tenant-scoped unauthenticated calls that require it
    /// (e.g. `resendVerification`'s `ResendVerificationRequest.tenant_id`)
    /// without re-deriving it from a slug. Already known server-side from
    /// the validated JWT / AuthenticatedUser extractor — this only exposes
    /// it, it does not widen trust.
    pub tenant_id: Uuid,
    /// 26-05 (D-14): lets the frontend restore the selected tenant after a
    /// hard reload without a redundant lookup. Resolved strictly from the
    /// authenticated user's own `tenant_id` (never request input — T-26-05-01)
    /// and omitted (not an error) when the lookup fails (D-15).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_slug: Option<String>,
    /// UI-1: display name of the tenant `tenant_id` designates. Read from the
    /// same record as `tenant_slug`, and omitted when that lookup fails.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_name: Option<String>,
    /// 26-05 (D-14): same contract as `tenant_slug`, resolved via the
    /// tenant's `organization_id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_slug: Option<String>,
    /// Whether the caller is an **organization-level** principal — one whose
    /// record lives in the organization's reserved tenant, and whose global
    /// grants therefore apply to every tenant in the organization.
    ///
    /// The admin UI needs this to decide what its tenant selector can do. An
    /// organization-level principal switches the tenant it is acting on with a
    /// header on the next request; an ordinary tenant principal cannot switch
    /// at all, because it is not a principal of any other tenant, and its
    /// selector has to say so rather than offer a switch that would fail.
    ///
    /// Resolved from the caller's own tenant record, never from request input.
    /// Defaults to `false` when the lookup fails, which is the safe direction:
    /// the UI then offers no cross-tenant action.
    #[serde(default)]
    pub organization_level: bool,
    /// The tenants this caller's roles reach, when they are restricted to
    /// particular ones; omitted when they are not.
    ///
    /// Omitted is the common case and means "wherever this principal's roles
    /// reach" — every tenant of the organization for an organization-level
    /// principal, its own tenant for anybody else. A present list is a
    /// deliberately narrowed organization-level account, and it is what the
    /// admin UI filters its tenant switcher and tenant list by.
    ///
    /// The UI is not where this is enforced — `axiam_authz` drops the
    /// out-of-reach assignments and `resolve_active_tenant` refuses the header
    /// outright. Sending it means the UI can stop offering a switch that ends
    /// in a 403, rather than discovering the restriction one refusal at a time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reachable_tenant_ids: Option<Vec<Uuid>>,
    /// The tenant the caller **lives in**, as opposed to `tenant_id`, which is
    /// the tenant it is currently **acting on**.
    ///
    /// The two are the same value for every ordinary principal, and differ only
    /// for an organization-level one that has selected another tenant with the
    /// `X-Axiam-Tenant` header. Exposed because that difference decides where
    /// several things belong and a client cannot derive it: the caller's own
    /// password and its OPAQUE registration record live here, not in the
    /// selected tenant, and a record sealed against the wrong one is refused
    /// with "the OPAQUE session was issued for a different tenant".
    ///
    /// Clients that never switch tenant can ignore it — it equals `tenant_id`.
    pub principal_tenant_id: Uuid,
    /// Slug of [`Self::principal_tenant_id`], on the same terms as
    /// `tenant_slug`: resolved server-side and omitted (not an error) when the
    /// lookup fails.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_tenant_slug: Option<String>,
    /// The caller's organization, as a UUID rather than only the slug.
    ///
    /// Every organization-scoped route is addressed by id
    /// (`/api/v1/organizations/{org_id}/…`), so a client holding only the slug
    /// has to turn it into an id somehow — and the only way to do that was
    /// `GET /api/v1/organizations`, which is restricted to `super-admin`. So the
    /// certificates page could not list the organization's CAs for any
    /// administrator below that, and the organization CA a tenant is meant to
    /// issue under was simply not offered. It is the caller's own organization,
    /// already in the validated token; naming it here discloses nothing and
    /// removes the detour.
    ///
    /// Omitted (not an error) when the tenant lookup that resolves it fails, on
    /// the same terms as the slugs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_id: Option<Uuid>,
}

/// Login success response body.
///
/// Tokens are delivered via `Set-Cookie` headers — not in this body.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LoginSuccessResponse {
    pub user: LoginUserInfo,
    pub session_id: Uuid,
    pub expires_in: u64,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct MfaRequiredResponse {
    pub mfa_required: bool,
    pub challenge_token: String,
    pub available_methods: Vec<String>,
}

/// Refresh success response body.
///
/// The new access token is delivered via `Set-Cookie` headers.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RefreshSuccessResponse {
    pub expires_in: u64,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RefreshRequest {
    pub tenant_id: Uuid,
    /// Ignored. `refresh` derives the organization from the tenant record
    /// because a client-supplied `org_id` could scope the minted token to a
    /// foreign org (NEW-1) — so this is accepted only for wire compatibility
    /// with clients built against the original contract, and is optional
    /// because requiring a field the server refuses to read is a rejection
    /// with no security value.
    #[serde(default)]
    pub org_id: Option<Uuid>,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct MfaConfirmRequest {
    pub totp_code: String,
    /// The caller's current password. Required to enrol any factor, the
    /// first included, so a signed-in session alone cannot plant or replace
    /// one (SB-08). A directory account sends its directory password.
    #[serde(default)]
    pub current_password: Option<String>,
    /// The token of a new sign-in at a linked provider
    /// (`/api/v1/users/me/federation-links/step-up/start`), in place of the
    /// password, for an account without one.
    #[serde(default)]
    pub step_up_token: Option<String>,
    /// Proof of a second factor of the account. Required when it has one.
    #[serde(default)]
    pub factor_proof: Option<FactorProof>,
}

impl std::fmt::Debug for MfaConfirmRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaConfirmRequest")
            .field("totp_code", &"[REDACTED]")
            .field(
                "current_password",
                &self.current_password.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}

/// Body of `DELETE /api/v1/users/{user_id}/mfa-methods/{method_id}` and
/// `POST /api/v1/users/{user_id}/reset-mfa` when the caller acts on their OWN
/// account (SB-08): the step-up those two take. An administrator acting on
/// another user sends no body.
#[derive(Default, Deserialize, utoipa::ToSchema)]
pub struct StepUpRequest {
    /// The caller's current password, re-verified as
    /// `POST /api/v1/auth/password/change` re-verifies it; a directory account
    /// sends its directory password. Required, or `step_up_token`.
    #[serde(default)]
    pub current_password: Option<String>,
    /// The token of a new sign-in at a linked provider
    /// (`/api/v1/users/me/federation-links/step-up/start`), in place of the
    /// password, for an account without one.
    #[serde(default)]
    pub step_up_token: Option<String>,
    /// Proof of a second factor of the account. Required when it has one.
    #[serde(default)]
    pub factor_proof: Option<FactorProof>,
}

impl StepUpRequest {
    pub(crate) fn proof(&self) -> SentProof<'_> {
        SentProof {
            current_password: self.current_password.as_deref(),
            step_up_token: self.step_up_token.as_deref(),
            factor_proof: self.factor_proof.as_ref(),
        }
    }
}

impl std::fmt::Debug for StepUpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StepUpRequest").finish_non_exhaustive()
    }
}

/// Step-up for a self-service change to how the caller's own account is
/// recovered or signed into (SB-08, audit lead N1; maintainer decision D-1).
///
/// `change_password` re-verifies the current password so that a hijacked
/// session cannot become a durable credential (T-04-21). The paths beside it
/// — changing the email a reset is mailed to, adding, replacing or removing a
/// factor ([`super::factor_proof`]) — are held to the same rule, with the same check
/// ([`AuthService::verify_current_password`]). Missing: `400
/// validation_error`, naming `current_password`. Wrong: `401`, counted
/// against the tenant's lockout policy.
///
/// Always the caller's OWN account, so the tenant is the one the caller lives
/// in (`principal_tenant_id`), never the acting tenant — the rule
/// `change_password` spells out.
///
/// [`AuthService::verify_current_password`]:
///     axiam_auth::service::AuthService::verify_current_password
pub(crate) async fn require_step_up<C: Connection + Clone>(
    state: &AppState<C>,
    user: &AuthenticatedUser,
    current_password: Option<&str>,
    action: &str,
) -> Result<(), AxiamApiError> {
    let password = supplied_password(current_password, action)?;
    let tenant_id = user.principal_tenant_id;
    let lockout = lockout_policy(state, tenant_id).await?;
    state
        .auth_service
        .verify_current_password(tenant_id, user.user_id, password, Some(&lockout))
        .await?;
    Ok(())
}

/// The `current_password` of a step-up, present and of a bounded length.
pub(crate) fn supplied_password<'a>(
    current_password: Option<&'a str>,
    action: &str,
) -> Result<&'a str, AxiamApiError> {
    let Some(current_password) = current_password.filter(|p| !p.is_empty()) else {
        return Err(AxiamError::Validation {
            message: format!("current_password is required to {action}"),
        }
        .into());
    };
    // DoS guard, as `change_password` bounds its own input before hashing.
    if current_password.len() > 1024 {
        return Err(AxiamError::Validation {
            message: "current_password exceeds maximum length of 1024 bytes".into(),
        }
        .into());
    }
    Ok(current_password)
}

pub(crate) async fn lockout_policy<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
) -> Result<LockoutPolicy, AxiamApiError> {
    let tenant = state.tenant_repo.get_by_id(tenant_id).await?;
    let settings = state
        .settings_repo
        .get_effective_settings(tenant.organization_id, tenant_id)
        .await?;
    Ok(settings.lockout)
}

/// [`require_step_up`] with the password checked where the account's password
/// lives: a directory account's by a bind to its directory (F-03), any other
/// against its local hash. A directory that cannot answer refuses.
///
/// For changes to the caller's OWN account from a console session: its second
/// factors and its provider links, through [`super::federation_link_step_up`],
/// which asks an account without a password for a new sign-in at its provider
/// instead.
///
/// Required for **every** factor, the first included. A passkey is a way into
/// the account on its own — a discoverable credential signs in with a full
/// session through `finish_discoverable_authentication`, without the password,
/// and survives a password reset — so a hijacked session of a victim without
/// MFA must not be able to plant one (SB-08; wave-3 review H1). A first TOTP
/// factor planted the same way holds the victim at a second factor they do not
/// have.
///
/// Not affected: the forced-enrolment paths (`/auth/mfa/setup/*`,
/// `/auth/webauthn/setup/register/*`). They take no session; their only
/// credential is the single-use setup token that sign-in mints after the
/// primary credential was verified, and they add a first factor only.
pub(crate) async fn require_password_step_up<C: Connection + Clone>(
    state: &AppState<C>,
    user: &AuthenticatedUser,
    current_password: Option<&str>,
    action: &str,
) -> Result<(), AxiamApiError> {
    let tenant_id = user.principal_tenant_id;
    let account = state.user_repo.get_by_id(tenant_id, user.user_id).await?;
    if !account.is_directory_account() {
        return require_step_up(state, user, current_password, action).await;
    }
    let password = supplied_password(current_password, action)?;
    let lockout = lockout_policy(state, tenant_id).await?;
    state
        .auth_service
        .verify_directory_password(tenant_id, user.user_id, password, Some(&lockout))
        .await?;
    Ok(())
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct MfaVerifyRequest {
    pub challenge_token: String,
    pub totp_code: String,
}
axiam_core::redacted_debug!(MfaVerifyRequest);

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct MfaEnrollResponse {
    pub secret_base32: String,
    pub totp_uri: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct MfaConfirmResponse {
    pub mfa_enabled: bool,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct MfaSetupRequiredResponse {
    pub mfa_setup_required: bool,
    pub setup_token: String,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct MfaSetupEnrollRequest {
    pub setup_token: String,
}
axiam_core::redacted_debug!(MfaSetupEnrollRequest);

#[derive(Deserialize, utoipa::ToSchema)]
pub struct MfaSetupConfirmRequest {
    pub setup_token: String,
    pub totp_code: String,
}
axiam_core::redacted_debug!(MfaSetupConfirmRequest);

/// GET /api/v1/auth/me response body.
///
/// `permissions` contains the caller's effective permission action strings
/// (deduplicated, sorted). If the caller is an organization-level
/// `super-admin` whose roles reach every tenant, the array is prefixed with
/// `"*"` so clients can short-circuit fine-grained checks. The wildcard
/// covers every action **except the reserved `network:` namespace**: an
/// organization principal holds no `network:*` grant, so a client must find
/// a `network:` action listed explicitly before offering it. Empty array
/// means the user has no assigned roles.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct MeResponse {
    pub user: LoginUserInfo,
    pub permissions: Vec<String>,
    /// The caller's own tenant's effective OPAQUE policy.
    ///
    /// Here rather than behind an admin-only settings endpoint because every
    /// authenticated user needs it for one non-administrative reason: setting a
    /// password requires building a registration record client-side, and the
    /// client needs to know whether to do that at all. It discloses a property
    /// of the caller's own tenant and nothing about any other tenant or user.
    ///
    /// Omitted (not an error) when settings cannot be resolved, so a settings
    /// outage degrades to "no OPAQUE" rather than to a failed `/me` — the same
    /// treatment `tenant_slug`/`org_slug` already get.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opaque: Option<axiam_core::models::settings::OpaquePolicy>,
}

/// Request body for `POST /api/v1/auth/password/change`.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
    /// Registration record for the NEW password, built client-side.
    ///
    /// Optional so a client that predates OPAQUE keeps working under
    /// `opaque_mode = optional`; required (and enforced server-side) under
    /// `opaque_mode = required`, where omitting it would leave the account
    /// unable to authenticate at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opaque: Option<axiam_core::models::opaque::OpaqueEnrollment>,
}
axiam_core::redacted_debug!(ChangePasswordRequest);

/// File this sign-in request's audit row under the tenant it concerns, so that
/// the tenant can read it and its notification rules see a failure (F-14).
///
/// Only for a tenant the server has proven — from a record or a token of its
/// own, or a workspace it resolved — never from a bare header or body value.
pub(crate) fn attribute_sign_in(req: &HttpRequest, tenant_id: Uuid, org_id: Uuid) {
    req.extensions_mut()
        .insert(axiam_audit::AuditAttribution { tenant_id, org_id });
}

/// [`attribute_sign_in`] where only the tenant is in hand. A tenant that cannot
/// be read leaves the row unattributed rather than failing the sign-in.
pub(crate) async fn attribute_sign_in_tenant<C: Connection + Clone>(
    state: &AppState<C>,
    req: &HttpRequest,
    tenant_id: Uuid,
) {
    if let Ok(tenant) = state.tenant_repo.get_by_id(tenant_id).await {
        attribute_sign_in(req, tenant_id, tenant.organization_id);
    }
}

/// Build an `HttpResponse` that sets all three auth cookies and returns
/// the `LoginSuccessResponse` body. A fresh CSRF token is generated on
/// every call (D-02 — new CSRF token on login and refresh rotation).
///
/// Shared by the password path and the OPAQUE path so the cookie set, the CSRF
/// header and the body shape cannot drift between them.
///
/// The SRP version of this took a `server_proof` for the caller to verify. RFC
/// 9807's AKE authenticates the server as part of the handshake — a client
/// that successfully opened `KE2` has already proved the server holds the
/// record — so there is nothing left to return and no way for an SDK to forget
/// to check it. That is one fewer mandatory client-side step, and it was the
/// step §23.3 rule 6 had to spell out in capitals because skipping it silently
/// threw away half the protocol.
pub async fn cookie_response_from_output<C: Connection + Clone>(
    out: &LoginOutput,
    config: &AuthConfig,
    user_repo: &SurrealUserRepository<C>,
    tenant_repo: &SurrealTenantRepository<C>,
    org_repo: &SurrealOrganizationRepository<C>,
) -> Result<HttpResponse, AxiamApiError> {
    // Decode the just-issued access token to get user_id.
    let claims = validate_access_token(&out.access_token, config).map_err(AxiamError::from)?;
    let user_id = Uuid::parse_str(&claims.0.sub).map_err(|_| AxiamError::AuthenticationFailed {
        reason: "invalid sub in issued token".into(),
    })?;
    let tenant_id =
        Uuid::parse_str(&claims.0.tenant_id).map_err(|_| AxiamError::AuthenticationFailed {
            reason: "invalid tenant_id in issued token".into(),
        })?;

    let user = user_repo.get_by_id(tenant_id, user_id).await.map_err(|_| {
        AxiamError::AuthenticationFailed {
            reason: "user not found after login".into(),
        }
    })?;

    // D-14/D-15: resolve tenant_slug/org_slug for the fresh-login response so
    // it agrees with a post-reload `/me` call. `.ok()`-guarded — a lookup
    // failure degrades to `None`, never to a failed login (T-26-05-02).
    let tenant = tenant_repo.get_by_id(tenant_id).await.ok();
    let tenant_slug = tenant.as_ref().map(|t| t.slug.clone());
    // Whether this login is at organization level. Read off the tenant the
    // credentials authenticated against — which, when the request named no
    // tenant, is the organization tenant resolved above. `false` when the
    // lookup failed, so the UI offers no cross-tenant action it cannot back up.
    let organization_level = tenant
        .as_ref()
        .is_some_and(axiam_core::models::tenant::Tenant::is_organization_scope);
    let org_id = tenant.as_ref().map(|t| t.organization_id);
    let org_slug = match tenant.as_ref() {
        Some(t) => org_repo
            .get_by_id(t.organization_id)
            .await
            .ok()
            .map(|o| o.slug),
        None => None,
    };

    let csrf_token = generate_csrf_token();
    let mut response = HttpResponse::Ok();
    // T23.1.8 (D-11): one copy of the OP cookie per path the session's tenant
    // is served at — the bare `/oauth2/authorize` always, and
    // `/t/{tenant_id}/oauth2/authorize` where per-tenant issuers are on. The
    // tenant is the one the just-issued access token names, i.e. the session's
    // own: no other tenant's path is ever minted.
    for cookie in crate::middleware::csrf::op_session_cookies(
        &out.browser_session_token,
        out.refresh_expires_in,
        tenant_id,
        config,
    ) {
        response.cookie_0_18(cookie);
    }
    Ok(response
        // W3 (plan §4.0): the OP browser session, set on every browser login
        // beside the three cookies that were already here.
        //
        // Unconditional, and that is not a behaviour change: no client reads it
        // unless it is registered `browser_sso`, which no client that exists
        // today is. Making it conditional would require this handler to know
        // which relying party the user is *about* to be sent to, which it
        // cannot — the login that precedes an authorization request has not met
        // the client yet.
        //
        // Its `Max-Age` is the session's (`refresh_token_lifetime_secs`), not
        // the access token's: the value it names is the session row, and a
        // cookie that expired every fifteen minutes would send a signed-in user
        // back through the login hop several times an hour.
        //
        // (Set above, through `op_session_cookies`, which is where the paths
        // are chosen.)
        .cookie_0_18(access_cookie(
            &out.access_token,
            out.expires_in,
            config.cookie_secure,
        ))
        .cookie_0_18(refresh_cookie(
            &out.refresh_token,
            out.refresh_expires_in,
            config.cookie_secure,
        ))
        .cookie_0_18(csrf_cookie(
            &csrf_token,
            // The CSRF cookie's lifetime tracks the SESSION (the refresh
            // token), not the access token.
            //
            // It used to be `access_token_lifetime_secs`, and that was the
            // random-logout bug. `/api/v1/auth/refresh` is not CSRF-exempt — it
            // is a state-changing POST made from a browser that does hold a
            // session, so it must not be — which means renewing an access token
            // requires the `axiam_csrf` cookie. Giving that cookie the access
            // token's own 15-minute Max-Age meant the browser dropped the token
            // needed to refresh at the *exact* moment refreshing became
            // necessary: the interceptor's refresh POST went out with no
            // `X-CSRF-Token`, was refused, and the failure path logged the user
            // out. Anyone idle across one token lifetime was thrown back to the
            // login page mid-task.
            //
            // Nothing is weakened by the longer life. A double-submit token's
            // security comes from being unguessable and unreadable
            // cross-origin (`SameSite=Strict`, and an attacker cannot read it
            // to echo it back), not from expiring quickly, and it is rotated on
            // every refresh regardless. Outliving the session it protects would
            // be the real mistake, and it does not: `clear_csrf_cookie` removes
            // it on logout.
            out.refresh_expires_in,
            config.cookie_secure,
        ))
        // CONTRACT.md §3 "Non-browser SDKs": echo the freshly-minted CSRF
        // token as a response header too, not only as the (non-httpOnly,
        // already JS-readable) cookie. Non-browser SDK clients (Rust,
        // Python, Java, C#, PHP, Go) cannot conveniently read an individual
        // cookie's value back out of their HTTP client's cookie jar, so the
        // contract has them capture this header instead — which requires
        // the server to actually send it. No new information is disclosed:
        // it is the same value already visible via the non-httpOnly
        // `axiam_csrf` cookie on this same response.
        .insert_header((HEADER_CSRF, csrf_token.clone()))
        .json(LoginSuccessResponse {
            user: LoginUserInfo {
                id: user.id,
                username: user.username,
                email: user.email,
                tenant_id,
                tenant_slug: tenant_slug.clone(),
                tenant_name: tenant.map(|t| t.name),
                org_slug,
                organization_level,
                // A login carries no `X-Axiam-Tenant`: the credentials were
                // presented against exactly one tenant, so the tenant the
                // caller lives in and the one it is acting on are the same
                // here by construction. They diverge only once a client
                // switches, which it can only do afterwards.
                principal_tenant_id: tenant_id,
                principal_tenant_slug: tenant_slug,
                org_id,
                // Not resolved here. A login reads no role assignments, and
                // the client calls `/auth/me` immediately afterwards — which
                // does, and which is where the admin UI reads it from. Sending
                // `None` from a path that never looked would claim
                // "unrestricted" on no evidence.
                reachable_tenant_ids: None,
            },
            session_id: out.session_id,
            expires_in: out.expires_in,
        }))
}

// -----------------------------------------------------------------------
// Handlers
// -----------------------------------------------------------------------

/// The tenant a sign-in names within the organization `org_id`, shared by
/// `POST /auth/login` and the OPAQUE login — the two login paths must resolve
/// a workspace identically or a client that can reach one cannot reach the
/// other.
///
/// `tenant_id` wins over `tenant_slug`. With neither, the sign-in is at
/// organization level: the organization tenant is where organization-level
/// principals live, so resolving to it means the credential lookup that
/// follows finds exactly those users and nobody else. A tenant user who omits
/// the tenant is simply not found in it, which is the right answer and the same
/// enumeration-safe 401 as a wrong password — a tenant user must name their
/// tenant, and does not learn anything by failing to. An organization that
/// predates the migration has no organization tenant, and the same 401 covers
/// that too: there is nobody to sign in as at organization level there.
///
/// SECURITY (NEW-1): credentials authenticate the user only against the
/// tenant, and the tenant∈org binding was previously enforced only in the
/// slug-resolution branch — a client passing raw UUIDs could bind their own
/// tenant to a *foreign* org_id and mint a token scoped to that org
/// (cross-organization escalation). The tenant record is therefore loaded and
/// a mismatch with `org_id` refused. Every failure is the enumeration-safe
/// `401 invalid credentials`.
pub(crate) async fn resolve_login_tenant<C: Connection + Clone>(
    state: &AppState<C>,
    org_id: Uuid,
    tenant_id: Option<Uuid>,
    tenant_slug: Option<&str>,
) -> Result<axiam_core::models::tenant::Tenant, AxiamApiError> {
    let invalid = |_| AxiamError::AuthenticationFailed {
        reason: "invalid credentials".into(),
    };
    let tenant_id = match (tenant_id, tenant_slug) {
        (Some(id), _) => id,
        (None, Some(slug)) => {
            state
                .tenant_repo
                .get_by_slug(org_id, slug)
                .await
                .map_err(invalid)?
                .id
        }
        (None, None) => {
            state
                .tenant_repo
                .get_organization_tenant(org_id)
                .await
                .map_err(invalid)?
                .id
        }
    };

    let tenant = state
        .tenant_repo
        .get_by_id(tenant_id)
        .await
        .map_err(invalid)?;
    if tenant.organization_id != org_id {
        return Err(AxiamApiError(AxiamError::AuthenticationFailed {
            reason: "invalid credentials".into(),
        }));
    }
    Ok(tenant)
}

/// `POST /api/v1/auth/login`
#[utoipa::path(
    post,
    path = "/api/v1/auth/login",
    tag = "auth",
    request_body = LoginRequest,
    responses(
        (status = 503, description = "`service_unavailable`: the password-hash gate gave no permit within the bounded wait. Retry later"),
        (status = 429, description = "`rate_limit_exceeded`: the per-address limiter; honour `Retry-After`"),
        (status = 200, description = "Login successful", body = LoginSuccessResponse),
        (status = 202, description = "MFA challenge required", body = MfaRequiredResponse),
        (status = 403, description = "MFA setup required", body = MfaSetupRequiredResponse),
        (status = 401, description = "Invalid credentials"),
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn login<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<LoginRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let b = body.into_inner();

    // Resolve workspace identity — accept either UUIDs or slugs. Slug-resolution
    // failures are deliberately mapped to AuthenticationFailed (401) to avoid
    // disclosing whether an organization or tenant with a given slug exists.
    //
    // A blank slug is read as "not named" rather than as a slug that happens to
    // be empty. No row can carry one, so the only thing the literal reading
    // ever produced was a 401 — and for `tenant_slug` it took the
    // organization-level branch below away from any client that sends its form
    // fields verbatim instead of omitting the empty one.
    let org_slug = blank_is_unnamed(b.org_slug.as_deref());
    let tenant_slug = blank_is_unnamed(b.tenant_slug.as_deref());
    let org_id = match (b.org_id, org_slug) {
        (Some(id), _) => id,
        (None, Some(slug)) => {
            state
                .org_repo
                .get_by_slug(slug)
                .await
                .map_err(|_| AxiamError::AuthenticationFailed {
                    reason: "invalid credentials".into(),
                })?
                .id
        }
        (None, None) => {
            return Err(AxiamApiError(AxiamError::Validation {
                message: "must provide org_id or org_slug".into(),
            }));
        }
    };
    // SECURITY (NEW-1): the (tenant_id, org_id) pair must be proven consistent
    // before it is stamped into a token — `resolve_login_tenant` derives the
    // authoritative org from the tenant record and rejects any mismatch. This
    // also covers the MFA challenge/setup paths, whose tokens embed this org_id.
    let tenant = resolve_login_tenant(state.get_ref(), org_id, b.tenant_id, tenant_slug).await?;
    let tenant_id = tenant.id;
    // SA-13 (N16, D-3): a suspended tenant's users do not sign in — but the
    // refusal comes only AFTER the credential verified (QR1-3, SR1-8). Asked
    // here, before the password, it answered `403 tenant_suspended` to any
    // username and password, and faster (no Argon2): an anonymous oracle for
    // which tenants are suspended. A wrong password now gets the same `401`
    // as on an active tenant; a right one is refused by `AuthService::login`
    // itself (QR3-1: its `admit_tenant` runs once the credential has verified,
    // before an MFA challenge, a setup token or a session is produced). The
    // check below the call is only a backstop, for a service built without a
    // tenant admission.
    let tenant_accepts_principals = axiam_core::models::tenant::tenant_accepts_principals(&tenant);
    let org_id = tenant.organization_id;

    // Tell the audit middleware which tenant this request is about.
    //
    // A login carries no access token — proving an identity is the point — so
    // the middleware would otherwise write the entry with a nil tenant, under
    // `ActorType::System`. Notification rules are looked up by tenant, which is
    // why `login_failure` rules matched nothing however they were configured. The pair below is the one this handler just proved
    // consistent (see the NEW-1 check above), not anything the client claimed.
    req.extensions_mut()
        .insert(axiam_audit::AuditAttribution { tenant_id, org_id });

    // Fetch the effective security policy for the tenant.
    // Propagate errors instead of silently falling back to no-enforcement,
    // which could bypass MFA during DB outages.
    let settings = state
        .settings_repo
        .get_effective_settings(org_id, tenant_id)
        .await?;

    // OPAQUE enforcement, checked BEFORE the credential is looked at.
    //
    // Ordering is the whole point. Refusing after a password check — or
    // refusing only the users who happen to have a record — would split the
    // response by a fact about the account, turning this endpoint into an
    // enumeration oracle that tells an attacker which names exist for the cost
    // of one junk password each. Refusing every caller in the tenant, before
    // touching credentials, reveals only the tenant's own policy.
    //
    // This is also why `required` is documented as the *last* step of a
    // migration: everyone without a record is locked out of password login
    // here, and a record cannot be created retroactively.
    if settings.opaque.opaque_mode == axiam_core::models::opaque::OpaqueMode::Required {
        return Err(AxiamApiError(AxiamError::OpaqueRequired));
    }

    let mfa_policy = Some(settings.mfa);
    // The organization's `max_failed_login_attempts` and backoff, narrowed by
    // any tenant override. These settings were already being fetched here for
    // OPAQUE and MFA and then dropped on the floor, so `AuthService::login`
    // metered failures against the deployment-wide `AuthConfig` instead: an
    // administrator lowering the threshold in the admin UI saw no change,
    // because the login path never read what they set.
    let lockout_policy = Some(settings.lockout);

    let input = LoginInput {
        tenant_id,
        org_id,
        username_or_email: b.username_or_email,
        password: b.password,
        ip_address: client_ip(&req),
        user_agent: user_agent(&req),
        mfa_policy,
        lockout_policy,
    };

    let result = state.auth_service.login(input).await?;

    // The credential verified: only now may the caller learn the tenant is
    // suspended. `AuthService::login` has already refused a suspended tenant
    // (QR3-1: `admit_tenant` after the credential, before any challenge, setup
    // token or session), so this is only a backstop: it keeps an MFA challenge
    // or setup token from being handed out for a sign-in that cannot complete
    // if the service was built without a tenant admission. A direct success
    // is also refused again by `create_session_and_tokens`.
    if !tenant_accepts_principals && !matches!(result, axiam_auth::LoginResult::Success(_)) {
        return Err(AxiamError::TenantSuspended.into());
    }

    match result {
        axiam_auth::LoginResult::Success(out) => {
            cookie_response_from_output(
                &out,
                &state.auth_config,
                &state.user_repo,
                &state.tenant_repo,
                &state.org_repo,
            )
            .await
        }
        axiam_auth::LoginResult::MfaRequired(mut challenge) => {
            // Decode user/tenant from challenge to look up available methods.
            if let Ok((user_id, tenant_id, _org_id)) = state
                .auth_service
                .decode_mfa_challenge_ids(&challenge.challenge_token)
                .await
                && let Ok(types) = state
                    .mfa_method_service
                    .available_method_types(tenant_id, user_id)
                    .await
            {
                challenge.available_methods = types;
            }
            Ok(HttpResponse::Accepted().json(MfaRequiredResponse {
                mfa_required: true,
                challenge_token: challenge.challenge_token,
                available_methods: challenge.available_methods,
            }))
        }
        axiam_auth::LoginResult::MfaSetupRequired(setup) => {
            Ok(HttpResponse::Forbidden().json(MfaSetupRequiredResponse {
                mfa_setup_required: true,
                setup_token: setup.setup_token,
            }))
        }
    }
}

/// `POST /api/v1/auth/logout`
#[utoipa::path(
    post,
    path = "/api/v1/auth/logout",
    tag = "auth",
    responses(
        (status = 204, description = "Logged out"),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "The session could not be fully ended: revoking its \
                                      OAuth2 refresh tokens, or deleting the session after \
                                      that, failed. The session is still live, so repeating \
                                      the request with the same bearer token completes the \
                                      logout"),
    ),
    security(("bearer" = []))
)]
pub async fn logout<C: Connection + Clone>(
    user: AuthenticatedUser,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    // D-03 (SECFIX-05): the session to revoke is derived solely from the
    // caller's verified JWT `jti` (`AuthenticatedUser.session_id`, D-15).
    // No client-supplied session_id — there is no IDOR surface to guard,
    // so the prior cross-session comparison is gone along with the body.
    //
    // T23.1.8: in the PRINCIPAL's tenant, which is where the session row lives
    // and the tenant every OP-cookie copy was minted for. `user.tenant_id` is
    // the tenant being acted upon, which for an organization-level principal
    // that has switched (`X-Axiam-Tenant`, as the admin UI sends on every
    // request) is a child tenant: the tenant-scoped DELETE then matched no row,
    // the logout answered 204, and the session — with every OP cookie copy
    // naming it — stayed live.
    let session_tenant = user.principal_tenant_id;
    // G-5 (D-52): the `session-revoked` the session repository reports is the
    // user's own doing.
    //
    // D-N39 (#839): `logout` also revokes the OAuth2 refresh tokens issued
    // under this session — a native sign-in's bearer token names its own
    // session, so this ends that device's grant too. A failed write is an
    // error (500) rather than a 204 over a half-ended session. The refresh
    // tokens are revoked before the session is deleted (F4-R12-07), so every
    // failure leaves the session live and this same bearer token can repeat
    // the request to complete the logout.
    with_cause(
        Some(InitiatingEntity::User),
        state.auth_service.logout(session_tenant, user.session_id),
    )
    .await?;
    let cookie_secure = state.auth_config.cookie_secure;
    let mut response = HttpResponse::NoContent();
    response
        .cookie_0_18(clear_access_cookie(cookie_secure))
        .cookie_0_18(clear_refresh_cookie(cookie_secure))
        .cookie_0_18(clear_csrf_cookie(cookie_secure));
    // W3: the fourth cookie. The session row is gone, so the OP cookie could
    // not resolve to a principal anyway — but leaving a live-looking credential
    // in the browser after an explicit logout is how a user ends up at a login
    // page that then bounces them somewhere they did not expect.
    //
    // T23.1.8 (D-11): every copy the sign-in minted — the bare one and the
    // session's own tenant's — through the list that minted them.
    for cookie in clear_op_session_cookies(session_tenant, &state.auth_config) {
        response.cookie_0_18(cookie);
    }
    Ok(response.finish())
}

/// `POST /api/v1/auth/refresh`
#[utoipa::path(
    post,
    path = "/api/v1/auth/refresh",
    tag = "auth",
    request_body = RefreshRequest,
    responses(
        (status = 200, description = "Tokens refreshed", body = RefreshSuccessResponse),
        (status = 401, description = "Invalid or used refresh token, or a reactor refused \
                                      the new access token on `token.pre_issue`, or the \
                                      account has too many such questions open; the answer \
                                      does not tell them apart, and neither of the last \
                                      two uses up the refresh token. While a reactor is \
                                      asked, a second request with the same token waits \
                                      for the first one before it is answered"),
    )
)]
pub async fn refresh<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<RefreshRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let b = body.into_inner();

    // Refresh token must come from the httpOnly cookie.
    let raw_refresh_token = req
        .cookie_0_18("axiam_refresh")
        .map(|c| c.value().to_owned())
        .ok_or_else(|| AxiamError::AuthenticationFailed {
            reason: "missing refresh token cookie".into(),
        })?;

    // SECURITY (NEW-1): org_id must not be trusted from the client. The session
    // lookup inside `refresh` pins tenant_id (a wrong tenant fails), but org_id
    // was previously stamped straight from the request body — a valid refresh
    // could mint a token scoped to a foreign org. Derive it authoritatively from
    // the tenant record; a bogus tenant_id maps to the same generic auth failure.
    //
    // A2/J2: served from `tenant_org_cache` when warm. The security property is
    // unchanged — org_id still comes from the server's own view of the tenant,
    // never from `b` — but a tenant's owning organization is immutable (there
    // is no re-parenting API; moving a tenant would silently re-scope every
    // token, grant and certificate under it), so re-reading it on every single
    // refresh bought nothing and cost a serialized round trip on the hottest
    // rotation path. See `crate::tenant_org_cache` for the full argument,
    // including why the TTL is about *deleted* tenants rather than about
    // staleness.
    let org_id = match state.tenant_org_cache.get(b.tenant_id) {
        Some(org_id) => org_id,
        None => {
            let tenant = state
                .tenant_repo
                .get_by_id(b.tenant_id)
                .await
                .map_err(|_| AxiamError::AuthenticationFailed {
                    reason: "invalid refresh token".into(),
                })?;
            state
                .tenant_org_cache
                .insert(b.tenant_id, tenant.organization_id);
            tenant.organization_id
        }
    };

    let input = RefreshInput {
        tenant_id: b.tenant_id,
        org_id,
        raw_refresh_token,
        ip_address: client_ip(&req),
        user_agent: user_agent(&req),
    };

    let out = state.auth_service.refresh(input).await?;

    // Issue a new CSRF token on every refresh rotation (D-02).
    let csrf_token = generate_csrf_token();
    Ok(HttpResponse::Ok()
        .cookie_0_18(access_cookie(
            &out.access_token,
            out.expires_in,
            state.auth_config.cookie_secure,
        ))
        .cookie_0_18(refresh_cookie(
            &out.refresh_token,
            out.refresh_expires_in,
            state.auth_config.cookie_secure,
        ))
        .cookie_0_18(csrf_cookie(
            &csrf_token,
            // See the matching note on the login response: the CSRF cookie
            // tracks the session, not the access token, or the refresh it
            // guards expires with the thing it exists to renew.
            out.refresh_expires_in,
            state.auth_config.cookie_secure,
        ))
        // See the matching comment on the login handler above — non-browser
        // SDKs capture the rotated CSRF token from this header.
        .insert_header((HEADER_CSRF, csrf_token.clone()))
        .json(RefreshSuccessResponse {
            expires_in: out.expires_in,
        }))
}

/// `POST /api/v1/auth/mfa/enroll`
#[utoipa::path(
    post,
    path = "/api/v1/auth/mfa/enroll",
    tag = "auth",
    responses(
        (status = 200, description = "MFA enrollment initiated", body = MfaEnrollResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "`authorization_denied`: a console sign-in is required; this token was minted for an OAuth2 client"),
    ),
    security(("bearer" = []))
)]
pub async fn enroll_mfa<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    // The caller's OWN account, so the tenant is the one the caller lives in,
    // never the one it is acting on — the same rule `change_password` below
    // spells out, and the same one `user_scope_tenant` names. Enrolling into
    // the selected tenant found no account to enrol.
    let out = state
        .auth_service
        .enroll_mfa(user.principal_tenant_id, user.user_id)
        .await?;
    Ok(HttpResponse::Ok().json(MfaEnrollResponse {
        secret_base32: out.secret_base32,
        totp_uri: out.totp_uri,
    }))
}

/// `POST /api/v1/auth/mfa/confirm`
///
/// Make the enrolled authenticator app the account's. Takes the current
/// password, and on an account that already has a second factor a proof of it
/// (`factor_proof`). Ends the account's other sessions and OAuth2 refresh
/// tokens, and mails the account.
#[utoipa::path(
    post,
    path = "/api/v1/auth/mfa/confirm",
    tag = "auth",
    request_body = MfaConfirmRequest,
    responses(
        (status = 200, description = "MFA confirmed", body = MfaConfirmResponse),
        (status = 400, description = "`validation_error`: `current_password` is missing (required for every factor, the first included; a directory account sends its directory password)"),
        (status = 401, description = "Unauthorized, a wrong TOTP code, a wrong `current_password`, or a `factor_proof` that is wrong, used or expired"),
        (status = 403, description = "`step_up_required` with `reason_code` `second_factor`: the account has a second factor and `factor_proof` is missing. `step_up_required` without one, or `step_up_unavailable`: the account has no password and confirms with a `step_up_token`, or cannot. `authorization_denied`: a console sign-in is required; this token was minted for an OAuth2 client"),
        (status = 500, description = "The authenticator is active, but ending the other sessions or revoking the refresh tokens failed"),
    ),
    security(("bearer" = []))
)]
pub async fn confirm_mfa<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    body: DeferredJson<MfaConfirmRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let body = read_or_return!(body);
    // SB-08 (audit lead N1) and its wave-3 review (H1): confirming adds a
    // factor, or replaces the confirmed one, so it needs the current password,
    // as a password change does — the FIRST factor included — and on an account
    // that has a factor, that one too (TA-30). The new code is looked at
    // between the two: a mistyped one spends neither the old factor's code nor
    // an attempt.
    let action = "enrol or replace an authenticator on your own account";
    let sent = SentProof {
        current_password: body.current_password.as_deref(),
        step_up_token: body.step_up_token.as_deref(),
        factor_proof: body.factor_proof.as_ref(),
    };
    let tenant_id = user.principal_tenant_id;
    let confirmation = factor_proof::present(&state, &user, sent, action).await?;
    confirmation.check_proof(&state, &user, action).await?;
    let enrolment = state
        .auth_service
        .verify_enrolment_code(tenant_id, user.user_id, &body.totp_code)
        .await?;
    let proven_step = confirmation.check_factor(&state, &user).await?;
    // G-5 (D-52): the new factor and the sessions that end with it are one
    // cause.
    with_cause(Some(InitiatingEntity::User), async {
        state
            .auth_service
            .confirm_enrolment(tenant_id, user.user_id, enrolment, proven_step)
            .await?;
        // G-5 (D-52): a TOTP authenticator was enrolled and confirmed.
        state
            .ssf
            .emitter
            .credential_changed(
                tenant_id,
                user.user_id,
                CredentialType::App,
                ChangeType::Create,
                InitiatingEntity::User,
                CredentialDetail::default(),
            )
            .await;
        mail_factor_changed(
            &state,
            tenant_id,
            user.user_id,
            FactorChange::AuthenticatorAdded,
            FactorChangedBy::Owner,
        )
        .await;
        factor_proof::end_other_sessions(&state, &user, tenant_id, user.user_id).await
    })
    .await?;
    Ok(HttpResponse::Ok().json(MfaConfirmResponse { mfa_enabled: true }))
}

/// `POST /api/v1/auth/mfa/verify`
#[utoipa::path(
    post,
    path = "/api/v1/auth/mfa/verify",
    tag = "auth",
    request_body = MfaVerifyRequest,
    responses(
        (status = 200, description = "MFA verified", body = LoginSuccessResponse),
        (status = 401, description = "Invalid TOTP code"),
    )
)]
#[allow(clippy::too_many_arguments)] // Actix DI extractors
pub async fn verify_mfa<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<MfaVerifyRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let b = body.into_inner();
    // SA-43: a wrong code accrues toward the account's lockout, metered on the
    // tenant's own policy as the password step is. The challenge names the
    // tenant; a token that does not decode is refused by `verify_mfa` itself,
    // and a settings lookup that fails meters on the deployment default
    // (`None`) rather than not at all.
    let lockout_policy = match state
        .auth_service
        .decode_mfa_challenge_ids(&b.challenge_token)
        .await
    {
        Ok((_user_id, tenant_id, org_id)) => {
            attribute_sign_in(&req, tenant_id, org_id);
            state
                .settings_repo
                .get_effective_settings(org_id, tenant_id)
                .await
                .ok()
                .map(|settings| settings.lockout)
        }
        Err(_) => None,
    };
    let input = VerifyMfaInput {
        challenge_token: b.challenge_token,
        totp_code: b.totp_code,
        ip_address: client_ip(&req),
        user_agent: user_agent(&req),
        lockout_policy,
    };

    let out = state.auth_service.verify_mfa(input).await?;
    cookie_response_from_output(
        &out,
        &state.auth_config,
        &state.user_repo,
        &state.tenant_repo,
        &state.org_repo,
    )
    .await
}

/// Q-10 / SA-05: an explicit audit row for a refused device sign-in, naming the
/// service account (actor), the failure outcome, its status and the reason.
/// Fire-and-forget: a failed append is logged, never turned into another error.
async fn append_device_refusal_audit<C: Connection + Clone>(
    state: &AppState<C>,
    req: &HttpRequest,
    tenant_id: Uuid,
    service_account_id: Uuid,
    reason: &str,
    status: &str,
) {
    use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
    use axiam_core::repository::AuditLogRepository;

    let entry = CreateAuditLogEntry {
        tenant_id,
        actor_id: service_account_id,
        actor_type: ActorType::ServiceAccount,
        action: "auth.device.refused".into(),
        resource_id: Some(service_account_id),
        outcome: AuditOutcome::Failure,
        ip_address: client_ip(req),
        metadata: Some(serde_json::json!({ "reason": reason, "status": status })),
        organization_id: None,
    };
    if let Err(error) = state.audit_repo.append(entry).await {
        tracing::error!(
            %tenant_id,
            %service_account_id,
            %error,
            "device auth: the refusal audit row could not be written"
        );
    }
}

/// The tenant and the service account a certificate sign-in is for, when both
/// may still sign in. A refusal for the account is audited here.
async fn admit_device<C: Connection + Clone>(
    req: &HttpRequest,
    state: &AppState<C>,
    cert_auth: &CertificateAuthenticated,
) -> Result<(Tenant, ServiceAccount), AxiamApiError> {
    // Resolve org_id from the tenant
    let tenant = state.tenant_repo.get_by_id(cert_auth.tenant_id).await?;

    // Attribute the audit row to the tenant the certificate proved, so a
    // refusal below is recorded under it rather than under a nil tenant.
    req.extensions_mut().insert(axiam_audit::AuditAttribution {
        tenant_id: cert_auth.tenant_id,
        org_id: tenant.organization_id,
    });

    // SA-13 (N16, D-3): a suspended tenant's devices get no token, however
    // valid the certificate and its account. The tenant is already loaded.
    if !axiam_core::models::tenant::tenant_accepts_principals(&tenant) {
        return Err(AxiamError::TenantSuspended.into());
    }

    // N5 / SA-05: the certificate binding says *which* service account this
    // device is, not that the account may still sign in. Disabling an account
    // only updates its status; the binding and the certificate stay usable, so
    // the status is checked here, as `client_credentials` and `network_decide`
    // do. A non-Active account (or one that cannot be loaded) is refused
    // without a token.
    const NOT_ACTIVE: &str = "the service account bound to this certificate is not active";
    let account = match state
        .service_account_repo
        .get_by_id(cert_auth.tenant_id, cert_auth.service_account_id)
        .await
    {
        Ok(account) => account,
        Err(error) => {
            // Q-10: a lookup failure (including a database outage) is still
            // answered 401, but is no longer silent.
            tracing::warn!(
                tenant_id = %cert_auth.tenant_id,
                service_account_id = %cert_auth.service_account_id,
                %error,
                "device auth: the bound service account could not be loaded; refusing"
            );
            append_device_refusal_audit(
                state,
                req,
                cert_auth.tenant_id,
                cert_auth.service_account_id,
                "service_account_lookup_failed",
                "unknown",
            )
            .await;
            return Err(AxiamApiError(AxiamError::AuthenticationFailed {
                reason: NOT_ACTIVE.into(),
            }));
        }
    };
    if account.status != UserStatus::Active {
        append_device_refusal_audit(
            state,
            req,
            cert_auth.tenant_id,
            cert_auth.service_account_id,
            "service_account_not_active",
            &format!("{:?}", account.status).to_lowercase(),
        )
        .await;
        return Err(AxiamApiError(AxiamError::AuthenticationFailed {
            reason: NOT_ACTIVE.into(),
        }));
    }
    Ok((tenant, account))
}

/// `POST /api/v1/auth/device`
///
/// Authenticate a device via its client certificate (mTLS).
/// The certificate must be bound to a service account.
#[utoipa::path(
    post,
    path = "/api/v1/auth/device",
    tag = "auth",
    responses(
        (status = 200, description = "Device authenticated. The access token is bound to \
                                     the presented certificate (RFC 8705 `cnf.x5t#S256`) \
                                     whenever AXIAM itself terminated the TLS handshake",
         body = DeviceAuthResponse),
        (status = 401, description = "The certificate is missing, unknown, untrusted, \
                                      expired, revoked, or bound to no service account. \
                                      A certificate bound to no principal identifies \
                                      nobody, so it is unauthenticated rather than \
                                      forbidden; the body says which case it was. Also \
                                      when a reactor refuses the sign-in, on \
                                      `login.post_auth` or `token.pre_issue`"),
    )
)]
pub async fn device_auth<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    let cert_auth = CertificateAuthenticated::extract::<C>(&req).await?;

    let (tenant, mut account) = admit_device(&req, &state, &cert_auth).await?;

    // H-152: the certificate is the credential, so this is a sign-in and it
    // mints a token: both events are asked, before the token exists.
    let verdict = match state
        .auth_service
        .intercept_device_sign_in(
            cert_auth.tenant_id,
            tenant.organization_id,
            account.id,
            &account.name,
            client_ip(&req).as_deref(),
            user_agent(&req).as_deref(),
        )
        .await
    {
        Ok(verdict) => verdict,
        Err(error) => {
            append_device_refusal_audit(
                &state,
                &req,
                cert_auth.tenant_id,
                cert_auth.service_account_id,
                "reactor_denied",
                "active",
            )
            .await;
            return Err(error.into());
        }
    };
    // The answers can take seconds: a suspension, a disable, or a certificate
    // revoked, expired or bound elsewhere in the meantime counts (B2).
    if verdict.asked {
        let still = match CertificateAuthenticated::extract::<C>(&req).await {
            Ok(now)
                if (now.certificate_id, now.service_account_id)
                    == (cert_auth.certificate_id, cert_auth.service_account_id) =>
            {
                Ok(())
            }
            Ok(_) => Err(AxiamApiError(AxiamError::AuthenticationFailed {
                reason: "the certificate was bound to another service account".into(),
            })),
            Err(error) => Err(error),
        };
        if let Err(error) = still {
            // A datastore failure says nothing about the certificate.
            if matches!(error.0, AxiamError::AuthenticationFailed { .. }) {
                append_device_refusal_audit(
                    &state,
                    &req,
                    cert_auth.tenant_id,
                    cert_auth.service_account_id,
                    "certificate_changed_while_waiting",
                    "active",
                )
                .await;
            }
            return Err(error);
        }
        (_, account) = admit_device(&req, &state, &cert_auth).await?;
    }
    // #1112: a token issued in the second of a secret rotation is refused.
    axiam_auth::machine::await_token_validity(&account).await?;

    // S-3 / DF-014: bind the token to the certificate that obtained it
    // (RFC 8705 §3.1). The device has just proved possession of a private key;
    // minting a bearer token on the strength of that proof and then never
    // referring to it again throws the proof away at the one moment it becomes
    // useful — a token read off the device's flash, or out of a log, would be
    // as good as the key. With the claim, `verify_token_binding` refuses it on
    // any connection that does not present the same certificate, which is
    // exactly the theft scenario.
    //
    // `None` where the certificate arrived through the trusted-proxy header:
    // see `CertificateAuthenticated::certificate_thumbprint`. Binding a token
    // AXIAM could not re-check would mint a credential AXIAM itself refuses.
    let cnf = cert_auth
        .certificate_thumbprint
        .as_deref()
        .map(CnfClaim::from_certificate_thumbprint);

    // FUNC-04 (D-09): mint a dedicated service-account token carrying
    // `sub_kind: "service_account"` so downstream handlers/audit can
    // distinguish SA tokens from user tokens. `sub` contains the
    // service_account_id. Service-account/device auth has no session
    // row — use random jti.
    let config = axiam_auth::tenant_config::config_for_tenant(
        Some(&state.tenant_settings),
        &state.auth_config,
        cert_auth.tenant_id,
    )
    .await;
    let access_token = AccessTokenSpec::service_account(
        cert_auth.service_account_id,
        cert_auth.tenant_id,
        tenant.organization_id,
        uuid::Uuid::new_v4().to_string(),
    )
    .cnf(cnf)
    .ext(verdict.ext)
    .issue(&config)
    .map_err(axiam_core::error::AxiamError::from)?;

    Ok(HttpResponse::Ok().json(DeviceAuthResponse {
        access_token,
        token_type: "Bearer".into(),
        expires_in: config.access_token_lifetime_secs,
    }))
}

/// `POST /api/v1/auth/mfa/setup/enroll`
///
/// Start MFA enrollment using a setup token (issued during login when
/// MFA is enforced but not yet configured).
#[utoipa::path(
    post,
    path = "/api/v1/auth/mfa/setup/enroll",
    tag = "auth",
    request_body = MfaSetupEnrollRequest,
    responses(
        (status = 200, description = "MFA enrollment initiated", body = MfaEnrollResponse),
        (status = 400, description = "This account already has an MFA factor — a \
                                      setup token adds the first one, never a second. \
                                      The same answer POST /auth/webauthn/setup/register/start \
                                      gives for the same reason."),
        (status = 401, description = "Invalid, expired or already used setup token"),
    )
)]
pub async fn setup_enroll_mfa<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<MfaSetupEnrollRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    // SA-43: the guard the WebAuthn setup twins use — the token is a setup
    // token, and the account has no factor yet, asked of
    // `MfaMethodService::available_method_types`, which sees the WebAuthn
    // credential rows as well as the TOTP secret.
    crate::handlers::webauthn::setup_token_registration_context(&state, &req, &body.setup_token)
        .await?;
    let out = state
        .auth_service
        .enroll_mfa_with_setup_token(&body.setup_token)
        .await?;
    Ok(HttpResponse::Ok().json(MfaEnrollResponse {
        secret_base32: out.secret_base32,
        totp_uri: out.totp_uri,
    }))
}

/// `POST /api/v1/auth/mfa/setup/confirm`
///
/// Confirm MFA enrollment and complete login using a setup token.
#[utoipa::path(
    post,
    path = "/api/v1/auth/mfa/setup/confirm",
    tag = "auth",
    request_body = MfaSetupConfirmRequest,
    responses(
        (status = 200, description = "MFA confirmed, login complete",
         body = LoginSuccessResponse),
        (status = 400, description = "This account already has an MFA factor — a \
                                      setup token adds the first one, never a second. \
                                      The same answer POST /auth/webauthn/setup/register/start \
                                      gives for the same reason."),
        (status = 401, description = "Invalid, expired or already used setup token / TOTP code"),
    )
)]
#[allow(clippy::too_many_arguments)] // Actix DI extractors
pub async fn setup_confirm_mfa<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<MfaSetupConfirmRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let b = body.into_inner();
    // SA-43: the same first-factor-only guard as `setup_enroll_mfa` and the
    // WebAuthn setup twins. A pending TOTP enrolment is not a factor, so the
    // confirmation of the enrolment this token started is still admitted.
    crate::handlers::webauthn::setup_token_registration_context(&state, &req, &b.setup_token)
        .await?;
    let spent = state
        .auth_service
        .store_totp_with_setup_token(&b.setup_token, &b.totp_code)
        .await?;
    // G-5 (D-52): the first factor of a forced enrolment, a TOTP authenticator.
    // Announced now that it is stored: the sign-in below may still be refused
    // (#1122).
    state
        .ssf
        .emitter
        .credential_changed(
            spent.tenant_id(),
            spent.user_id(),
            CredentialType::App,
            ChangeType::Create,
            InitiatingEntity::User,
            CredentialDetail::default(),
        )
        .await;
    mail_factor_changed(
        &state,
        spent.tenant_id(),
        spent.user_id(),
        FactorChange::AuthenticatorAdded,
        FactorChangedBy::AtSignIn,
    )
    .await;
    let out = state
        .auth_service
        .complete_totp_setup_login(spent, client_ip(&req), user_agent(&req))
        .await?;

    cookie_response_from_output(
        &out,
        &state.auth_config,
        &state.user_repo,
        &state.tenant_repo,
        &state.org_repo,
    )
    .await
}

/// The request's CSRF token, when a cookie session asks and the cookie holds a
/// value AXIAM issues.
fn session_csrf_token(req: &HttpRequest) -> Option<String> {
    let access = req.cookie_0_18(COOKIE_ACCESS);
    // The cookie wins over an `Authorization` header, so a request that
    // carries it was authenticated by it.
    if !matches!(
        access_token_carrier(access.as_ref().map(|c| c.value()), None),
        Some((Carrier::Cookie, _))
    ) {
        return None;
    }
    req.cookie_0_18(COOKIE_CSRF)
        .map(|c| c.value().to_owned())
        .filter(|value| is_csrf_token(value))
}

/// `GET /api/v1/auth/me`
///
/// Returns the authenticated user's profile. For a cookie session the answer
/// also carries `X-CSRF-Token`, the value of the `axiam_csrf` cookie: a page on
/// another origin of the CORS list cannot read the cookie, and has no other way
/// to learn the token after a reload.
#[utoipa::path(
    get,
    path = "/api/v1/auth/me",
    tag = "auth",
    responses(
        (status = 200, description = "Authenticated user info", body = MeResponse,
         headers(("X-CSRF-Token" = String,
                  description = "The CSRF token of the session; cookie sessions only"))),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer" = []))
)]
#[allow(clippy::too_many_arguments)] // Actix DI extractors
pub async fn me<C: Connection + Clone>(
    http_req: HttpRequest,
    user: AuthenticatedUser,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    // The caller's own record lives in the tenant it INHABITS, never the one it
    // is acting on. For an organization-level principal with a child tenant
    // selected these differ, and looking the account up in the selected tenant
    // found nothing — so `/auth/me` answered 401 and the admin UI logged the
    // administrator out the moment they switched tenant.
    let principal_tenant_id = user.principal_tenant_id;
    let u = state
        .user_repo
        .get_by_id(principal_tenant_id, user.user_id)
        .await
        .map_err(|_| AxiamError::AuthenticationFailed {
            reason: "user not found".into(),
        })?;

    // Effective permissions = union of action strings across every role assigned
    // to the caller (direct + via group membership), read from the tenant whose
    // grants apply — which `AccessRequest::assignment_tenant_id` defines as the
    // tenant the caller inhabits, not the one being acted upon.
    //
    // Across a tenant boundary only *global* assignments carry, mirroring
    // `axiam_authz::engine::global_role_ids` exactly. This array is only a UI
    // hint — the server enforces every action independently — but a hint that
    // disagrees with the enforcement is worse than none: reading grants from the
    // selected tenant returned an empty set for every organization-level
    // administrator that switched tenant, so the UI hid every control for
    // actions the server would in fact have allowed.
    let crosses_tenant_boundary = user.tenant_id != principal_tenant_id;
    let assignments = state
        .role_repo
        .get_user_role_assignments(principal_tenant_id, user.user_id)
        .await?;

    let mut actions: BTreeSet<String> = BTreeSet::new();
    let mut is_super_admin = false;
    let mut seen_roles: BTreeSet<Uuid> = BTreeSet::new();
    for assignment in &assignments {
        // An assignment naming the tenants it reaches contributes only in
        // those — when a tenant is actually named. Filtered against the tenant
        // being ACTED ON, exactly as `axiam_authz::engine` does, because this
        // list is a UI hint and a hint that disagrees with the enforcement is
        // worse than none, which is the rule the block below already turns on.
        //
        // With no tenant selected there is nothing to disagree with, and this
        // question changes. `user.tenant_id` is then the organization's own
        // reserved tenant, which a scope of `[alpha]` does not name, so
        // filtering here answered with an EMPTY permission set: an account that
        // is a super-admin of two tenants was told it may do nothing anywhere,
        // and the admin console drew nothing at all for it.
        //
        // What this array documents at organization scope is the account's
        // reach — every action that applies somewhere it can act — which is
        // what `tenant-scoped-reach.spec.ts` asserts in those words. An
        // unrestricted assignment applies here; a restricted one applies in the
        // tenants it names. Both belong in the answer, and neither claims the
        // account may act on the organization: `require_organization_principal`
        // refuses that on standing, and the wildcard below is withheld from a
        // restricted account for exactly this reason.
        if crosses_tenant_boundary && !assignment.reaches_tenant(user.tenant_id) {
            continue;
        }
        if crosses_tenant_boundary
            && !(assignment.role.is_global && assignment.resource_id.is_none())
        {
            continue;
        }
        if !seen_roles.insert(assignment.role.id) {
            continue;
        }
        if assignment.role.name == "super-admin" {
            is_super_admin = true;
        }
        let perms = state
            .permission_repo
            .get_role_permissions(principal_tenant_id, assignment.role.id)
            .await?;
        for p in perms {
            actions.insert(p.action);
        }
    }

    let mut permissions: Vec<String> = actions.into_iter().collect();
    if is_super_admin {
        // B-09: the wildcard short-circuits client-side `can()` checks (per
        // UI-SPEC), and it is only TRUE for a super-admin whose own record
        // lives in the organization scope.
        //
        // A tenant's `super-admin` role is named the same but does not reach
        // organization-level actions: `require_organization_principal` refuses
        // them whatever the role carries, and since the B-04 follow-up they are
        // not even granted. Emitting `*` for such a principal makes the admin
        // UI render "New Organization", the CA-management actions and the
        // tenant lifecycle controls to somebody the server will answer 403 —
        // which is the first half of `claude_dev/E2E-TESTS.md` §2's defect pair, and
        // exactly what the comment above this block warns against: "a hint that
        // disagrees with the enforcement is worse than none".
        //
        // Without the wildcard the explicit `actions` list is the honest
        // answer, and it is now a complete one: a tenant super-admin is granted
        // every permission that applies to its tenant, so `can()` keeps
        // answering yes to everything it should.
        //
        // An unresolvable tenant drops the wildcard rather than keeping it. The
        // cost of being wrong that way is a control hidden from someone who
        // could have used it; the other way is a control offered to someone the
        // server refuses, which is the defect being closed.
        let organization_level = state
            .tenant_repo
            .get_by_id(principal_tenant_id)
            .await
            .map(|t| t.is_organization_scope())
            .unwrap_or(false);
        // ...and only for one whose roles are not confined to particular
        // tenants of it. A restricted account is refused every
        // organization-level action by `require_organization_principal`, so
        // `*` would put us straight back in the B-09 shape this block exists to
        // avoid: a UI rendering the organization's controls to somebody the
        // server answers 403. Its explicit action list is the honest answer,
        // and it is complete for the tenants the account can actually reach.
        let unrestricted = !axiam_core::models::role::tenant_reach_of(&assignments).is_restricted();
        if organization_level && unrestricted {
            permissions.insert(0, "*".to_string());
        }
    }

    // D-14/D-15: resolve tenant_slug/org_slug strictly from the authenticated
    // user's own tenant_id (never request input — T-26-05-01). `.ok()`-guarded
    // so a lookup failure degrades to `None` instead of failing `/me`
    // (T-26-05-02).
    let tenant = state.tenant_repo.get_by_id(user.tenant_id).await.ok();
    let tenant_slug = tenant.as_ref().map(|t| t.slug.clone());
    let org_slug = match tenant.as_ref() {
        Some(t) => state
            .org_repo
            .get_by_id(t.organization_id)
            .await
            .ok()
            .map(|o| o.slug),
        None => None,
    };

    let opaque = match tenant.as_ref() {
        Some(t) => state
            .settings_repo
            .get_effective_settings(t.organization_id, user.tenant_id)
            .await
            .ok()
            .map(|s| s.opaque),
        None => None,
    };

    // From the tenant the caller *lives in*, not the one it is acting on. An
    // organization-level principal acting on `tenant-a` is still
    // organization-level, and a UI told otherwise would hide the selector that
    // got it there.
    let principal_tenant = state.tenant_repo.get_by_id(principal_tenant_id).await.ok();

    let mut response = HttpResponse::Ok();
    // The answer is personal and may carry the token: it is not to be stored.
    response.insert_header((header::CACHE_CONTROL, "no-store"));
    if let Some(token) = session_csrf_token(&http_req) {
        response.insert_header((HEADER_CSRF, token));
    }

    Ok(response.json(MeResponse {
        user: LoginUserInfo {
            id: user.user_id,
            username: u.username,
            email: u.email,
            tenant_id: user.tenant_id,
            tenant_slug,
            tenant_name: tenant.as_ref().map(|t| t.name.clone()),
            org_slug,
            organization_level: principal_tenant
                .as_ref()
                .is_some_and(axiam_core::models::tenant::Tenant::is_organization_scope),
            principal_tenant_id,
            principal_tenant_slug: principal_tenant.as_ref().map(|t| t.slug.clone()),
            org_id: tenant.as_ref().map(|t| t.organization_id),
            reachable_tenant_ids: match axiam_core::models::role::tenant_reach_of(&assignments) {
                axiam_core::models::role::TenantReach::Unrestricted => None,
                axiam_core::models::role::TenantReach::Restricted(tenants) => {
                    Some(tenants.into_iter().collect())
                }
            },
        },
        permissions,
        opaque,
    }))
}

/// `POST /api/v1/users/{user_id}/reset-mfa`
///
/// Reset MFA for a user — evicts **every** factor: the WebAuthn credentials
/// as well as the TOTP secret, clears `mfa_enabled`, and revokes all existing
/// sessions (T-34). Requires `users:admin` (caller must be in the same
/// tenant), or that the caller is the target.
///
/// A caller resetting their **own** account is refused with `403
/// mfa_enforced` where their tenant's effective policy enforces MFA (D-1,
/// T-267): the reset is otherwise the one self-service path below the floor
/// an administrator set. `users:admin` is unaffected — an administrator
/// resetting a locked-out user is what the endpoint exists for.
///
/// **The person's own act (SR4-1).** On the caller's own account a token AXIAM
/// minted for an OAuth2 client is refused `403`; an administrator acting on
/// another user keeps accepting one.
///
/// The way back for a person who lost the only factor: an administrator needs
/// no proof of it, the person does. The account is mailed.
#[utoipa::path(
    post,
    path = "/api/v1/users/{user_id}/reset-mfa",
    tag = "users",
    params(
        ("user_id" = Uuid, Path, description = "Target user ID"),
    ),
    request_body(
        content = Option<StepUpRequest>,
        description = "On the caller's OWN account: the current password (SB-08) and a \
                       proof of a second factor. An administrator resetting another \
                       user sends no body."
    ),
    responses(
        (status = 204, description = "MFA reset successful"),
        (status = 400, description = "`validation_error`: the caller is resetting their own account and `current_password` is missing"),
        (status = 401, description = "Unauthorized, or a wrong `current_password` or `factor_proof` on the caller's own account"),
        (
            status = 403,
            description = "Forbidden — cross-tenant access, \
                           `step_up_required` with `reason_code` `second_factor`: \
                           the caller is resetting their own account without a \
                           `factor_proof`, `mfa_enforced`: \
                           the caller is resetting their own account and their \
                           tenant enforces MFA, so only an administrator may \
                           reset it, or `authorization_denied`: the caller is \
                           resetting their own account with a token minted for an \
                           OAuth2 client (a console sign-in is required)"
        ),
        (status = 404, description = "User not found"),
        (status = 500, description = "The reset did not complete: a step (removing the \
                                      factors, ending the user's sessions, revoking their \
                                      OAuth2 refresh tokens) failed after the steps before \
                                      it. Every step is idempotent, so repeating the request \
                                      completes the reset; a caller resetting their own \
                                      account whose sessions were already ended signs in \
                                      again first"),
    ),
    security(("bearer" = []))
)]
pub async fn reset_mfa<C: Connection + Clone>(
    caller: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: DeferredJson<StepUpRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let target_user_id = path.into_inner();
    if is_own_resource(&caller, target_user_id) {
        // SR4-1 "Own account only": resetting one's own factors is the person's
        // own act, so a token minted for an OAuth2 client is refused; an
        // administrator acting on another user (the `else` arm) is not.
        caller.require_console_sign_in()?;
        // D-1 / T-267. The reset is the one self-service path that takes an
        // account *below* the floor its tenant sets: sessions are revoked, but
        // the next password login hands out a setup token and whoever holds
        // the password enrols a factor of their choosing. The per-method
        // delete already refuses to remove the last factor
        // (`MfaCannotRemoveLastMethod`); this is the same rule, stated for the
        // operation that removes all of them at once.
        //
        // From the tenant the caller *lives in*, never the one they are acting
        // on — the same rule `start_registration` explains at
        // `handlers/webauthn.rs`, and for the same reason: this is a fact
        // about the caller's own account, and an organization-level principal
        // with a child tenant selected in the admin UI would otherwise be
        // measured against a policy that does not bind them.
        //
        // The error is propagated rather than defaulted to "not enforced": a
        // settings read that fails must not be the way the floor is escaped.
        let scope = caller.principal_tenant_id;
        let tenant = state.tenant_repo.get_by_id(scope).await?;
        let settings = state
            .settings_repo
            .get_effective_settings(tenant.organization_id, scope)
            .await?;
        if settings.mfa.mfa_enforced {
            return Err(AxiamError::MfaEnforced.into());
        }
        // SB-08 (audit lead N1): removing every factor at once is the
        // strongest change a session can make to how the account is signed
        // into, so it needs the current password, as a password change does,
        // and a factor (TA-30). Whoever lost theirs asks an administrator.
        let body = read_optional_or_return!(body)
            .map(web::Json::into_inner)
            .unwrap_or_default();
        factor_proof::require(
            &state,
            &caller,
            body.proof(),
            "reset the MFA methods of your own account",
        )
        .await?;
    } else {
        RequirePermission::new("users:admin", Uuid::nil())
            .check(&caller, authz.get_ref().as_ref())
            .await?;
    }
    let tenant_id = user_scope_tenant(&caller, target_user_id);
    let initiator = if is_own_resource(&caller, target_user_id) {
        InitiatingEntity::User
    } else {
        InitiatingEntity::Admin
    };
    // G-5 (D-52): the TOTP secret is removed, the passkeys are removed, and
    // every session of the account goes with them — one cause, one `txn`.
    // D-N40 (#841): and every OAuth2 refresh token of the account, which
    // `reset_mfa` revokes as a password reset does; a failure is a `500`.
    with_cause(Some(initiator), async {
        use axiam_core::repository::WebauthnCredentialRepository as _;
        // Read before the reset: whether a TOTP authenticator is about to go.
        let had_totp = state
            .user_repo
            .get_by_id(tenant_id, target_user_id)
            .await
            .map(|u| u.mfa_enabled && u.mfa_secret.is_some())
            .unwrap_or(false);
        let removed_passkeys = state
            .webauthn
            .webauthn_credential_repo
            .list_by_user(tenant_id, target_user_id)
            .await
            .unwrap_or_default();
        state
            .mfa_method_service
            .reset_mfa(tenant_id, target_user_id)
            .await?;
        if had_totp {
            state
                .ssf
                .emitter
                .credential_changed(
                    tenant_id,
                    target_user_id,
                    CredentialType::App,
                    ChangeType::Delete,
                    initiator,
                    CredentialDetail::default(),
                )
                .await;
        }
        for credential in &removed_passkeys {
            state
                .ssf
                .emitter
                .credential_changed(
                    tenant_id,
                    target_user_id,
                    crate::handlers::webauthn::fido2_credential_type(&credential.credential_type),
                    ChangeType::Delete,
                    initiator,
                    CredentialDetail {
                        fido2_aaguid: credential.aaguid.map(|a| a.to_string()),
                    },
                )
                .await;
        }
        let by = if initiator == InitiatingEntity::User {
            FactorChangedBy::Owner
        } else {
            FactorChangedBy::Administrator
        };
        mail_factor_changed(
            &state,
            tenant_id,
            target_user_id,
            FactorChange::AllRemoved,
            by,
        )
        .await;
        Ok::<(), AxiamApiError>(())
    })
    .await?;
    Ok(HttpResponse::NoContent().finish())
}

/// `POST /api/v1/auth/password/change`
///
/// Change the authenticated user's password. Requires the current password for
/// re-verification (T-04-21: guards against session-hijack pivot). On success,
/// all other sessions and OAuth2 refresh tokens are revoked; the caller's
/// current session is preserved (D-14, D-15).
///
/// Returns 204 on success, 401 on wrong current password, 422 on policy
/// violation, 503 when the password-hash gate is saturated. A wrong current
/// password counts toward the account's lockout like a failed sign-in, and
/// while the account is locked out the right one is answered 401 too (H-003).
#[utoipa::path(
    post,
    path = "/api/v1/auth/password/change",
    tag = "auth",
    request_body = ChangePasswordRequest,
    responses(
        (status = 204, description = "Password changed; other sessions revoked"),
        (status = 401, description = "Wrong current password, which counts toward the account's lockout like a failed sign-in; any current password while that lockout runs; or unauthenticated"),
        (status = 403, description = "`authorization_denied`: a console sign-in is required; this token was minted for an OAuth2 client"),
        (status = 422, description = "New password violates policy"),
        (status = 429, description = "`rate_limit_exceeded`: the per-address limiter; honour `Retry-After`"),
        (status = 503, description = "`service_unavailable`: the password-hash gate gave no permit within the bounded wait. Retry later"),
    ),
    security(("bearer" = []))
)]
#[allow(clippy::too_many_arguments)] // Actix DI extractors
pub async fn change_password<C: Connection + Clone>(
    http_req: HttpRequest,
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    body: DeferredJson<ChangePasswordRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    use axiam_core::repository::{SettingsRepository, TenantRepository};

    let body = read_or_return!(body);
    // DoS guard: reject oversized new-password before any crypto work.
    if body.new_password.len() > 1024 {
        return Err(axiam_core::error::AxiamError::Validation {
            message: "new_password exceeds maximum length of 1024 bytes".into(),
        }
        .into());
    }

    // The caller's OWN account, so every tenant below is the one the caller
    // lives in — never the one it is acting on.
    //
    // They are the same value for every ordinary principal and differ only for
    // an organization-level one that has selected a child tenant in the admin
    // UI, which sends `X-Axiam-Tenant` on every subsequent request. Reading the
    // acting tenant here looked the account up in the selected tenant, found
    // nothing, and failed the password change — with no visible cause, because
    // the only thing that had changed was which row of the tenant switcher was
    // highlighted. It would also have written the OPAQUE record into the wrong
    // tenant had the lookup succeeded, which is the same defect the record's own
    // tenant check catches at user creation.
    let tenant_id = user.principal_tenant_id;
    let tenant = state.tenant_repo.get_by_id(tenant_id).await?;
    let settings = state
        .settings_repo
        .get_effective_settings(tenant.organization_id, tenant_id)
        .await?;

    // Validate the record BEFORE the password is changed. Doing it after would
    // leave a window where the Argon2id hash has moved on but the OPAQUE
    // record still answers to the old password — a user who is mid-migration
    // would then be able to log in with two different passwords depending on
    // which endpoint they used.
    let enrolled = crate::handlers::opaque_enrollment::validate_enrollment(
        &state,
        &settings.opaque,
        tenant_id,
        body.opaque.as_ref(),
    )?;

    // G-5 (D-52): the password change revokes the account's other sessions; the
    // `credential-change` and those `session-revoked` events are one cause.
    with_cause(Some(InitiatingEntity::User), async {
        // SA-06 / N7 (SR4-2): the new OPAQUE record, if any, is written by the
        // same transaction as the hash, so a concurrent credential write cannot
        // land between them.
        //
        // QR13-2: `Err` means the credential was NOT written. `Ok(Some(_))`
        // means it was and revoking the other sessions failed afterwards; the
        // credential-change event goes out all the same and the error is
        // answered after it, as a password reset does.
        let revocation = state
            .auth_service
            .change_password_reporting_revocation(
                tenant_id,
                user.user_id,
                user.session_id,
                &body.current_password,
                &body.new_password,
                &settings.password_policy(),
                &state.password_history_repo,
                Some(&state.http_client),
                enrolled,
                Some(&settings.lockout),
            )
            .await?;

        state
            .ssf
            .emitter
            .credential_changed(
                tenant_id,
                user.user_id,
                CredentialType::Password,
                ChangeType::Update,
                InitiatingEntity::User,
                CredentialDetail::default(),
            )
            .await;
        mail_password_changed(&state, tenant_id, user.user_id, PasswordChangedBy::Owner).await;
        match revocation {
            Some(error) => {
                crate::handlers::password_reset::record_credential_written_revocation_failed(
                    &http_req,
                    user.user_id,
                );
                Err(AxiamApiError::from(error))
            }
            None => Ok::<(), AxiamApiError>(()),
        }
    })
    .await?;

    Ok(HttpResponse::NoContent().finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_user_info(tenant_slug: Option<String>, org_slug: Option<String>) -> LoginUserInfo {
        LoginUserInfo {
            id: Uuid::nil(),
            username: "alice".into(),
            email: "alice@example.com".into(),
            tenant_id: Uuid::nil(),
            tenant_slug: tenant_slug.clone(),
            tenant_name: tenant_slug.clone(),
            org_slug,
            organization_level: false,
            principal_tenant_id: Uuid::nil(),
            principal_tenant_slug: tenant_slug,
            org_id: Some(Uuid::nil()),
            reachable_tenant_ids: None,
        }
    }

    /// 26-05 (D-14): when slug resolution succeeds, both fields serialize
    /// into the JSON body so the frontend can restore tenant context after
    /// a hard reload.
    #[test]
    fn login_user_info_serializes_slugs_when_present() {
        let info = sample_user_info(Some("acme-tenant".into()), Some("acme-org".into()));
        let value = serde_json::to_value(&info).expect("serializable");

        assert_eq!(value["tenant_slug"], "acme-tenant");
        assert_eq!(value["org_slug"], "acme-org");
    }

    /// 26-05 (D-15): when slug resolution degrades to `None` (lookup
    /// failure), the keys are omitted entirely rather than serialized as
    /// `null` — this is what lets `/auth/me` and the fresh-login response
    /// stay valid and be read defensively by the frontend without ever
    /// failing the call.
    #[test]
    fn login_user_info_omits_slugs_when_absent() {
        let info = sample_user_info(None, None);
        let value = serde_json::to_value(&info).expect("serializable");
        let obj = value.as_object().expect("object");

        assert!(
            !obj.contains_key("tenant_slug"),
            "tenant_slug should be omitted, not null"
        );
        assert!(
            !obj.contains_key("tenant_name"),
            "tenant_name should be omitted, not null"
        );
        assert!(
            !obj.contains_key("org_slug"),
            "org_slug should be omitted, not null"
        );
    }
}
