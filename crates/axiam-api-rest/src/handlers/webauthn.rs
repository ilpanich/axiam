//! WebAuthn passkey registration and authentication endpoints.

use actix_web::{HttpRequest, HttpResponse, web};
use axiam_core::models::session::{Amr, AuthenticationEvidence};
use axiam_core::models::webauthn_credential::WebauthnCredentialType;
use axiam_core::repository::{
    MdsRepository, SettingsRepository, WebauthnAttestationPolicyRepository,
};
use axiam_oauth2::ssf::InitiatingEntity;
use serde::{Deserialize, Serialize};
use surrealdb::Connection;
use uuid::Uuid;
use webauthn_rs_proto::{
    CreationChallengeResponse, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse,
};

use crate::error::AxiamApiError;
use crate::extractors::auth::ConsoleSignIn;
use crate::extractors::body::DeferredJson;
use crate::extractors::client_info::{client_ip, user_agent};
use crate::middleware::csrf::{
    HEADER_CSRF, access_cookie, csrf_cookie, generate_csrf_token, refresh_cookie,
};
use crate::read_or_return;
use crate::ssf_emitter::with_cause;
use crate::state::AppState;

use super::factor_notice::{FactorChange, FactorChangedBy, mail_factor_changed};
use super::factor_proof::{self, FactorProof, SentProof};

// -------------------------------------------------------------------
// Request / response types
// -------------------------------------------------------------------

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct StartRegistrationResponse {
    #[schema(value_type = Object)]
    pub challenge: CreationChallengeResponse,
    pub state_token: String,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct FinishRegistrationRequest {
    pub state_token: String,
    pub credential_name: String,
    #[schema(value_type = Object)]
    pub response: RegisterPublicKeyCredential,
    /// The caller's current password. Required to register any passkey or
    /// security key, the first included, so a signed-in session alone cannot
    /// plant one (SB-08). A directory account sends its directory password.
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

impl std::fmt::Debug for FinishRegistrationRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FinishRegistrationRequest")
            .field("state_token", &self.state_token)
            .field("credential_name", &self.credential_name)
            .field("response", &self.response)
            .field(
                "current_password",
                &self.current_password.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}

/// Body of `POST /api/v1/auth/webauthn/setup/register/start`.
///
/// The setup token is the **only** credential: this endpoint takes no session,
/// exactly as `POST /auth/mfa/setup/enroll` takes none (contract §25.2 rule 1).
/// A caller in the middle of a forced first-login enrolment has no session to
/// present — that is the situation the token exists for.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct SetupRegisterStartRequest {
    pub setup_token: String,
}
axiam_core::redacted_debug!(SetupRegisterStartRequest);

/// Body of `POST /api/v1/auth/webauthn/setup/register/finish`.
///
/// [`FinishRegistrationRequest`] plus the setup token, for the same reason:
/// there is no session to identify the account with.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct SetupRegisterFinishRequest {
    pub setup_token: String,
    pub state_token: String,
    pub credential_name: String,
    #[schema(value_type = Object)]
    pub response: RegisterPublicKeyCredential,
}
axiam_core::redacted_debug!(SetupRegisterFinishRequest);

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CredentialResponse {
    pub id: Uuid,
    pub credential_id: String,
    pub name: String,
    pub credential_type: WebauthnCredentialType,
    pub created_at: String,
    pub last_used_at: Option<String>,
    /// The signature algorithm, by name (`ES256`, `EdDSA`, `RS256`, …; an open
    /// set).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub algorithm: Option<String>,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct StartAuthenticationRequest {
    pub challenge_token: String,
}
axiam_core::redacted_debug!(StartAuthenticationRequest);

/// Body of `POST /api/v1/auth/webauthn/authenticate/discoverable/start`.
///
/// There is no `challenge_token` here, and that is the whole point: a
/// usernameless ceremony has no prior login step to carry one. What it does
/// need is the workspace, because a discoverable credential still has to be
/// resolved inside one tenant's isolation boundary. Slugs and UUIDs are both
/// accepted, matching `POST /api/v1/auth/login` — including what naming no
/// tenant means: the organization's own reserved scope, where
/// organization-level principals live.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct StartDiscoverableAuthenticationRequest {
    #[serde(default)]
    pub org_id: Option<Uuid>,
    #[serde(default)]
    pub org_slug: Option<String>,
    /// Omit both tenant fields — or send an empty slug — for the
    /// organization's own scope.
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
    #[serde(default)]
    pub tenant_slug: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct StartAuthenticationResponse {
    #[schema(value_type = Object)]
    pub challenge: RequestChallengeResponse,
    pub state_token: String,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct FinishAuthenticationRequest {
    pub state_token: String,
    #[schema(value_type = Object)]
    pub response: PublicKeyCredential,
}
axiam_core::redacted_debug!(FinishAuthenticationRequest);

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct WebauthnLoginResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub session_id: Uuid,
    pub expires_in: u64,
}

// -------------------------------------------------------------------
// Helpers
// -------------------------------------------------------------------

/// Build the response for a completed WebAuthn sign-in.
///
/// Both passkey ceremonies end here, and both are **primary authentication** —
/// the same thing `POST /api/v1/auth/login` is — so they must leave the caller
/// in the same state that endpoint does.
///
/// They did not. Until this helper existed, the two `authenticate/*/finish`
/// handlers answered with the token pair in the JSON body and set no cookies at
/// all, which made a browser passkey sign-in impossible to complete: the admin
/// UI runs the ceremony, then calls `GET /api/v1/auth/me` to hydrate the
/// session, and that endpoint reads `axiam_access` from a cookie that had never
/// been set. The ceremony succeeded, the session existed server-side, and the
/// user was bounced back to the login page. `POST /api/v1/auth/refresh` was
/// unreachable for the same reason (it reads the refresh token from
/// `axiam_refresh`, never from a body), and every state-changing call after it
/// would have failed CSRF, there being no `axiam_csrf` to echo.
///
/// So this emits the same `Set-Cookie` set and the same `X-CSRF-Token`
/// header as `cookie_response_from_output`, the password path's builder — four
/// cookies since W3, because a passkey sign-in is a browser sign-in and must
/// leave the browser able to use `/oauth2/authorize`'s login hop. A passkey
/// user who could sign in but not authorize a `browser_sso` relying party would
/// be the same class of bug this helper was written to fix, one endpoint along.
///
/// **The body keeps its tokens.** They are what a non-browser client uses —
/// CONTRACT.md §24 has the SDKs adopt them directly rather than digging a value
/// back out of a cookie jar — and dropping them to "match login exactly" would
/// break every such caller for a symmetry nobody asked for. Adding cookies
/// beside an unchanged body is additive on the wire: a client that reads only
/// the body sees no difference.
fn webauthn_session_response(
    config: &axiam_auth::config::AuthConfig,
    tenant_id: Uuid,
    out: axiam_auth::LoginOutput,
) -> HttpResponse {
    let csrf_token = generate_csrf_token();

    let mut response = HttpResponse::Ok();
    // W3 (plan §4.0): the OP browser session, on the same terms as the
    // password path — `Max-Age` is the session's, not the access token's.
    // T23.1.8 (D-11): one copy per path `op_session_cookies` names for the
    // session's own tenant — the tenant the ceremony authenticated in.
    for cookie in crate::middleware::csrf::op_session_cookies(
        &out.browser_session_token,
        out.refresh_expires_in,
        tenant_id,
        config,
    ) {
        response.cookie_0_18(cookie);
    }
    response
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
            // Session lifetime, not access-token lifetime — see the note in
            // `handlers::auth`'s login response.
            out.refresh_expires_in,
            config.cookie_secure,
        ))
        // CONTRACT.md §3 "Non-browser SDKs" — same reason as the password
        // path: a cookie jar is awkward to read one value out of, so the
        // freshly-minted CSRF token is echoed as a header too. No new
        // disclosure; `axiam_csrf` is not httpOnly and carries the same value.
        .insert_header((HEADER_CSRF, csrf_token))
        .json(WebauthnLoginResponse {
            access_token: out.access_token,
            refresh_token: out.refresh_token,
            session_id: out.session_id,
            expires_in: out.expires_in,
        })
}

/// Extract tenant_id from an unverified JWT state token by
/// base64-decoding the payload segment.  This is safe because the
/// token will be fully verified by `WebauthnService::finish_authentication`;
/// we only peek to route the request to the correct tenant scope.
fn peek_tenant_id(state_token: &str) -> Result<Uuid, AxiamApiError> {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let parts: Vec<&str> = state_token.split('.').collect();
    if parts.len() != 3 {
        return Err(AxiamApiError(
            axiam_core::error::AxiamError::AuthenticationFailed {
                reason: "invalid state token".into(),
            },
        ));
    }

    let payload = URL_SAFE_NO_PAD.decode(parts[1]).map_err(|_| {
        AxiamApiError(axiam_core::error::AxiamError::AuthenticationFailed {
            reason: "invalid state token payload".into(),
        })
    })?;

    #[derive(Deserialize)]
    struct Peek {
        tenant_id: String,
    }

    let peek: Peek = serde_json::from_slice(&payload).map_err(|_| {
        AxiamApiError(axiam_core::error::AxiamError::AuthenticationFailed {
            reason: "invalid state token claims".into(),
        })
    })?;

    peek.tenant_id.parse().map_err(|_| {
        AxiamApiError(axiam_core::error::AxiamError::AuthenticationFailed {
            reason: "invalid tenant_id in state token".into(),
        })
    })
}

/// Attribute a finishing ceremony to the tenant its state token names, once the
/// token's signature has verified — not [`peek_tenant_id`], which reads it
/// unverified.
fn attribute_ceremony<C: Connection + Clone>(
    state: &AppState<C>,
    req: &HttpRequest,
    state_token: &str,
) {
    if let Some((tenant_id, org_id)) = state
        .webauthn
        .webauthn_service
        .verified_state_scope(state_token)
    {
        crate::handlers::auth::attribute_sign_in(req, tenant_id, org_id);
    }
}

// -------------------------------------------------------------------
// Handlers
// -------------------------------------------------------------------

/// `POST /api/v1/auth/webauthn/register/start`
///
/// Begin a WebAuthn passkey registration ceremony for the
/// authenticated user.
///
/// X3 wave 3: routes through
/// [`WebauthnService::start_registration_for_policy`], resolving the
/// tenant's [`WebauthnAttestationPolicy`](axiam_core::models::webauthn_policy::WebauthnAttestationPolicy)
/// first (an absent row is `WebauthnAttestationPolicy::default()` — `mode:
/// none`, today's behavior unchanged). This is the single call-site switch
/// that makes attestation enforcement live: calling
/// [`WebauthnService::start_registration`] directly here would silently
/// downgrade every tenant to the unattested ceremony regardless of policy.
#[utoipa::path(
    post,
    path = "/api/v1/auth/webauthn/register/start",
    tag = "webauthn",
    responses(
        (status = 200, description = "Registration challenge",
         body = StartRegistrationResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "`authorization_denied`: a console sign-in is required; this token was minted for an OAuth2 client"),
        (status = 503, description = "Attestation policy requires attestation but no \
            FIDO metadata is available (W2-D3 fail-closed)"),
    ),
    security(("bearer" = []))
)]
pub async fn start_registration<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    let user_name = user.user_id.to_string();
    // Registration is about the CALLER'S OWN account, so every tenant here is
    // the one the caller lives in — never the one it is acting on. They differ
    // only for an organization-level principal that has selected a child tenant
    // in the admin UI, and reading the selected one enrolled the credential
    // against a tenant that holds no such account. The attestation policy is
    // read from the same tenant for the same reason: the policy that governs a
    // credential is the policy of the tenant the credential is stored in.
    let scope = user.principal_tenant_id;
    let policy = state
        .webauthn
        .webauthn_attestation_policy_repo
        .get_by_tenant(scope)
        .await?
        .unwrap_or_default();

    // The user-verification policy is read from the same tenant, for the same
    // reason as the attestation policy above: the policy that governs a
    // credential is the policy of the tenant the credential is stored in.
    let user_verification = state
        .settings_repo
        .get_effective_settings(user.org_id, scope)
        .await?
        .webauthn
        .webauthn_user_verification;

    let (challenge, state_token) = state
        .webauthn
        .webauthn_service
        .start_registration_for_policy(
            scope,
            user.org_id,
            user.user_id,
            &user_name,
            &policy,
            user_verification,
            &state.webauthn.attestation_metadata_source,
            &state.webauthn.attestation_ca_cache,
        )
        .await?;

    Ok(HttpResponse::Ok().json(StartRegistrationResponse {
        challenge,
        state_token,
    }))
}

/// T-153: refuse an attested registration when the ingested MDS BLOB is too
/// far past its `nextUpdate` for the operator's taste.
///
/// Runs BEFORE the ceremony is finished, not after, so a registration that is
/// going to be refused is refused without first writing a credential.
///
/// Three conditions must all hold, and each omission is deliberate:
///
/// - **The tenant's policy requires attestation.** Under
///   `AttestationMode::None` no metadata is consulted, so stale metadata
///   cannot have misled the decision and refusing would deny a registration
///   for a reason that does not apply to it.
/// - **`mds_max_stale_days > 0`.** Opt-in. The default keeps the documented
///   fail-open behaviour: a FIDO Alliance outage must not brick registration.
/// - **A BLOB has actually been ingested.** "Never ingested" is a different
///   condition from "ingested and old", and it is already handled by the
///   policy's `unknown_aaguid` setting — an empty metadata source makes every
///   AAGUID unknown. Treating never-ingested as stale here would make
///   `mds_max_stale_days` silently disable WebAuthn on a deployment that has
///   not enabled MDS at all.
async fn enforce_mds_freshness<C: Connection + Clone>(
    state: &web::Data<AppState<C>>,
    policy: &axiam_core::models::webauthn_policy::WebauthnAttestationPolicy,
    tenant_id: Uuid,
    user_id: Uuid,
) -> Result<(), AxiamApiError> {
    use axiam_core::models::webauthn_policy::{AttestationDenyReason, AttestationMode};

    let max_days = state.webauthn.pki_config.mds_max_stale_days;
    if max_days == 0 || policy.mode == AttestationMode::None {
        return Ok(());
    }

    let Some(meta) = state.webauthn.mds_repo.get_meta().await? else {
        return Ok(());
    };

    let days_past = chrono::Utc::now()
        .date_naive()
        .signed_duration_since(meta.next_update)
        .num_days();
    if days_past <= i64::from(max_days) {
        return Ok(());
    }

    tracing::warn!(
        action = "webauthn.attestation_denied",
        tenant_id = %tenant_id,
        user_id = %user_id,
        reason = ?AttestationDenyReason::MetadataStale,
        days_past_next_update = days_past,
        max_stale_days = max_days,
        mds_no = meta.no,
        "WebAuthn registration denied: the ingested FIDO MDS BLOB is further past \
         its nextUpdate than AXIAM__PKI__MDS_MAX_STALE_DAYS permits, so an \
         authenticator revoked since the last refresh could not be detected"
    );
    Err(AxiamApiError(
        axiam_auth::error::AuthError::WebauthnAttestationDenied {
            reason: AttestationDenyReason::MetadataStale,
        }
        .into(),
    ))
}

/// `POST /api/v1/auth/webauthn/register/finish`
///
/// Complete a WebAuthn passkey registration ceremony.
///
/// X3 wave 3: routes through
/// [`WebauthnService::finish_registration_for_policy`], which dispatches on
/// which ceremony the state token was minted for and re-checks it against
/// the policy **currently** in force (see that method's docs for why a
/// policy tightened mid-ceremony still denies).
///
/// Ends the account's other sessions and OAuth2 refresh tokens, and mails the
/// account (TA-30).
#[utoipa::path(
    post,
    path = "/api/v1/auth/webauthn/register/finish",
    tag = "webauthn",
    request_body = FinishRegistrationRequest,
    responses(
        (status = 201, description = "Credential registered",
         body = CredentialResponse),
        (status = 400, description = "`validation_error`: `current_password` is missing (required for every factor, the first included; a directory account sends its directory password)"),
        (status = 401, description = "Unauthorized, a wrong `current_password`, or a `factor_proof` that is wrong, used or expired"),
        (status = 403, description = "Denied by the tenant's attestation policy \
            (this security key model is not permitted by your organization); \
            `step_up_required` with `reason_code` `second_factor`: the account has a second \
            factor and `factor_proof` is missing; `step_up_required` without one, or \
            `step_up_unavailable`: the account has no password and confirms with a \
            `step_up_token`, or cannot; or \
            `authorization_denied`: a console sign-in is required and this token was \
            minted for an OAuth2 client"),
        (status = 500, description = "The credential is registered, but ending the other \
            sessions or revoking the refresh tokens failed"),
    ),
    security(("bearer" = []))
)]
pub async fn finish_registration<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    body: DeferredJson<FinishRegistrationRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let b = read_or_return!(body).into_inner();
    // The caller's own account — same rule as `start_registration` above.
    let scope = user.principal_tenant_id;
    // SB-08 (audit lead N1) and its wave-3 review (H1): a passkey is a way
    // into the account on its own — a discoverable one signs in without the
    // password and survives a reset — so registering one needs the current
    // password, the FIRST one included, and one beside another factor needs a
    // proof of that (TA-30). Checked before the ceremony, so a refused request
    // writes nothing.
    factor_proof::require(
        &state,
        &user,
        SentProof {
            current_password: b.current_password.as_deref(),
            step_up_token: b.step_up_token.as_deref(),
            factor_proof: b.factor_proof.as_ref(),
        },
        "register a passkey or security key on your own account",
    )
    .await?;
    let policy = state
        .webauthn
        .webauthn_attestation_policy_repo
        .get_by_tenant(scope)
        .await?
        .unwrap_or_default();

    enforce_mds_freshness(&state, &policy, scope, user.user_id).await?;

    let cred = state
        .webauthn
        .webauthn_service
        .finish_registration_for_policy(
            scope,
            user.user_id,
            &b.state_token,
            &b.credential_name,
            &b.response,
            &policy,
            &state.webauthn.attestation_metadata_source,
            &state.webauthn.attestation_ca_cache,
        )
        .await?;

    // A registered factor is a *required* factor. Without this the credential
    // was listed on the profile page and accepted at
    // `/auth/webauthn/authenticate`, but `AuthService::login` gates its MFA
    // challenge on `mfa_enabled` — which only `confirm_mfa` ever set — so a
    // user whose sole factor was a passkey or a security key signed in with a
    // password and nothing else. Enrolling one now means the same thing
    // enrolling TOTP means.
    //
    // Deliberately after the credential is persisted, and deliberately not
    // failing the request if it goes wrong: the credential exists either way,
    // and reporting the registration as failed would invite the user to
    // register a second one. A failure here leaves MFA off, which the next
    // enrollment or the profile page's own state will correct — and it is
    // logged loudly rather than swallowed.
    if let Err(e) = state
        .mfa_method_service
        .enable_after_enrollment(scope, user.user_id)
        .await
    {
        tracing::error!(
            action = "webauthn.enable_mfa_failed",
            tenant_id = %scope,
            user_id = %user.user_id,
            credential_id = %cred.id,
            error = %e,
            "registered a WebAuthn credential but could not mark MFA as required \
             for this account — sign-in will not challenge for it until the flag \
             is set"
        );
    }

    // G-5 (D-52): a WebAuthn credential was registered; the sessions that end
    // with it are one cause.
    with_cause(Some(InitiatingEntity::User), async {
        emit_registered(&state, scope, user.user_id, &cred).await;
        mail_factor_changed(
            &state,
            scope,
            user.user_id,
            FactorChange::PasskeyAdded,
            FactorChangedBy::Owner,
        )
        .await;
        factor_proof::end_other_sessions(&state, &user, scope, user.user_id).await
    })
    .await?;

    Ok(HttpResponse::Created().json(CredentialResponse {
        id: cred.id,
        credential_id: cred.credential_id,
        name: cred.name,
        credential_type: cred.credential_type,
        created_at: cred.created_at.to_rfc3339(),
        last_used_at: cred.last_used_at.map(|t| t.to_rfc3339()),
        algorithm: cred.algorithm,
    }))
}

/// Tell the SSF emitter a WebAuthn credential was registered (best effort).
async fn emit_registered<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    user_id: Uuid,
    credential: &axiam_core::models::webauthn_credential::WebauthnCredential,
) {
    state
        .ssf
        .emitter
        .credential_changed(
            tenant_id,
            user_id,
            fido2_credential_type(&credential.credential_type),
            axiam_oauth2::ssf::ChangeType::Create,
            axiam_oauth2::ssf::InitiatingEntity::User,
            crate::ssf_emitter::CredentialDetail {
                fido2_aaguid: credential.aaguid.map(|a| a.to_string()),
            },
        )
        .await;
}

// -------------------------------------------------------------------
// Forced first-login enrolment: a passkey or security key as the FIRST factor
// (M-3, T-269)
// -------------------------------------------------------------------

/// Everything both setup-token registration endpoints must establish before
/// touching a ceremony — and, since SA-43, what the TOTP setup endpoints
/// (`POST /auth/mfa/setup/enroll` and `/confirm`) establish too, so all four
/// setup-token endpoints share one first-factor-only guard.
///
/// Three things, and each is a rule the endpoint states:
///
/// 1. **The token is a setup token**, not an MFA challenge token and not a
///    session bearer. `decode_setup_token` checks the `purpose` claim and the
///    expiry; anything else is a `401`. The token is the only credential here,
///    as §25.2 says it is for the TOTP twins.
/// 2. **The account has no factor yet.** A setup token adds a *first* factor,
///    never a second — the same answer `setup/enroll` gives
///    (`MfaAlreadyConfigured`). Asked of `MfaMethodService`, which sees the
///    TOTP secret and the WebAuthn credential rows; `AuthService` holds only
///    the first, and a check that read only the TOTP half would let a captured
///    token add a second passkey to an account that already had one.
/// 3. **Which tenant's policy governs.** For a setup token the token's own
///    `tenant_id` *is* the principal tenant — there is no session and so no
///    selected tenant to confuse it with — but the reason it is the right one
///    is the same reason `start_registration` gives: the policy that governs a
///    credential is the policy of the tenant the credential is stored in.
pub(crate) async fn setup_token_registration_context<C: Connection + Clone>(
    state: &web::Data<AppState<C>>,
    req: &HttpRequest,
    setup_token: &str,
) -> Result<(Uuid, Uuid, Uuid), AxiamApiError> {
    let (user_id, tenant_id, org_id) = state
        .auth_service
        .decode_setup_token(setup_token)
        .await
        .map_err(AxiamApiError)?;
    crate::handlers::auth::attribute_sign_in(req, tenant_id, org_id);

    let existing = state
        .mfa_method_service
        .available_method_types(tenant_id, user_id)
        .await?;
    if !existing.is_empty() {
        return Err(AxiamApiError(
            axiam_auth::error::AuthError::MfaAlreadyConfigured.into(),
        ));
    }

    Ok((user_id, tenant_id, org_id))
}

/// `POST /api/v1/auth/webauthn/setup/register/start`
///
/// Begin registering a passkey or security key as the **first** factor, during
/// a forced first-login enrolment. The setup-token twin of
/// `POST /auth/webauthn/register/start`, which needs a session this caller does
/// not have.
///
/// Nothing about *what may register* differs from the profile-page ceremony:
/// the tenant's attestation policy and its user-verification policy are read
/// from the same places and passed to the same function. A tenant that excludes
/// synced passkeys excludes them here too, and a tenant that requires user
/// verification requires it here too (T-229/T-230).
#[utoipa::path(
    post,
    path = "/api/v1/auth/webauthn/setup/register/start",
    tag = "webauthn",
    request_body = SetupRegisterStartRequest,
    responses(
        (status = 200, description = "Registration ceremony started",
         body = StartRegistrationResponse),
        (status = 401, description = "The setup token is missing, expired, or \
                                      not a setup token"),
        (status = 403, description = "Denied by the tenant's attestation policy"),
        (status = 400, description = "This account already has an MFA factor — a \
                                      setup token adds the first one, never a second. \
                                      The same answer POST /auth/mfa/setup/enroll gives \
                                      for the same reason."),
    )
)]
pub async fn setup_start_registration<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<SetupRegisterStartRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let b = body.into_inner();
    let (user_id, tenant_id, org_id) =
        setup_token_registration_context(&state, &req, &b.setup_token).await?;

    let policy = state
        .webauthn
        .webauthn_attestation_policy_repo
        .get_by_tenant(tenant_id)
        .await?
        .unwrap_or_default();

    let user_verification = state
        .settings_repo
        .get_effective_settings(org_id, tenant_id)
        .await?
        .webauthn
        .webauthn_user_verification;

    let (challenge, state_token) = state
        .webauthn
        .webauthn_service
        .start_registration_for_policy(
            tenant_id,
            org_id,
            user_id,
            &user_id.to_string(),
            &policy,
            user_verification,
            &state.webauthn.attestation_metadata_source,
            &state.webauthn.attestation_ca_cache,
        )
        .await?;

    Ok(HttpResponse::Ok().json(StartRegistrationResponse {
        challenge,
        state_token,
    }))
}

/// `POST /api/v1/auth/webauthn/setup/register/finish`
///
/// Complete the registration and, with it, the login the forced enrolment
/// interrupted — the setup-token twin of `POST /auth/mfa/setup/confirm`. Sets
/// the same three cookies and returns the same `LoginSuccessResponse` body,
/// because it is the same event: a first factor was enrolled and the sign-in
/// that demanded it now completes.
#[utoipa::path(
    post,
    path = "/api/v1/auth/webauthn/setup/register/finish",
    tag = "webauthn",
    request_body = SetupRegisterFinishRequest,
    responses(
        (status = 200,
         description = "Credential registered and login complete. Sets the \
                        axiam_access, axiam_refresh and axiam_csrf cookies and \
                        echoes the CSRF token in X-CSRF-Token, exactly as POST \
                        /api/v1/auth/mfa/setup/confirm does.",
         body = crate::handlers::auth::LoginSuccessResponse),
        (status = 401, description = "The setup token is missing, expired, or \
                                      not a setup token; or the ceremony failed"),
        (status = 403, description = "Denied by the tenant's attestation policy"),
        (status = 400, description = "This account already has an MFA factor"),
    )
)]
pub async fn setup_finish_registration<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<SetupRegisterFinishRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let b = body.into_inner();
    let (user_id, tenant_id, _org_id) =
        setup_token_registration_context(&state, &req, &b.setup_token).await?;

    let policy = state
        .webauthn
        .webauthn_attestation_policy_repo
        .get_by_tenant(tenant_id)
        .await?
        .unwrap_or_default();

    enforce_mds_freshness(&state, &policy, tenant_id, user_id).await?;

    // SA-43: spend the setup token BEFORE the credential is stored. Two
    // finishes sent together with one token — the user's and a captured
    // copy's — both pass the factor-presence guard above, and would both
    // register a credential; of two spends exactly one wins, so the loser is
    // refused before it writes anything. The cost: a ceremony that fails
    // after this point has used the token, and the user signs in again.
    let spent = state
        .auth_service
        .spend_setup_token(&b.setup_token)
        .await
        .map_err(AxiamApiError)?;

    let cred = state
        .webauthn
        .webauthn_service
        .finish_registration_for_policy(
            tenant_id,
            user_id,
            &b.state_token,
            &b.credential_name,
            &b.response,
            &policy,
            &state.webauthn.attestation_metadata_source,
            &state.webauthn.attestation_ca_cache,
        )
        .await?;

    // G-5 (D-52): the first factor of a forced enrolment. Announced now that it
    // is stored: what follows may still fail (#1122).
    emit_registered(&state, tenant_id, user_id, &cred).await;
    mail_factor_changed(
        &state,
        tenant_id,
        user_id,
        FactorChange::PasskeyAdded,
        FactorChangedBy::AtSignIn,
    )
    .await;

    // Unlike `finish_registration`, a failure here **is** the request's
    // failure. There, the credential is registered from a profile page the user
    // is already signed in to, so leaving `mfa_enabled` off is a state the next
    // enrolment or the page's own refresh corrects. Here there is no profile
    // page to correct it from: the user is mid-login, and handing them a
    // session while the account still reads "no second factor" would send them
    // through forced enrolment again at the next sign-in, with a credential
    // already registered that `setup/register/start` would then refuse as a
    // second factor. Better to fail the request and let them retry the
    // ceremony.
    state
        .mfa_method_service
        .enable_after_enrollment(tenant_id, user_id)
        .await?;

    // The tenant's user-verification policy decides whether `user` is
    // truthful, and it is read again rather than carried from `start`: the
    // claim is about what this ceremony proved, and the policy in force when it
    // finished is what `finish_registration_for_policy` just enforced.
    let user_verification = state
        .settings_repo
        .get_effective_settings(_org_id, tenant_id)
        .await?
        .webauthn
        .webauthn_user_verification;

    let out = state
        .auth_service
        .complete_setup_token_login(
            spent,
            AuthenticationEvidence::now(setup_registration_amr(
                cred.credential_type,
                user_verification,
            )),
            client_ip(&req),
            user_agent(&req),
        )
        .await?;

    crate::handlers::auth::cookie_response_from_output(
        &out,
        &state.auth_config,
        &state.user_repo,
        &state.tenant_repo,
        &state.org_repo,
    )
    .await
}

/// The CAEP `credential_type` of a registered WebAuthn credential (G-5, D-52).
///
/// D-52 words the rule as "`fido2-platform` when its transports include
/// `internal`, else `fido2-roaming`", but the transports are not stored with the
/// credential (they are inside the sealed passkey). What AXIAM records is the
/// kind the registration ceremony was run for — a discoverable / platform
/// authenticator (`Passkey`) or a roaming one (`SecurityKey`) — which is the same
/// distinction, so that is what decides.
#[must_use]
pub fn fido2_credential_type(kind: &WebauthnCredentialType) -> axiam_oauth2::ssf::CredentialType {
    match kind {
        WebauthnCredentialType::Passkey => axiam_oauth2::ssf::CredentialType::Fido2Platform,
        WebauthnCredentialType::SecurityKey => axiam_oauth2::ssf::CredentialType::Fido2Roaming,
    }
}

/// What a forced-enrolment WebAuthn sign-in actually proved (RFC 8176).
///
/// Deliberately the same shape as `finish_authentication`'s list, and
/// deliberately *not* more generous than it:
///
/// - **`pwd`** — a setup token is minted only by a login that verified a
///   password (or an OPAQUE `KE3`, which is the same proof), so the password
///   factor is as real here as it is on the challenge-token path.
/// - **`hwk` / `swk`** — possession of the authenticator just registered.
///   Which one follows the credential type the registration recorded rather
///   than anything the client claimed.
/// - **`mfa`** — two distinct factors in one authentication, which is what
///   RFC 8176 §2 reserves this value for, and what puts the resulting session
///   in `urn:axiam:acr:mfa` (`acr_for`: `mfa` alone is sufficient).
/// - **`user`** — claimed **only** under [`WebauthnUserVerification::Required`],
///   which is the one setting that rejects a ceremony whose `UV` bit is clear.
///   Under the default `Preferred` a PIN-less security key enrols perfectly
///   well and proves presence only; claiming verification for it would overstate
///   the session's assurance, and `acr_for` reads `hwk` + `user` as
///   multi-factor on its own. `finish_authentication` declines it for exactly
///   this reason and says so.
fn setup_registration_amr(
    credential_type: WebauthnCredentialType,
    user_verification: axiam_core::models::webauthn_policy::WebauthnUserVerification,
) -> Vec<Amr> {
    use axiam_core::models::webauthn_policy::WebauthnUserVerification;

    let possession = match credential_type {
        WebauthnCredentialType::Passkey => Amr::Swk,
        WebauthnCredentialType::SecurityKey => Amr::Hwk,
    };
    let mut amr = vec![Amr::Pwd, possession, Amr::Mfa];
    if user_verification == WebauthnUserVerification::Required {
        amr.push(Amr::User);
    }
    amr
}

/// X7.2 — the evidence a completed username-bound WebAuthn ceremony records
/// (`finish_authentication`).
///
/// The ceremony is reachable only with an MFA challenge token, which only the
/// password step mints: a password and a security key, two distinct factors,
/// hence `mfa`. `user` is **not** claimed — this ceremony's user-verification
/// policy is the tenant's (`preferred` by default), so a PIN-less key proves
/// presence only and saying otherwise would overstate it.
///
/// A function rather than an inline literal so the value can be pinned without
/// an authenticator: the ceremony itself cannot be driven in-process.
fn authentication_amr() -> Vec<Amr> {
    vec![Amr::Pwd, Amr::Hwk, Amr::Mfa]
}

/// X7.2 — the evidence a completed usernameless (discoverable-credential)
/// ceremony records (`finish_discoverable_authentication`).
///
/// The credential is the only factor, so `mfa` is **not** claimed. `user` is,
/// and truthfully: this ceremony requires user verification unconditionally
/// (`WebauthnUserVerification` does not relax it here), so a PIN or biometric
/// was performed rather than mere presence. `hwk` + `user`, or `swk` + `user`
/// for a synced passkey (H-006), is what `acr_for` reads as multi-factor.
fn discoverable_authentication_amr(kind: WebauthnCredentialType) -> Vec<Amr> {
    let possession = match kind {
        WebauthnCredentialType::Passkey => Amr::Swk,
        WebauthnCredentialType::SecurityKey => Amr::Hwk,
    };
    vec![possession, Amr::User]
}

/// `POST /api/v1/auth/webauthn/authenticate/start`
///
/// Begin a WebAuthn passkey authentication ceremony.  Requires a
/// valid MFA challenge token (obtained from the login flow).
#[utoipa::path(
    post,
    path = "/api/v1/auth/webauthn/authenticate/start",
    tag = "webauthn",
    request_body = StartAuthenticationRequest,
    responses(
        (status = 200, description = "Authentication challenge",
         body = StartAuthenticationResponse),
        (status = 401, description = "Invalid challenge token"),
    )
)]
pub async fn start_authentication<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<StartAuthenticationRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let (user_id, tenant_id, org_id, challenge_issued_at, credential_version) = state
        .auth_service
        .decode_mfa_challenge_ids_at(&body.challenge_token)
        .await
        .map_err(|e| AxiamApiError(e.into()))?;
    crate::handlers::auth::attribute_sign_in(&req, tenant_id, org_id);

    // Second-factor authentication follows the tenant's policy. Relaxing it
    // cannot relax a credential already enrolled under `required` — see
    // `axiam_auth::webauthn`'s module docs.
    let user_verification = state
        .settings_repo
        .get_effective_settings(org_id, tenant_id)
        .await?
        .webauthn
        .webauthn_user_verification;

    let (challenge, state_token) = state
        .webauthn
        .webauthn_service
        // The state token carries the challenge's issue time: the finish
        // refuses a ceremony whose challenge predates a credential change.
        .start_authentication_for_challenge(
            tenant_id,
            org_id,
            user_id,
            user_verification,
            Some(challenge_issued_at),
            credential_version,
        )
        .await?;

    Ok(HttpResponse::Ok().json(StartAuthenticationResponse {
        challenge,
        state_token,
    }))
}

/// `POST /api/v1/auth/webauthn/authenticate/discoverable/start`
///
/// Begin a **usernameless** WebAuthn ceremony for a workspace. Needs no
/// challenge token and no username: the returned challenge carries an empty
/// `allowCredentials`, so the authenticator offers whichever discoverable
/// credential it holds and the assertion names the user.
///
/// Backs both client mediation modes — the explicit "sign in with a passkey"
/// button and conditional-mediation passkey autofill. They differ only in how
/// the browser surfaces the prompt, not in the ceremony.
#[utoipa::path(
    post,
    path = "/api/v1/auth/webauthn/authenticate/discoverable/start",
    tag = "webauthn",
    request_body = StartDiscoverableAuthenticationRequest,
    responses(
        (status = 200, description = "Discoverable authentication challenge",
         body = StartAuthenticationResponse),
        (status = 400, description = "Neither slug nor id given for the organization"),
        (status = 401, description = "Unknown organization or tenant"),
    )
)]
pub async fn start_discoverable_authentication<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<StartDiscoverableAuthenticationRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let b = body.into_inner();
    let (tenant_id, org_id) = resolve_workspace(&state, &b).await?;
    crate::handlers::auth::attribute_sign_in(&req, tenant_id, org_id);

    let (challenge, state_token) = state
        .webauthn
        .webauthn_service
        .start_discoverable_authentication(tenant_id, org_id)
        .await?;

    Ok(HttpResponse::Ok().json(StartAuthenticationResponse {
        challenge,
        state_token,
    }))
}

/// Resolve `(tenant_id, org_id)` for a usernameless ceremony.
///
/// Mirrors `handlers::auth::login`, including the two properties that matter
/// more here than they look:
///
/// * slug-resolution failures become 401 `AuthenticationFailed`, not 404, so
///   this endpoint cannot be used to enumerate which organizations and tenants
///   exist — it is reachable without any credential at all;
/// * the org is derived from the **tenant record**, never from what the client
///   sent. NEW-1 is the same bug in `login`: a caller who supplies a raw
///   `org_id` alongside their own tenant would otherwise get a ceremony — and
///   then a session token — scoped to a foreign organization.
async fn resolve_workspace<C: Connection + Clone>(
    state: &web::Data<AppState<C>>,
    b: &StartDiscoverableAuthenticationRequest,
) -> Result<(Uuid, Uuid), AxiamApiError> {
    use axiam_core::error::AxiamError;
    use axiam_core::repository::{OrganizationRepository, TenantRepository};

    let unauthenticated = || AxiamError::AuthenticationFailed {
        reason: "invalid credentials".into(),
    };

    // A blank slug is not a slug — see `handlers::auth::blank_is_unnamed`. The
    // login page collects the workspace in one step and hands both fields to
    // this ceremony, so an organization-level sign-in arrives here with an
    // empty tenant.
    let org_slug = crate::handlers::auth::blank_is_unnamed(b.org_slug.as_deref());
    let tenant_slug = crate::handlers::auth::blank_is_unnamed(b.tenant_slug.as_deref());

    let org_id = match (b.org_id, org_slug) {
        (Some(id), _) => id,
        (None, Some(slug)) => {
            state
                .org_repo
                .get_by_slug(slug)
                .await
                .map_err(|_| unauthenticated())?
                .id
        }
        (None, None) => {
            return Err(AxiamApiError(AxiamError::Validation {
                message: "must provide org_id or org_slug".into(),
            }));
        }
    };

    let tenant_id = match (b.tenant_id, tenant_slug) {
        (Some(id), _) => id,
        (None, Some(slug)) => {
            state
                .tenant_repo
                .get_by_slug(org_id, slug)
                .await
                .map_err(|_| unauthenticated())?
                .id
        }
        // No tenant named: the organization's own scope, as `login` does. An
        // organization-level principal holds passkeys like any other, and
        // demanding a tenant here made the one credential it could sign in with
        // unusable to it.
        (None, None) => {
            state
                .tenant_repo
                .get_organization_tenant(org_id)
                .await
                .map_err(|_| unauthenticated())?
                .id
        }
    };

    // NEW-1: authoritative org comes from the tenant record, and a client that
    // named a different one is refused rather than quietly corrected.
    let tenant = state
        .tenant_repo
        .get_by_id(tenant_id)
        .await
        .map_err(|_| unauthenticated())?;
    if tenant.organization_id != org_id {
        return Err(AxiamApiError(unauthenticated()));
    }

    Ok((tenant_id, tenant.organization_id))
}

/// `POST /api/v1/auth/webauthn/authenticate/discoverable/finish`
///
/// Complete a usernameless ceremony. The user is identified by the assertion
/// itself; on success a session is created and tokens are issued.
///
/// # Why this fires `login.post_auth` when `authenticate/finish` does not
///
/// `sdks/CONTRACT.md` §22.5 excludes the ordinary WebAuthn finish because it
/// "continues a login that was already gated at its first step" — the password
/// step fired the event before ever issuing the MFA challenge token. A
/// usernameless sign-in has no such first step; it *is* the first step. Leaving
/// it out would hand an operator's `login.post_auth` veto — the embargoed-region
/// example in the feature's own docs — a bypass consisting of clicking "Sign in
/// with a passkey". That is SEC-095 exactly, which is why this uses the shared
/// `intercept_federated_login_post_auth` rather than a fourth private copy.
///
/// It takes the *federated* variant because, like SAML and OIDC, this path
/// completes in one round trip and has no step-up branch to route a
/// `require_mfa` verdict into. A reactor demanding step-up here is refused
/// rather than silently dropped. The passkey has already provided user
/// verification, so this is a UV-backed factor, not an unverified one.
#[utoipa::path(
    post,
    path = "/api/v1/auth/webauthn/authenticate/discoverable/finish",
    tag = "webauthn",
    request_body = FinishAuthenticationRequest,
    responses(
        (status = 200,
         description = "Authentication successful. Sets the axiam_access, \
                        axiam_refresh and axiam_csrf cookies and echoes the \
                        CSRF token in X-CSRF-Token, exactly as POST \
                        /api/v1/auth/login does.",
         body = WebauthnLoginResponse),
        (status = 401, description = "Authentication failed"),
    )
)]
pub async fn finish_discoverable_authentication<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<FinishAuthenticationRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    use axiam_core::repository::UserRepository;

    let b = body.into_inner();
    let tenant_id = peek_tenant_id(&b.state_token)?;
    attribute_ceremony(&state, &req, &b.state_token);

    let (user_id, org_id, kind) = state
        .webauthn
        .webauthn_service
        .finish_discoverable_authentication(tenant_id, &b.state_token, &b.response)
        .await?;

    let user = state
        .user_repo
        .get_by_id(tenant_id, user_id)
        .await
        .map_err(AxiamApiError)?;

    // A passkey proves possession; it does not say the account may sign in.
    // The username-bound ceremony inherits that gate from the password step
    // that minted its challenge token — this one has no such step, so a
    // deactivated, locked or anonymised user would otherwise get a session.
    //
    // U-5: a refusal is answered `invalid credentials` and recorded, never
    // named — a valid passkey must not tell its holder what the account's
    // status is.
    state
        .auth_service
        .admit_account_to_sign_in(&user, "webauthn_discoverable", client_ip(&req).as_deref())
        .await
        .map_err(AxiamApiError)?;

    // X1/SEC-095: after the assertion verifies, before any session exists.
    state
        .auth_service
        .intercept_federated_login_post_auth(
            tenant_id,
            org_id,
            &user,
            client_ip(&req).as_deref(),
            user_agent(&req).as_deref(),
        )
        .await
        .map_err(AxiamApiError)?;

    let out = state
        .auth_service
        .create_session_and_tokens(
            user_id,
            tenant_id,
            org_id,
            client_ip(&req),
            user_agent(&req),
            // X7.2 — see `discoverable_authentication_amr`.
            AuthenticationEvidence::now(discoverable_authentication_amr(kind)),
            // SR10-1: the version of the user row read after the assertion
            // verified; the session write refuses if a reset moved it since.
            Some(user.credential_version),
        )
        .await?;

    Ok(webauthn_session_response(
        &state.auth_config,
        tenant_id,
        out,
    ))
}

/// `POST /api/v1/auth/webauthn/authenticate/finish`
///
/// Complete a WebAuthn passkey authentication ceremony.  On success a session
/// is created and access/refresh tokens are issued **both** as the
/// `axiam_access`/`axiam_refresh`/`axiam_csrf` cookie triple and in the
/// response body — see `webauthn_session_response` for why it is both.
#[utoipa::path(
    post,
    path = "/api/v1/auth/webauthn/authenticate/finish",
    tag = "webauthn",
    request_body = FinishAuthenticationRequest,
    responses(
        (status = 200,
         description = "Authentication successful. Sets the axiam_access, \
                        axiam_refresh and axiam_csrf cookies and echoes the \
                        CSRF token in X-CSRF-Token, exactly as POST \
                        /api/v1/auth/login does.",
         body = WebauthnLoginResponse),
        (status = 401, description = "Authentication failed"),
    )
)]
pub async fn finish_authentication<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<FinishAuthenticationRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let b = body.into_inner();
    let tenant_id = peek_tenant_id(&b.state_token)?;
    attribute_ceremony(&state, &req, &b.state_token);

    // SA-06 (SR2-1): refuses a ceremony whose challenge predates a credential
    // change, with the answer an invalid state token gets, then finishes it.
    // The finish and the session write are one `AuthService` call
    // (`complete_webauthn_second_factor`), so the credential version the
    // ceremony was checked under is the one the session write compares (SR10-1).
    let out = state
        .auth_service
        .complete_webauthn_second_factor(
            &state.webauthn.webauthn_service,
            tenant_id,
            &b.state_token,
            &b.response,
            // X7.2 — see `authentication_amr`.
            AuthenticationEvidence::now(authentication_amr()),
            client_ip(&req),
            user_agent(&req),
        )
        .await?;

    Ok(webauthn_session_response(
        &state.auth_config,
        tenant_id,
        out,
    ))
}

// -------------------------------------------------------------------
// Tests
// -------------------------------------------------------------------

#[cfg(test)]
mod setup_registration_evidence_tests {
    use super::*;
    use axiam_core::models::webauthn_policy::WebauthnUserVerification;
    use axiam_oauth2::acr::{Acr, acr_for};

    // M-3 rule 4. The ceremony itself cannot be driven in-process — it needs a
    // real authenticator, which is why every existing WebAuthn handler test
    // covers the refusal paths and stops at `finish`. What *can* be pinned, and
    // is the part a mistake would be silent in, is the evidence the completion
    // records and the assurance class that evidence lands in.

    #[test]
    fn a_forced_enrolment_session_is_multi_factor_for_every_policy_and_kind() {
        // The property the plan states: whatever was enrolled and whatever the
        // tenant's user-verification policy, the session this completes must be
        // `urn:axiam:acr:mfa`. It is — through `mfa`, which RFC 8176 §2
        // reserves for exactly this and which `acr_for` accepts on its own —
        // and not through the `hwk`+`user` route, which a `preferred` tenant
        // would not reach.
        for kind in [
            WebauthnCredentialType::Passkey,
            WebauthnCredentialType::SecurityKey,
        ] {
            for uv in [
                WebauthnUserVerification::Discouraged,
                WebauthnUserVerification::Preferred,
                WebauthnUserVerification::Required,
            ] {
                let amr = setup_registration_amr(kind.clone(), uv);
                assert_eq!(
                    acr_for(&amr),
                    Acr::MultiFactor,
                    "a password plus a freshly registered {kind:?} under {uv:?} \
                     is two distinct factors",
                    kind = kind.clone()
                );
                assert!(
                    amr.contains(&Amr::Pwd),
                    "the setup token descends from a password"
                );
                assert!(amr.contains(&Amr::Mfa));
            }
        }
    }

    #[test]
    fn the_possession_factor_follows_the_credential_kind() {
        assert!(
            setup_registration_amr(
                WebauthnCredentialType::SecurityKey,
                WebauthnUserVerification::Preferred
            )
            .contains(&Amr::Hwk),
            "a security key is hardware-secured: RFC 8176 `hwk`"
        );
        assert!(
            setup_registration_amr(
                WebauthnCredentialType::Passkey,
                WebauthnUserVerification::Preferred
            )
            .contains(&Amr::Swk),
            "a platform passkey is software-secured: RFC 8176 `swk`"
        );
    }

    #[test]
    fn user_verification_is_claimed_only_where_the_policy_guarantees_it() {
        // The one setting that rejects a ceremony with the UV bit clear is
        // `Required`. Under `Preferred` — the default — a PIN-less security key
        // enrols perfectly well and proves presence only, so claiming `user`
        // would overstate what the session is worth to a relying party asking
        // for it. `finish_authentication` declines it for the same reason.
        assert!(
            setup_registration_amr(
                WebauthnCredentialType::SecurityKey,
                WebauthnUserVerification::Required
            )
            .contains(&Amr::User)
        );
        for uv in [
            WebauthnUserVerification::Preferred,
            WebauthnUserVerification::Discouraged,
        ] {
            assert!(
                !setup_registration_amr(WebauthnCredentialType::SecurityKey, uv)
                    .contains(&Amr::User),
                "{uv:?} does not guarantee user verification happened"
            );
        }
    }

    #[test]
    fn the_evidence_matches_what_the_authentication_path_records() {
        // `finish_authentication` records `[pwd, hwk, mfa]` for a security key
        // under the default policy. A forced first-login enrolment proves the
        // same two factors in the same order, so it records the same thing —
        // a session issued by one path and a session issued by the other are
        // worth the same to every reader of `amr`.
        assert_eq!(
            setup_registration_amr(
                WebauthnCredentialType::SecurityKey,
                WebauthnUserVerification::Preferred
            ),
            authentication_amr()
        );
        assert_eq!(
            authentication_amr(),
            vec![Amr::Pwd, Amr::Hwk, Amr::Mfa],
            "RFC 8176: a password and a hardware key, `mfa` alongside"
        );
    }

    /// T23.1.2 audit, spec §4.3: `["pwd","hwk","mfa"]` for the username-bound
    /// ceremony, `["hwk","user"]` for the usernameless one. The two differ in
    /// exactly the way the assurance differs, and both land in the
    /// multi-factor class.
    #[test]
    fn the_two_authentication_ceremonies_record_what_each_actually_proved() {
        let bound = authentication_amr();
        assert_eq!(acr_for(&bound), Acr::MultiFactor);
        assert!(bound.contains(&Amr::Pwd), "reached only after a password");
        assert!(bound.contains(&Amr::Mfa));
        assert!(
            !bound.contains(&Amr::User),
            "user verification is the tenant's `preferred` policy here, not a \
             guarantee, so it must not be claimed"
        );

        let usernameless = discoverable_authentication_amr(WebauthnCredentialType::SecurityKey);
        assert_eq!(usernameless, vec![Amr::Hwk, Amr::User]);
        // H-006: a synced passkey is a software key, and as multi-factor.
        let synced = discoverable_authentication_amr(WebauthnCredentialType::Passkey);
        assert_eq!(synced, vec![Amr::Swk, Amr::User]);
        assert_eq!(acr_for(&synced), Acr::MultiFactor);
        assert_eq!(acr_for(&usernameless), Acr::MultiFactor);
        assert!(
            !usernameless.contains(&Amr::Pwd),
            "no password was presented, so none may be claimed"
        );
        assert!(
            !usernameless.contains(&Amr::Mfa),
            "one credential is one factor; multi-factor comes from `hwk` + `user`"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::http::header::SET_COOKIE;
    use axiam_auth::config::AuthConfig;

    fn out() -> axiam_auth::LoginOutput {
        axiam_auth::LoginOutput {
            access_token: "access-token-value".into(),
            refresh_token: "refresh-token-value".into(),
            session_id: Uuid::nil(),
            expires_in: 900,
            refresh_expires_in: 2_592_000,
            browser_session_token: "op-session-value".into(),
        }
    }

    fn cookies(res: &HttpResponse) -> Vec<String> {
        res.headers()
            .get_all(SET_COOKIE)
            .map(|v| v.to_str().unwrap().to_owned())
            .collect()
    }

    /// The `Set-Cookie` header whose cookie is called `name`.
    ///
    /// The failure message names the cookies that *were* set and not their
    /// values: these headers carry an access token, a refresh token and an OP
    /// browser-session token, and a panic message reaches stderr and the CI
    /// log. The names alone are the whole of what a failure here needs to say.
    fn cookie_named<'a>(set: &'a [String], name: &str) -> &'a str {
        set.iter()
            .find(|c| c.starts_with(&format!("{name}=")))
            .unwrap_or_else(|| {
                let present: Vec<&str> = set.iter().filter_map(|c| c.split('=').next()).collect();
                panic!("no {name} cookie; the response set: {present:?}")
            })
    }

    /// The regression this helper exists for: a completed passkey ceremony
    /// used to set no cookies at all, so the browser had no session and
    /// `GET /api/v1/auth/me` answered 401 immediately afterwards.
    #[test]
    fn sets_the_same_cookie_triple_as_password_login() {
        let config = AuthConfig {
            cookie_secure: true,
            ..AuthConfig::default()
        };
        let set = cookies(&webauthn_session_response(&config, Uuid::nil(), out()));

        let access = cookie_named(&set, "axiam_access");
        assert!(access.contains("access-token-value"));
        assert!(
            access.contains("HttpOnly"),
            "access cookie must be httpOnly"
        );

        let refresh = cookie_named(&set, "axiam_refresh");
        assert!(refresh.contains("refresh-token-value"));
        assert!(
            refresh.contains("HttpOnly"),
            "refresh cookie must be httpOnly"
        );

        // Readable by JavaScript on purpose — the SPA has to echo it back in
        // `X-CSRF-Token`, which it cannot do with an httpOnly cookie.
        let csrf = cookie_named(&set, "axiam_csrf");
        assert!(!csrf.contains("HttpOnly"), "csrf cookie must be readable");

        // W3: the fourth cookie. A passkey sign-in is a browser sign-in, so it
        // must leave the browser able to complete `/oauth2/authorize`'s login
        // hop — otherwise passkey users alone would be unable to authorize a
        // `browser_sso` relying party, which is exactly the shape of bug this
        // helper exists to have fixed once.
        let op = cookie_named(&set, "axiam_op_session");
        assert!(op.contains("op-session-value"));
        assert!(op.contains("HttpOnly"), "the OP cookie must be httpOnly");
        // The attributes are asserted without echoing the header: it carries
        // the OP browser-session token, and an assertion message is a log line.
        assert!(
            op.contains("SameSite=Lax"),
            "the OP cookie must be SameSite=Lax — that is what makes the \
             cross-site relying-party redirect carry it"
        );
        assert!(
            op.contains("Path=/oauth2/authorize"),
            "the OP cookie must be scoped to exactly one endpoint"
        );
    }

    /// **T23.1.8 / D-11.** On a deployment serving per-tenant issuers, a passkey
    /// sign-in sets the OP cookie at the bare path and at the session's own
    /// tenant path, the two identical but for `Path` — the same guarantee the
    /// password path gives, because a passkey user who could not complete a
    /// tenant-path hop would be this helper's original bug again.
    #[test]
    fn d11_sets_the_tenant_copy_of_the_op_cookie_beside_the_bare_one() {
        let config = AuthConfig {
            tenant_issuer_paths: true,
            ..AuthConfig::default()
        };
        let tenant = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        let res = webauthn_session_response(&config, tenant, out());
        let ops: Vec<_> = res
            .cookies_0_18()
            .filter(|c| c.name() == "axiam_op_session")
            .collect();
        assert_eq!(
            ops.len(),
            3,
            "the bare copy, the tenant copy and the SAML SSO copy"
        );
        assert_eq!(ops[0].path(), Some("/oauth2/authorize"));
        assert_eq!(
            ops[1].path(),
            Some("/t/11111111-2222-3333-4444-555555555555/oauth2/authorize")
        );
        assert_eq!(
            ops[2].path(),
            Some("/saml/v2/11111111-2222-3333-4444-555555555555/sso")
        );
        for c in &ops {
            assert!(c.value() == "op-session-value", "both name the session");
            assert!(c.http_only().unwrap_or(false));
            assert!(c.secure().unwrap_or(false));
            assert_eq!(c.same_site(), Some(actix_web::cookie_0_18::SameSite::Lax));
            assert_eq!(
                c.max_age(),
                Some(actix_web::cookie_0_18::time::Duration::seconds(
                    config.refresh_token_lifetime_secs as i64
                ))
            );
        }
    }

    /// §3's non-browser rule: the same token, in the header and the cookie.
    /// An SDK reads the header; a mismatch would make the very first
    /// state-changing call after a passkey sign-in fail CSRF validation.
    #[test]
    fn echoes_the_csrf_token_in_the_header_and_the_cookie() {
        let res = webauthn_session_response(&AuthConfig::default(), Uuid::nil(), out());

        let header = res
            .headers()
            .get(HEADER_CSRF)
            .expect("X-CSRF-Token header")
            .to_str()
            .unwrap()
            .to_owned();
        assert!(!header.is_empty());

        let set = cookies(&res);
        let csrf = cookie_named(&set, "axiam_csrf");
        assert!(
            csrf.contains(&header),
            "cookie {csrf} must carry the header value {header}"
        );
    }

    /// A fresh token per sign-in, not a constant.
    #[test]
    fn mints_a_distinct_csrf_token_per_response() {
        let config = AuthConfig::default();
        let first = webauthn_session_response(&config, Uuid::nil(), out());
        let second = webauthn_session_response(&config, Uuid::nil(), out());
        assert_ne!(
            first.headers().get(HEADER_CSRF).unwrap(),
            second.headers().get(HEADER_CSRF).unwrap()
        );
    }

    /// Adding cookies must not have taken the tokens out of the body: the
    /// non-browser SDKs adopt them from there (CONTRACT.md §24.3).
    #[test]
    fn keeps_the_token_pair_in_the_body() {
        let config = AuthConfig::default();
        let res = webauthn_session_response(&config, Uuid::nil(), out());
        assert_eq!(res.status(), actix_web::http::StatusCode::OK);

        let body = actix_web::body::to_bytes(res.into_body());
        let body = futures::executor::block_on(body).expect("body");
        let parsed: serde_json::Value = serde_json::from_slice(&body).expect("json body");

        assert_eq!(parsed["access_token"], "access-token-value");
        assert_eq!(parsed["refresh_token"], "refresh-token-value");
        assert_eq!(parsed["expires_in"], 900);
        assert!(parsed.get("session_id").is_some());
    }
}
