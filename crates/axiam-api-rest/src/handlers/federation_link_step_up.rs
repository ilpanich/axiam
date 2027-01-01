//! How an account confirms a change to its provider links (H-134), and to its
//! second factors (TA-30).
//!
//! Adding or removing one adds or removes a way into the account, so the
//! person proves first that it is them ([`present_proof`], [`verify_proof`]):
//!
//! * a local account: its current password, as every other self-service change;
//! * a directory account: its password **verified by a bind to its directory**
//!   (there is no exemption for a directory account without a second factor);
//! * an account without a password of its own (provisioned by a federated
//!   sign-in, never set one): a **new sign-in at a provider it is already
//!   linked to**. [`start_step_up`] sends the browser there and
//!   [`complete_step_up`] answers with a single-use `step_up_token`, which
//!   takes the place of `current_password`.
//!
//! The provider must *state* that the person signed in after the step-up was
//! started ([`axiam_federation::reauth::judge`]). One that cannot — a plain
//! OAuth2 provider asserts no time at all — is refused, and the refusal says
//! how the account can get a password instead ([`FirstPassword`]).
//!
//! A proof belongs to the account, the session (by lineage, so a refresh in
//! between changes nothing) and the link it was made with. A step-up links
//! nothing, creates nothing and signs nobody in.
//!
//! Sign in with Apple and SAML providers post their answer to this server from
//! their own site, a request without the session. The two form endpoints verify
//! it there ([`return_oidc`], [`return_saml`]), keep the proof under a
//! sixty-second code and send the browser back to the page with it, so a client
//! completes every step-up the same way.

use actix_web::{HttpRequest, HttpResponse, web};
use axiam_auth::password_reset::may_reset;
use axiam_core::error::AxiamError;
use axiam_core::models::audit::AuditOutcome;
use axiam_core::models::federation::{FederationConfig, FederationLink, FederationProtocol};
use axiam_core::models::user::User;
use axiam_core::repository::{
    CreateFederationLinkStepUp, FederationLinkRepository, FederationLinkStepUpRepository,
    FederationLoginState, LOGIN_STATE_LINK_STEP_UP, ReturnedFederationLinkStepUp,
    SessionRepository, UserRepository,
};
use axiam_federation::reauth::SignInProof;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use surrealdb::Connection;
use uuid::Uuid;

use crate::error::AxiamApiError;
use crate::extractors::auth::{AuthenticatedUser, ConsoleSignIn};
use crate::extractors::body::DeferredJson;
use crate::read_or_return;
use crate::state::AppState;

use super::federation::{random_base64url, validate_redirect_uri, validation_err};
use super::federation_account_links::{
    BrowserFlow, LINK_STATE_TTL_MINUTES, StartFederationLinkResponse, StartedLink, StepUpTarget,
    audit, consume_link_state, is_federated_only, refuse_step_up_if_managed, start_browser_flow,
    verify_browser_answer,
};
use super::federation_callback::{ProviderAnswer, check_provider_answer};
use super::federation_login::{
    EffectiveProvider, browser_binding_for_start, effective_providers, redirect_with_code,
    redirect_with_error, require_browser_binding, require_deployment_spa_origin,
    workspace_for_tenant,
};

/// Audit action: a new sign-in at a linked provider was started.
pub const AUDIT_STEP_UP_STARTED: &str = "federation.link_step_up_started";
/// Audit action: the provider proved the new sign-in.
pub const AUDIT_STEP_UP_COMPLETED: &str = "federation.link_step_up_completed";
/// Audit action: it did not, or the attempt was not the caller's.
pub const AUDIT_STEP_UP_REFUSED: &str = "federation.link_step_up_refused";

/// `reason_code`: the server knows without asking that no proof can come.
const PROVIDER_CANNOT_PROVE: &str = "provider_cannot_prove_sign_in";
/// `reason_code`: the provider stated no usable time.
const SIGN_IN_TIME_MISSING: &str = "sign_in_time_missing";
/// `reason_code`: the provider stated a time before the start.
const SIGN_IN_TOO_OLD: &str = "sign_in_too_old";

/// How long a `step_up_token` lives.
const STEP_UP_TOKEN_TTL_SECS: i64 = 5 * 60;

/// How long the browser has to bring a code back from a form return.
const RETURN_CODE_TTL_SECS: i64 = 60;

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

/// How the account confirms a change to its provider links.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LinkStepUpKind {
    /// With its current password (a directory account: its directory password).
    Password,
    /// With a new sign-in at a linked provider whose `can_step_up` is `true`.
    Provider,
    /// It cannot; `first_password` says how a password can be set.
    Unavailable,
}

/// How an account that has no password, and no provider that can prove a new
/// sign-in, can get a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FirstPassword {
    /// "Forgot password" on the sign-in page mails a link.
    ResetMail,
    /// The same, once the person has verified their address.
    VerifyEmailFirst,
    /// Only with an administrator's help.
    Administrator,
}

impl FirstPassword {
    /// What the person does next, for the message of a refusal.
    pub(crate) fn sentence(self) -> &'static str {
        match self {
            Self::ResetMail => {
                "To set one, sign out and use 'Forgot password' on the sign-in page. We will \
                 send a mail to your address."
            }
            Self::VerifyEmailFirst => {
                "First verify your email address in your profile. Then sign out and use \
                 'Forgot password' on the sign-in page."
            }
            Self::Administrator => {
                "You cannot set one yourself while these providers are linked. Please ask your \
                 administrator."
            }
        }
    }
}

/// `POST /api/v1/users/me/federation-links/step-up/start`.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct StartLinkStepUpRequest {
    /// The caller's link to sign in with again; its `can_step_up` is `true`.
    pub link_id: Uuid,
    /// The SPA route the provider returns the browser to, as for
    /// `/users/me/federation-links/start`.
    pub redirect_uri: String,
}

/// `POST /api/v1/users/me/federation-links/step-up/complete`.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct CompleteLinkStepUpRequest {
    /// The `state` the browser came back with.
    pub state: String,
    /// The `code` the browser came back with.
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

impl std::fmt::Debug for CompleteLinkStepUpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompleteLinkStepUpRequest")
            .finish_non_exhaustive()
    }
}

/// A confirmed new sign-in.
#[derive(Serialize, utoipa::ToSchema)]
pub struct LinkStepUpResponse {
    /// Takes the place of `current_password` on one start, native link, unlink
    /// or change of a second factor of this session.
    pub step_up_token: String,
    /// Seconds until the token expires.
    pub expires_in_secs: i64,
}

impl std::fmt::Debug for LinkStepUpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkStepUpResponse")
            .field("expires_in_secs", &self.expires_in_secs)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Who can step up, and with what
// ---------------------------------------------------------------------------

/// Whether a new sign-in at this provider could be proven, as far as the
/// server knows without asking. `None` — disabled, or not available to the
/// tenant — cannot. Decided by the protocol, not the brand: plain OAuth2
/// states no sign-in time, whoever speaks it.
pub(crate) fn can_step_up(config: Option<&FederationConfig>) -> bool {
    config.is_some_and(|c| match c.protocol {
        FederationProtocol::OidcConnect => true,
        FederationProtocol::Saml => cfg!(feature = "saml"),
        FederationProtocol::OAuth2 => false,
    })
}

/// The configuration of a link among the providers effective for the tenant.
pub(crate) fn config_of<'a>(
    link: &FederationLink,
    effective: &'a [EffectiveProvider],
) -> Option<&'a FederationConfig> {
    effective
        .iter()
        .map(|p| &p.config)
        .find(|c| c.id == link.federation_config_id)
}

/// How the caller's account confirms a change to its links, and, when it
/// cannot, how it can get a password.
pub(crate) async fn step_up_of<C: Connection + Clone>(
    state: &AppState<C>,
    account: &User,
    links: &[FederationLink],
    effective: &[EffectiveProvider],
) -> Result<(LinkStepUpKind, Option<FirstPassword>), AxiamApiError> {
    if !is_federated_only(state, account).await? {
        return Ok((LinkStepUpKind::Password, None));
    }
    if links.iter().any(|l| can_step_up(config_of(l, effective))) {
        return Ok((LinkStepUpKind::Provider, None));
    }
    Ok((
        LinkStepUpKind::Unavailable,
        Some(first_password(state, account).await?),
    ))
}

/// How the account can get its first password: the rule of the reset mail
/// itself ([`may_reset`]), and whether only the verified address is missing.
pub(crate) async fn first_password<C: Connection + Clone>(
    state: &AppState<C>,
    account: &User,
) -> Result<FirstPassword, AxiamApiError> {
    let links = state
        .federation
        .federation_link_repo
        .link_protocols(account.tenant_id, account.id)
        .await?;
    if may_reset(account, links) {
        return Ok(FirstPassword::ResetMail);
    }
    let verified = User {
        email_verified_at: Some(Utc::now()),
        ..account.clone()
    };
    Ok(if may_reset(&verified, links) {
        FirstPassword::VerifyEmailFirst
    } else {
        FirstPassword::Administrator
    })
}

/// The refusal of an account none of whose links can step up.
fn no_provider_can(first_password: FirstPassword) -> AxiamError {
    AxiamError::StepUpUnavailable {
        reason_code: PROVIDER_CANNOT_PROVE,
        message: format!(
            "None of the providers linked to this account can confirm that you signed in just \
             now, so this change needs a password, and this account has none. {}",
            first_password.sentence()
        ),
    }
}

/// The session of the caller, as a refresh keeps it. A token whose session was
/// never recorded stands for itself, as at sign-out.
pub(crate) async fn lineage_of_caller<C: Connection + Clone>(
    state: &AppState<C>,
    user: &AuthenticatedUser,
) -> Result<Uuid, AxiamApiError> {
    Ok(state
        .session_repo
        .lineage_of(user.principal_tenant_id, user.session_id)
        .await?
        .map_or(user.session_id, |l| l.lineage_id))
}

/// The proof a request carries, of the kind its account confirms with.
pub(crate) enum PresentedProof<'a> {
    Password(&'a str),
    StepUpToken(&'a str),
}

/// The step-up every link and unlink takes, and every change of the account's
/// second factors; see the module docs. Here whether the right proof is there;
/// [`verify_proof`] checks it. Between the two comes the question for a second
/// factor ([`super::factor_proof`]).
///
/// | Account | Sends | Answer |
/// |---|---|---|
/// | any | both proofs | `400` |
/// | own password, or directory | password | missing `400`, wrong `401` and counted |
/// | | token | `400` |
/// | without a password | valid token | passes; the token is spent |
/// | | invalid token | `401` |
/// | | no token | `403` `step_up_required` or `step_up_unavailable` |
pub(crate) async fn present_proof<'a, C: Connection + Clone>(
    state: &AppState<C>,
    user: &AuthenticatedUser,
    current_password: Option<&'a str>,
    step_up_token: Option<&'a str>,
    action: &str,
) -> Result<PresentedProof<'a>, AxiamApiError> {
    let current_password = current_password.filter(|p| !p.is_empty());
    let step_up_token = step_up_token.filter(|t| !t.is_empty());
    if current_password.is_some() && step_up_token.is_some() {
        return Err(validation_err(
            "send either current_password or step_up_token, not both",
        ));
    }
    let tenant_id = user.principal_tenant_id;
    let account = state.user_repo.get_by_id(tenant_id, user.user_id).await?;
    if is_federated_only(state, &account).await? {
        let Some(token) = step_up_token else {
            let links = state
                .federation
                .federation_link_repo
                .get_by_user_id(tenant_id, user.user_id)
                .await?;
            let workspace = workspace_for_tenant(state, tenant_id).await?;
            let effective = effective_providers(state, workspace).await?;
            return Err(
                match step_up_of(state, &account, &links, &effective).await? {
                    (LinkStepUpKind::Unavailable, Some(first)) => no_provider_can(first),
                    _ => AxiamError::StepUpRequired,
                }
                .into(),
            );
        };
        return Ok(PresentedProof::StepUpToken(token));
    }
    if step_up_token.is_some() {
        return Err(use_your_password());
    }
    Ok(PresentedProof::Password(super::auth::supplied_password(
        current_password,
        action,
    )?))
}

/// Check what [`present_proof`] found: the password where the account's is
/// kept, or the token, which is spent.
pub(crate) async fn verify_proof<C: Connection + Clone>(
    state: &AppState<C>,
    user: &AuthenticatedUser,
    proof: &PresentedProof<'_>,
    action: &str,
) -> Result<(), AxiamApiError> {
    let token = match proof {
        PresentedProof::Password(password) => {
            return super::auth::require_password_step_up(state, user, Some(password), action)
                .await;
        }
        PresentedProof::StepUpToken(token) => token,
    };
    let spent = state
        .federation
        .federation_link_step_up_repo
        .spend(
            user.principal_tenant_id,
            user.user_id,
            lineage_of_caller(state, user).await?,
            &super::gdpr::sha256_hex(token),
        )
        .await?;
    if spent {
        return Ok(());
    }
    Err(AxiamError::AuthenticationFailed {
        reason: "this confirmation has expired or was already used; start it again".into(),
    }
    .into())
}

fn use_your_password() -> AxiamApiError {
    validation_err("this account has a password; use your current password to confirm this change")
}

// ---------------------------------------------------------------------------
// The two endpoints
// ---------------------------------------------------------------------------

async fn audit_step_up<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    tenant_id: Uuid,
    user_id: Uuid,
    action: &str,
    link_id: Uuid,
    reason_code: Option<&str>,
) {
    let mut metadata = serde_json::json!({
        "user_id": user_id,
        "federation_link_id": link_id,
    });
    if let Some(reason) = reason_code {
        metadata["reason_code"] = reason.into();
    }
    let outcome = if reason_code.is_some() {
        AuditOutcome::Failure
    } else {
        AuditOutcome::Success
    };
    audit(
        state, http_req, tenant_id, user_id, action, user_id, outcome, metadata,
    )
    .await;
}

/// `POST /api/v1/users/me/federation-links/step-up/start`
///
/// Confirm a change to the caller's links or second factors by signing in
/// again at a provider that is already linked. For an account without a password of its own; any
/// other uses its password. Sets the browser-binding cookie; the browser comes
/// back to `redirect_uri` with `code` and `state`, for `/step-up/complete`.
#[utoipa::path(
    post,
    path = "/api/v1/users/me/federation-links/step-up/start",
    tag = "federation",
    request_body = StartLinkStepUpRequest,
    responses(
        (status = 200, description = "Authorization URL built", body = StartFederationLinkResponse),
        (status = 400, description = "The account has a password to use instead, or invalid redirect"),
        (status = 403, description = "`step_up_unavailable`: the provider cannot confirm a new \
         sign-in (`reason_code` `provider_cannot_prove_sign_in`), or manages the account \
         (`managed_by_provider`) and no administrator's invitation waits for the caller"),
        (status = 404, description = "No such link on the caller's account"),
    ),
    security(("bearer" = []))
)]
pub async fn start_step_up<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    http_req: HttpRequest,
    body: DeferredJson<StartLinkStepUpRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    refuse_step_up_if_managed(&state, &http_req, &user).await?;
    let b = read_or_return!(body).into_inner();
    let tenant_id = user.principal_tenant_id;
    let account = state.user_repo.get_by_id(tenant_id, user.user_id).await?;
    if !is_federated_only(&state, &account).await? {
        return Err(use_your_password());
    }
    let links = state
        .federation
        .federation_link_repo
        .get_by_user_id(tenant_id, user.user_id)
        .await?;
    let Some(link) = links.iter().find(|l| l.id == b.link_id) else {
        return Err(AxiamError::NotFound {
            entity: "federation_link".into(),
            id: b.link_id.to_string(),
        }
        .into());
    };
    let workspace = workspace_for_tenant(&state, tenant_id).await?;
    let effective = effective_providers(&state, workspace).await?;
    let config = config_of(link, &effective);
    let cannot_prove = async |provider: Option<&FederationConfig>| -> AxiamApiError {
        audit_step_up(
            &state,
            &http_req,
            tenant_id,
            user.user_id,
            AUDIT_STEP_UP_REFUSED,
            link.id,
            Some(PROVIDER_CANNOT_PROVE),
        )
        .await;
        let another = links
            .iter()
            .any(|l| l.id != link.id && can_step_up(config_of(l, &effective)));
        if another {
            return AxiamError::StepUpUnavailable {
                reason_code: PROVIDER_CANNOT_PROVE,
                message: format!(
                    "{} cannot confirm that you signed in just now. Use another provider that \
                     is linked to this account.",
                    provider.map_or("This provider", |c| c.provider.as_str())
                ),
            }
            .into();
        }
        match first_password(&state, &account).await {
            Ok(first) => no_provider_can(first).into(),
            Err(e) => e,
        }
    };
    if !can_step_up(config) {
        return Err(cannot_prove(config).await);
    }
    if b.redirect_uri.is_empty() {
        return Err(validation_err("redirect_uri must not be empty"));
    }
    validate_redirect_uri(&b.redirect_uri)?;
    require_deployment_spa_origin(&state, &b.redirect_uri)?;

    let binding = browser_binding_for_start(&http_req, state.auth_config.cookie_secure);
    let target = StepUpTarget {
        link_id: link.id,
        lineage_id: lineage_of_caller(&state, &user).await?,
    };
    // Resolved again for the columns the listing leaves out.
    let config = super::federation_login::resolve_config_for_login(
        &state,
        workspace,
        link.federation_config_id,
    )
    .await?
    .config;
    let started = if config.protocol == FederationProtocol::Saml {
        start_saml(
            &state,
            &http_req,
            &user,
            &config,
            b.redirect_uri,
            binding.hash,
            target,
        )
        .await?
    } else {
        Some(
            start_browser_flow(
                &state,
                &user,
                &config,
                &b.redirect_uri,
                random_base64url(),
                Some(binding.hash),
                BrowserFlow::StepUp(target),
            )
            .await?,
        )
    };
    let Some(started) = started else {
        return Err(cannot_prove(Some(&config)).await);
    };
    audit_step_up(
        &state,
        &http_req,
        tenant_id,
        user.user_id,
        AUDIT_STEP_UP_STARTED,
        link.id,
        None,
    )
    .await;
    Ok(HttpResponse::Ok()
        .cookie_0_18(binding.cookie)
        .json(StartFederationLinkResponse {
            authorize_url: started.authorize_url,
            state: started.state,
            expires_in_secs: LINK_STATE_TTL_MINUTES * 60,
        }))
}

/// The SAML half of [`start_step_up`]: an `AuthnRequest` with
/// `ForceAuthn="true"`, answered to the ACS a sign-in uses. `None` when the
/// provider takes requests by form POST only: the start answers with a URL.
#[cfg(feature = "saml")]
async fn start_saml<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    user: &AuthenticatedUser,
    config: &FederationConfig,
    redirect_uri: String,
    browser_binding_hash: String,
    target: StepUpTarget,
) -> Result<Option<StartedLink>, AxiamApiError> {
    use axiam_core::repository::FederationLoginStateRepository;

    let acs_url = super::federation_login::saml_acs_url(state)?;
    let relay_state = random_base64url();
    let Some(request) = state
        .federation
        .saml_federation_service
        .build_redirect_authn_request(config.tenant_id, config.id, &acs_url, relay_state.clone())
        .await
        .map_err(AxiamError::from)?
    else {
        return Ok(None);
    };
    if let Some(change) = &request.sso_host_change {
        super::federation::audit_sso_host_change(
            state,
            http_req,
            config.tenant_id,
            config.id,
            change,
        )
        .await;
    }
    state
        .federation
        .federation_login_state_repo
        .insert(&FederationLoginState {
            state: relay_state.clone(),
            nonce: String::new(),
            tenant_id: user.principal_tenant_id,
            federation_config_id: config.id,
            redirect_uri,
            expires_at: Utc::now() + chrono::Duration::minutes(LINK_STATE_TTL_MINUTES),
            request_id: request.request_id,
            code_verifier: None,
            idp_redirect_uri: Some(acs_url),
            browser_binding_hash: Some(browser_binding_hash),
            reauthenticate_after: Some(Utc::now()),
            link_user_id: Some(user.user_id),
            purpose: Some(LOGIN_STATE_LINK_STEP_UP.to_owned()),
            step_up_link_id: Some(target.link_id),
            lineage_id: Some(target.lineage_id),
        })
        .await?;
    Ok(Some(StartedLink {
        authorize_url: request.url,
        state: relay_state,
    }))
}

/// A build without SAML offers no step-up at a SAML provider ([`can_step_up`]).
#[cfg(not(feature = "saml"))]
async fn start_saml<C: Connection + Clone>(
    _state: &AppState<C>,
    _http_req: &HttpRequest,
    _user: &AuthenticatedUser,
    _config: &FederationConfig,
    _redirect_uri: String,
    _browser_binding_hash: String,
    _target: StepUpTarget,
) -> Result<Option<StartedLink>, AxiamApiError> {
    Ok(None)
}

/// Why a provider's answer is no proof.
pub(crate) enum NotProven {
    /// It names another identity than the link, or the link is gone.
    AnotherIdentity,
    /// The provider stated no usable time.
    TimeMissing,
    /// The provider stated a time before the start.
    TooOld,
}

impl NotProven {
    pub(crate) fn reason_code(&self) -> &'static str {
        match self {
            Self::AnotherIdentity => "another_identity",
            Self::TimeMissing => SIGN_IN_TIME_MISSING,
            Self::TooOld => SIGN_IN_TOO_OLD,
        }
    }

    pub(crate) fn into_error(self, provider: &str) -> AxiamApiError {
        let reason_code = self.reason_code();
        match self {
            Self::AnotherIdentity => AxiamError::AuthenticationFailed {
                reason: format!(
                    "you signed in with another {provider} account than the one linked to this \
                     account; start again and use the linked one"
                ),
            },
            Self::TimeMissing => AxiamError::StepUpUnavailable {
                reason_code,
                message: format!(
                    "{provider} did not say when you signed in, so this change cannot be \
                     confirmed with it. Use another linked provider, or ask your administrator \
                     to help you set a password."
                ),
            },
            Self::TooOld => AxiamError::StepUpUnavailable {
                reason_code,
                message: format!(
                    "{provider} used an earlier sign-in. Sign out there and try again."
                ),
            },
        }
        .into()
    }
}

/// Judge a verified answer of the provider: the exact identity of the link
/// that was named, still the account's, signed in after the start. `auth_time`
/// is the provider's own value.
pub(crate) fn judge_answer(
    link: Option<&FederationLink>,
    config: &FederationConfig,
    external_subject: &str,
    started: DateTime<Utc>,
    auth_time: Option<DateTime<Utc>>,
) -> Result<(), NotProven> {
    if !link.is_some_and(|l| {
        l.federation_config_id == config.id && l.external_subject == external_subject
    }) {
        return Err(NotProven::AnotherIdentity);
    }
    match axiam_federation::reauth::judge(started, auth_time, Utc::now()) {
        SignInProof::Proven => Ok(()),
        SignInProof::Missing => Err(NotProven::TimeMissing),
        SignInProof::TooOld => Err(NotProven::TooOld),
    }
}

/// Apple's form return of a step-up, whose state row the form endpoint
/// consumed.
pub(crate) async fn return_oidc<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    row: &FederationLoginState,
    code: &str,
) -> Result<HttpResponse, AxiamApiError> {
    let verified = verify_browser_answer(state, row, code)
        .await
        .map(|a| (a.config, a.identity.external_subject, a.upstream_auth_time));
    return_to_browser(state, http_req, row, verified).await
}

/// A SAML provider's form return of a step-up, whose state row the ACS
/// consumed: every check of a sign-in, and none of what a sign-in writes.
#[cfg(feature = "saml")]
pub(crate) async fn return_saml<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    row: &FederationLoginState,
    saml_response: &str,
) -> Result<HttpResponse, AxiamApiError> {
    let verified = async {
        let workspace = workspace_for_tenant(state, row.tenant_id).await?;
        let config = super::federation_login::resolve_config_for_login(
            state,
            workspace,
            row.federation_config_id,
        )
        .await?
        .config;
        let assertion = state
            .federation
            .saml_federation_service
            .verify_saml_response_for(
                &config,
                saml_response,
                Some(&row.request_id),
                row.idp_redirect_uri.as_deref(),
                true,
            )
            .await
            .map_err(AxiamError::from)?;
        Ok((config, assertion.name_id, assertion.authn_instant))
    }
    .await;
    return_to_browser(state, http_req, row, verified).await
}

/// Judge a form return and send the browser back to the page that started the
/// step-up: with `state` and a code for [`complete_step_up`], or with `state`
/// and `error`. The request comes from another site and carries no session, so
/// no token, no cookie and no session is given out here; whose proof it is, is
/// judged when the signed-in browser brings the code.
async fn return_to_browser<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    row: &FederationLoginState,
    verified: Result<(FederationConfig, String, Option<DateTime<Utc>>), AxiamApiError>,
) -> Result<HttpResponse, AxiamApiError> {
    let (Some(user_id), Some(link_id), Some(lineage_id), Some(started)) = (
        row.link_user_id,
        row.step_up_link_id,
        row.lineage_id,
        row.reauthenticate_after,
    ) else {
        return Err(AxiamError::Database("a step-up state row is incomplete".into()).into());
    };
    let judged = match verified {
        Ok((config, subject, auth_time)) => {
            let links = state
                .federation
                .federation_link_repo
                .get_by_user_id(row.tenant_id, user_id)
                .await?;
            judge_answer(
                links.iter().find(|l| l.id == link_id),
                &config,
                &subject,
                started,
                auth_time,
            )
            .map_err(|not_proven| not_proven.reason_code())
        }
        Err(e) => {
            tracing::warn!(error = %e.0, "the answer to a step-up at a linked provider was refused");
            Err("provider_error")
        }
    };
    if let Err(reason_code) = judged {
        audit_step_up(
            state,
            http_req,
            row.tenant_id,
            user_id,
            AUDIT_STEP_UP_REFUSED,
            link_id,
            Some(reason_code),
        )
        .await;
        return redirect_with_error(state, &row.redirect_uri, reason_code, &row.state);
    }
    let code = random_base64url();
    state
        .federation
        .federation_link_step_up_repo
        .create_returned(ReturnedFederationLinkStepUp {
            tenant_id: row.tenant_id,
            user_id,
            lineage_id,
            federation_link_id: link_id,
            return_code_hash: super::gdpr::sha256_hex(&code),
            state_hash: super::gdpr::sha256_hex(&row.state),
            browser_binding_hash: row.browser_binding_hash.clone(),
            expires_at: Utc::now() + chrono::Duration::seconds(RETURN_CODE_TTL_SECS),
        })
        .await?;
    redirect_with_code(state, &row.redirect_uri, &code, &row.state)
}

/// `POST /api/v1/users/me/federation-links/step-up/complete`
///
/// Finish a step-up the caller started, in this browser and session: the
/// provider must name the linked identity and say that it signed in after the
/// start. Links nothing and creates nothing.
#[utoipa::path(
    post,
    path = "/api/v1/users/me/federation-links/step-up/complete",
    tag = "federation",
    request_body = CompleteLinkStepUpRequest,
    responses(
        (status = 200, description = "Confirmed; use the token once within five minutes",
         body = LinkStepUpResponse),
        (status = 401, description = "Unknown, expired, used or another session's attempt, or a \
         sign-in with another identity than the linked one"),
        (status = 403, description = "`step_up_unavailable`: the provider did not prove a new \
         sign-in (`reason_code` `sign_in_time_missing` or `sign_in_too_old`), or a provider \
         manages the account (`managed_by_provider`)"),
    ),
    security(("bearer" = []))
)]
pub async fn complete_step_up<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    http_req: HttpRequest,
    body: DeferredJson<CompleteLinkStepUpRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    refuse_step_up_if_managed(&state, &http_req, &user).await?;
    let b = read_or_return!(body).into_inner();
    if b.state.is_empty() {
        return Err(validation_err("state must not be empty"));
    }
    if b.code.is_empty() {
        return Err(validation_err("code must not be empty"));
    }
    let tenant_id = user.principal_tenant_id;
    // Proven at a form return already: only whose it is remains to be judged.
    if let Some(returned) = state
        .federation
        .federation_link_step_up_repo
        .take_returned(
            &super::gdpr::sha256_hex(&b.code),
            &super::gdpr::sha256_hex(&b.state),
        )
        .await?
    {
        if returned.tenant_id != tenant_id || returned.user_id != user.user_id {
            return Err(AxiamError::AuthenticationFailed {
                reason: "this confirmation was not started by the signed-in account; start it \
                         again"
                    .into(),
            }
            .into());
        }
        let link_id = returned.federation_link_id;
        let lineage_id =
            require_same_session(&state, &http_req, &user, Some(returned.lineage_id), link_id)
                .await?;
        require_browser_binding(
            &http_req,
            state.auth_config.cookie_secure,
            returned.browser_binding_hash.as_deref(),
        )?;
        return mint(&state, &http_req, &user, lineage_id, link_id).await;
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
    let row = consume_link_state(
        &state,
        &http_req,
        &user,
        &b.state,
        None,
        &[Some(LOGIN_STATE_LINK_STEP_UP)],
    )
    .await?;
    let (Some(link_id), Some(started)) = (row.step_up_link_id, row.reauthenticate_after) else {
        return Err(AxiamError::Database("a step-up state row names no link".into()).into());
    };
    let lineage_id =
        require_same_session(&state, &http_req, &user, row.lineage_id, link_id).await?;
    require_browser_binding(
        &http_req,
        state.auth_config.cookie_secure,
        row.browser_binding_hash.as_deref(),
    )?;
    let answer = verify_browser_answer(&state, &row, &b.code).await?;
    let links = state
        .federation
        .federation_link_repo
        .get_by_user_id(tenant_id, user.user_id)
        .await?;
    if let Err(not_proven) = judge_answer(
        links.iter().find(|l| l.id == link_id),
        &answer.config,
        &answer.identity.external_subject,
        started,
        answer.upstream_auth_time,
    ) {
        audit_step_up(
            &state,
            &http_req,
            tenant_id,
            user.user_id,
            AUDIT_STEP_UP_REFUSED,
            link_id,
            Some(not_proven.reason_code()),
        )
        .await;
        return Err(not_proven.into_error(&answer.config.provider));
    }
    mint(&state, &http_req, &user, lineage_id, link_id).await
}

/// Refuse a completion from another session than the one that started it.
/// Answers the caller's lineage.
async fn require_same_session<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    user: &AuthenticatedUser,
    started_by: Option<Uuid>,
    link_id: Uuid,
) -> Result<Uuid, AxiamApiError> {
    let lineage_id = lineage_of_caller(state, user).await?;
    if started_by == Some(lineage_id) {
        return Ok(lineage_id);
    }
    audit_step_up(
        state,
        http_req,
        user.principal_tenant_id,
        user.user_id,
        AUDIT_STEP_UP_REFUSED,
        link_id,
        Some("another_session"),
    )
    .await;
    Err(AxiamError::AuthenticationFailed {
        reason: "this confirmation was started in another session; start it again".into(),
    }
    .into())
}

/// Hand the caller the token for a proof.
async fn mint<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    user: &AuthenticatedUser,
    lineage_id: Uuid,
    federation_link_id: Uuid,
) -> Result<HttpResponse, AxiamApiError> {
    let tenant_id = user.principal_tenant_id;
    let token = random_base64url();
    state
        .federation
        .federation_link_step_up_repo
        .create(CreateFederationLinkStepUp {
            tenant_id,
            user_id: user.user_id,
            lineage_id,
            federation_link_id,
            token_hash: super::gdpr::sha256_hex(&token),
            expires_at: Utc::now() + chrono::Duration::seconds(STEP_UP_TOKEN_TTL_SECS),
        })
        .await?;
    audit_step_up(
        state,
        http_req,
        tenant_id,
        user.user_id,
        AUDIT_STEP_UP_COMPLETED,
        federation_link_id,
        None,
    )
    .await;
    Ok(HttpResponse::Ok().json(LinkStepUpResponse {
        step_up_token: token,
        expires_in_secs: STEP_UP_TOKEN_TTL_SECS,
    }))
}
