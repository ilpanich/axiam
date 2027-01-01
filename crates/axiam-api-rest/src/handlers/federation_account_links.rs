//! Linking a federated identity to an existing account (U-2b).
//!
//! Until this module, a federation link (external subject to AXIAM user) was
//! only ever created by JIT provisioning of a **new** user, so a person who
//! already had a local account could not add "Sign in with Google" to it: their
//! first federated sign-in answered `409` (U-2a). Four ways in now exist, and
//! every one binds the provider identity to the account that is **already
//! signed in** — never to an account chosen by the request:
//!
//! 1. **Browser link** (`/api/v1/users/me/federation-links/start` and
//!    `/complete`). A console session, after re-entering its password,
//!    starts an OIDC or OAuth2 flow at the provider. The state row records the
//!    signed-in user ([`FederationLoginState::link_user_id`]), the tenant, the
//!    provider, a PKCE verifier and this browser's binding cookie. The provider
//!    returns the browser to the same SPA callback route a sign-in uses; the
//!    SPA recognises its own pending link and posts to `/complete`, which
//!    consumes the row (single use, ten minutes) and refuses unless the caller
//!    is signed in as the user the row names. Every sign-in completion refuses
//!    a link row ([`super::federation_login::consume_login_state`]), and this
//!    completion refuses a sign-in row, so neither `state` can be spent as the
//!    other.
//! 2. **Administrator invitation**
//!    (`POST /api/v1/users/{id}/federation-link-invitations`). Mails the user a
//!    single-use, seven-day link that opens their profile on that provider.
//!    It grants nothing: the user still signs in, re-enters their password and
//!    completes flow 1. The invitation is spent when that flow starts.
//! 3. **Native ID-token link** (`/api/v1/users/me/federation-links/native`,
//!    after `/native/start`, which chooses the nonce and dates the attempt).
//!    A signed-in app presents the ID token the provider's mobile SDK
//!    produced. Verified exactly as a native sign-in is
//!    ([`axiam_federation::native_login`]: listed client IDs, signature,
//!    issuer, audience, age, nonce, shape, single-use replay guard), after the
//!    password step-up.
//! 4. **Offer at sign-in** ([`super::federation_link_offer`]). A first provider
//!    sign-in that is refused because its address has an account carries an
//!    offer; the person signs in to that account and redeems it.
//!
//! In every case the same rules decide ([`bind_identity`]): a provider identity
//! already linked to **another** account is a `409` (audited); one already
//! linked to the caller is answered as success without writing (idempotent);
//! a new link is audited (`federation.identity_linked`) and mailed to the
//! account's own address (`federation_linked`), so a link the owner did not
//! make is noticed.
//!
//! The caller lists their own links and removes one
//! (`DELETE /api/v1/users/me/federation-links/{link_id}`, with the same
//! step-up as a link, and a mail to the account); removing the last way to
//! sign in — no usable password, no other link, no passkey, not a directory
//! account — is refused with `409`.
//!
//! # The link step-up (U-bundle review H1)
//!
//! Every path that adds or removes a link proves first that it is the account's
//! owner: see [`super::federation_link_step_up`].
//!
//! # Accounts managed by their provider (LINK-MANAGED)
//!
//! A provider may be set to manage its accounts
//! ([`FederationConfig::manages_accounts`]). While an account is linked to one,
//! enabled or not, the person changes none of its links: every request above is
//! refused with `reason_code` `managed_by_provider` ([`refuse_if_managed`]),
//! before a proof is spent, and the write itself is conditional on it. The one
//! way through is an administrator's invitation (2): it starts and completes a
//! browser link to its provider, and lets the person confirm the change first.

use actix_web::{HttpRequest, HttpResponse, web};
use axiam_core::error::AxiamError;
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::federation::{
    CreateFederationLink, CreateFederationLinkInvitation, FEDERATION_LINK_INVITATION_TTL_DAYS,
    FEDERATION_LINK_INVITATIONS_PER_USER_PER_DAY, FederationConfig, FederationLink,
    FederationProtocol, ProviderKind,
};
use axiam_core::models::federation_claims::MappedIdentity;
use axiam_core::models::mail::{MailType, OutboundMailMessage};
use axiam_core::models::user::{User, UserStatus};
use axiam_core::repository::{
    AuditLogRepository, FederationConfigRepository, FederationLinkInvitationRepository,
    FederationLinkRepository, FederationLoginState, FederationLoginStateRepository,
    LOGIN_STATE_INVITED_LINK, LOGIN_STATE_LINK_STEP_UP, LOGIN_STATE_NATIVE_LINK, TenantRepository,
    UserRepository, WebauthnCredentialRepository,
};
use axiam_oauth2::ssf::InitiatingEntity;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use surrealdb::Connection;
use uuid::Uuid;

use crate::authz::{AuthzData, RequirePermission};
use crate::error::AxiamApiError;
use crate::extractors::auth::{AuthenticatedUser, ConsoleSignIn};
use crate::extractors::body::DeferredJson;
use crate::extractors::client_info::client_ip;
use crate::ssf_emitter::with_cause;
use crate::state::AppState;
use crate::{read_optional_or_return, read_or_return};

use super::factor_proof::{self, FactorProof, SentProof};
use super::federation::{random_base64url, validate_redirect_uri, validation_err};
use super::federation_callback::{ProviderAnswer, check_provider_answer};
use super::federation_link_step_up::{
    FirstPassword, LinkStepUpKind, can_step_up, config_of, first_password, lineage_of_caller,
    step_up_of,
};
use super::federation_login::{
    EffectiveProvider, browser_binding_for_start, effective_providers, idp_redirect_uri_for,
    oidc_service, require_browser_binding, require_deployment_spa_origin, resolve_config_for_login,
    workspace_for_tenant,
};

/// Audit action: a provider identity was linked to an existing account.
pub const AUDIT_IDENTITY_LINKED: &str = "federation.identity_linked";
/// Audit action: a link attempt was refused — the identity belongs to another
/// account, or the completion was not the starting account's.
pub const AUDIT_IDENTITY_LINK_REFUSED: &str = "federation.identity_link_refused";
/// Audit action: the account's owner removed one of its provider links.
pub const AUDIT_IDENTITY_UNLINKED: &str = "federation.identity_unlinked";
/// Audit action: an administrator mailed a user an invitation to link.
pub const AUDIT_LINK_INVITATION_SENT: &str = "federation.link_invitation_sent";
/// Audit action: the invited user started the link flow with the invitation.
pub const AUDIT_LINK_INVITATION_ACCEPTED: &str = "federation.link_invitation_accepted";

/// How long a link's state row lives: the sign-in's ten minutes.
pub(crate) const LINK_STATE_TTL_MINUTES: i64 = 10;

/// `reason_code`: the account is linked to a provider that manages it.
pub(crate) const MANAGED_BY_PROVIDER: &str = "managed_by_provider";

/// The refusal of a change that a managed person makes to the links.
pub(crate) fn managed_by_provider() -> AxiamApiError {
    AxiamError::StepUpUnavailable {
        reason_code: MANAGED_BY_PROVIDER,
        message: "This account is managed by your organization's sign-in provider, so you \
                  cannot add or remove sign-in providers yourself. Please ask your administrator."
            .into(),
    }
    .into()
}

/// Whether the caller's account is linked to a provider that manages it.
pub(crate) async fn is_managed<C: Connection + Clone>(
    state: &AppState<C>,
    user: &AuthenticatedUser,
) -> Result<bool, AxiamApiError> {
    Ok(state
        .federation
        .federation_link_repo
        .is_managed(user.principal_tenant_id, user.user_id)
        .await?)
}

/// Audit a refusal and answer it ([`managed_by_provider`]).
async fn refused_as_managed<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    tenant_id: Uuid,
    user_id: Uuid,
) -> AxiamApiError {
    audit(
        state,
        http_req,
        tenant_id,
        user_id,
        AUDIT_IDENTITY_LINK_REFUSED,
        user_id,
        AuditOutcome::Failure,
        serde_json::json!({
            "user_id": user_id,
            "reason": MANAGED_BY_PROVIDER,
        }),
    )
    .await;
    managed_by_provider()
}

/// Refuse a change to the caller's links when a provider manages the account.
pub(crate) async fn refuse_if_managed<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    user: &AuthenticatedUser,
) -> Result<(), AxiamApiError> {
    if !is_managed(state, user).await? {
        return Ok(());
    }
    Err(refused_as_managed(state, http_req, user.principal_tenant_id, user.user_id).await)
}

/// [`refuse_if_managed`] for the step-up, which changes no link itself: it
/// passes while an administrator's invitation waits for the person, who may
/// have no other way to confirm the invited link.
pub(crate) async fn refuse_step_up_if_managed<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    user: &AuthenticatedUser,
) -> Result<(), AxiamApiError> {
    let (tenant_id, user_id) = (user.principal_tenant_id, user.user_id);
    if !is_managed(state, user).await?
        || state
            .federation
            .federation_link_invitation_repo
            .has_open(tenant_id, user_id)
            .await?
    {
        return Ok(());
    }
    Err(refused_as_managed(state, http_req, tenant_id, user_id).await)
}

/// What a link to another account is answered with. Names the provider, never
/// the account.
fn linked_elsewhere(provider: &str) -> AxiamApiError {
    AxiamError::Conflict {
        reason: format!(
            "this {provider} account is already linked to another account; sign in with \
             it to use that account, or unlink it there first"
        ),
    }
    .into()
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

/// One provider identity linked to the caller's account.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LinkedProviderResponse {
    /// The link's id; `DELETE /api/v1/users/me/federation-links/{id}` removes it.
    pub id: Uuid,
    /// The federation provider.
    pub federation_config_id: Uuid,
    /// The provider's display name, as the sign-in page shows it.
    pub provider_name: String,
    /// The provider's kind (`google`, `apple`, `github`, `generic_oidc`, …).
    pub provider_kind: String,
    /// The email the provider reported when the link was made, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_email: Option<String>,
    /// The provider account that is linked, as its owner can recognise it:
    /// the email the provider reported, or — when it reported none — the
    /// provider's subject identifier, masked to its last four characters
    /// (U-bundle review M2).
    pub external_account: String,
    /// Whether a new sign-in at this provider can confirm a change to the
    /// links (H-134). `true` does not promise it: the provider may turn out
    /// not to say when the person signed in.
    pub can_step_up: bool,
    /// When the link was made.
    pub created_at: DateTime<Utc>,
}

/// How a linked provider account is shown to its owner (U-bundle review M2):
/// the email the provider reported, else the subject masked to its last four
/// characters — enough to tell two accounts apart, not enough to name one.
pub(crate) fn external_account(email: Option<&str>, subject: &str) -> String {
    if let Some(email) = email.filter(|e| !e.trim().is_empty()) {
        return email.to_owned();
    }
    let chars: Vec<char> = subject.chars().collect();
    if chars.len() <= 4 {
        return "account ****".to_owned();
    }
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("account ****{tail}")
}

pub(crate) fn linked_response(
    link: FederationLink,
    config: Option<&FederationConfig>,
) -> LinkedProviderResponse {
    LinkedProviderResponse {
        id: link.id,
        federation_config_id: link.federation_config_id,
        provider_name: config
            .map(|c| c.provider.clone())
            .unwrap_or_else(|| "Removed provider".into()),
        provider_kind: config
            .map(|c| c.provider_kind.as_str().to_owned())
            .unwrap_or_default(),
        external_account: external_account(link.external_email.as_deref(), &link.external_subject),
        external_email: link.external_email,
        can_step_up: can_step_up(config),
        created_at: link.created_at,
    }
}

/// A provider the caller could link.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LinkableProviderResponse {
    /// Config id, for `start` (or `native`).
    pub id: Uuid,
    /// Display name.
    pub provider_name: String,
    /// Kind (`google`, `apple`, `github`, `generic_oidc`, …).
    pub provider_kind: String,
    /// `OidcConnect`, `OAuth2` or `Saml`.
    pub protocol: String,
    /// Whether the browser link flow supports it. `false` for SAML providers
    /// and for Sign in with Apple (whose browser return is a cross-site form
    /// post); Apple is linked from an app with a native ID token.
    pub linkable_in_browser: bool,
    /// Whether an app may link it with a native ID token (the provider lists
    /// its app client IDs).
    pub linkable_with_native_token: bool,
}

/// `GET /api/v1/users/me/federation-links`.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct MyFederationLinksResponse {
    /// The caller's links.
    pub links: Vec<LinkedProviderResponse>,
    /// The providers effective for the caller's tenant.
    pub providers: Vec<LinkableProviderResponse>,
    /// How the account confirms a change to its links (H-134).
    pub step_up: LinkStepUpKind,
    /// With `step_up` `unavailable`: how the account can get a password.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_password: Option<FirstPassword>,
    /// Whether the account is linked to a provider that manages its accounts
    /// (LINK-MANAGED). Then the caller adds and removes no provider: each
    /// attempt is a `403` with `reason_code` `managed_by_provider`. Only an
    /// administrator removes one, or invites the caller to add one.
    pub managed: bool,
}

/// `POST /api/v1/users/me/federation-links/start`.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct StartFederationLinkRequest {
    /// The provider to link.
    pub federation_config_id: Uuid,
    /// The SPA route the provider returns the browser to: the same callback
    /// route a federated sign-in uses, on an origin this deployment owns.
    pub redirect_uri: String,
    /// The caller's current password (step-up). Required, or `step_up_token`.
    #[serde(default)]
    pub current_password: Option<String>,
    /// The token of a step-up at a linked provider (H-134), in place of the
    /// password, for an account without one.
    #[serde(default)]
    pub step_up_token: Option<String>,
    /// Proof of a second factor of the account. Required when it has one.
    #[serde(default)]
    pub factor_proof: Option<FactorProof>,
    /// The secret of an administrator's invitation for this provider, when
    /// the flow was opened from one. Spent by this call. A caller whose account
    /// is managed by its provider links another one only with it.
    #[serde(default)]
    pub invitation_token: Option<String>,
}

impl std::fmt::Debug for StartFederationLinkRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartFederationLinkRequest")
            .field("federation_config_id", &self.federation_config_id)
            .field("redirect_uri", &self.redirect_uri)
            .finish_non_exhaustive()
    }
}

/// Answer to `start`.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct StartFederationLinkResponse {
    /// The provider's authorization URL to send the browser to.
    pub authorize_url: String,
    /// The `state` the provider will return; the SPA keeps it to recognise
    /// its own link at the callback.
    pub state: String,
    /// Seconds until the link attempt expires.
    pub expires_in_secs: i64,
}

/// `POST /api/v1/users/me/federation-links/complete`.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct CompleteFederationLinkRequest {
    /// The `state` the provider returned.
    pub state: String,
    /// The authorization code the provider returned.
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

impl std::fmt::Debug for CompleteFederationLinkRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompleteFederationLinkRequest")
            .finish_non_exhaustive()
    }
}

/// The outcome of a link.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct FederationLinkResultResponse {
    /// The link.
    pub link: LinkedProviderResponse,
    /// `true` when this identity was already linked to the caller and nothing
    /// was written.
    pub already_linked: bool,
}

/// `POST /api/v1/users/me/federation-links/native`.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct NativeFederationLinkRequest {
    /// The provider: its id or its `provider_slug`.
    pub provider: String,
    /// The ID token the provider's mobile SDK issued to the app.
    pub id_token: String,
    /// The raw nonce whose SHA-256 hex the SDK was given: the one
    /// `/native/start` answered, or, without a `state`, one the app generated.
    pub nonce: String,
    /// The `state` of `/native/start` (H-136). With it, the ID token must have
    /// been issued, for a sign-in made, after that start. Without it neither is
    /// checked.
    #[serde(default)]
    pub state: Option<String>,
    /// The caller's current password (step-up). Required, or `step_up_token`.
    #[serde(default)]
    pub current_password: Option<String>,
    /// The token of a step-up at a linked provider (H-134), in place of the
    /// password, for an account without one.
    #[serde(default)]
    pub step_up_token: Option<String>,
    /// Proof of a second factor of the account. Required when it has one.
    #[serde(default)]
    pub factor_proof: Option<FactorProof>,
}

impl std::fmt::Debug for NativeFederationLinkRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeFederationLinkRequest")
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

/// `POST /api/v1/users/me/federation-links/native/start`.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct StartNativeFederationLinkRequest {
    /// The provider: its id or its `provider_slug`.
    pub provider: String,
}

/// Answer to `native/start` (H-136).
#[derive(Serialize, utoipa::ToSchema)]
pub struct StartNativeFederationLinkResponse {
    /// Send it back to `/native` with the ID token.
    pub state: String,
    /// Send it back to `/native` as `nonce`. Not for the provider.
    pub nonce: String,
    /// The lower-case SHA-256 hex of `nonce`: give this one to the provider's
    /// SDK.
    pub nonce_sha256: String,
    /// Seconds until the link attempt expires.
    pub expires_in_secs: i64,
}

impl std::fmt::Debug for StartNativeFederationLinkResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartNativeFederationLinkResponse")
            .field("expires_in_secs", &self.expires_in_secs)
            .finish_non_exhaustive()
    }
}

/// `DELETE /api/v1/users/me/federation-links/{link_id}` (U-bundle review L3).
#[derive(Default, Deserialize, utoipa::ToSchema)]
pub struct UnlinkFederationLinkRequest {
    /// The caller's current password (step-up). Required, or `step_up_token`.
    #[serde(default)]
    pub current_password: Option<String>,
    /// The token of a step-up at a linked provider (H-134), in place of the
    /// password, for an account without one.
    #[serde(default)]
    pub step_up_token: Option<String>,
    /// Proof of a second factor of the account. Required when it has one.
    #[serde(default)]
    pub factor_proof: Option<FactorProof>,
}

impl std::fmt::Debug for UnlinkFederationLinkRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlinkFederationLinkRequest")
            .finish_non_exhaustive()
    }
}

/// `POST /api/v1/users/{user_id}/federation-link-invitations`.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateFederationLinkInvitationRequest {
    /// The provider the user is invited to link.
    pub federation_config_id: Uuid,
}

/// An invitation that was mailed. The secret is never returned.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct FederationLinkInvitationResponse {
    /// Invitation id.
    pub id: Uuid,
    /// The invited user.
    pub user_id: Uuid,
    /// The provider.
    pub federation_config_id: Uuid,
    /// When the mailed link stops working.
    pub expires_at: DateTime<Utc>,
    /// Whether the mail was enqueued.
    pub mail_sent: bool,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Whether the browser flow can link this provider: OIDC (not Apple, whose
/// return is a cross-site form post that ends on the server) or OAuth2.
fn linkable_in_browser(config: &FederationConfig) -> bool {
    match config.protocol {
        FederationProtocol::OidcConnect => config.provider_kind != ProviderKind::Apple,
        FederationProtocol::OAuth2 => true,
        _ => false,
    }
}

fn protocol_name(p: &FederationProtocol) -> &'static str {
    match p {
        FederationProtocol::OidcConnect => "OidcConnect",
        FederationProtocol::OAuth2 => "OAuth2",
        _ => "Saml",
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn audit<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    tenant_id: Uuid,
    actor_id: Uuid,
    action: &str,
    resource_id: Uuid,
    outcome: AuditOutcome,
    metadata: serde_json::Value,
) {
    if let Err(error) = state
        .audit_repo
        .append(CreateAuditLogEntry {
            tenant_id,
            actor_id,
            actor_type: ActorType::User,
            action: action.to_owned(),
            resource_id: Some(resource_id),
            outcome,
            ip_address: client_ip(http_req),
            metadata: Some(metadata),
            organization_id: None,
        })
        .await
    {
        tracing::error!(%tenant_id, %action, %error, "U-2b: audit row not written");
    }
}

async fn org_of<C: Connection + Clone>(state: &AppState<C>, tenant_id: Uuid) -> Uuid {
    state
        .tenant_repo
        .get_by_id(tenant_id)
        .await
        .map(|t| t.organization_id)
        .unwrap_or_else(|_| Uuid::nil())
}

/// Mail the account that a provider was linked to it. Best-effort: the link
/// is already written, so a failure is logged, never returned.
async fn mail_linked<C: Connection + Clone>(
    state: &AppState<C>,
    user: &User,
    config: &FederationConfig,
    link: &FederationLink,
) {
    let msg = OutboundMailMessage {
        mail_type: MailType::FederationLinked,
        tenant_id: user.tenant_id,
        org_id: org_of(state, user.tenant_id).await,
        user_id: user.id,
        // The consumer re-resolves the recipient from the user record
        // (SEC-055); this is the same address.
        to_address: user.email.clone(),
        template_context: serde_json::json!({
            "provider_name": config.provider,
            "linked_at": link.created_at.to_rfc3339(),
            "external_account": external_account(
                link.external_email.as_deref(),
                &link.external_subject,
            ),
        }),
        attempt_count: 0,
        enqueued_at: Utc::now(),
    };
    if let Err(error) = state.mail.mail_outbound_publisher.publish(msg).await {
        tracing::warn!(%error, "U-2b: failed to enqueue the federation-linked notice; continuing");
    }
}

/// Mail the account that its owner unlinked a provider (U-bundle review L3).
/// Best-effort, as [`mail_linked`].
async fn mail_unlinked<C: Connection + Clone>(
    state: &AppState<C>,
    user: &User,
    provider_name: &str,
) {
    let msg = OutboundMailMessage {
        mail_type: MailType::FederationUnlinked,
        tenant_id: user.tenant_id,
        org_id: org_of(state, user.tenant_id).await,
        user_id: user.id,
        to_address: user.email.clone(),
        template_context: serde_json::json!({
            "provider_name": provider_name,
            "unlinked_at": Utc::now().to_rfc3339(),
        }),
        attempt_count: 0,
        enqueued_at: Utc::now(),
    };
    if let Err(error) = state.mail.mail_outbound_publisher.publish(msg).await {
        tracing::warn!(%error, "failed to enqueue the federation-unlinked notice; continuing");
    }
}

/// Bind a verified provider identity to the signed-in account. The one place
/// the 409 / idempotent / audit / mail rules live, for all three flows.
///
/// A new link is not written when a provider manages the account by then
/// (LINK-MANAGED), except for an `invited` one.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn bind_identity<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    tenant_id: Uuid,
    user_id: Uuid,
    config: &FederationConfig,
    identity: &MappedIdentity,
    flow: &str,
    invited: bool,
) -> Result<(FederationLink, bool), AxiamApiError> {
    let repo = &state.federation.federation_link_repo;
    let existing = repo
        .get_by_external_subject(tenant_id, config.id, &identity.external_subject)
        .await;
    let existing = match existing {
        Ok(link) => Some(link),
        Err(AxiamError::NotFound { .. }) => None,
        Err(e) => return Err(e.into()),
    };
    let link = match existing {
        Some(link) => link,
        None => {
            let input = CreateFederationLink {
                tenant_id,
                user_id,
                federation_config_id: config.id,
                external_subject: identity.external_subject.clone(),
                external_email: identity.email.clone(),
            };
            let created = if invited {
                repo.create(input).await.map(Some)
            } else {
                repo.create_unless_managed(input).await
            };
            match created {
                Ok(None) => {
                    return Err(refused_as_managed(state, http_req, tenant_id, user_id).await);
                }
                Ok(Some(link)) => {
                    audit(
                        state,
                        http_req,
                        tenant_id,
                        user_id,
                        AUDIT_IDENTITY_LINKED,
                        user_id,
                        AuditOutcome::Success,
                        serde_json::json!({
                            "user_id": user_id,
                            "federation_config_id": config.id,
                            "federation_link_id": link.id,
                            "flow": flow,
                            "external_account": external_account(
                                link.external_email.as_deref(),
                                &link.external_subject,
                            ),
                        }),
                    )
                    .await;
                    if let Ok(account) = state.user_repo.get_by_id(tenant_id, user_id).await {
                        mail_linked(state, &account, config, &link).await;
                    }
                    return Ok((link, false));
                }
                // A concurrent link of the same identity won the UNIQUE index.
                Err(AxiamError::AlreadyExists { .. }) => {
                    repo.get_by_external_subject(tenant_id, config.id, &identity.external_subject)
                        .await?
                }
                Err(e) => return Err(e.into()),
            }
        }
    };
    if link.user_id == user_id {
        return Ok((link, true));
    }
    audit(
        state,
        http_req,
        tenant_id,
        user_id,
        AUDIT_IDENTITY_LINK_REFUSED,
        user_id,
        AuditOutcome::Failure,
        serde_json::json!({
            "user_id": user_id,
            "federation_config_id": config.id,
            "reason": "linked_to_another_account",
            "flow": flow,
        }),
    )
    .await;
    Err(linked_elsewhere(&config.provider))
}

/// Whether the account has no password of its own: provisioned by a
/// federated sign-in and no credential set since (U-bundle review L3).
///
/// Decided by `user.federation_provisioned_at` (schema v128), which only the
/// provisioning path writes, and `credential_changed_at`, which only a
/// credential change writes — neither is the owner's to edit. The random hash
/// of an account-lock report is no credential (S5g-M2). The pre-v128
/// marker `metadata.provisioned_by`, which the owner CAN rewrite, is not read:
/// schema v132 copied it into the protected field where a federation link
/// corroborated it (H-137).
pub(crate) async fn is_federated_only<C: Connection + Clone>(
    state: &AppState<C>,
    account: &User,
) -> Result<bool, AxiamApiError> {
    Ok(state
        .user_repo
        .has_no_own_password(account.tenant_id, account.id)
        .await?)
}

/// Whether the account keeps a way to sign in once `removing` is gone.
///
/// A usable password counts unless the account is federated-only
/// ([`is_federated_only`]). A directory account always keeps its directory
/// password. This rule protects the owner from locking themselves out; an
/// administrator's unlink does not apply it (and its audit row says so).
async fn keeps_a_way_in<C: Connection + Clone>(
    state: &AppState<C>,
    account: &User,
    links: &[FederationLink],
    removing: Uuid,
) -> Result<bool, AxiamApiError> {
    if account.is_directory_account() {
        return Ok(true);
    }
    if links.iter().any(|l| l.id != removing) {
        return Ok(true);
    }
    if !is_federated_only(state, account).await? {
        return Ok(true);
    }
    Ok(!state
        .webauthn
        .webauthn_credential_repo
        .list_by_user(account.tenant_id, account.id)
        .await?
        .is_empty())
}

/// Resolve a provider a signed-in principal names for linking.
///
/// Unlike the public sign-in resolver, the caller here is authenticated, so a
/// provider that is not available to the tenant is a plain `404` (whether it
/// does not exist or belongs to another tenant is not told apart), and the
/// tenant's own disabled provider is a `400` — the answers the authenticated
/// `oidc/authorize` gave before U-2b.
pub(crate) async fn resolve_config_for_link<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    config_id: Uuid,
) -> Result<EffectiveProvider, AxiamApiError> {
    let workspace = workspace_for_tenant(state, tenant_id).await?;
    match resolve_config_for_login(state, workspace, config_id).await {
        Ok(found) => Ok(found),
        Err(AxiamApiError(AxiamError::AuthenticationFailed { .. })) => {
            match state
                .federation
                .federation_config_repo
                .get_by_id(tenant_id, config_id)
                .await
            {
                Ok(own) if !own.enabled => Err(validation_err("federation config is disabled")),
                _ => Err(AxiamError::NotFound {
                    entity: "federation_config".into(),
                    id: config_id.to_string(),
                }
                .into()),
            }
        }
        Err(other) => Err(other),
    }
}

// ---------------------------------------------------------------------------
// The shared browser-flow halves (also behind the legacy authenticated pair)
// ---------------------------------------------------------------------------

/// What [`start_browser_link`] built.
pub(crate) struct StartedLink {
    pub authorize_url: String,
    pub state: String,
}

/// Start a browser link for the signed-in caller: resolve the provider among
/// those effective for the caller's own tenant, build the authorization URL
/// with a fresh server nonce and PKCE pair, and store a single-use link row
/// naming the caller.
///
/// The step-up is the caller's (it differs between the two routes only in
/// where the password is read from). `invited`: a managed account starts it with
/// an administrator's invitation, and the row says so.
///
/// The provider is asked to authenticate the user again and the completion
/// refuses an answer from an earlier provider session where the provider
/// states when it authenticated (U-bundle review M2, the #838 machinery); a
/// provider with no re-authentication parameter (GitHub) and Google are also
/// asked to show their account chooser, so the account linked is one the
/// user picked rather than whichever the browser was signed in to.
pub(crate) async fn start_browser_link<C: Connection + Clone>(
    state: &AppState<C>,
    user: &AuthenticatedUser,
    config_id: Uuid,
    redirect_uri: &str,
    state_value: String,
    browser_binding_hash: Option<String>,
    invited: bool,
) -> Result<StartedLink, AxiamApiError> {
    oidc_service(state)?;
    let resolved = resolve_config_for_link(state, user.principal_tenant_id, config_id).await?;
    if !linkable_in_browser(&resolved.config) {
        return Err(validation_err(
            "this provider cannot be linked from the browser; SAML providers cannot be \
             linked yet, and Sign in with Apple is linked from an app with a native ID token",
        ));
    }
    start_browser_flow(
        state,
        user,
        &resolved.config,
        redirect_uri,
        state_value,
        browser_binding_hash,
        if invited {
            BrowserFlow::InvitedLink
        } else {
            BrowserFlow::Link
        },
    )
    .await
}

/// What a browser flow at a provider is for.
pub(crate) enum BrowserFlow {
    /// Link the provider.
    Link,
    /// Link it to a managed account, on an administrator's invitation.
    InvitedLink,
    /// Prove a new sign-in at a provider that is linked already.
    StepUp(StepUpTarget),
}

/// The link a step-up proves a new sign-in for, and the session asking (H-134).
pub(crate) struct StepUpTarget {
    pub link_id: Uuid,
    pub lineage_id: Uuid,
}

/// Build the authorization URL and store the state row of `flow`.
pub(crate) async fn start_browser_flow<C: Connection + Clone>(
    state: &AppState<C>,
    user: &AuthenticatedUser,
    config: &FederationConfig,
    redirect_uri: &str,
    state_value: String,
    browser_binding_hash: Option<String>,
    flow: BrowserFlow,
) -> Result<StartedLink, AxiamApiError> {
    let (purpose, target) = match flow {
        BrowserFlow::Link => (None, None),
        BrowserFlow::InvitedLink => (Some(LOGIN_STATE_INVITED_LINK), None),
        BrowserFlow::StepUp(target) => (Some(LOGIN_STATE_LINK_STEP_UP), Some(target)),
    };
    let service = oidc_service(state)?;
    // Apple posts its answer to this server (a step-up only; see
    // `linkable_in_browser`); every other provider sends the browser back.
    let (sent_redirect_uri, idp_redirect_uri) = idp_redirect_uri_for(state, config, redirect_uri)?;
    let nonce = random_base64url();
    let pkce = axiam_federation::pkce::generate();
    let authorize_url = match config.protocol {
        FederationProtocol::OAuth2 => {
            service
                .build_oauth2_authorization_url(
                    config,
                    &sent_redirect_uri,
                    &state_value,
                    &pkce.challenge,
                    true,
                )
                .await
        }
        _ => {
            service
                .build_authorization_url_for(
                    config,
                    &sent_redirect_uri,
                    &state_value,
                    &nonce,
                    Some(pkce.challenge.as_str()),
                    true,
                )
                .await
        }
    }
    .map_err(AxiamError::from)?
    .url;
    let authorize_url = with_account_chooser(config.provider_kind, authorize_url);

    state
        .federation
        .federation_login_state_repo
        .insert(&FederationLoginState {
            state: state_value.clone(),
            nonce: if config.protocol == FederationProtocol::OAuth2 {
                String::new()
            } else {
                nonce
            },
            tenant_id: user.principal_tenant_id,
            federation_config_id: config.id,
            redirect_uri: redirect_uri.to_owned(),
            expires_at: Utc::now() + chrono::Duration::minutes(LINK_STATE_TTL_MINUTES),
            request_id: String::new(),
            code_verifier: Some(pkce.verifier),
            idp_redirect_uri,
            browser_binding_hash,
            reauthenticate_after: Some(Utc::now()),
            link_user_id: Some(user.user_id),
            purpose: purpose.map(str::to_owned),
            step_up_link_id: target.as_ref().map(|t| t.link_id),
            lineage_id: target.map(|t| t.lineage_id),
        })
        .await?;

    Ok(StartedLink {
        authorize_url,
        state: state_value,
    })
}

/// Add `prompt=select_account` for the providers that offer an account
/// chooser and are not already sent a `prompt` (Google, which refuses
/// `prompt=login`, and GitHub, which has no re-authentication parameter).
fn with_account_chooser(kind: ProviderKind, url: String) -> String {
    if !matches!(kind, ProviderKind::Google | ProviderKind::Github) {
        return url;
    }
    let Ok(mut parsed) = url::Url::parse(&url) else {
        return url;
    };
    if parsed.query_pairs().any(|(k, _)| k == "prompt") {
        return url;
    }
    parsed
        .query_pairs_mut()
        .append_pair("prompt", "select_account");
    parsed.into()
}

/// Consume a link row and refuse it unless it is a link started by the
/// signed-in caller, in their own tenant, for `expected_config` when given,
/// and of one of these `purposes` (`None`: a browser link).
///
/// Consumed first, then judged: a row presented by the wrong account is
/// burned, so it cannot be retried from the right one by whoever planted it.
pub(crate) async fn consume_link_state<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    user: &AuthenticatedUser,
    state_value: &str,
    expected_config: Option<Uuid>,
    purposes: &[Option<&str>],
) -> Result<FederationLoginState, AxiamApiError> {
    let row = state
        .federation
        .federation_login_state_repo
        .consume_by_state(state_value)
        .await?
        .ok_or_else(|| {
            AxiamApiError(AxiamError::AuthenticationFailed {
                reason: "this link attempt has expired or was already used; start it again".into(),
            })
        })?;
    let started_for_this = purposes.contains(&row.purpose.as_deref());
    let owned = row.link_user_id == Some(user.user_id)
        && row.tenant_id == user.principal_tenant_id
        && expected_config.is_none_or(|c| c == row.federation_config_id)
        && started_for_this;
    if !owned {
        audit(
            state,
            http_req,
            user.principal_tenant_id,
            user.user_id,
            AUDIT_IDENTITY_LINK_REFUSED,
            user.user_id,
            AuditOutcome::Failure,
            serde_json::json!({
                "user_id": user.user_id,
                "reason": if row.link_user_id.is_none() {
                    "not_a_link_attempt"
                } else if !started_for_this {
                    "started_for_another_purpose"
                } else {
                    "started_by_another_account"
                },
            }),
        )
        .await;
        return Err(AxiamApiError(AxiamError::AuthenticationFailed {
            reason: "this link attempt was not started by the signed-in account; start it again"
                .into(),
        }));
    }
    Ok(row)
}

/// What the provider answered to a consumed, owned state row, verified.
pub(crate) struct BrowserAnswer {
    pub config: FederationConfig,
    pub identity: MappedIdentity,
    /// When the provider says it authenticated the person: its own value.
    pub upstream_auth_time: Option<DateTime<Utc>>,
}

/// Redeem the provider's code for a consumed, owned state row.
pub(crate) async fn verify_browser_answer<C: Connection + Clone>(
    state: &AppState<C>,
    row: &FederationLoginState,
    code: &str,
) -> Result<BrowserAnswer, AxiamApiError> {
    let workspace = workspace_for_tenant(state, row.tenant_id).await?;
    let resolved = resolve_config_for_login(state, workspace, row.federation_config_id).await?;
    let config = resolved.config;
    let service = oidc_service(state)?;
    let (identity, upstream_auth_time) = match config.protocol {
        // A plain OAuth2 provider asserts no authentication instant: the
        // re-authentication request is the whole measure (T-493).
        FederationProtocol::OAuth2 => (
            service
                .resolve_oauth2_identity(
                    &config,
                    code,
                    row.token_exchange_redirect_uri(),
                    row.code_verifier.as_deref().unwrap_or_default(),
                )
                .await
                .map_err(AxiamError::from)?,
            None,
        ),
        _ => {
            let verified = service
                .verify_callback_identity_for(
                    &config,
                    code,
                    row.token_exchange_redirect_uri(),
                    &row.nonce,
                    row.code_verifier.as_deref(),
                    None,
                )
                .await
                .map_err(AxiamError::from)?;
            (verified.identity, verified.upstream_auth_time)
        }
    };
    Ok(BrowserAnswer {
        config,
        identity,
        upstream_auth_time,
    })
}

/// Redeem the provider's code for a consumed, owned link row and bind the
/// identity to the caller.
pub(crate) async fn complete_browser_link<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    user: &AuthenticatedUser,
    row: &FederationLoginState,
    code: &str,
) -> Result<(FederationLink, bool, FederationConfig), AxiamApiError> {
    let BrowserAnswer {
        config,
        identity,
        upstream_auth_time,
    } = verify_browser_answer(state, row, code).await?;
    // M2 — a provider asked to authenticate again that answered from an
    // earlier session is refused, before anything is linked.
    super::federation_login::require_fresh_upstream(
        &config,
        row.reauthenticate_after,
        upstream_auth_time,
    )?;
    let (link, already) = bind_identity(
        state,
        http_req,
        row.tenant_id,
        user.user_id,
        &config,
        &identity,
        "browser",
        row.purpose.as_deref() == Some(LOGIN_STATE_INVITED_LINK),
    )
    .await?;
    Ok((link, already, config))
}

// ---------------------------------------------------------------------------
// Handlers — self-service
// ---------------------------------------------------------------------------

/// `GET /api/v1/users/me/federation-links`
///
/// The caller's own provider links, and the providers their tenant offers.
#[utoipa::path(
    get,
    path = "/api/v1/users/me/federation-links",
    tag = "federation",
    responses(
        (status = 200, description = "The caller's links and the providers they could link",
         body = MyFederationLinksResponse),
    ),
    security(("bearer" = []))
)]
pub async fn list_my_links<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    let tenant_id = user.principal_tenant_id;
    let workspace = workspace_for_tenant(&state, tenant_id).await?;
    let effective = effective_providers(&state, workspace).await?;
    let links = state
        .federation
        .federation_link_repo
        .get_by_user_id(tenant_id, user.user_id)
        .await?;
    let account = state.user_repo.get_by_id(tenant_id, user.user_id).await?;
    let (step_up, first_password) = step_up_of(&state, &account, &links, &effective).await?;
    let links = links
        .into_iter()
        .map(|l| {
            let config = config_of(&l, &effective);
            linked_response(l, config)
        })
        .collect();
    let providers = effective
        .iter()
        .map(|p| LinkableProviderResponse {
            id: p.config.id,
            provider_name: p.config.provider.clone(),
            provider_kind: p.config.provider_kind.as_str().to_owned(),
            protocol: protocol_name(&p.config.protocol).to_owned(),
            linkable_in_browser: linkable_in_browser(&p.config),
            linkable_with_native_token: p.config.native_login.enabled,
        })
        .collect();
    Ok(HttpResponse::Ok().json(MyFederationLinksResponse {
        links,
        providers,
        step_up,
        first_password,
        managed: is_managed(&state, &user).await?,
    }))
}

/// `POST /api/v1/users/me/federation-links/start`
///
/// Start linking a provider to the caller's own account. Requires the
/// caller's current password or a step-up token. Sets the browser-binding cookie; the provider
/// returns the browser to `redirect_uri` with `code` and `state`, which the
/// SPA posts to `/complete`.
#[utoipa::path(
    post,
    path = "/api/v1/users/me/federation-links/start",
    tag = "federation",
    request_body = StartFederationLinkRequest,
    responses(
        (status = 200, description = "Authorization URL built", body = StartFederationLinkResponse),
        (status = 400, description = "Missing step-up, invalid redirect, provider disabled or \
         not linkable in the browser, or invitation not valid"),
        (status = 401, description = "Wrong current password, or a step-up token that is \
         unknown, spent or expired"),
        (status = 403, description = "The account has no password of its own: \
         `step_up_required` (confirm at a linked provider, `/step-up/start`) or \
         `step_up_unavailable` (with `reason_code`; `message` says what to do instead). \
         `step_up_unavailable` with `reason_code` `managed_by_provider`, for any account: it \
         is linked to a provider that manages its accounts. `step_up_required` with \
         `reason_code` `second_factor`: the account has a second factor and `factor_proof` is \
         missing"),
        (status = 404, description = "No such provider for the caller's tenant"),
    ),
    security(("bearer" = []))
)]
pub async fn start_link<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    http_req: HttpRequest,
    body: DeferredJson<StartFederationLinkRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let b = read_or_return!(body).into_inner();
    if b.redirect_uri.is_empty() {
        return Err(validation_err("redirect_uri must not be empty"));
    }
    validate_redirect_uri(&b.redirect_uri)?;
    require_deployment_spa_origin(&state, &b.redirect_uri)?;
    // Whether the invitation is valid is judged where it is spent, below.
    let managed = is_managed(&state, &user).await?;
    if managed && b.invitation_token.as_deref().is_none_or(str::is_empty) {
        refuse_if_managed(&state, &http_req, &user).await?;
    }
    factor_proof::require(
        &state,
        &user,
        SentProof {
            current_password: b.current_password.as_deref(),
            step_up_token: b.step_up_token.as_deref(),
            factor_proof: b.factor_proof.as_ref(),
        },
        "link a sign-in provider",
    )
    .await?;

    let binding = browser_binding_for_start(&http_req, state.auth_config.cookie_secure);
    let started = start_browser_link(
        &state,
        &user,
        b.federation_config_id,
        &b.redirect_uri,
        random_base64url(),
        Some(binding.hash),
        managed,
    )
    .await?;

    // U-bundle review L7: the invitation is spent only once the start has
    // succeeded, so a start refused for any other reason leaves it usable. A
    // spend that fails burns the link row just written, so the refused
    // invitation started nothing.
    if let Some(token) = b.invitation_token.as_deref().filter(|t| !t.is_empty()) {
        let spent = state
            .federation
            .federation_link_invitation_repo
            .consume(
                user.principal_tenant_id,
                user.user_id,
                b.federation_config_id,
                &super::gdpr::sha256_hex(token),
            )
            .await;
        let invitation = match spent {
            Ok(invitation) => invitation,
            Err(e) => {
                if let Err(error) = state
                    .federation
                    .federation_login_state_repo
                    .consume_by_state(&started.state)
                    .await
                {
                    tracing::warn!(%error, "a refused invitation's link row was not burned");
                }
                return Err(match e {
                    AxiamError::NotFound { .. } => validation_err(
                        "this invitation is not valid: it has expired, was already used, was \
                         replaced by a newer one, or is for another account or provider",
                    ),
                    other => other.into(),
                });
            }
        };
        audit(
            &state,
            &http_req,
            user.principal_tenant_id,
            user.user_id,
            AUDIT_LINK_INVITATION_ACCEPTED,
            user.user_id,
            AuditOutcome::Success,
            serde_json::json!({
                "user_id": user.user_id,
                "invitation_id": invitation.id,
                "federation_config_id": invitation.federation_config_id,
            }),
        )
        .await;
    }

    Ok(HttpResponse::Ok()
        .cookie_0_18(binding.cookie)
        .json(StartFederationLinkResponse {
            authorize_url: started.authorize_url,
            state: started.state,
            expires_in_secs: LINK_STATE_TTL_MINUTES * 60,
        }))
}

/// `POST /api/v1/users/me/federation-links/complete`
///
/// Finish a link the caller started: the `state` must name a link row
/// started by the signed-in account, in this browser.
#[utoipa::path(
    post,
    path = "/api/v1/users/me/federation-links/complete",
    tag = "federation",
    request_body = CompleteFederationLinkRequest,
    responses(
        (status = 200, description = "Linked (or already linked to the caller)",
         body = FederationLinkResultResponse),
        (status = 401, description = "Unknown, expired, used, or another account's link attempt"),
        (status = 403, description = "`step_up_unavailable` with `reason_code` \
         `managed_by_provider`: the account is linked to a provider that manages its accounts"),
        (status = 409, description = "The provider identity is linked to another account"),
    ),
    security(("bearer" = []))
)]
pub async fn complete_link<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    http_req: HttpRequest,
    body: DeferredJson<CompleteFederationLinkRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let b = read_or_return!(body).into_inner();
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
    let managed = is_managed(&state, &user).await?;
    let purposes = [None, Some(LOGIN_STATE_INVITED_LINK)];
    let row = consume_link_state(&state, &http_req, &user, &b.state, None, &purposes).await;
    let invited = matches!(&row, Ok(r) if r.purpose.is_some());
    if managed && !invited {
        refuse_if_managed(&state, &http_req, &user).await?;
    }
    let row = row?;
    require_browser_binding(
        &http_req,
        state.auth_config.cookie_secure,
        row.browser_binding_hash.as_deref(),
    )?;
    let (link, already_linked, config) =
        complete_browser_link(&state, &http_req, &user, &row, &b.code).await?;
    Ok(HttpResponse::Ok().json(FederationLinkResultResponse {
        link: linked_response(link, Some(&config)),
        already_linked,
    }))
}

/// `POST /api/v1/users/me/federation-links/native/start`
///
/// Start a native link (H-136): the server chooses the nonce, so that the ID
/// token presented to `/native` is one the app asked for in this attempt. Give
/// `nonce_sha256` to the provider's SDK and ask it for a **new** sign-in.
#[utoipa::path(
    post,
    path = "/api/v1/users/me/federation-links/native/start",
    tag = "federation",
    request_body = StartNativeFederationLinkRequest,
    responses(
        (status = 200, description = "Started; ten minutes, single use",
         body = StartNativeFederationLinkResponse),
        (status = 400, description = "No such provider, or it accepts no native ID token"),
        (status = 403, description = "`step_up_unavailable` with `reason_code` \
         `managed_by_provider`: the account is linked to a provider that manages its accounts"),
    ),
    security(("bearer" = []))
)]
pub async fn start_native_link<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    http_req: HttpRequest,
    body: DeferredJson<StartNativeFederationLinkRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    refuse_if_managed(&state, &http_req, &user).await?;
    let body = read_or_return!(body);
    let config = native_provider(&state, user.principal_tenant_id, &body.provider).await?;
    let (state_value, nonce) = (random_base64url(), random_base64url());
    state
        .federation
        .federation_login_state_repo
        .insert(&FederationLoginState {
            state: state_value.clone(),
            nonce: nonce.clone(),
            tenant_id: user.principal_tenant_id,
            federation_config_id: config.id,
            redirect_uri: String::new(),
            expires_at: Utc::now() + chrono::Duration::minutes(LINK_STATE_TTL_MINUTES),
            request_id: String::new(),
            code_verifier: None,
            idp_redirect_uri: None,
            // An app, not a browser: the session binds the attempt.
            browser_binding_hash: None,
            reauthenticate_after: Some(Utc::now()),
            link_user_id: Some(user.user_id),
            purpose: Some(LOGIN_STATE_NATIVE_LINK.to_owned()),
            step_up_link_id: None,
            lineage_id: Some(lineage_of_caller(&state, &user).await?),
        })
        .await?;
    Ok(HttpResponse::Ok().json(StartNativeFederationLinkResponse {
        nonce_sha256: super::gdpr::sha256_hex(&nonce),
        state: state_value,
        nonce,
        expires_in_secs: LINK_STATE_TTL_MINUTES * 60,
    }))
}

/// The one description of a refused native ID token or provider; the reason is
/// in the audit row only.
fn native_refusal() -> AxiamApiError {
    validation_err(axiam_federation::native_login::PUBLIC_REFUSAL_DESCRIPTION)
}

fn native_error(e: &axiam_federation::native_login::NativeLoginError) -> AxiamApiError {
    match e.refusal() {
        axiam_federation::native_login::NativeLoginRefusal::ServerError => {
            AxiamError::Internal("native ID-token link: datastore failure".into()).into()
        }
        axiam_federation::native_login::NativeLoginRefusal::InvalidGrant => native_refusal(),
    }
}

/// The provider a native link names, if it accepts native ID tokens.
async fn native_provider<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    provider: &str,
) -> Result<FederationConfig, AxiamApiError> {
    let Some(service) = state.federation.oidc_federation_service.as_ref() else {
        return Err(native_refusal());
    };
    service
        .native_provider_for_link(&state.tenant_repo, tenant_id, provider)
        .await
        .map_err(|e| native_error(&e))
}

/// Consume the attempt a native link names, refused unless the caller started
/// it in this session, for this provider, and presents its nonce.
async fn consume_native_attempt<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    user: &AuthenticatedUser,
    state_value: &str,
    provider: &str,
    nonce: &str,
) -> Result<FederationLoginState, AxiamApiError> {
    use subtle::ConstantTimeEq;

    let config = native_provider(state, user.principal_tenant_id, provider).await?;
    let row = consume_link_state(
        state,
        http_req,
        user,
        state_value,
        Some(config.id),
        &[Some(LOGIN_STATE_NATIVE_LINK)],
    )
    .await?;
    let refused = if row.lineage_id != Some(lineage_of_caller(state, user).await?) {
        Some((
            "another_session",
            "this link attempt was started in another session; start it again",
        ))
    } else if !bool::from(nonce.as_bytes().ct_eq(row.nonce.as_bytes())) {
        Some((
            "nonce_mismatch",
            "the nonce is not the one of this link attempt; start it again",
        ))
    } else {
        None
    };
    if let Some((reason, message)) = refused {
        audit_native_refusal(state, http_req, user, reason).await;
        return Err(AxiamError::AuthenticationFailed {
            reason: message.into(),
        }
        .into());
    }
    Ok(row)
}

async fn audit_native_refusal<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    user: &AuthenticatedUser,
    reason: &str,
) {
    audit(
        state,
        http_req,
        user.principal_tenant_id,
        user.user_id,
        AUDIT_IDENTITY_LINK_REFUSED,
        user.user_id,
        AuditOutcome::Failure,
        serde_json::json!({
            "user_id": user.user_id,
            "reason": reason,
            "flow": "native",
        }),
    )
    .await;
}

/// Refuse an ID token issued before the attempt was started, or for a sign-in
/// made before it where the provider says when it was; sixty seconds of clock
/// difference are forgiven.
fn native_answer_is_new(
    config: &FederationConfig,
    started: Option<DateTime<Utc>>,
    issued_at: DateTime<Utc>,
    upstream_auth_time: Option<DateTime<Utc>>,
) -> Result<(), AxiamApiError> {
    if axiam_federation::reauth::check_fresh(started, Some(issued_at)).is_err() {
        return Err(AxiamError::AuthenticationFailed {
            reason: "the ID token was issued before this link attempt was started; start it \
                     again and ask the provider for a new sign-in"
                .into(),
        }
        .into());
    }
    super::federation_login::require_fresh_upstream(config, started, upstream_auth_time).map(|_| ())
}

/// `POST /api/v1/users/me/federation-links/native`
///
/// Link the identity behind a provider ID token an app obtained from the
/// provider's mobile SDK. Requires the caller's current password or a
/// step-up token. Verified
/// exactly as native sign-in verifies (see `docs/api/native-sign-in.md`); the
/// token is single-use across both. With the `state` of `/native/start` it must
/// also answer that attempt.
#[utoipa::path(
    post,
    path = "/api/v1/users/me/federation-links/native",
    tag = "federation",
    request_body = NativeFederationLinkRequest,
    responses(
        (status = 200, description = "Linked (or already linked to the caller)",
         body = FederationLinkResultResponse),
        (status = 400, description = "Missing step-up, or the ID token is not acceptable"),
        (status = 401, description = "Wrong current password, or a step-up token that is \
         unknown, spent or expired; with `state`, an attempt that is unknown, expired, used or \
         another's, or an ID token or sign-in from before its start"),
        (status = 403, description = "The account has no password of its own: \
         `step_up_required` (confirm at a linked provider, `/step-up/start`) or \
         `step_up_unavailable` (with `reason_code`; `message` says what to do instead). \
         `step_up_unavailable` with `reason_code` `managed_by_provider`, for any account: it \
         is linked to a provider that manages its accounts. `step_up_required` with \
         `reason_code` `second_factor`: the account has a second factor and `factor_proof` is \
         missing"),
        (status = 409, description = "The provider identity is linked to another account"),
    ),
    security(("bearer" = []))
)]
pub async fn native_link<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    http_req: HttpRequest,
    body: DeferredJson<NativeFederationLinkRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    refuse_if_managed(&state, &http_req, &user).await?;
    let b = read_or_return!(body).into_inner();
    if b.state.as_deref() == Some("") {
        return Err(validation_err("state must not be empty"));
    }
    // N-025: without a `state` neither the sign-in's age nor the attempt is
    // checked; a deployment whose apps all send it may insist.
    if b.state.is_none() && state.auth_config.require_native_link_state {
        return Err(validation_err(
            "state is required: call /native/start and send its state with the ID token",
        ));
    }
    factor_proof::require(
        &state,
        &user,
        SentProof {
            current_password: b.current_password.as_deref(),
            step_up_token: b.step_up_token.as_deref(),
            factor_proof: b.factor_proof.as_ref(),
        },
        "link a sign-in provider",
    )
    .await?;
    let Some(service) = state.federation.oidc_federation_service.as_ref() else {
        return Err(native_refusal());
    };
    let attempt = match b.state.as_deref() {
        Some(value) => Some(
            consume_native_attempt(&state, &http_req, &user, value, &b.provider, &b.nonce).await?,
        ),
        None => None,
    };
    let tenant_id = user.principal_tenant_id;
    let request = axiam_federation::native_login::NativeIdTokenRequest {
        provider: &b.provider,
        id_token: &b.id_token,
        nonce: &b.nonce,
    };
    let verified = match service
        .verify_native_id_token_for_link(
            &state.tenant_repo,
            &state.federation.provider_id_token_replay_repo,
            tenant_id,
            &request,
            Utc::now().timestamp(),
        )
        .await
    {
        Ok(v) => v,
        Err(e) => {
            audit_native_refusal(&state, &http_req, &user, e.reason_code()).await;
            return Err(native_error(&e));
        }
    };
    if let Some(attempt) = &attempt
        && let Err(e) = native_answer_is_new(
            &verified.config,
            attempt.reauthenticate_after,
            verified.issued_at,
            verified.upstream_auth_time,
        )
    {
        audit_native_refusal(&state, &http_req, &user, "before_the_start").await;
        return Err(e);
    }
    let (link, already_linked) = bind_identity(
        &state,
        &http_req,
        tenant_id,
        user.user_id,
        &verified.config,
        &verified.identity,
        "native",
        false,
    )
    .await?;
    Ok(HttpResponse::Ok().json(FederationLinkResultResponse {
        link: linked_response(link, Some(&verified.config)),
        already_linked,
    }))
}

/// `DELETE /api/v1/users/me/federation-links/{link_id}`
///
/// Remove one of the caller's own provider links. Requires the caller's
/// current password or a step-up token, as a link does (U-bundle review L3), and mails the
/// account. Refused with `409` when it is the account's last way to sign in.
/// Ends the account's other sessions and its OAuth2 refresh tokens: a session
/// does not say which provider it came through (TA-30).
#[utoipa::path(
    delete,
    path = "/api/v1/users/me/federation-links/{link_id}",
    tag = "federation",
    params(("link_id" = Uuid, Path, description = "Federation link ID")),
    request_body = UnlinkFederationLinkRequest,
    responses(
        (status = 204, description = "Unlinked"),
        (status = 400, description = "Missing step-up"),
        (status = 401, description = "Wrong current password, or a step-up token that is \
         unknown, spent or expired"),
        (status = 403, description = "The account has no password of its own: \
         `step_up_required` (confirm at a linked provider, `/step-up/start`) or \
         `step_up_unavailable` (with `reason_code`; `message` says what to do instead). \
         `step_up_unavailable` with `reason_code` `managed_by_provider`, for any account: it \
         is linked to a provider that manages its accounts. `step_up_required` with \
         `reason_code` `second_factor`: the account has a second factor and `factor_proof` is \
         missing"),
        (status = 404, description = "No such link on the caller's account"),
        (status = 409, description = "It is the account's last way to sign in"),
        (status = 500, description = "Unlinked, but ending the other sessions or revoking the \
         refresh tokens failed"),
    ),
    security(("bearer" = []))
)]
pub async fn unlink<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    http_req: HttpRequest,
    path: web::Path<Uuid>,
    body: DeferredJson<UnlinkFederationLinkRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let link_id = path.into_inner();
    refuse_if_managed(&state, &http_req, &user).await?;
    let body = read_optional_or_return!(body)
        .map(web::Json::into_inner)
        .unwrap_or_default();
    let tenant_id = user.principal_tenant_id;
    let links = state
        .federation
        .federation_link_repo
        .get_by_user_id(tenant_id, user.user_id)
        .await?;
    let Some(link) = links.iter().find(|l| l.id == link_id) else {
        return Err(AxiamError::NotFound {
            entity: "federation_link".into(),
            id: link_id.to_string(),
        }
        .into());
    };
    let account = state.user_repo.get_by_id(tenant_id, user.user_id).await?;
    if !keeps_a_way_in(&state, &account, &links, link_id).await? {
        return Err(AxiamError::Conflict {
            reason: format!(
                "This is your only way to sign in, and this account has no password. {}",
                first_password(&state, &account).await?.sentence()
            ),
        }
        .into());
    }
    factor_proof::require(
        &state,
        &user,
        SentProof {
            current_password: body.current_password.as_deref(),
            step_up_token: body.step_up_token.as_deref(),
            factor_proof: body.factor_proof.as_ref(),
        },
        "unlink a sign-in provider",
    )
    .await?;
    let removed = state
        .federation
        .federation_link_repo
        .delete_unless_managed(tenant_id, user.user_id, link_id)
        .await?;
    if !removed {
        return Err(refused_as_managed(&state, &http_req, tenant_id, user.user_id).await);
    }
    audit(
        &state,
        &http_req,
        tenant_id,
        user.user_id,
        AUDIT_IDENTITY_UNLINKED,
        user.user_id,
        AuditOutcome::Success,
        serde_json::json!({
            "user_id": user.user_id,
            "federation_config_id": link.federation_config_id,
            "federation_link_id": link_id,
        }),
    )
    .await;
    let provider_name = state
        .federation
        .federation_config_repo
        .get_by_id(tenant_id, link.federation_config_id)
        .await
        .map(|c| c.provider)
        .unwrap_or_else(|_| "A sign-in provider".into());
    mail_unlinked(&state, &account, &provider_name).await;
    with_cause(
        Some(InitiatingEntity::User),
        factor_proof::end_other_sessions(&state, &user, tenant_id, user.user_id),
    )
    .await?;
    Ok(HttpResponse::NoContent().finish())
}

// ---------------------------------------------------------------------------
// Handlers — administrator invitation
// ---------------------------------------------------------------------------

/// `POST /api/v1/users/{user_id}/federation-link-invitations`
///
/// Mail a user a single-use, seven-day invitation to link one provider to
/// their own account. Permission `users:update`, in the acting tenant. The
/// invitation grants nothing: the user signs in, confirms their password and
/// completes the provider flow themselves. No subject is ever entered here.
/// For an account that is managed by its provider this is the only way to a
/// further one.
#[utoipa::path(
    post,
    path = "/api/v1/users/{user_id}/federation-link-invitations",
    tag = "users",
    params(("user_id" = Uuid, Path, description = "User ID")),
    request_body = CreateFederationLinkInvitationRequest,
    responses(
        (status = 201, description = "Invitation recorded and mailed",
         body = FederationLinkInvitationResponse),
        (status = 400, description = "Provider disabled, or not linkable in the browser"),
        (status = 403, description = "Missing users:update"),
        (status = 404, description = "No such user in the tenant"),
        (status = 409, description = "The user already has a link to this provider"),
        (status = 429, description = "The user was sent the day's cap of invitations"),
    ),
    security(("bearer" = []))
)]
pub async fn create_invitation<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    http_req: HttpRequest,
    path: web::Path<Uuid>,
    body: DeferredJson<CreateFederationLinkInvitationRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("users:update", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let body = read_or_return!(body);
    let target_id = path.into_inner();
    // N-028: an account managed by its provider takes a further link only by
    // somebody else's invitation.
    if target_id == user.user_id {
        return Err(validation_err("you cannot invite your own account"));
    }
    let tenant_id = user.tenant_id;
    let target = state.user_repo.get_by_id(tenant_id, target_id).await?;
    if matches!(target.status, UserStatus::Deleted | UserStatus::Anonymized) {
        return Err(AxiamError::NotFound {
            entity: "user".into(),
            id: target_id.to_string(),
        }
        .into());
    }
    let config_id = body.into_inner().federation_config_id;
    let resolved = resolve_config_for_link(&state, tenant_id, config_id).await?;
    if !linkable_in_browser(&resolved.config) {
        return Err(validation_err(
            "this provider cannot be linked from the browser, so there is nothing to invite \
             the user to; SAML providers cannot be linked yet, and Sign in with Apple is \
             linked from an app",
        ));
    }
    let already = state
        .federation
        .federation_link_repo
        .get_by_user_id(tenant_id, target_id)
        .await?
        .into_iter()
        .any(|l| l.federation_config_id == config_id);
    if already {
        return Err(AxiamError::Conflict {
            reason: "the user already has a link to this provider".into(),
        }
        .into());
    }

    let raw_token = {
        use rand::RngExt;
        let bytes: [u8; 32] = rand::rng().random();
        hex::encode(bytes)
    };
    // U-bundle review L8: capped per invited user per day, and a new
    // invitation revokes the user's earlier unused ones for this provider.
    let Some(invitation) = state
        .federation
        .federation_link_invitation_repo
        .create_within_daily_cap(
            CreateFederationLinkInvitation {
                tenant_id,
                user_id: target_id,
                federation_config_id: config_id,
                token_hash: super::gdpr::sha256_hex(&raw_token),
                invited_by: user.user_id,
                expires_at: Utc::now()
                    + chrono::Duration::days(FEDERATION_LINK_INVITATION_TTL_DAYS),
            },
            FEDERATION_LINK_INVITATIONS_PER_USER_PER_DAY,
        )
        .await?
    else {
        return Err(AxiamError::RateLimited.into());
    };

    // The secret rides in the fragment, which no access log, proxy or
    // `Referer` carries; the public landing page keeps it in this tab and
    // sends the user on to their profile, through sign-in when needed.
    let action_url = state.auth_config.public_link(&format!(
        "/link-provider?provider={config_id}#invitation={raw_token}"
    ));
    let msg = OutboundMailMessage {
        mail_type: MailType::FederationLinkInvitation,
        tenant_id,
        org_id: org_of(&state, tenant_id).await,
        user_id: target_id,
        to_address: target.email.clone(),
        template_context: serde_json::json!({
            "provider_name": resolved.config.provider,
            "action_url": action_url,
            "expiry_time": invitation.expires_at.to_rfc3339(),
        }),
        attempt_count: 0,
        enqueued_at: Utc::now(),
    };
    let mail_sent = match state.mail.mail_outbound_publisher.publish(msg).await {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(%error, "U-2b: failed to enqueue the link invitation");
            false
        }
    };
    audit(
        &state,
        &http_req,
        tenant_id,
        user.user_id,
        AUDIT_LINK_INVITATION_SENT,
        target_id,
        AuditOutcome::Success,
        serde_json::json!({
            "user_id": target_id,
            "invitation_id": invitation.id,
            "federation_config_id": config_id,
            "mail_sent": mail_sent,
        }),
    )
    .await;
    Ok(
        HttpResponse::Created().json(FederationLinkInvitationResponse {
            id: invitation.id,
            user_id: target_id,
            federation_config_id: config_id,
            expires_at: invitation.expires_at,
            mail_sent,
        }),
    )
}
