//! Linking a provider to an existing account during a sign-in
//! (LINK-AT-SIGN-IN).
//!
//! A first sign-in through a provider whose address already has an account is
//! refused; the two are never joined by the address alone. Each of the five
//! browser callbacks now adds a **link offer** to that refusal
//! ([`refuse_with_offer`]): a row with the verified identity, the account and
//! the browser, and a random token for it.
//!
//! The person then signs in to the account by the ordinary routes, which know
//! nothing of the offer, and only then redeems it ([`complete_offer`]). What
//! links is the session, not the token:
//!
//! 1. the request comes from the browser of the provider sign-in;
//! 2. the session is the account's own;
//! 3. it comes from a complete sign-in made **after** the offer, with a
//!    credential AXIAM (or the account's directory) checked. Any other session
//!    confirms as for every change to the links
//!    ([`super::federation_link_step_up`]);
//! 4. the provider and the account can still be used, and the account still has
//!    the address;
//! 5. the offer is spent, once, and [`bind_identity`] writes the link, the audit
//!    row and the mail.
//!
//! An MFA challenge or a set-up token is not a session, so nothing is linked
//! before the sign-in is complete.
//!
//! # What an offer reveals
//!
//! That an account with the address exists, which the refusal always said, and
//! nothing about the account: one is made for every account alike, with a
//! password or without, locked or not, and [`describe_offer`] answers with what
//! the provider said only. The address is the provider's claim, which it may
//! never have verified; it chooses whom to ask, never whom to link.
//!
//! Every refusal that is about the offer itself is one and the same `401` with
//! `reason_code` `link_offer_invalid`. The audit trail holds the reason.
//!
//! On the two cross-site returns the token travels in the URL of the callback
//! page, as a handoff code does. It is of no use without the `HttpOnly` binding
//! cookie and a session of the account.
//!
//! Native sign-in and token exchange make no offer: there is no page to ask a
//! person on.

use actix_web::http::header::CACHE_CONTROL;
use actix_web::{HttpMessage, HttpRequest, HttpResponse, web};
use axiam_core::error::AxiamError;
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::federation_claims::MappedIdentity;
use axiam_core::models::session::Amr;
use axiam_core::repository::{
    AuditLogRepository, FederationLinkOffer, FederationLinkOfferRepository, FederationLoginState,
    OrganizationRepository, SessionRepository, TenantRepository, UserRepository,
};
use axiam_federation::error::{FederationError, LinkCandidate};
use axiam_oauth2::acr::{Acr, acr_for};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use surrealdb::Connection;
use uuid::Uuid;

use crate::error::AxiamApiError;
use crate::extractors::auth::{AuthenticatedUser, ConsoleSignIn};
use crate::extractors::body::DeferredJson;
use crate::extractors::client_info::client_ip;
use crate::read_or_return;
use crate::state::AppState;

use super::factor_proof::{self, FactorProof, SentProof, has_factor};
use super::federation::random_base64url;
use super::federation_account_links::{
    FederationLinkResultResponse, MANAGED_BY_PROVIDER, bind_identity, external_account,
    is_federated_only, is_managed, linked_response, managed_by_provider,
};
use super::federation_login::{
    EffectiveProvider, browser_binding_for_start, redirect_with_link_offer,
    require_browser_binding, require_deployment_spa_origin, resolve_config_for_login,
    workspace_for_tenant,
};

/// Audit action: a refused provider sign-in was answered with a link offer.
pub const AUDIT_LINK_OFFERED: &str = "federation.link_offered";
/// Audit action: the account's owner accepted the offer.
pub const AUDIT_LINK_OFFER_COMPLETED: &str = "federation.link_offer_completed";
/// Audit action: the person declined it.
pub const AUDIT_LINK_OFFER_DECLINED: &str = "federation.link_offer_declined";
/// Audit action: it was not honoured; `reason` says why.
pub const AUDIT_LINK_OFFER_REFUSED: &str = "federation.link_offer_refused";

/// How long an offer lives: time to sign in, with a second factor to set up.
const LINK_OFFER_TTL_SECS: i64 = 15 * 60;

/// `reason_code` of every `401` about the offer itself.
const LINK_OFFER_INVALID: &str = "link_offer_invalid";
/// `reason_code`: the session is another account's; the offer stays.
const ANOTHER_ACCOUNT: &str = "signed_in_to_another_account";
/// `reason_code` beside `step_up_required`: with the current password.
const CURRENT_PASSWORD: &str = "current_password";

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

/// The `409` of a first provider sign-in whose address already has an account,
/// with an offer to link the provider to it.
#[derive(Serialize, utoipa::ToSchema)]
pub struct LinkOfferConflictResponse {
    /// `conflict`.
    pub error: String,
    /// What a client that does not use the offer tells the person.
    pub message: String,
    /// The offer, for `/api/v1/auth/federation/link-offer`. Valid for fifteen
    /// minutes, once, and only in the browser (cookie jar) of this sign-in.
    /// Absent when none could be made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_offer: Option<String>,
}

impl std::fmt::Debug for LinkOfferConflictResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkOfferConflictResponse")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// `POST /api/v1/auth/federation/link-offer` and `/link-offer/decline`.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct LinkOfferRequest {
    /// The offer.
    pub offer: String,
}

impl std::fmt::Debug for LinkOfferRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkOfferRequest").finish_non_exhaustive()
    }
}

/// Who is about to be linked, all of it as the provider reported it. Nothing
/// here is read from the account.
#[derive(Serialize, utoipa::ToSchema)]
pub struct LinkOfferResponse {
    /// The provider's display name, as the sign-in page shows it.
    pub provider_name: String,
    /// The provider's kind (`google`, `apple`, `github`, `generic_oidc`, …).
    pub provider_kind: String,
    /// The provider's id, as in the public provider list.
    pub federation_config_id: Uuid,
    /// The account at the provider: the address it reported or, when it gave no
    /// name for the person, its subject identifier masked to the last four
    /// characters. The address is that of the existing account too, so alone it
    /// would not show whose provider account this is.
    pub external_account: String,
    /// The provider's name for the person, if it gave one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_name: Option<String>,
    /// The address, to fill in on the sign-in page.
    pub email: String,
    /// The organization to sign in to.
    pub org_slug: String,
    /// The tenant to sign in to. Absent for the organization's own scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_slug: Option<String>,
    /// Seconds until the offer expires.
    pub expires_in_secs: i64,
}

impl std::fmt::Debug for LinkOfferResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkOfferResponse")
            .field("federation_config_id", &self.federation_config_id)
            .field("expires_in_secs", &self.expires_in_secs)
            .finish_non_exhaustive()
    }
}

/// `POST /api/v1/users/me/federation-links/offer/complete`.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct CompleteLinkOfferRequest {
    /// The offer.
    pub offer: String,
    /// The caller's current password. Only needed when the session does not
    /// come from a sign-in made after the offer, or comes from a provider.
    #[serde(default)]
    pub current_password: Option<String>,
    /// The token of a step-up at a linked provider, in place of the password,
    /// for an account without one.
    #[serde(default)]
    pub step_up_token: Option<String>,
    /// Proof of a second factor of the account. Required with either proof when
    /// it has one.
    #[serde(default)]
    pub factor_proof: Option<FactorProof>,
}

impl std::fmt::Debug for CompleteLinkOfferRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompleteLinkOfferRequest")
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Making an offer
// ---------------------------------------------------------------------------

/// How a browser callback answers the page that waits for it.
pub(crate) enum Door<'a> {
    /// The page itself posted: JSON.
    Json,
    /// The provider posted from its own site: a redirect to the page, with the
    /// sign-in's `state`.
    Form { start_state: &'a str },
}

/// The answer to a sign-in that `error` ended. When the address belongs to an
/// account the provider is not linked to, it carries a link offer; every other
/// error is answered as it always was.
pub(crate) async fn refuse_with_offer<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    login_state: &FederationLoginState,
    mut error: FederationError,
    door: Door<'_>,
) -> Result<HttpResponse, AxiamApiError> {
    let FederationError::ProvisioningConflict { candidate, .. } = &mut error else {
        return Err(AxiamError::from(error).into());
    };
    let candidate = candidate.take();
    let refusal = AxiamError::from(error);
    if let Door::Form { .. } = door {
        // Before anything is stored for a page the browser is not sent to.
        require_deployment_spa_origin(state, &login_state.redirect_uri)?;
    }
    let offer = match candidate {
        Some(candidate) => make_offer(state, http_req, login_state, *candidate).await,
        None => None,
    };
    match (door, offer) {
        (Door::Form { start_state }, offer) => {
            // A refused sign-in answered with a redirect (the JSON door's
            // `409` says so by itself).
            axiam_audit::raise_notification(
                http_req,
                axiam_core::models::notification_rule::NotificationEventType::LoginFailure,
            );
            redirect_with_link_offer(
                state,
                &login_state.redirect_uri,
                offer.as_deref(),
                start_state,
            )
        }
        (Door::Json, None) => Err(refusal.into()),
        (Door::Json, Some(offer)) => Ok(HttpResponse::Conflict()
            .insert_header((CACHE_CONTROL, "no-store"))
            .json(LinkOfferConflictResponse {
                error: "conflict".into(),
                message: refusal.to_string(),
                link_offer: Some(offer),
            })),
    }
}

/// Store an offer and answer its token. `None` when the sign-in is bound to no
/// browser, or the offer could not be stored: the refusal stands without one.
async fn make_offer<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    login_state: &FederationLoginState,
    candidate: LinkCandidate,
) -> Option<String> {
    let browser_binding_hash = login_state.browser_binding_hash.clone()?;
    let token = random_base64url();
    let now = Utc::now();
    let offer = FederationLinkOffer {
        id: axiam_core::id::new_id(),
        token_hash: super::gdpr::sha256_hex(&token),
        tenant_id: login_state.tenant_id,
        target_user_id: candidate.target_user_id,
        federation_config_id: login_state.federation_config_id,
        external_subject: candidate.external_subject,
        external_email: candidate.email,
        external_name: candidate.display_name,
        browser_binding_hash,
        created_at: now,
        expires_at: now + chrono::Duration::seconds(LINK_OFFER_TTL_SECS),
    };
    if let Err(error) = state
        .federation
        .federation_link_offer_repo
        .replace(offer.clone())
        .await
    {
        tracing::warn!(%error, "the link offer was not stored; the sign-in is refused without one");
        return None;
    }
    audit_offer(state, http_req, &offer, None, AUDIT_LINK_OFFERED, None).await;
    Some(token)
}

// ---------------------------------------------------------------------------
// Using one
// ---------------------------------------------------------------------------

/// A row about an offer, on the account it is for. `user` is the signed-in
/// caller; without one, no session exists and the actor is the system.
async fn audit_offer<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    offer: &FederationLinkOffer,
    user: Option<Uuid>,
    action: &str,
    refused: Option<&str>,
) {
    let mut metadata = serde_json::json!({
        "federation_config_id": offer.federation_config_id,
        "external_account": external_account(None, &offer.external_subject),
        "link_offer_id": offer.id,
    });
    if let Some(reason) = refused {
        metadata["reason"] = reason.into();
    }
    if let Err(error) = state
        .audit_repo
        .append(CreateAuditLogEntry {
            tenant_id: offer.tenant_id,
            actor_id: user.unwrap_or_else(Uuid::nil),
            actor_type: if user.is_some() {
                ActorType::User
            } else {
                ActorType::System
            },
            action: action.to_owned(),
            resource_id: Some(offer.target_user_id),
            outcome: if refused.is_some() {
                AuditOutcome::Failure
            } else {
                AuditOutcome::Success
            },
            ip_address: client_ip(http_req),
            metadata: Some(metadata),
            organization_id: None,
        })
        .await
    {
        tracing::error!(tenant_id = %offer.tenant_id, %action, %error, "audit row not written");
    }
}

/// The one answer to an offer that cannot be used, whatever the reason.
fn offer_invalid() -> HttpResponse {
    AxiamApiError(AxiamError::AuthenticationFailed {
        reason: "this offer has expired; sign in with the provider again".into(),
    })
    .error_response_with_reason_code(Some(LINK_OFFER_INVALID))
}

/// An offer a request names.
enum Presented {
    /// It can be used by this browser, as far as its row tells.
    Valid(Box<FederationLinkOffer>),
    /// There is none (any more).
    Unknown,
    /// There is one, but not for this browser or not any more. Audited.
    Refused,
}

/// Read the offer `token` names and check that this browser made it.
async fn presented_offer<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    token: &str,
    user: Option<Uuid>,
) -> Result<Presented, AxiamApiError> {
    let Some(offer) = state
        .federation
        .federation_link_offer_repo
        .find(&super::gdpr::sha256_hex(token))
        .await?
    else {
        return Ok(Presented::Unknown);
    };
    let bound = require_browser_binding(
        http_req,
        state.auth_config.cookie_secure,
        Some(&offer.browser_binding_hash),
    );
    let reason = if bound.is_err() {
        "another_browser"
    } else if offer.expires_at <= Utc::now() {
        "expired"
    } else {
        return Ok(Presented::Valid(Box::new(offer)));
    };
    audit_offer(
        state,
        http_req,
        &offer,
        user,
        AUDIT_LINK_OFFER_REFUSED,
        Some(reason),
    )
    .await;
    Ok(Presented::Refused)
}

/// The offer's provider, if a sign-in in the offer's tenant can still use it.
async fn provider_of<C: Connection + Clone>(
    state: &AppState<C>,
    offer: &FederationLinkOffer,
) -> Result<Option<EffectiveProvider>, AxiamApiError> {
    let found = match workspace_for_tenant(state, offer.tenant_id).await {
        Ok(workspace) => {
            resolve_config_for_login(state, workspace, offer.federation_config_id).await
        }
        Err(e) => Err(e),
    };
    match found {
        Ok(provider) => Ok(Some(provider)),
        Err(AxiamApiError(
            AxiamError::AuthenticationFailed { .. } | AxiamError::NotFound { .. },
        )) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `POST /api/v1/auth/federation/link-offer`
///
/// Describe a link offer, for the page that asks the person to sign in to
/// their account. Reads only, as often as needed, and renews the browser's
/// binding cookie for the time the offer lives.
#[utoipa::path(
    post,
    path = "/api/v1/auth/federation/link-offer",
    tag = "federation-sso",
    request_body = LinkOfferRequest,
    responses(
        (status = 200, description = "The offer, as the provider reported it. Says nothing \
         about the account", body = LinkOfferResponse),
        (status = 401, description = "The offer is unknown, expired or used, was made in another \
         browser, or its provider is no longer available: one answer, `reason_code` \
         `link_offer_invalid`"),
    )
)]
pub async fn describe_offer<C: Connection + Clone>(
    http_req: HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<LinkOfferRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let Presented::Valid(offer) = presented_offer(&state, &http_req, &body.offer, None).await?
    else {
        return Ok(offer_invalid());
    };
    let tenant = state.tenant_repo.get_by_id(offer.tenant_id).await?;
    attribute(&http_req, offer.tenant_id, tenant.organization_id);
    let Some(provider) = provider_of(&state, &offer).await? else {
        audit_offer(
            &state,
            &http_req,
            &offer,
            None,
            AUDIT_LINK_OFFER_REFUSED,
            Some("provider_unavailable"),
        )
        .await;
        return Ok(offer_invalid());
    };
    let organization = state.org_repo.get_by_id(tenant.organization_id).await?;
    let email = offer.external_email.clone();
    Ok(HttpResponse::Ok()
        .insert_header((CACHE_CONTROL, "no-store"))
        .cookie_0_18(browser_binding_for_start(&http_req, state.auth_config.cookie_secure).cookie)
        .json(LinkOfferResponse {
            provider_name: provider.config.provider.clone(),
            provider_kind: provider.config.provider_kind.as_str().to_owned(),
            federation_config_id: provider.config.id,
            external_account: external_account(
                offer.external_name.as_ref().map(|_| email.as_str()),
                &offer.external_subject,
            ),
            external_name: offer.external_name.clone(),
            email,
            org_slug: organization.slug,
            tenant_slug: (!tenant.kind.is_organization()).then_some(tenant.slug),
            expires_in_secs: (offer.expires_at - Utc::now()).num_seconds().max(0),
        }))
}

/// `POST /api/v1/auth/federation/link-offer/decline`
///
/// The person does not want the link. Answers `204` also when the offer is
/// already gone.
#[utoipa::path(
    post,
    path = "/api/v1/auth/federation/link-offer/decline",
    tag = "federation-sso",
    request_body = LinkOfferRequest,
    responses(
        (status = 204, description = "The offer is gone"),
        (status = 401, description = "The offer was made in another browser, where it stays; \
         `reason_code` `link_offer_invalid`"),
    )
)]
pub async fn decline_offer<C: Connection + Clone>(
    http_req: HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<LinkOfferRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let offer = match presented_offer(&state, &http_req, &body.offer, None).await? {
        Presented::Valid(offer) => offer,
        Presented::Unknown => return Ok(HttpResponse::NoContent().finish()),
        Presented::Refused => return Ok(offer_invalid()),
    };
    let tenant = state.tenant_repo.get_by_id(offer.tenant_id).await?;
    attribute(&http_req, offer.tenant_id, tenant.organization_id);
    if spend(&state, &offer).await? {
        audit_offer(
            &state,
            &http_req,
            &offer,
            None,
            AUDIT_LINK_OFFER_DECLINED,
            None,
        )
        .await;
    }
    Ok(HttpResponse::NoContent().finish())
}

/// Tell the audit middleware which tenant a request without a session is about.
fn attribute(http_req: &HttpRequest, tenant_id: Uuid, org_id: Uuid) {
    http_req
        .extensions_mut()
        .insert(axiam_audit::AuditAttribution { tenant_id, org_id });
}

async fn spend<C: Connection + Clone>(
    state: &AppState<C>,
    offer: &FederationLinkOffer,
) -> Result<bool, AxiamApiError> {
    Ok(state
        .federation
        .federation_link_offer_repo
        .spend(offer.tenant_id, offer.target_user_id, &offer.token_hash)
        .await?)
}

/// Whether the caller's session comes from a complete sign-in made after the
/// offer, with a credential of the account itself. On an account with a second
/// factor it must have proven two (TA-30). A refresh keeps all these values.
async fn signed_in_since<C: Connection + Clone>(
    state: &AppState<C>,
    user: &AuthenticatedUser,
    offer: &FederationLinkOffer,
) -> Result<bool, AxiamApiError> {
    match state
        .session_repo
        .get_by_id(user.principal_tenant_id, user.session_id)
        .await
    {
        Ok(session) => Ok(session.user_id == user.user_id
            && session.authenticated_at >= offer.created_at
            && !session.amr.is_empty()
            && !session.amr.contains(&Amr::Fed)
            && (acr_for(&session.amr) == Acr::MultiFactor || !has_factor(state, user).await?)),
        Err(AxiamError::NotFound { .. }) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// `POST /api/v1/users/me/federation-links/offer/complete`
///
/// Link the offer's provider account to the caller's account. The session must
/// be the account's own and, unless a proof is sent, come from a complete
/// sign-in made after the offer that did not go through a provider.
#[utoipa::path(
    post,
    path = "/api/v1/users/me/federation-links/offer/complete",
    tag = "federation",
    request_body = CompleteLinkOfferRequest,
    responses(
        (status = 200, description = "Linked, or already linked to the caller",
         body = FederationLinkResultResponse),
        (status = 400, description = "The proof is not the one this account confirms with"),
        (status = 401, description = "The offer cannot be used (`reason_code` \
         `link_offer_invalid`), or, without a `reason_code`, the password or the step-up token \
         is wrong"),
        (status = 403, description = "`step_up_required` with `reason_code` `current_password`: \
         send the current password. `step_up_required` without one: confirm by a new sign-in at \
         a linked provider. `step_up_required` with `reason_code` `second_factor`: send \
         `factor_proof` as well. `step_up_unavailable`: neither is possible, or, with `reason_code` \
         `managed_by_provider`, only an administrator changes the account's providers. The offer \
         stays"),
        (status = 409, description = "`reason_code` `signed_in_to_another_account`: the session is \
         not the account's, and the offer stays. Without one: the provider account is linked to \
         another account"),
    ),
    security(("bearer" = []))
)]
pub async fn complete_offer<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    http_req: HttpRequest,
    body: DeferredJson<CompleteLinkOfferRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let b = read_or_return!(body).into_inner();
    let Presented::Valid(offer) =
        presented_offer(&state, &http_req, &b.offer, Some(user.user_id)).await?
    else {
        return Ok(offer_invalid());
    };
    let refused = async |reason: &str| {
        audit_offer(
            &state,
            &http_req,
            &offer,
            Some(user.user_id),
            AUDIT_LINK_OFFER_REFUSED,
            Some(reason),
        )
        .await;
    };

    let tenant_id = user.principal_tenant_id;
    if user.user_id != offer.target_user_id || tenant_id != offer.tenant_id {
        refused("another_account").await;
        return Ok(AxiamApiError(AxiamError::Conflict {
            reason: "you are signed in to another account than the one this offer is for".into(),
        })
        .error_response_with_reason_code(Some(ANOTHER_ACCOUNT)));
    }
    if is_managed(&state, &user).await? {
        refused(MANAGED_BY_PROVIDER).await;
        return Err(managed_by_provider());
    }

    if !signed_in_since(&state, &user, &offer).await? {
        let password = b.current_password.as_deref().filter(|p| !p.is_empty());
        let step_up_token = b.step_up_token.as_deref().filter(|t| !t.is_empty());
        let account = state.user_repo.get_by_id(tenant_id, user.user_id).await?;
        if password.is_none()
            && step_up_token.is_none()
            && !is_federated_only(&state, &account).await?
        {
            refused("step_up").await;
            return Ok(current_password_required());
        }
        if let Err(e) = factor_proof::require(
            &state,
            &user,
            SentProof {
                current_password: password,
                step_up_token,
                factor_proof: b.factor_proof.as_ref(),
            },
            "link a sign-in provider",
        )
        .await
        {
            refused("step_up").await;
            return Err(e);
        }
    }

    let Some(provider) = provider_of(&state, &offer).await? else {
        refused("provider_unavailable").await;
        return Ok(offer_invalid());
    };

    // Read again after the proof: a wrong password may just have locked it.
    let account = match state.user_repo.get_by_id(tenant_id, user.user_id).await {
        Ok(account) => Some(account),
        Err(AxiamError::NotFound { .. }) => None,
        Err(e) => return Err(e.into()),
    };
    let changed = match &account {
        Some(a) if a.status.shuts_out() || axiam_auth::lockout::is_locked_out(a) => {
            Some("account_unavailable")
        }
        Some(a) if a.email.to_lowercase() != offer.external_email.to_lowercase() => {
            Some("address_changed")
        }
        Some(_) => None,
        None => Some("account_unavailable"),
    };
    if let Some(reason) = changed {
        refused(reason).await;
        return Ok(offer_invalid());
    }

    // One of two concurrent requests gets past this line.
    if !spend(&state, &offer).await? {
        refused("expired").await;
        return Ok(offer_invalid());
    }
    let identity = MappedIdentity {
        external_subject: offer.external_subject.clone(),
        username: None,
        email: Some(offer.external_email.clone()),
        email_verified: false,
        display_name: offer.external_name.clone(),
        ..MappedIdentity::default()
    };
    let bound = bind_identity(
        &state,
        &http_req,
        tenant_id,
        user.user_id,
        &provider.config,
        &identity,
        "sign_in_offer",
        false,
    )
    .await;
    if let Err(AxiamApiError(AxiamError::StepUpUnavailable { .. })) = &bound {
        // Managed since the check above: the offer stays, as after that one.
        // Without it the person signs in at the provider again; the refusal is
        // the answer all the same.
        if let Err(error) = state
            .federation
            .federation_link_offer_repo
            .replace((*offer).clone())
            .await
        {
            tracing::error!(%tenant_id, %error, "a refused link offer could not be put back");
        }
    }
    let (link, already_linked) = bound?;
    audit_offer(
        &state,
        &http_req,
        &offer,
        Some(user.user_id),
        AUDIT_LINK_OFFER_COMPLETED,
        None,
    )
    .await;
    Ok(HttpResponse::Ok().json(FederationLinkResultResponse {
        link: linked_response(link, Some(&provider.config)),
        already_linked,
    }))
}

/// `403`: the session proves too little, and this account confirms with its
/// password. Only the account's own session gets here.
fn current_password_required() -> HttpResponse {
    HttpResponse::Forbidden().json(serde_json::json!({
        "error": "step_up_required",
        "message": "Enter your current password to link this provider to your account.",
        "reason_code": CURRENT_PASSWORD,
    }))
}
