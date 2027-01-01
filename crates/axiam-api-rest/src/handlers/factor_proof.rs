//! What a signed-in person proves before a change of how their account is
//! signed into (TA-30): adding, replacing or removing a second factor, and
//! linking or unlinking a sign-in provider.
//!
//! 1. What [`super::federation_link_step_up`] asks of every account: its
//!    password, its directory password, or a new sign-in at a linked provider.
//! 2. On an account that has a second factor, one of its factors as well: a
//!    code of the authenticator app, or an assertion of a passkey or security
//!    key. A session and the password alone may be a stolen laptop's.
//!
//! An account without a factor is asked the first alone: there is nothing else
//! it could prove. A person who lost the only factor asks an administrator for
//! a reset (`POST /api/v1/users/{user_id}/reset-mfa`).
//!
//! The answer to a request without the factor is `403` `step_up_required` with
//! `reason_code` `second_factor`. It comes before the password is checked and
//! before a step-up token is spent, so the request can be repeated with both.

use actix_web::{HttpResponse, web};
use axiam_core::error::AxiamError;
use axiam_core::repository::{SettingsRepository, TenantRepository, UserRepository};
use serde::Deserialize;
use surrealdb::Connection;
use webauthn_rs_proto::PublicKeyCredential;

use crate::error::AxiamApiError;
use crate::extractors::auth::{AuthenticatedUser, ConsoleSignIn};
use crate::state::AppState;

use super::federation::validation_err;
use super::federation_link_step_up::{PresentedProof, present_proof, verify_proof};
use super::webauthn::StartAuthenticationResponse;

/// Proof of a second factor the account already has: either `totp_code`, or
/// `state_token` and `response`.
#[derive(Clone, Default, Deserialize, utoipa::ToSchema)]
pub struct FactorProof {
    /// A code of the account's authenticator app. Each works once, so the one
    /// used to sign in does not.
    #[serde(default)]
    pub totp_code: Option<String>,
    /// The `state_token` of `POST /api/v1/auth/webauthn/step-up/start`.
    #[serde(default)]
    pub state_token: Option<String>,
    /// The authenticator's answer to that challenge.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub response: Option<PublicKeyCredential>,
}

impl std::fmt::Debug for FactorProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FactorProof").finish_non_exhaustive()
    }
}

/// The proof fields of a request, which all the routes here share.
#[derive(Clone, Copy, Default)]
pub(crate) struct SentProof<'a> {
    pub current_password: Option<&'a str>,
    pub step_up_token: Option<&'a str>,
    pub factor_proof: Option<&'a FactorProof>,
}

enum Factor<'a> {
    Totp(&'a str),
    Webauthn(&'a str, &'a PublicKeyCredential),
}

/// Everything a change needs is there; nothing has been checked.
pub(crate) struct Confirmation<'a> {
    proof: PresentedProof<'a>,
    factor: Option<Factor<'a>>,
}

/// Whether the account has a second factor it can be asked for.
pub(crate) async fn has_factor<C: Connection + Clone>(
    state: &AppState<C>,
    user: &AuthenticatedUser,
) -> Result<bool, AxiamApiError> {
    Ok(!state
        .mfa_method_service
        .available_method_types(user.principal_tenant_id, user.user_id)
        .await?
        .is_empty())
}

/// Refuse a request that lacks a proof the caller's account needs. Writes and
/// checks nothing, so what is missing can be added and the rest sent again.
pub(crate) async fn present<'a, C: Connection + Clone>(
    state: &AppState<C>,
    user: &AuthenticatedUser,
    sent: SentProof<'a>,
    action: &str,
) -> Result<Confirmation<'a>, AxiamApiError> {
    let proof = present_proof(
        state,
        user,
        sent.current_password,
        sent.step_up_token,
        action,
    )
    .await?;
    let factor = if has_factor(state, user).await? {
        Some(presented_factor(sent.factor_proof)?)
    } else {
        // Nothing to compare it with: the account's first factor.
        None
    };
    Ok(Confirmation { proof, factor })
}

fn presented_factor(sent: Option<&FactorProof>) -> Result<Factor<'_>, AxiamApiError> {
    let code = sent
        .and_then(|p| p.totp_code.as_deref())
        .map(str::trim)
        .filter(|c| !c.is_empty());
    let state_token = sent
        .and_then(|p| p.state_token.as_deref())
        .filter(|t| !t.is_empty());
    let response = sent.and_then(|p| p.response.as_ref());
    match (code, state_token, response) {
        (None, None, None) => Err(AxiamError::SecondFactorRequired.into()),
        (Some(code), None, None) => Ok(Factor::Totp(code)),
        (None, Some(state_token), Some(response)) => Ok(Factor::Webauthn(state_token, response)),
        _ => Err(validation_err(
            "factor_proof needs either totp_code, or state_token and response",
        )),
    }
}

impl Confirmation<'_> {
    /// Check the password, or spend the step-up token.
    pub(crate) async fn check_proof<C: Connection + Clone>(
        &self,
        state: &AppState<C>,
        user: &AuthenticatedUser,
        action: &str,
    ) -> Result<(), AxiamApiError> {
        verify_proof(state, user, &self.proof, action).await
    }

    /// Check the second factor, if the account has one, and spend it. Returns
    /// the time step of a TOTP code.
    pub(crate) async fn check_factor<C: Connection + Clone>(
        &self,
        state: &AppState<C>,
        user: &AuthenticatedUser,
    ) -> Result<Option<u64>, AxiamApiError> {
        let tenant_id = user.principal_tenant_id;
        match &self.factor {
            None => Ok(None),
            Some(Factor::Totp(code)) => {
                let lockout = super::auth::lockout_policy(state, tenant_id).await?;
                let step = state
                    .auth_service
                    .verify_totp_factor(tenant_id, user.user_id, code, Some(&lockout))
                    .await?;
                Ok(Some(step))
            }
            Some(Factor::Webauthn(state_token, response)) => {
                state
                    .auth_service
                    .verify_webauthn_factor(
                        &state.webauthn.webauthn_service,
                        tenant_id,
                        user.user_id,
                        state_token,
                        response,
                    )
                    .await?;
                Ok(None)
            }
        }
    }
}

/// [`present`], then both checks: what every change but the confirmation of an
/// authenticator app takes.
pub(crate) async fn require<C: Connection + Clone>(
    state: &AppState<C>,
    user: &AuthenticatedUser,
    sent: SentProof<'_>,
    action: &str,
) -> Result<(), AxiamApiError> {
    let confirmation = present(state, user, sent, action).await?;
    confirmation.check_proof(state, user, action).await?;
    confirmation.check_factor(state, user).await?;
    Ok(())
}

/// End the other sessions of an account whose ways in were changed, with its
/// OAuth2 refresh tokens: whoever is signed in there proved the old ones
/// (TA-30). The caller's own session stays; an administrator's is not the
/// account's, so all of the account's sessions end.
///
/// Call it after the change was announced and mailed. An error is a `500` as it
/// is after a password change: the change stands, and the sessions may not have
/// ended.
pub(crate) async fn end_other_sessions<C: Connection + Clone>(
    state: &AppState<C>,
    caller: &AuthenticatedUser,
    tenant_id: uuid::Uuid,
    user_id: uuid::Uuid,
) -> Result<(), AxiamApiError> {
    state
        .auth_service
        .revoke_all_sessions_except(tenant_id, user_id, caller.session_id)
        .await?;
    Ok(())
}

/// `POST /api/v1/auth/webauthn/step-up/start`
///
/// Begin the ceremony that proves a passkey or security key of the caller's
/// account, for a request that changes the account's factors or providers. The
/// answer goes into `factor_proof` of that request. Opens no session.
#[utoipa::path(
    post,
    path = "/api/v1/auth/webauthn/step-up/start",
    tag = "webauthn",
    responses(
        (status = 200, description = "Authentication challenge", body = StartAuthenticationResponse),
        (status = 401, description = "Unauthorized, or the account has no passkey or security key"),
        (status = 403, description = "`authorization_denied`: a console sign-in is required; this token was minted for an OAuth2 client"),
    ),
    security(("bearer" = []))
)]
pub async fn start_factor_step_up<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    let tenant_id = user.principal_tenant_id;
    let org_id = state
        .tenant_repo
        .get_by_id(tenant_id)
        .await?
        .organization_id;
    let user_verification = state
        .settings_repo
        .get_effective_settings(org_id, tenant_id)
        .await?
        .webauthn
        .webauthn_user_verification;
    let account = state.user_repo.get_by_id(tenant_id, user.user_id).await?;
    let (challenge, state_token) = state
        .webauthn
        .webauthn_service
        .start_step_up(
            tenant_id,
            org_id,
            account.id,
            user_verification,
            account.credential_version,
        )
        .await?;
    Ok(HttpResponse::Ok().json(StartAuthenticationResponse {
        challenge,
        state_token,
    }))
}
