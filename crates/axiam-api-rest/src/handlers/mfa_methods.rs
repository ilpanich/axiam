//! MFA method management endpoints — list and delete.

use actix_web::{HttpResponse, web};
use axiam_core::models::mfa_method::{MfaMethod, MfaMethodType};
use axiam_oauth2::ssf::InitiatingEntity;
use serde::Serialize;
use surrealdb::Connection;
use uuid::Uuid;

use crate::authz::{AuthzData, RequirePermission, is_own_resource, user_scope_tenant};
use crate::error::AxiamApiError;
use crate::extractors::auth::AuthenticatedUser;
use crate::extractors::body::DeferredJson;
use crate::read_optional_or_return;
use crate::ssf_emitter::with_cause;
use crate::state::AppState;

use super::factor_notice::{FactorChange, FactorChangedBy, mail_factor_changed};
use super::factor_proof;

// -------------------------------------------------------------------
// Response types
// -------------------------------------------------------------------

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct MfaMethodResponse {
    pub method_id: String,
    pub method_type: MfaMethodType,
    pub name: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
    /// The signature algorithm of a passkey or security key (`ES256`, `EdDSA`,
    /// `RS256`, …; an open set). Absent for TOTP and while unrecorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub algorithm: Option<String>,
}

impl From<MfaMethod> for MfaMethodResponse {
    fn from(m: MfaMethod) -> Self {
        Self {
            method_id: m.method_id,
            method_type: m.method_type,
            name: m.name,
            created_at: m.created_at.to_rfc3339(),
            last_used_at: m.last_used_at.map(|t| t.to_rfc3339()),
            algorithm: m.algorithm,
        }
    }
}

// -------------------------------------------------------------------
// Handlers
// -------------------------------------------------------------------

/// `GET /api/v1/users/{user_id}/mfa-methods`
///
/// List all MFA methods registered for a user.
#[utoipa::path(
    get,
    path = "/api/v1/users/{user_id}/mfa-methods",
    tag = "users",
    params(
        ("user_id" = Uuid, Path, description = "Target user ID"),
    ),
    responses(
        (status = 200, description = "MFA methods list",
         body = Vec<MfaMethodResponse>),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Cannot view another user's MFA methods"),
        (status = 404, description = "User not found"),
    ),
    security(("bearer" = []))
)]
pub async fn list_mfa_methods<C: Connection + Clone>(
    caller: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    let user_id = path.into_inner();

    if !is_own_resource(&caller, user_id) {
        RequirePermission::new("users:admin", Uuid::nil())
            .check(&caller, authz.get_ref().as_ref())
            .await?;
    }

    // The caller's own methods live in the caller's own tenant, which is not
    // the one an organization-level principal has selected — see
    // [`user_scope_tenant`]. Without this the Security section of the profile
    // came back empty for that principal.
    let methods = state
        .mfa_method_service
        .list_methods(user_scope_tenant(&caller, user_id), user_id)
        .await?;
    let response: Vec<MfaMethodResponse> = methods.into_iter().map(Into::into).collect();
    Ok(HttpResponse::Ok().json(response))
}

/// `DELETE /api/v1/users/{user_id}/mfa-methods/{method_id}`
///
/// Remove a specific MFA method. Returns 400 if it is the last
/// method and MFA is enabled. Mails the account and ends its sessions and
/// OAuth2 refresh tokens, except the session of a caller who owns it.
///
/// **The person's own act (SR4-1).** On the caller's OWN account a token AXIAM
/// minted for an OAuth2 client is refused `403` (a console sign-in is required);
/// an administrator with `users:admin` acting on another user is not.
#[utoipa::path(
    delete,
    path = "/api/v1/users/{user_id}/mfa-methods/{method_id}",
    tag = "users",
    params(
        ("user_id" = Uuid, Path, description = "Target user ID"),
        ("method_id" = String, Path,
         description = "Method ID (\"totp\" or credential UUID)"),
    ),
    request_body(
        content = Option<crate::handlers::auth::StepUpRequest>,
        description = "On the caller's OWN account: the current password (SB-08) and a \
                       proof of a second factor, the removed one or another. An \
                       administrator removing another user's method sends no body."
    ),
    responses(
        (status = 204, description = "Method removed"),
        (status = 401, description = "Unauthorized, or a wrong `current_password` or `factor_proof` on the caller's own account"),
        (status = 404, description = "Method not found"),
        (status = 400, description = "Cannot remove last MFA method, or `validation_error`: the caller is removing a method from their own account and `current_password` is missing"),
        (status = 403, description = "Cannot delete another user's MFA methods, `step_up_required` with `reason_code` `second_factor`: the caller is removing a method from their own account without a `factor_proof`, or `authorization_denied`: a console sign-in is required and the caller is acting on their own account with a token minted for an OAuth2 client"),
        (status = 500, description = "The method is removed, but ending the sessions or revoking the refresh tokens failed"),
    ),
    security(("bearer" = []))
)]
pub async fn delete_mfa_method<C: Connection + Clone>(
    caller: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<(Uuid, String)>,
    body: DeferredJson<crate::handlers::auth::StepUpRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let (user_id, method_id) = path.into_inner();

    if is_own_resource(&caller, user_id) {
        caller.require_console_sign_in()?;
        // SB-08 (audit lead N1): removing a factor from one's own account is a
        // change to how it is signed into, so it needs the current password,
        // as a password change does, and a proof of one of the factors (TA-30).
        // An administrator (the `else` arm) is the way out for a user who has
        // lost a factor, and needs neither.
        let body = read_optional_or_return!(body)
            .map(web::Json::into_inner)
            .unwrap_or_default();
        factor_proof::require(
            &state,
            &caller,
            body.proof(),
            "remove an MFA method from your own account",
        )
        .await?;
    } else {
        RequirePermission::new("users:admin", Uuid::nil())
            .check(&caller, authz.get_ref().as_ref())
            .await?;
    }

    let tenant_id = user_scope_tenant(&caller, user_id);
    let (initiator, by) = if is_own_resource(&caller, user_id) {
        (InitiatingEntity::User, FactorChangedBy::Owner)
    } else {
        (InitiatingEntity::Admin, FactorChangedBy::Administrator)
    };
    // G-5 (D-52): what is about to be removed, read before it goes — a
    // WebAuthn credential's kind and AAGUID are not recoverable afterwards.
    let removed = removed_method(&state, tenant_id, user_id, &method_id).await;
    // The factor and the sessions that end with it are one cause.
    with_cause(Some(initiator), async {
        state
            .mfa_method_service
            .delete_method(tenant_id, user_id, &method_id)
            .await?;
        if let Some((credential_type, detail)) = removed {
            state
                .ssf
                .emitter
                .credential_changed(
                    tenant_id,
                    user_id,
                    credential_type,
                    axiam_oauth2::ssf::ChangeType::Delete,
                    initiator,
                    detail,
                )
                .await;
        }
        let change = if method_id == "totp" {
            FactorChange::AuthenticatorRemoved
        } else {
            FactorChange::PasskeyRemoved
        };
        mail_factor_changed(&state, tenant_id, user_id, change, by).await;
        factor_proof::end_other_sessions(&state, &caller, tenant_id, user_id).await
    })
    .await?;
    Ok(HttpResponse::NoContent().finish())
}

/// The CAEP credential type (and AAGUID) of the MFA method `method_id` names:
/// `"totp"` is an `app`, a credential id is a `fido2-*` of that credential's
/// kind. `None` when it names nothing the user holds (the delete then answers
/// `404` and emits nothing).
async fn removed_method<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    user_id: Uuid,
    method_id: &str,
) -> Option<(
    axiam_oauth2::ssf::CredentialType,
    crate::ssf_emitter::CredentialDetail,
)> {
    use axiam_core::repository::{UserRepository as _, WebauthnCredentialRepository as _};

    if method_id == "totp" {
        let user = state.user_repo.get_by_id(tenant_id, user_id).await.ok()?;
        return (user.mfa_enabled && user.mfa_secret.is_some()).then(|| {
            (
                axiam_oauth2::ssf::CredentialType::App,
                crate::ssf_emitter::CredentialDetail::default(),
            )
        });
    }
    let credential_id: Uuid = method_id.parse().ok()?;
    let credential = state
        .webauthn
        .webauthn_credential_repo
        .get_by_id(tenant_id, credential_id)
        .await
        .ok()?;
    (credential.user_id == user_id).then(|| {
        (
            crate::handlers::webauthn::fido2_credential_type(&credential.credential_type),
            crate::ssf_emitter::CredentialDetail {
                fido2_aaguid: credential.aaguid.map(|a| a.to_string()),
            },
        )
    })
}
