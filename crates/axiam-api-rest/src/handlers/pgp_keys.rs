//! OpenPGP key management endpoints.

use actix_web::{HttpResponse, web};
use axiam_core::models::pgp_key::{
    CreatePgpKey, EncryptRequest, EncryptedExport, GeneratedPgpKey, PgpKey, PgpKeyAlgorithm,
    PgpKeyPurpose, SignAuditBatchRequest, SignedAuditBatch,
};
use axiam_core::repository::{AuditLogRepository, PaginatedResult, Pagination};
use serde::Deserialize;
use surrealdb::Connection;
use uuid::Uuid;

use crate::AuthenticatedUser;
use crate::authz::{AuthzData, RequirePermission};
use crate::error::AxiamApiError;
use crate::extractors::body::DeferredJson;
use crate::read_or_return;
use crate::state::AppState;

// -----------------------------------------------------------------------
// Request types (CQ-B25)
// -----------------------------------------------------------------------

fn default_algorithm() -> PgpKeyAlgorithm {
    PgpKeyAlgorithm::Rsa4096
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreatePgpKeyRequest {
    pub name: String,
    pub purpose: PgpKeyPurpose,
    /// `Rsa4096` when omitted. `Ed25519` can still be chosen, but NIST
    /// disallows it for new signatures after 2027-12-31.
    #[serde(default = "default_algorithm")]
    pub algorithm: PgpKeyAlgorithm,
    /// Email for the OpenPGP User ID.
    pub email: String,
}

/// `POST /api/v1/pgp-keys`
#[utoipa::path(
    post,
    path = "/api/v1/pgp-keys",
    tag = "pgp-keys",
    request_body = CreatePgpKeyRequest,
    responses(
        (status = 503, description = "`service_unavailable`: no crypto permit was free within the bounded wait; nothing was written. Retry later; the answer carries no `reason_code`"),
        (status = 201, description = "PGP key generated",
         body = GeneratedPgpKey),
    ),
    security(("bearer" = []))
)]
pub async fn generate<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<CreatePgpKeyRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("pgp_keys:generate", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let req = read_or_return!(body).into_inner();
    let input = CreatePgpKey {
        tenant_id: user.tenant_id,
        name: req.name,
        purpose: req.purpose,
        algorithm: req.algorithm,
        email: req.email,
    };
    let result = state.pki.pgp_service.generate(input).await?;
    Ok(HttpResponse::Created().json(result))
}

/// `GET /api/v1/pgp-keys`
#[utoipa::path(
    get,
    path = "/api/v1/pgp-keys",
    tag = "pgp-keys",
    params(Pagination),
    responses(
        (status = 200, description = "List of PGP keys",
         body = inline(PaginatedResult<PgpKey>)),
    ),
    security(("bearer" = []))
)]
pub async fn list<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    pagination: web::Query<Pagination>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("pgp_keys:list", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let result = state
        .pki
        .pgp_service
        .list(user.tenant_id, pagination.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(result))
}

/// `GET /api/v1/pgp-keys/{id}`
#[utoipa::path(
    get,
    path = "/api/v1/pgp-keys/{id}",
    tag = "pgp-keys",
    params(("id" = Uuid, Path, description = "PGP key ID")),
    responses(
        (status = 200, description = "PGP key found", body = PgpKey),
    ),
    security(("bearer" = []))
)]
pub async fn get<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<Uuid>,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("pgp_keys:get", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let id = path.into_inner();
    let result = state.pki.pgp_service.get(user.tenant_id, id).await?;
    Ok(HttpResponse::Ok().json(result))
}

/// `POST /api/v1/pgp-keys/{id}/revoke`
#[utoipa::path(
    post,
    path = "/api/v1/pgp-keys/{id}/revoke",
    tag = "pgp-keys",
    params(("id" = Uuid, Path, description = "PGP key ID")),
    responses(
        (status = 200, description = "PGP key revoked"),
    ),
    security(("bearer" = []))
)]
pub async fn revoke<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<Uuid>,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("pgp_keys:revoke", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let id = path.into_inner();
    state.pki.pgp_service.revoke(user.tenant_id, id).await?;
    Ok(HttpResponse::Ok().json(serde_json::json!({"status": "revoked"})))
}

/// `POST /api/v1/pgp-keys/sign-audit-batch`
#[utoipa::path(
    post,
    path = "/api/v1/pgp-keys/sign-audit-batch",
    tag = "pgp-keys",
    request_body = SignAuditBatchRequest,
    responses(
        (status = 503, description = "`service_unavailable`: no crypto permit was free within the bounded wait; nothing was written. Retry later; the answer carries no `reason_code`"),
        (status = 200, description = "Audit batch signed",
         body = SignedAuditBatch),
    ),
    security(("bearer" = []))
)]
pub async fn sign_audit_batch<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<SignAuditBatchRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("pgp_keys:sign_audit_batch", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let request = read_or_return!(body).into_inner();

    // Reject empty or duplicate entry IDs
    if request.entry_ids.is_empty() {
        return Err(axiam_core::error::AxiamError::Validation {
            message: "entry_ids must not be empty".into(),
        }
        .into());
    }
    let unique_ids: std::collections::HashSet<_> = request.entry_ids.iter().collect();
    if unique_ids.len() != request.entry_ids.len() {
        return Err(axiam_core::error::AxiamError::Validation {
            message: "entry_ids must not contain duplicates".into(),
        }
        .into());
    }

    let entries = state
        .audit_repo
        .get_by_ids(user.tenant_id, &request.entry_ids)
        .await?;

    if entries.len() != request.entry_ids.len() {
        let found_ids: std::collections::HashSet<_> = entries.iter().map(|e| e.id).collect();
        let missing: Vec<_> = request
            .entry_ids
            .iter()
            .filter(|id| !found_ids.contains(id))
            .collect();
        return Err(axiam_core::error::AxiamError::Validation {
            message: format!("audit entries not found: {missing:?}"),
        }
        .into());
    }

    let result = state
        .pki
        .pgp_service
        .sign_audit_batch(user.tenant_id, entries)
        .await?;
    Ok(HttpResponse::Ok().json(result))
}

/// `POST /api/v1/pgp-keys/{id}/encrypt`
#[utoipa::path(
    post,
    path = "/api/v1/pgp-keys/{id}/encrypt",
    tag = "pgp-keys",
    request_body = EncryptRequest,
    params(("id" = Uuid, Path, description = "PGP key ID")),
    responses(
        (status = 200, description = "Data encrypted",
         body = EncryptedExport),
    ),
    security(("bearer" = []))
)]
pub async fn encrypt<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<Uuid>,
    state: web::Data<AppState<C>>,
    body: DeferredJson<EncryptRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("pgp_keys:encrypt", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let key_id = path.into_inner();
    let body = read_or_return!(body);
    let plaintext = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &body.data_base64,
    )
    .map_err(|e| axiam_core::error::AxiamError::Validation {
        message: format!("invalid base64: {e}"),
    })?;

    let result = state
        .pki
        .pgp_service
        .encrypt_for_export(user.tenant_id, key_id, &plaintext)
        .await?;
    Ok(HttpResponse::Ok().json(result))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P-11 — a new OpenPGP key is not Ed25519 unless the caller says so.
    #[test]
    fn the_default_algorithm_outlives_2027() {
        let omitted: CreatePgpKeyRequest = serde_json::from_value(serde_json::json!({
            "name": "k", "purpose": "AuditSigning", "email": "a@example.com",
        }))
        .unwrap();
        assert_eq!(omitted.algorithm, PgpKeyAlgorithm::Rsa4096);
    }
}
