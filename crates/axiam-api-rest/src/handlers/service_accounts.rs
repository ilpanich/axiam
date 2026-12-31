//! Service account management endpoints (tenant-scoped via JWT).

use actix_web::{HttpResponse, web};
use axiam_core::error::AxiamError;
use axiam_core::models::service_account::{
    CreateServiceAccount, ServiceAccount, UpdateServiceAccount,
};
use axiam_core::models::user::UserStatus;
use axiam_core::repository::{PaginatedResult, Pagination, ServiceAccountRepository};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use surrealdb::Connection;
use uuid::Uuid;

use crate::authz::{AuthzData, RequirePermission};
use crate::error::AxiamApiError;
use crate::extractors::auth::AuthenticatedPrincipal;
use crate::extractors::body::DeferredJson;
use crate::network_gate::CacheFlush;
use crate::read_or_return;
use crate::state::AppState;

// -----------------------------------------------------------------------
// Request types
// -----------------------------------------------------------------------

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateServiceAccountRequest {
    pub name: String,
    /// Optional human-readable description of the account's purpose.
    #[serde(default)]
    pub description: Option<String>,
}

// -----------------------------------------------------------------------
// Response DTOs (strip client_secret_hash)
// -----------------------------------------------------------------------

/// Public-safe service account representation.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ServiceAccountResponse {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub client_id: String,
    pub status: UserStatus,
    /// Set by a rotation of the secret: a token of this account issued in this
    /// second or before is refused. Absent while the secret was never rotated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokens_valid_after: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<ServiceAccount> for ServiceAccountResponse {
    fn from(sa: ServiceAccount) -> Self {
        Self {
            id: sa.id,
            tenant_id: sa.tenant_id,
            name: sa.name,
            description: sa.description,
            client_id: sa.client_id,
            status: sa.status,
            tokens_valid_after: sa.tokens_valid_after,
            created_at: sa.created_at,
            updated_at: sa.updated_at,
        }
    }
}

/// Response for service account creation — includes the one-time plaintext secret.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ServiceAccountCreatedResponse {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub client_id: String,
    pub client_secret: String,
    pub status: UserStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Response for secret rotation.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RotateSecretResponse {
    pub client_secret: String,
}

// -----------------------------------------------------------------------
// Handlers
// -----------------------------------------------------------------------

/// `POST /api/v1/service-accounts`
#[utoipa::path(
    post,
    path = "/api/v1/service-accounts",
    tag = "service-accounts",
    request_body = CreateServiceAccountRequest,
    responses(
        (status = 201, description = "Service account created (secret shown once)", body = ServiceAccountCreatedResponse),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn create<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<CreateServiceAccountRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("service_accounts:create", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let req = read_or_return!(body).into_inner();
    let input = CreateServiceAccount {
        tenant_id: principal.tenant_id,
        name: req.name,
        description: req.description,
    };
    let (sa, raw_secret) = state.service_account_repo.create(input).await?;
    Ok(HttpResponse::Created().json(ServiceAccountCreatedResponse {
        id: sa.id,
        tenant_id: sa.tenant_id,
        name: sa.name,
        description: sa.description,
        client_id: sa.client_id,
        client_secret: raw_secret,
        status: sa.status,
        created_at: sa.created_at,
        updated_at: sa.updated_at,
    }))
}

/// `GET /api/v1/service-accounts`
#[utoipa::path(
    get,
    path = "/api/v1/service-accounts",
    tag = "service-accounts",
    params(Pagination),
    responses(
        (status = 200, description = "List of service accounts", body = inline(PaginatedResult<ServiceAccountResponse>)),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    query: web::Query<Pagination>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("service_accounts:list", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let result = state
        .service_account_repo
        .list(principal.tenant_id, query.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(super::common::map_page(
        result,
        ServiceAccountResponse::from,
    )))
}

/// `GET /api/v1/service-accounts/{sa_id}`
#[utoipa::path(
    get,
    path = "/api/v1/service-accounts/{sa_id}",
    tag = "service-accounts",
    params(("sa_id" = Uuid, Path, description = "Service account ID")),
    responses(
        (status = 200, description = "Service account found", body = ServiceAccountResponse),
        (status = 404, description = "Service account not found"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn get<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("service_accounts:get", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let sa = state
        .service_account_repo
        .get_by_id(principal.tenant_id, path.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(ServiceAccountResponse::from(sa)))
}

/// `PUT /api/v1/service-accounts/{sa_id}`
#[utoipa::path(
    put,
    path = "/api/v1/service-accounts/{sa_id}",
    tag = "service-accounts",
    params(("sa_id" = Uuid, Path, description = "Service account ID")),
    request_body = UpdateServiceAccount,
    responses(
        (status = 200, description = "Service account updated", body = ServiceAccountResponse),
        (status = 400, description = "Invalid input, a `status` of `Deleted` or `Anonymized` among it"),
        (status = 404, description = "Service account not found"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn update<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: DeferredJson<UpdateServiceAccount>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("service_accounts:update", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let req = read_or_return!(body).into_inner();
    // Both statuses say that the account was erased, which an update does not do
    // (S2-R5). The store takes neither, and would answer with a `500`.
    if matches!(
        req.status,
        Some(UserStatus::Deleted | UserStatus::Anonymized)
    ) {
        return Err(AxiamError::Validation {
            message: "status: `Deleted` and `Anonymized` cannot be set by an update; delete the \
                      service account instead"
                .into(),
        }
        .into());
    }
    let id = path.into_inner();
    let written = state
        .service_account_repo
        .update(principal.tenant_id, id, req)
        .await;
    // D7 (REVOCATION, security critical): a check reads the account's status
    // (#1113), so a decision cached before the change must not outlive it.
    let sa = CacheFlush::Subject(id)
        .after(authz.get_ref().as_ref(), principal.tenant_id, written)
        .await?;
    Ok(HttpResponse::Ok().json(ServiceAccountResponse::from(sa)))
}

/// `DELETE /api/v1/service-accounts/{sa_id}`
#[utoipa::path(
    delete,
    path = "/api/v1/service-accounts/{sa_id}",
    tag = "service-accounts",
    params(("sa_id" = Uuid, Path, description = "Service account ID")),
    responses(
        (status = 204, description = "Service account deleted"),
        (status = 404, description = "Service account not found"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn delete<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("service_accounts:delete", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let id = path.into_inner();
    let written = state
        .service_account_repo
        .delete(principal.tenant_id, id)
        .await;
    // D7 (REVOCATION — security critical): its role assignments went with it.
    CacheFlush::Subject(id)
        .after(authz.get_ref().as_ref(), principal.tenant_id, written)
        .await?;
    Ok(HttpResponse::NoContent().finish())
}

/// `POST /api/v1/service-accounts/{sa_id}/rotate-secret`
///
/// Issues a new client secret and ends the old one. Every access token the
/// account holds ends too, within about five seconds, whichever credential it
/// was issued for; a caller that rotates its own secret has to sign in again. A
/// sign-in within the next two seconds is answered once those have passed.
#[utoipa::path(
    post,
    path = "/api/v1/service-accounts/{sa_id}/rotate-secret",
    tag = "service-accounts",
    params(("sa_id" = Uuid, Path, description = "Service account ID")),
    responses(
        (status = 200, description = "Secret rotated", body = RotateSecretResponse),
        (status = 404, description = "Service account not found"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn rotate_secret<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("service_accounts:rotate_secret", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let raw_secret = state
        .service_account_repo
        .rotate_secret(principal.tenant_id, path.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(RotateSecretResponse {
        client_secret: raw_secret,
    }))
}
