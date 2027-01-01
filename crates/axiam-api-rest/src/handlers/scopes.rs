//! Scope management endpoints (nested under resources, tenant-scoped via JWT).

use actix_web::{HttpResponse, web};
use axiam_core::error::AxiamError;
use axiam_core::models::scope::{CreateScope, Scope, UpdateScope};
use axiam_core::repository::{ResourceRepository as _, ScopeRepository};
use serde::Deserialize;
use surrealdb::Connection;
use uuid::Uuid;

use crate::authz::{AuthzData, RequirePermission};
use crate::error::AxiamApiError;
use crate::extractors::auth::AuthenticatedPrincipal;
use crate::extractors::body::DeferredJson;
use crate::grant_approval::{self, ScopeRemover};
use crate::network_gate::CacheFlush;
use crate::read_or_return;
use crate::state::AppState;

// -----------------------------------------------------------------------
// Path extractors
// -----------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ResourcePath {
    pub resource_id: Uuid,
}

#[derive(Debug, Deserialize)]
pub struct ScopePath {
    pub resource_id: Uuid,
    pub scope_id: Uuid,
}

/// The scope `path` names, which must belong to the resource `path` names: a
/// scope of another resource answers `404 Scope`, as one that does not exist.
async fn scope_of_path<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    path: &ScopePath,
) -> Result<Scope, AxiamError> {
    let scope = state.scope_repo.get_by_id(tenant_id, path.scope_id).await?;
    if scope.resource_id != path.resource_id {
        return Err(AxiamError::NotFound {
            entity: "Scope".into(),
            id: path.scope_id.to_string(),
        });
    }
    Ok(scope)
}

// -----------------------------------------------------------------------
// Request types
// -----------------------------------------------------------------------

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateScopeRequest {
    /// At most 256 bytes of UTF-8.
    #[schema(max_length = 256)]
    pub name: String,
    pub description: String,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct UpdateScopeRequest {
    /// At most 256 bytes of UTF-8.
    #[schema(max_length = 256)]
    pub name: Option<String>,
    pub description: Option<String>,
}

// -----------------------------------------------------------------------
// Handlers
// -----------------------------------------------------------------------

/// `POST /api/v1/resources/{resource_id}/scopes`
#[utoipa::path(
    post,
    path = "/api/v1/resources/{resource_id}/scopes",
    tag = "scopes",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = CreateScopeRequest,
    responses(
        (status = 400, description = "`validation_error`: `name` is above 256 bytes"),
        (status = 201, description = "Scope created", body = Scope),
        (status = 404, description = "The tenant has no such resource"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn create<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<ResourcePath>,
    body: DeferredJson<CreateScopeRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("scopes:create", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let req = read_or_return!(body).into_inner();
    // H-129: a scope hangs under a resource of the acting tenant.
    state
        .resource_repo
        .get_by_id(principal.tenant_id, path.resource_id)
        .await?;
    let input = CreateScope {
        tenant_id: principal.tenant_id,
        resource_id: path.resource_id,
        name: req.name,
        description: req.description,
    };
    let scope = state.scope_repo.create(input).await?;
    Ok(HttpResponse::Created().json(scope))
}

/// `GET /api/v1/resources/{resource_id}/scopes`
#[utoipa::path(
    get,
    path = "/api/v1/resources/{resource_id}/scopes",
    tag = "scopes",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "List of scopes", body = Vec<Scope>),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<ResourcePath>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("scopes:list", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let scopes = state
        .scope_repo
        .list_by_resource(principal.tenant_id, path.resource_id)
        .await?;
    Ok(HttpResponse::Ok().json(scopes))
}

/// `GET /api/v1/resources/{resource_id}/scopes/{scope_id}`
#[utoipa::path(
    get,
    path = "/api/v1/resources/{resource_id}/scopes/{scope_id}",
    tag = "scopes",
    params(
        ("resource_id" = Uuid, Path, description = "Resource ID"),
        ("scope_id" = Uuid, Path, description = "Scope ID"),
    ),
    responses(
        (status = 200, description = "Scope found", body = Scope),
        (status = 404, description = "Scope not found"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn get<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<ScopePath>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("scopes:get", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let scope = scope_of_path(state.get_ref(), principal.tenant_id, &path).await?;
    Ok(HttpResponse::Ok().json(scope))
}

/// `PUT /api/v1/resources/{resource_id}/scopes/{scope_id}`
#[utoipa::path(
    put,
    path = "/api/v1/resources/{resource_id}/scopes/{scope_id}",
    tag = "scopes",
    params(
        ("resource_id" = Uuid, Path, description = "Resource ID"),
        ("scope_id" = Uuid, Path, description = "Scope ID"),
    ),
    request_body = UpdateScopeRequest,
    responses(
        (status = 400, description = "`validation_error`: `name` is above 256 bytes"),
        (status = 403, description = "The caller lacks the permission, or the approver of the tenant (`grant.pre_assign`) refused"),
        (status = 409, description = "`conflict`: the `name` changed while the approver was asked; send the request again"),
        (status = 200, description = "Scope updated", body = Scope),
        (status = 404, description = "Scope not found"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn update<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<ScopePath>,
    body: DeferredJson<UpdateScopeRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("scopes:update", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let body = read_or_return!(body);
    let scope = scope_of_path(state.get_ref(), principal.tenant_id, &path).await?;
    let req = body.into_inner();
    // A scoped check finds the scope by name, so a new name moves its grants.
    let expected = grant_approval::approve_scope_name(
        &state,
        (&principal).into(),
        &scope,
        req.name.as_deref(),
    )
    .await?;
    let input = UpdateScope {
        name: req.name,
        description: req.description,
    };
    let scope = state
        .scope_repo
        .update_claimed(principal.tenant_id, path.scope_id, input, expected)
        .await?;
    // D7 (REVOCATION — security critical): decisions are cached by scope *name*.
    // Renaming a scope narrows access for requests using the old name — flush
    // the tenant so no scoped allow can survive under the stale name.
    authz
        .get_ref()
        .as_ref()
        .invalidate_tenant(principal.tenant_id)
        .await?;
    Ok(HttpResponse::Ok().json(scope))
}

/// `DELETE /api/v1/resources/{resource_id}/scopes/{scope_id}`
#[utoipa::path(
    delete,
    path = "/api/v1/resources/{resource_id}/scopes/{scope_id}",
    tag = "scopes",
    params(
        ("resource_id" = Uuid, Path, description = "Resource ID"),
        ("scope_id" = Uuid, Path, description = "Scope ID"),
    ),
    responses(
        (status = 403, description = "The caller lacks the permission, or the approver of the tenant (`grant.pre_assign`) refused"),
        (status = 409, description = "`conflict`: the denies for this scope changed while the approver was asked; send the request again"),
        (status = 204, description = "Scope deleted"),
        (status = 404, description = "Scope not found"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn delete<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<ScopePath>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("scopes:delete", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let written = match scope_of_path(state.get_ref(), principal.tenant_id, &path).await {
        Ok(scope) => {
            // A deny that names the scope goes with it.
            let claim = grant_approval::approve_scope_removal(
                &state,
                ScopeRemover::Principal((&principal).into()),
                scope.resource_id,
                &[scope.id],
            )
            .await?;
            state
                .scope_repo
                .delete_claimed(principal.tenant_id, &[scope.id], claim)
                .await
        }
        Err(error) => Err(error),
    };
    // D7 (REVOCATION — security critical): deleting a scope removes it from
    // grants that referenced it, narrowing scoped access — flush the tenant.
    CacheFlush::Tenant
        .after(authz.get_ref().as_ref(), principal.tenant_id, written)
        .await?;
    Ok(HttpResponse::NoContent().finish())
}
