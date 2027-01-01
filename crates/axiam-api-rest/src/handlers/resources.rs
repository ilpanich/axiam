//! Resource management endpoints with hierarchy support (tenant-scoped via JWT).

use actix_web::{HttpResponse, web};
use axiam_core::models::resource::{CreateResource, Resource, UpdateResource};
use axiam_core::repository::{PaginatedResult, Pagination, ResourceRepository};
use serde::Deserialize;
use surrealdb::Connection;
use uuid::Uuid;

use crate::authz::{AuthzData, RequirePermission};
use crate::error::AxiamApiError;
use crate::extractors::auth::AuthenticatedPrincipal;
use crate::extractors::body::DeferredJson;
use crate::grant_approval::{self, ScopeRemover};
use crate::network_gate::{self, CacheFlush};
use crate::read_or_return;
use crate::state::AppState;
use axiam_authz::network_gate::NetworkWrite;

// -----------------------------------------------------------------------
// Request types
// -----------------------------------------------------------------------

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateResourceRequest {
    pub name: String,
    pub resource_type: String,
    pub parent_id: Option<Uuid>,
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct UpdateResourceRequest {
    pub name: Option<String>,
    pub resource_type: Option<String>,
    pub parent_id: Option<Option<Uuid>>,
    pub metadata: Option<serde_json::Value>,
}

// -----------------------------------------------------------------------
// Handlers — CRUD
// -----------------------------------------------------------------------

/// `POST /api/v1/resources`
#[utoipa::path(
    post,
    path = "/api/v1/resources",
    tag = "resources",
    request_body = CreateResourceRequest,
    responses(
        (status = 201, description = "Resource created", body = Resource),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn create<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<CreateResourceRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("resources:create", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let req = read_or_return!(body).into_inner();
    // §4.1: the reserved `/network` subtree is written only through the network
    // routes — no `network_*` type, nothing under a reserved node.
    let _cleared = network_gate::authorize(
        &principal,
        authz.get_ref().as_ref(),
        &state,
        NetworkWrite::ResourceCreate {
            resource_type: &req.resource_type,
            parent_id: req.parent_id,
        },
    )
    .await?;
    let input = CreateResource {
        tenant_id: principal.tenant_id,
        name: req.name,
        resource_type: req.resource_type,
        parent_id: req.parent_id,
        metadata: req.metadata,
    };
    let resource = state.resource_repo.create(input).await?;

    // Seed the resource's default scope.
    //
    // A resource with no scopes can only ever take all-or-nothing grants: the
    // "limit to scopes" picker in the role editor shows an empty list, and the
    // operator has to leave, invent a scope, and come back before they can
    // narrow anything. One scope named after the resource makes it usable in a
    // scoped grant immediately. See `default_scope_name` for the naming rule
    // (whitespace becomes hyphens, then `_` and the resource id) and why it is a
    // domain function rather than a `format!` here.
    //
    // Best-effort: the resource is already committed, and failing the response
    // over a convenience scope would invite a retry that then collides on the
    // resource's unique name. The operator can add the scope by hand, which is
    // exactly where they were before this existed.
    if let Some(scope_name) =
        axiam_core::models::scope::default_scope_name(&resource.name, resource.id)
    {
        use axiam_core::repository::ScopeRepository as _;
        let description = axiam_core::models::scope::default_scope_description(&resource.name);
        if let Err(e) = state
            .scope_repo
            .create(axiam_core::models::scope::CreateScope {
                tenant_id: resource.tenant_id,
                resource_id: resource.id,
                name: scope_name,
                description,
            })
            .await
        {
            tracing::warn!(
                error = %e,
                tenant_id = %resource.tenant_id,
                resource_id = %resource.id,
                "could not create the default scope for a new resource"
            );
        }
    }

    Ok(HttpResponse::Created().json(resource))
}

/// `GET /api/v1/resources`
#[utoipa::path(
    get,
    path = "/api/v1/resources",
    tag = "resources",
    params(Pagination),
    responses(
        (status = 200, description = "List of resources", body = inline(PaginatedResult<Resource>)),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    query: web::Query<Pagination>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("resources:list", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let result = state
        .resource_repo
        .list(principal.tenant_id, query.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(result))
}

/// `GET /api/v1/resources/{resource_id}`
#[utoipa::path(
    get,
    path = "/api/v1/resources/{resource_id}",
    tag = "resources",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Resource found", body = Resource),
        (status = 404, description = "Resource not found"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn get<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("resources:get", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let resource = state
        .resource_repo
        .get_by_id(principal.tenant_id, path.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(resource))
}

/// `PUT /api/v1/resources/{resource_id}`
#[utoipa::path(
    put,
    path = "/api/v1/resources/{resource_id}",
    tag = "resources",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = UpdateResourceRequest,
    responses(
        (status = 403, description = "The caller lacks the permission, or the approver of the tenant (`grant.pre_assign`) refused"),
        (status = 409, description = "`conflict`: the parent changed while the approver was asked; send the request again"),
        (status = 200, description = "Resource updated", body = Resource),
        (status = 404, description = "Resource not found"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn update<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: DeferredJson<UpdateResourceRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("resources:update", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let req = read_or_return!(body).into_inner();
    let resource_id = path.into_inner();
    // §4.1: moving a resource is the one way to change access under
    // deny-override without changing a rule, so nothing moves into, out of or
    // within `/network`, and no type changes into or out of the reserved set.
    let _cleared = network_gate::authorize(
        &principal,
        authz.get_ref().as_ref(),
        &state,
        NetworkWrite::ResourceUpdate {
            resource_id,
            resource_type: req.resource_type.as_deref(),
            parent_id: req.parent_id,
        },
    )
    .await?;
    // A new parent changes which assignments reach the resource and its subtree.
    let expected = grant_approval::approve_resource_parent(
        &state,
        (&principal).into(),
        resource_id,
        req.parent_id,
    )
    .await?;
    let input = UpdateResource {
        name: req.name,
        resource_type: req.resource_type,
        parent_id: req.parent_id,
        metadata: req.metadata,
    };
    let resource = state
        .resource_repo
        .update_claimed(principal.tenant_id, resource_id, input, expected)
        .await?;
    // D7 (REVOCATION — security critical): a resource update can re-parent it,
    // changing which ancestor-scoped roles cascade down and thereby NARROWING
    // access for subjects targeting this subtree. Flush the tenant.
    authz
        .get_ref()
        .as_ref()
        .invalidate_tenant(principal.tenant_id)
        .await?;
    Ok(HttpResponse::Ok().json(resource))
}

/// `DELETE /api/v1/resources/{resource_id}`
#[utoipa::path(
    delete,
    path = "/api/v1/resources/{resource_id}",
    tag = "resources",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 403, description = "The caller lacks the permission, or the approver of the tenant (`grant.pre_assign`) refused"),
        (status = 409, description = "`conflict`: the denies for a scope of this resource changed while the approver was asked; send the request again"),
        (status = 204, description = "Resource deleted"),
        (status = 404, description = "Resource not found"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn delete<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("resources:delete", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let resource_id = path.into_inner();
    // §4.1: a broad `resources:*` administrator cannot delete the quarantine
    // branch.
    let _cleared = network_gate::authorize(
        &principal,
        authz.get_ref().as_ref(),
        &state,
        NetworkWrite::ResourceDelete { resource_id },
    )
    .await?;
    // Its scopes go with it, and the denies that name them.
    let claim = grant_approval::approve_resource_removal(
        &state,
        ScopeRemover::Principal((&principal).into()),
        principal.tenant_id,
        resource_id,
    )
    .await?;
    let written = state
        .resource_repo
        .delete_claimed(principal.tenant_id, resource_id, claim)
        .await;
    // D7 (REVOCATION — security critical): deleting a resource removes it (and
    // its subtree scoping) from the hierarchy, narrowing access. Flush tenant.
    CacheFlush::Tenant
        .after(authz.get_ref().as_ref(), principal.tenant_id, written)
        .await?;
    Ok(HttpResponse::NoContent().finish())
}

// -----------------------------------------------------------------------
// Handlers — Hierarchy
// -----------------------------------------------------------------------

/// `GET /api/v1/resources/{resource_id}/children`
#[utoipa::path(
    get,
    path = "/api/v1/resources/{resource_id}/children",
    tag = "resources",
    params(("resource_id" = Uuid, Path, description = "Parent resource ID")),
    responses(
        (status = 200, description = "Child resources", body = Vec<Resource>),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list_children<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("resources:list_children", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let children = state
        .resource_repo
        .get_children(principal.tenant_id, path.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(children))
}

/// `GET /api/v1/resources/{resource_id}/ancestors`
#[utoipa::path(
    get,
    path = "/api/v1/resources/{resource_id}/ancestors",
    tag = "resources",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Ancestor resources", body = Vec<Resource>),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list_ancestors<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("resources:list_ancestors", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let ancestors = state
        .resource_repo
        .get_ancestors(principal.tenant_id, path.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(ancestors))
}
