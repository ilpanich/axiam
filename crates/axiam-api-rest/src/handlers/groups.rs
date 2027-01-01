//! Group management and membership endpoints (tenant-scoped via JWT).

use std::collections::HashSet;

use actix_web::{HttpResponse, web};
use axiam_core::models::group::{CreateGroup, Group, UpdateGroup};
use axiam_core::repository::{GroupRepository, PaginatedResult, Pagination};
use serde::Deserialize;
use surrealdb::Connection;
use uuid::Uuid;

use crate::authz::{AuthzData, RequirePermission};
use crate::error::AxiamApiError;
use crate::extractors::auth::AuthenticatedPrincipal;
use crate::extractors::body::DeferredJson;
use crate::grant_approval::{self, MemberKind};
use crate::handlers::service_accounts::ServiceAccountResponse;
use crate::handlers::users::UserResponse;
use crate::network_gate::CacheFlush;
use crate::read_or_return;
use crate::state::AppState;

// -----------------------------------------------------------------------
// Request types
// -----------------------------------------------------------------------

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateGroupRequest {
    pub name: String,
    pub description: String,
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct AddMemberRequest {
    pub user_id: Uuid,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct AddServiceAccountMemberRequest {
    pub service_account_id: Uuid,
}

// -----------------------------------------------------------------------
// Path extractors
// -----------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct MemberPath {
    pub group_id: Uuid,
    pub user_id: Uuid,
}

#[derive(Debug, Deserialize)]
pub struct ServiceAccountMemberPath {
    pub group_id: Uuid,
    pub service_account_id: Uuid,
}

// -----------------------------------------------------------------------
// Handlers — CRUD
// -----------------------------------------------------------------------

/// `POST /api/v1/groups`
#[utoipa::path(
    post,
    path = "/api/v1/groups",
    tag = "groups",
    request_body = CreateGroupRequest,
    responses(
        (status = 201, description = "Group created", body = Group),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn create<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<CreateGroupRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("groups:create", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let req = read_or_return!(body).into_inner();
    let input = CreateGroup {
        tenant_id: principal.tenant_id,
        name: req.name,
        description: req.description,
        metadata: req.metadata,
    };
    let group = state.group_repo.create(input).await?;
    Ok(HttpResponse::Created().json(group))
}

/// `GET /api/v1/groups`
#[utoipa::path(
    get,
    path = "/api/v1/groups",
    tag = "groups",
    params(Pagination),
    responses(
        (status = 200, description = "List of groups", body = inline(PaginatedResult<Group>)),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    query: web::Query<Pagination>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("groups:list", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let result = state
        .group_repo
        .list(principal.tenant_id, query.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(result))
}

/// `GET /api/v1/groups/{group_id}`
#[utoipa::path(
    get,
    path = "/api/v1/groups/{group_id}",
    tag = "groups",
    params(("group_id" = Uuid, Path, description = "Group ID")),
    responses(
        (status = 200, description = "Group found", body = Group),
        (status = 404, description = "Group not found"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn get<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("groups:get", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let group = state
        .group_repo
        .get_by_id(principal.tenant_id, path.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(group))
}

/// `PUT /api/v1/groups/{group_id}`
#[utoipa::path(
    put,
    path = "/api/v1/groups/{group_id}",
    tag = "groups",
    params(("group_id" = Uuid, Path, description = "Group ID")),
    request_body = UpdateGroup,
    responses(
        (status = 200, description = "Group updated", body = Group),
        (status = 404, description = "Group not found"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn update<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: DeferredJson<UpdateGroup>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("groups:update", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let body = read_or_return!(body);
    let group = state
        .group_repo
        .update(principal.tenant_id, path.into_inner(), body.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(group))
}

/// `DELETE /api/v1/groups/{group_id}`
#[utoipa::path(
    delete,
    path = "/api/v1/groups/{group_id}",
    tag = "groups",
    params(("group_id" = Uuid, Path, description = "Group ID")),
    responses(
        (status = 204, description = "Group deleted"),
        (status = 404, description = "Group not found"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn delete<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("groups:delete", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let written = state
        .group_repo
        .delete(principal.tenant_id, path.into_inner())
        .await;
    // D7 (REVOCATION — security critical): deleting a group removes its
    // inherited roles from every member. Member set unknown here — flush tenant.
    CacheFlush::Tenant
        .after(authz.get_ref().as_ref(), principal.tenant_id, written)
        .await?;
    Ok(HttpResponse::NoContent().finish())
}

// -----------------------------------------------------------------------
// Handlers — Membership
// -----------------------------------------------------------------------

/// `POST /api/v1/groups/{group_id}/members`
#[utoipa::path(
    post,
    path = "/api/v1/groups/{group_id}/members",
    tag = "groups",
    params(("group_id" = Uuid, Path, description = "Group ID")),
    request_body = AddMemberRequest,
    responses(
        (status = 403, description = "The caller lacks the permission, or the approver of the tenant (`grant.pre_assign`) refused"),
        (status = 409, description = "`conflict`: the members of the group changed while the approver was asked; send the request again"),
        (status = 204, description = "Member added"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn add_member<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: DeferredJson<AddMemberRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("groups:add_member", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let body = read_or_return!(body);
    let new_member = body.user_id;
    let group_id = path.into_inner();
    approve_member(&state, &principal, group_id, MemberKind::User, new_member).await?;
    let written = state
        .group_repo
        .add_member(principal.tenant_id, new_member, group_id)
        .await;
    // D7: adding a member widens that one subject's inherited access (safe
    // direction) — targeted flush so it takes effect immediately.
    CacheFlush::Subject(new_member)
        .after(authz.get_ref().as_ref(), principal.tenant_id, written)
        .await?;
    Ok(HttpResponse::NoContent().finish())
}

/// Four eyes on a new member of a group that holds a role: they get it (TA-03).
async fn approve_member<C: Connection + Clone>(
    state: &AppState<C>,
    principal: &AuthenticatedPrincipal,
    group_id: Uuid,
    kind: MemberKind,
    member: Uuid,
) -> Result<(), AxiamApiError> {
    let wanted = HashSet::from([member]);
    grant_approval::approve_members(state, principal.into(), group_id, kind, &wanted, "rest")
        .await?;
    Ok(())
}

/// `GET /api/v1/groups/{group_id}/members`
#[utoipa::path(
    get,
    path = "/api/v1/groups/{group_id}/members",
    tag = "groups",
    params(
        ("group_id" = Uuid, Path, description = "Group ID"),
        Pagination,
    ),
    responses(
        (status = 200, description = "List of group members", body = inline(PaginatedResult<UserResponse>)),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list_members<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    query: web::Query<Pagination>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("groups:list_members", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let result = state
        .group_repo
        .get_members(principal.tenant_id, path.into_inner(), query.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(super::common::map_page(result, UserResponse::from)))
}

/// `DELETE /api/v1/groups/{group_id}/members/{user_id}`
#[utoipa::path(
    delete,
    path = "/api/v1/groups/{group_id}/members/{user_id}",
    tag = "groups",
    params(
        ("group_id" = Uuid, Path, description = "Group ID"),
        ("user_id" = Uuid, Path, description = "User ID"),
    ),
    responses(
        (status = 204, description = "Member removed"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn remove_member<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<MemberPath>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("groups:remove_member", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let p = path.into_inner();
    state
        .group_repo
        .remove_member(principal.tenant_id, p.user_id, p.group_id)
        .await?;
    // D7 (REVOCATION — security critical): removing a member drops the group's
    // inherited roles for exactly this subject — targeted flush, immediate.
    authz
        .get_ref()
        .as_ref()
        .invalidate_subject(principal.tenant_id, p.user_id)
        .await?;
    Ok(HttpResponse::NoContent().finish())
}

// -----------------------------------------------------------------------
// Handlers — Service-account membership
//
// A group is a named collection of principals whose roles its members inherit.
// A machine identity needs that inheritance for the same reason a person does:
// so a fleet of devices is granted and revoked as one thing rather than one edge
// per device. The `member_of` edge has always been untyped at its `in` end —
// only the write path was user-only.
// -----------------------------------------------------------------------

/// `POST /api/v1/groups/{group_id}/service-accounts`
#[utoipa::path(
    post,
    path = "/api/v1/groups/{group_id}/service-accounts",
    tag = "groups",
    params(("group_id" = Uuid, Path, description = "Group ID")),
    request_body = AddServiceAccountMemberRequest,
    responses(
        (status = 403, description = "The caller lacks the permission, or the approver of the tenant (`grant.pre_assign`) refused"),
        (status = 204, description = "Service account added to the group"),
        (status = 404, description = "Group or service account not found in this tenant"),
        (status = 409, description = "Already a member, or the members of the group changed while the approver was asked"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn add_service_account_member<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: DeferredJson<AddServiceAccountMemberRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("groups:add_member", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let body = read_or_return!(body);
    let new_member = body.service_account_id;
    let group_id = path.into_inner();
    let kind = MemberKind::ServiceAccount;
    approve_member(&state, &principal, group_id, kind, new_member).await?;
    let written = state
        .group_repo
        .add_service_account_member(principal.tenant_id, new_member, group_id)
        .await;
    // D7: adding a member widens that one subject's inherited access (the safe
    // direction) — targeted flush so it takes effect immediately.
    CacheFlush::Subject(new_member)
        .after(authz.get_ref().as_ref(), principal.tenant_id, written)
        .await?;
    Ok(HttpResponse::NoContent().finish())
}

/// `DELETE /api/v1/groups/{group_id}/service-accounts/{service_account_id}`
#[utoipa::path(
    delete,
    path = "/api/v1/groups/{group_id}/service-accounts/{service_account_id}",
    tag = "groups",
    params(
        ("group_id" = Uuid, Path, description = "Group ID"),
        ("service_account_id" = Uuid, Path, description = "Service account ID"),
    ),
    responses(
        (status = 204, description = "Service account removed from the group"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn remove_service_account_member<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<ServiceAccountMemberPath>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("groups:remove_member", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let p = path.into_inner();
    state
        .group_repo
        .remove_service_account_member(principal.tenant_id, p.service_account_id, p.group_id)
        .await?;
    // D7 (REVOCATION): removing a member narrows access, so a cached allow must
    // not outlive it.
    authz
        .get_ref()
        .as_ref()
        .invalidate_subject(principal.tenant_id, p.service_account_id)
        .await?;
    Ok(HttpResponse::NoContent().finish())
}

/// `GET /api/v1/groups/{group_id}/service-accounts`
#[utoipa::path(
    get,
    path = "/api/v1/groups/{group_id}/service-accounts",
    tag = "groups",
    params(
        ("group_id" = Uuid, Path, description = "Group ID"),
        Pagination,
    ),
    responses(
        (status = 200, description = "Service accounts in this group",
         body = inline(PaginatedResult<ServiceAccountResponse>)),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list_service_account_members<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    query: web::Query<Pagination>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("groups:list_members", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let page = state
        .group_repo
        .get_service_account_members(principal.tenant_id, path.into_inner(), query.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(PaginatedResult {
        items: page
            .items
            .into_iter()
            .map(ServiceAccountResponse::from)
            .collect::<Vec<_>>(),
        total: page.total,
        offset: page.offset,
        limit: page.limit,
    }))
}

/// `GET /api/v1/service-accounts/{service_account_id}/groups`
#[utoipa::path(
    get,
    path = "/api/v1/service-accounts/{service_account_id}/groups",
    tag = "groups",
    params(("service_account_id" = Uuid, Path, description = "Service account ID")),
    responses(
        (status = 200, description = "Groups this service account belongs to", body = [Group]),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list_service_account_groups<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("groups:list_members", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let groups = state
        .group_repo
        .get_service_account_groups(principal.tenant_id, path.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(groups))
}
