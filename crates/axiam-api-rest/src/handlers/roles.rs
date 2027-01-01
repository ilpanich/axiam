//! Role management and role-assignment endpoints (tenant-scoped via JWT).

use actix_web::{HttpResponse, web};
use axiam_core::error::AxiamError;
use axiam_core::models::group::Group;
use axiam_core::models::network::is_fixed_network_node;
use axiam_core::models::role::{
    AssignmentScope, CreateRole, Role, RoleAssignment, UpdateRole, default_inherit,
};
use axiam_core::repository::{
    GroupRepository, PaginatedResult, Pagination, ResourceRepository as _, RoleRepository,
    ServiceAccountRepository, TenantRepository, UserRepository,
};

use super::service_accounts::ServiceAccountResponse;
use super::users::UserResponse;
use serde::{Deserialize, Serialize};
use surrealdb::Connection;
use uuid::Uuid;

use crate::authz::{AuthzData, RequirePermission};
use crate::error::AxiamApiError;
use crate::extractors::auth::AuthenticatedPrincipal;
use crate::extractors::body::DeferredJson;
use crate::grant_approval::{self, DenyRemoval};
use crate::network_gate;
use crate::read_or_return;
use crate::state::AppState;
use axiam_authz::network_gate::{Grantee, NetworkWrite};

// -----------------------------------------------------------------------
// Request types
// -----------------------------------------------------------------------

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateRoleRequest {
    pub name: String,
    pub description: String,
    /// A global role applies to every resource, whatever resource its
    /// assignment names: in the tenant it is assigned in and, assigned in the
    /// organization scope, in every tenant of the organization that the
    /// assignment's `tenant_scope` admits.
    pub is_global: bool,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct AssignRoleToUserRequest {
    pub user_id: Uuid,
    pub resource_id: Option<Uuid>,
    /// The tenants this assignment reaches.
    ///
    /// Only meaningful for an assignment made in an organization's scope,
    /// whose global roles otherwise reach every tenant of the organization;
    /// naming tenants here confines the assignment to those and to nothing
    /// else, the organization's own scope included. Omitted — the default —
    /// reaches wherever the role does.
    ///
    /// Refused with 400 outside an organization scope, when empty, and when it
    /// names a tenant of another organization or the organization's own scope
    /// tenant.
    #[serde(default)]
    pub tenant_scope: Option<Vec<Uuid>>,
    /// Whether the assignment also reaches the descendants of `resource_id`.
    ///
    /// Omitted — the default — or `true` is today's behaviour: a
    /// resource-scoped assignment applies at its resource and everywhere below
    /// it. `false` applies it at `resource_id` only, "here and no further",
    /// for allow and deny grants alike.
    ///
    /// Refused with 400 when `false` is sent with no `resource_id` (a
    /// tenant-wide assignment has no node to stop at) or for a role with
    /// `is_global: true` (a global role applies everywhere by definition).
    /// The flag is part of the assignment: to change it, unassign and assign
    /// again.
    #[serde(default)]
    pub inherit: Option<bool>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct AssignRoleToGroupRequest {
    pub group_id: Uuid,
    pub resource_id: Option<Uuid>,
    /// The tenants this assignment reaches.
    ///
    /// Only meaningful for an assignment made in an organization's scope,
    /// whose global roles otherwise reach every tenant of the organization;
    /// naming tenants here confines the assignment to those and to nothing
    /// else, the organization's own scope included. Omitted — the default —
    /// reaches wherever the role does.
    ///
    /// Refused with 400 outside an organization scope, when empty, and when it
    /// names a tenant of another organization or the organization's own scope
    /// tenant.
    #[serde(default)]
    pub tenant_scope: Option<Vec<Uuid>>,
    /// Whether the assignment also reaches the descendants of `resource_id`.
    ///
    /// Omitted — the default — or `true` is today's behaviour: a
    /// resource-scoped assignment applies at its resource and everywhere below
    /// it. `false` applies it at `resource_id` only, "here and no further",
    /// for allow and deny grants alike.
    ///
    /// Refused with 400 when `false` is sent with no `resource_id` (a
    /// tenant-wide assignment has no node to stop at) or for a role with
    /// `is_global: true` (a global role applies everywhere by definition).
    /// The flag is part of the assignment: to change it, unassign and assign
    /// again.
    #[serde(default)]
    pub inherit: Option<bool>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct AssignRoleToServiceAccountRequest {
    pub service_account_id: Uuid,
    pub resource_id: Option<Uuid>,
    /// The tenants this assignment reaches.
    ///
    /// Only meaningful for an assignment made in an organization's scope,
    /// whose global roles otherwise reach every tenant of the organization;
    /// naming tenants here confines the assignment to those and to nothing
    /// else, the organization's own scope included. Omitted — the default —
    /// reaches wherever the role does.
    ///
    /// Refused with 400 outside an organization scope, when empty, and when it
    /// names a tenant of another organization or the organization's own scope
    /// tenant.
    #[serde(default)]
    pub tenant_scope: Option<Vec<Uuid>>,
    /// Whether the assignment also reaches the descendants of `resource_id`.
    ///
    /// Omitted — the default — or `true` is today's behaviour: a
    /// resource-scoped assignment applies at its resource and everywhere below
    /// it. `false` applies it at `resource_id` only, "here and no further",
    /// for allow and deny grants alike.
    ///
    /// Refused with 400 when `false` is sent with no `resource_id` (a
    /// tenant-wide assignment has no node to stop at) or for a role with
    /// `is_global: true` (a global role applies everywhere by definition).
    /// The flag is part of the assignment: to change it, unassign and assign
    /// again.
    #[serde(default)]
    pub inherit: Option<bool>,
}

// -----------------------------------------------------------------------
// Response types
//
// The two member listings return assignments, not bare subjects. `resource_id`
// separates a grant that applies everywhere from one that applies only under a
// resource, and it is the field `DELETE .../users/{user_id}?resource_id=`
// needs: an unassign that omits it deletes the edge whose `resource_id` is
// `NONE`, so a revoke button rendered next to a scoped grant without it
// silently deletes nothing.
// -----------------------------------------------------------------------

/// A user together with the resource scope of their assignment of this role.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RoleUserAssignment {
    /// The assigned user.
    pub user: UserResponse,
    /// `None` means the role was assigned globally (no resource scope).
    pub resource_id: Option<Uuid>,
    /// The tenants this assignment reaches, or omitted for "wherever the role
    /// does". Shown next to the assignment so an operator can tell a
    /// deliberately narrowed grant from an organization-wide one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_scope: Option<Vec<Uuid>>,
    /// Whether the assignment also reaches the descendants of `resource_id`
    /// (`true`, the default) or applies at that resource only (`false`).
    pub inherit: bool,
}

/// Where a user's role assignment comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UserRoleSource {
    /// Assigned to the user themselves.
    Direct,
    /// Reaches the user through membership of `group_id`.
    Group,
}

/// One row of `GET /users/{user_id}/roles`: the assignment plus its origin.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct UserRoleAssignment {
    /// The assignment and its scope.
    #[serde(flatten)]
    pub assignment: RoleAssignment,
    /// Whether the role was assigned to the user or inherited from a group. A
    /// role held both ways is listed twice, once per source.
    pub source: UserRoleSource,
    /// The group the role comes from; present only for `source: "group"`,
    /// and only when the caller also holds `groups:get` (U-bundle review L2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<Uuid>,
    /// Name of that group, under the same condition as `group_id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
}

/// A group together with the resource scope of its assignment of this role.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RoleGroupAssignment {
    /// The assigned group.
    pub group: Group,
    /// `None` means the role was assigned globally (no resource scope).
    pub resource_id: Option<Uuid>,
    /// The tenants this assignment reaches, or omitted for "wherever the role
    /// does". Shown next to the assignment so an operator can tell a
    /// deliberately narrowed grant from an organization-wide one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_scope: Option<Vec<Uuid>>,
    /// Whether the assignment also reaches the descendants of `resource_id`
    /// (`true`, the default) or applies at that resource only (`false`).
    pub inherit: bool,
}

/// A service account together with the resource scope of its assignment.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RoleServiceAccountAssignment {
    /// The assigned service account. Carries no secret — the client secret is
    /// returned once, at creation, and never again.
    pub service_account: ServiceAccountResponse,
    /// `None` means the role was assigned globally (no resource scope).
    pub resource_id: Option<Uuid>,
    /// The tenants this assignment reaches, or omitted for "wherever the role
    /// does". Shown next to the assignment so an operator can tell a
    /// deliberately narrowed grant from an organization-wide one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_scope: Option<Vec<Uuid>>,
    /// Whether the assignment also reaches the descendants of `resource_id`
    /// (`true`, the default) or applies at that resource only (`false`).
    pub inherit: bool,
}

// -----------------------------------------------------------------------
// Path extractors
// -----------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct RoleUserPath {
    pub role_id: Uuid,
    pub user_id: Uuid,
}

#[derive(Debug, Deserialize)]
pub struct RoleGroupPath {
    pub role_id: Uuid,
    pub group_id: Uuid,
}

#[derive(Debug, Deserialize)]
pub struct RoleServiceAccountPath {
    pub role_id: Uuid,
    pub service_account_id: Uuid,
}

/// Optional query parameter for scoped role unassignment.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct UnassignQuery {
    /// If provided, only removes the assignment for this specific resource.
    /// If omitted, removes the global (unscoped) assignment.
    pub resource_id: Option<Uuid>,
}

// -----------------------------------------------------------------------
// Handlers — CRUD
// -----------------------------------------------------------------------

/// `POST /api/v1/roles`
#[utoipa::path(
    post,
    path = "/api/v1/roles",
    tag = "roles",
    request_body = CreateRoleRequest,
    responses(
        (status = 201, description = "Role created", body = Role),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn create<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<CreateRoleRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("roles:create", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let req = read_or_return!(body).into_inner();
    let input = CreateRole {
        tenant_id: principal.tenant_id,
        name: req.name,
        description: req.description,
        is_global: req.is_global,
    };
    let role = state.role_repo.create(input).await?;
    Ok(HttpResponse::Created().json(role))
}

/// `GET /api/v1/roles`
#[utoipa::path(
    get,
    path = "/api/v1/roles",
    tag = "roles",
    params(Pagination),
    responses(
        (status = 200, description = "List of roles", body = inline(PaginatedResult<Role>)),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    query: web::Query<Pagination>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("roles:list", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let result = state
        .role_repo
        .list(principal.tenant_id, query.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(result))
}

/// `GET /api/v1/roles/{role_id}`
#[utoipa::path(
    get,
    path = "/api/v1/roles/{role_id}",
    tag = "roles",
    params(("role_id" = Uuid, Path, description = "Role ID")),
    responses(
        (status = 200, description = "Role found", body = Role),
        (status = 404, description = "Role not found"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn get<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("roles:get", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let role = state
        .role_repo
        .get_by_id(principal.tenant_id, path.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(role))
}

/// `PUT /api/v1/roles/{role_id}`
#[utoipa::path(
    put,
    path = "/api/v1/roles/{role_id}",
    tag = "roles",
    params(("role_id" = Uuid, Path, description = "Role ID")),
    request_body = UpdateRole,
    responses(
        (status = 409, description = "`conflict` with `reason_code` `stale_version`: the role or its assignments changed since they were read, or the network gate refused the write as stale", body = crate::handlers::network::NetworkConflictResponse),
        (status = 403, description = "The caller lacks the permission, or the approver of the tenant (`grant.pre_assign`) refused"),
        (status = 200, description = "Role updated", body = Role),
        (status = 404, description = "Role not found"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn update<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: DeferredJson<UpdateRole>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("roles:update", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let role_id = path.into_inner();
    let update = read_or_return!(body).into_inner();
    // §4.2 rule 1: a network-sensitive role is never made global.
    let write = NetworkWrite::RoleUpdate {
        role_id,
        is_global: update.is_global,
    };
    let cleared =
        network_gate::authorize(&principal, authz.get_ref().as_ref(), &state, write).await?;
    // N-002: a role made global reaches every resource at once.
    if let Some(is_global) = update.is_global {
        grant_approval::approve_role_scope(&state, (&principal).into(), role_id, is_global).await?;
    }
    let role = match state
        .role_repo
        .update_claimed(principal.tenant_id, role_id, update, cleared.role_claim())
        .await
    {
        Ok(role) => role,
        Err(error) => {
            return network_gate::refused_after_clearance(&principal, &state, write, error).await;
        }
    };
    // D7: a role change (e.g. is_global, name) can narrow effective access for
    // an unknown set of subjects — flush the whole tenant so no stale allow
    // can survive. No-op when the decision cache is disabled.
    authz
        .get_ref()
        .as_ref()
        .invalidate_tenant(principal.tenant_id)
        .await?;
    Ok(HttpResponse::Ok().json(role))
}

/// `DELETE /api/v1/roles/{role_id}`
#[utoipa::path(
    delete,
    path = "/api/v1/roles/{role_id}",
    tag = "roles",
    params(("role_id" = Uuid, Path, description = "Role ID")),
    responses(
        (status = 409, description = "`conflict` with `reason_code` `stale_version`: the role or its assignments changed since they were read, or the network gate refused the write as stale", body = crate::handlers::network::NetworkConflictResponse),
        (status = 403, description = "The caller lacks the permission, or the approver of the tenant (`grant.pre_assign`) refused"),
        (status = 204, description = "Role deleted"),
        (status = 404, description = "Role not found"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn delete<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("roles:delete", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let role_id = path.into_inner();
    // §5.3: deleting a role that carries a network: deny releases every
    // assignment of it at once.
    let write = NetworkWrite::RoleDelete { role_id };
    let cleared =
        network_gate::authorize(&principal, authz.get_ref().as_ref(), &state, write).await?;
    let removal = DenyRemoval::Role { role_id };
    grant_approval::approve_role_removal(&state, (&principal).into(), removal).await?;
    let role_repo = state.role_repo.clone();
    let tenant_id = principal.tenant_id;
    let claim = cleared.role_claim();
    // R111W4-03: a role carrying network: grants leaves a network_role.deleted
    // row, built from the gate's read and appended in the write's own task.
    // D7: deleting a role revokes it from every subject holding it — flush the
    // tenant so no cached allow granted through this role can survive.
    if let Err(error) = network_gate::write_and_record(
        &state,
        authz.get_ref(),
        &network_gate::GateActor::principal(&principal),
        write,
        &cleared,
        network_gate::CacheFlush::Tenant,
        async move { role_repo.delete_claimed(tenant_id, role_id, claim).await },
    )
    .await
    {
        return network_gate::refused_in_task(error);
    }
    Ok(HttpResponse::NoContent().finish())
}

/// Check a requested `tenant_scope` and turn it into an [`AssignmentScope`].
///
/// # What a tenant scope means, and where it is legal
///
/// It answers "which of this organization's tenants does this assignment
/// reach", and that is only a question worth asking where the answer could be
/// more than one — an assignment made in an **organization scope** tenant,
/// whose global roles otherwise carry into every tenant of the organization.
///
/// In an ordinary tenant the only tenant an assignment could name is that
/// tenant itself, so a scope there is either a no-op or a contradiction. Both
/// are refused rather than accepted and quietly ignored: an operator who wrote
/// a restriction and got a 204 would reasonably believe one was applied.
///
/// # The three refusals
///
/// * **Not an organization scope.** As above.
/// * **Empty list.** An assignment that reaches no tenant contributes nothing
///   anywhere. It is not a restriction, it is a grant that does not exist, and
///   writing one produces a role that appears on the user's page and does
///   nothing — the least debuggable outcome available.
/// * **A tenant outside the organization, or the organization's own scope
///   tenant.** The first would cross the boundary an organization *is*. The
///   second would hand back the organization-wide reach the restriction exists
///   to remove, in the one place `require_organization_principal` looks for
///   it.
async fn validate_tenant_scope<C: Connection + Clone>(
    state: &AppState<C>,
    assignment_tenant_id: Uuid,
    resource_id: Option<Uuid>,
    tenant_scope: Option<Vec<Uuid>>,
) -> Result<AssignmentScope, AxiamApiError> {
    let Some(tenants) = tenant_scope else {
        return Ok(AssignmentScope::from(resource_id));
    };

    let invalid = |reason: &str| -> AxiamApiError {
        AxiamApiError(AxiamError::Validation {
            message: format!("tenant_scope: {reason}"),
        })
    };

    let home = state
        .tenant_repo
        .get_by_id(assignment_tenant_id)
        .await
        .map_err(|_| invalid("the tenant this assignment is made in could not be resolved"))?;
    if !home.is_organization_scope() {
        return Err(invalid(
            "a tenant scope only applies to an assignment made in an organization's \
             scope; a role in an ordinary tenant already reaches that tenant and \
             no other",
        ));
    }
    if tenants.is_empty() {
        return Err(invalid(
            "an empty tenant scope reaches no tenant at all — omit the field to \
             reach every tenant of the organization",
        ));
    }

    let mut seen = std::collections::BTreeSet::new();
    for tenant_id in &tenants {
        if tenant_id == &assignment_tenant_id {
            return Err(invalid(
                "the organization's own scope tenant cannot be named: an \
                 assignment restricted to particular tenants is deliberately not \
                 an organization-wide one",
            ));
        }
        let target = state
            .tenant_repo
            .get_by_id(*tenant_id)
            .await
            .map_err(|_| invalid("a tenant named in the scope does not exist"))?;
        if target.organization_id != home.organization_id {
            return Err(invalid(
                "a tenant named in the scope belongs to a different organization",
            ));
        }
        seen.insert(*tenant_id);
    }

    Ok(AssignmentScope {
        resource_id,
        // Deduplicated and ordered, so two requests naming the same tenants in
        // different orders produce the same stored edge.
        tenant_scope: Some(seen.into_iter().collect()),
        inherit: default_inherit(),
    })
}

/// Check a requested `inherit` flag and resolve it to the value to store.
///
/// # What the flag means, and where it is legal
///
/// `inherit: false` stops a resource-scoped assignment at the resource it
/// names: it applies there and at no descendant (T22.11, DF-021;
/// `claude_dev/deny-override-design.md` §2.2 rows 9–11). Omitted or `true` is
/// the assignment every client has always written.
///
/// # The two refusals
///
/// Both are cases where the engine would store the flag and then ignore it, so
/// accepting them would be a silent no-op — an operator who wrote "here and no
/// further" and got a 204 would reasonably believe the assignment stopped
/// somewhere.
///
/// * **No `resource_id`.** A tenant-wide assignment applies at every resource
///   of the tenant; it has no node to stop at.
/// * **A global role.** `is_global` applies the role everywhere whatever the
///   assignment says.
///
/// Only the first is decidable from the request, so it is checked first and
/// the role is read only when it has to be. An unknown role is left to the
/// assignment itself to report, exactly as it is for an inheritable one.
async fn validate_inherit<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    role_id: Uuid,
    resource_id: Option<Uuid>,
    inherit: Option<bool>,
) -> Result<bool, AxiamApiError> {
    if inherit != Some(false) {
        return Ok(default_inherit());
    }
    let invalid = |reason: &str| -> AxiamApiError {
        AxiamApiError(AxiamError::Validation {
            message: format!("inherit: {reason}"),
        })
    };
    if resource_id.is_none() {
        return Err(invalid(
            "false needs a resource_id — an assignment that names no resource \
             applies across the whole tenant and has no resource to stop at",
        ));
    }
    match state.role_repo.get_by_id(tenant_id, role_id).await {
        Ok(role) if role.is_global => Err(invalid(
            "false cannot be set on a global role — a global role applies to \
             every resource whatever its assignment names",
        )),
        Ok(_) | Err(AxiamError::NotFound { .. }) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Who a role assignment is given to, as the `grant.pre_assign` payload names
/// it: `grantee_kind`, and the grantee's id under its own key.
struct AssignmentGrantee {
    /// `"user"`, `"service_account"` or `"group"`.
    kind: &'static str,
    /// The payload key the grantee's id goes under (`"user_id"`, …).
    id_key: &'static str,
    /// The grantee's id.
    id: Uuid,
}

/// The first half of every role assignment: fire the X1 `grant.pre_assign`
/// hook, then validate the requested `inherit` and `tenant_scope` into the
/// [`AssignmentScope`] the write stores.
///
/// The hook is veto-only and runs **before** the write: an approval workflow
/// that ran after the grant existed would be reviewing access the subject
/// already has. Its payload is the same for every grantee kind, so a four-eyes
/// rule sees user, service-account and group grants alike.
#[allow(clippy::too_many_arguments)]
async fn pre_assign_and_scope<C: Connection + Clone>(
    state: &AppState<C>,
    principal: &AuthenticatedPrincipal,
    grantee: AssignmentGrantee,
    role_id: Uuid,
    resource_id: Option<Uuid>,
    tenant_scope: Option<Vec<Uuid>>,
    inherit: Option<bool>,
) -> Result<AssignmentScope, AxiamApiError> {
    // H-128: an assignment names a resource of the acting tenant or none.
    // Looked up before anybody is asked to approve it. `/network` and its
    // branches are the tenant's before their rows exist.
    if let Some(resource_id) = resource_id
        && !is_fixed_network_node(principal.tenant_id, resource_id)
    {
        state
            .resource_repo
            .get_by_id(principal.tenant_id, resource_id)
            .await?;
    }
    crate::reactor_hooks::grant_pre_assign(
        &state.events.reactor_gate,
        principal.tenant_id,
        serde_json::json!({
            "grantee_kind": grantee.kind,
            (grantee.id_key): grantee.id,
            "role_id": role_id,
            "resource_id": resource_id,
            // How far the grant reaches, not just what it covers: a four-eyes
            // rule that cannot see whether a grant spans every tenant of the
            // organization or two of them is reviewing half of it.
            "tenant_scope": tenant_scope,
            // And whether it reaches below its resource at all.
            "inherit": inherit,
            "tenant_id": principal.tenant_id,
            // Who is asking — the half a four-eyes rule is actually about.
            "actor_id": principal.subject_id,
            // Which kind of principal is asking: a four-eyes rule that
            // approves a person's grant need not approve a machine's.
            "actor_type": principal.actor_kind(),
        }),
    )
    .await?;

    let inherit =
        validate_inherit(state, principal.tenant_id, role_id, resource_id, inherit).await?;
    Ok(AssignmentScope {
        inherit,
        ..validate_tenant_scope(state, principal.tenant_id, resource_id, tenant_scope).await?
    })
}

/// The tail of every role assignment and unassignment, once the network gate
/// has cleared `write`: the repository write, its audit row and the D7 cache
/// `flush` run as one task, which a client that goes away does not cancel
/// (R111W4-02 / R112W4-01).
///
/// Answers `204` on success, whatever the repository write returned; a write
/// refused as stale answers the gate's `409` with its `reason_code`, any other
/// failure its own error.
async fn record_role_write<C, W, T>(
    principal: &AuthenticatedPrincipal,
    authz: &std::sync::Arc<dyn crate::authz::AuthzChecker>,
    state: &AppState<C>,
    write: NetworkWrite<'_>,
    cleared: &axiam_authz::network_gate::GateClearance,
    flush: network_gate::CacheFlush,
    repository_write: W,
) -> Result<HttpResponse, AxiamApiError>
where
    C: Connection + Clone,
    W: std::future::Future<Output = Result<T, AxiamError>> + Send + 'static,
    T: Send + 'static,
{
    if let Err(error) = network_gate::write_and_record(
        state,
        authz,
        &network_gate::GateActor::principal(principal),
        write,
        cleared,
        flush,
        repository_write,
    )
    .await
    {
        return network_gate::refused_in_task(error);
    }
    Ok(HttpResponse::NoContent().finish())
}

/// `404` for an unassign that matched nothing: the caller would otherwise take
/// access for removed that is still there on another scope. An error here also
/// keeps the network audit row, which states a removal, from being written.
fn require_removed(removed: bool, role_id: Uuid) -> Result<(), AxiamError> {
    if removed {
        return Ok(());
    }
    Err(AxiamError::NotFound {
        entity: "role_assignment".into(),
        id: role_id.to_string(),
    })
}

// -----------------------------------------------------------------------
// Handlers — Role ↔ User assignment
// -----------------------------------------------------------------------

/// `POST /api/v1/roles/{role_id}/users`
#[utoipa::path(
    post,
    path = "/api/v1/roles/{role_id}/users",
    tag = "roles",
    params(("role_id" = Uuid, Path, description = "Role ID")),
    request_body = AssignRoleToUserRequest,
    responses(
        (status = 409, description = "`already_exists`: the subject already holds this role on this resource, or tenant-wide when the request names none, whatever `inherit` and `tenant_scope` say; the same role on another resource is another assignment. Or `conflict` with `reason_code` `stale_version`: the role or its assignments changed since they were read, or the network gate refused the write as stale", body = crate::handlers::network::NetworkConflictResponse),
        (status = 403, description = "The caller lacks the permission, the approver of the tenant (`grant.pre_assign`) refused, or the role or the user is not of this tenant"),
        (status = 404, description = "`not_found`: the tenant has no such `resource_id`"),
        (status = 204, description = "Role assigned to user"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn assign_to_user<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: DeferredJson<AssignRoleToUserRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("roles:assign", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let req = read_or_return!(body).into_inner();
    let target_user = req.user_id;
    let role_id = path.into_inner();

    // X1 `grant.pre_assign` — the four-eyes hook, veto-only. Before the write:
    // an approval workflow that ran after the grant existed would be reviewing
    // access the subject already has.
    let scope = pre_assign_and_scope(
        state.get_ref(),
        &principal,
        AssignmentGrantee {
            kind: "user",
            id_key: "user_id",
            id: target_user,
        },
        role_id,
        req.resource_id,
        req.tenant_scope,
        req.inherit,
    )
    .await?;
    // §5.3 / §4.2: a network-sensitive role is assigned only by someone who
    // holds what it confers at the node it is assigned at.
    let write = NetworkWrite::RoleAssign {
        role_id,
        grantee: Grantee::User(req.user_id),
        resource_id: req.resource_id,
        inherit: scope.inherit,
    };
    let cleared =
        network_gate::authorize(&principal, authz.get_ref().as_ref(), &state, write).await?;
    let repo = state.role_repo.clone();
    let tenant_id = principal.tenant_id;
    let user_id = req.user_id;
    let claim = cleared.role_claim();
    // R111W4-02 / R112W4-01: the write, its row and the D7 flush run as one
    // task, which a client that goes away does not cancel.
    // D7: only this subject's effective permissions change — targeted flush.
    // (Assignment widens access, the safe direction, but we invalidate anyway
    // so the new grant is visible immediately rather than after the TTL.)
    record_role_write(
        &principal,
        authz.get_ref(),
        state.get_ref(),
        write,
        &cleared,
        network_gate::CacheFlush::Subject(target_user),
        async move {
            repo.assign_to_user_claimed(tenant_id, user_id, role_id, scope, claim)
                .await
        },
    )
    .await
}

/// `DELETE /api/v1/roles/{role_id}/users/{user_id}`
#[utoipa::path(
    delete,
    path = "/api/v1/roles/{role_id}/users/{user_id}",
    tag = "roles",
    params(
        ("role_id" = Uuid, Path, description = "Role ID"),
        ("user_id" = Uuid, Path, description = "User ID"),
        UnassignQuery,
    ),
    responses(
        (status = 409, description = "`conflict` with `reason_code` `stale_version`: the role or its assignments changed since they were read, or the network gate refused the write as stale", body = crate::handlers::network::NetworkConflictResponse),
        (status = 403, description = "The caller lacks the permission, or the approver of the tenant (`grant.pre_assign`) refused"),
        (status = 204, description = "Role unassigned from user"),
        (status = 404, description = "`not_found`: the user does not hold this role on this resource, or tenant-wide when the request names none; nothing was removed"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn unassign_from_user<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<RoleUserPath>,
    query: web::Query<UnassignQuery>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("roles:unassign", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let p = path.into_inner();
    // §5.3: removing a network: deny widens access.
    let write = NetworkWrite::RoleUnassign {
        role_id: p.role_id,
        grantee: Grantee::User(p.user_id),
        resource_id: query.resource_id,
    };
    let cleared =
        network_gate::authorize(&principal, authz.get_ref().as_ref(), &state, write).await?;
    let removal = DenyRemoval::Assignment {
        role_id: p.role_id,
        holder_kind: "user",
        holder_id: p.user_id,
        resource_id: query.resource_id,
    };
    grant_approval::approve_role_removal(&state, (&principal).into(), removal).await?;
    let repo = state.role_repo.clone();
    let tenant_id = principal.tenant_id;
    let user_id = p.user_id;
    let role_id = p.role_id;
    let resource_id = query.resource_id;
    let claim = cleared.role_claim();
    // R111W4-02 / R112W4-01: the write, its row and the D7 flush run as one
    // task, which a client that goes away does not cancel.
    // D7 (REVOCATION — security critical): unassigning a role removes access
    // for exactly this subject. Invalidate immediately so a cached allow cannot
    // survive — a stale allow is the dangerous staleness direction, because a
    // deny is the restrictive outcome and costs only a redundant re-check.
    //
    // (Pre-B1 this was justified by the engine being allow-wins. Under
    // deny-override that premise no longer holds, but the conclusion does:
    // see the decision_cache module docs for why, and for the addition that
    // *can* narrow.)
    record_role_write(
        &principal,
        authz.get_ref(),
        state.get_ref(),
        write,
        &cleared,
        network_gate::CacheFlush::Subject(p.user_id),
        async move {
            let removed = repo
                .unassign_from_user_claimed(tenant_id, user_id, role_id, resource_id, claim)
                .await?;
            require_removed(removed, role_id)
        },
    )
    .await
}

// -----------------------------------------------------------------------
// Handlers — Role ↔ Service account assignment
//
// A service account is a principal like any other, and the authorization engine
// has always treated it as one: `RequirePermission::check_subject` applies RBAC
// identically to a machine and a person, and `has_role` is declared
// `User/ServiceAccount/Group -> Role`. What did not exist was any way to create
// the edge — so a service account could authenticate and then do nothing, and
// the only workaround was to give a machine a human's account.
// -----------------------------------------------------------------------

/// `POST /api/v1/roles/{role_id}/service-accounts`
#[utoipa::path(
    post,
    path = "/api/v1/roles/{role_id}/service-accounts",
    tag = "roles",
    params(("role_id" = Uuid, Path, description = "Role ID")),
    request_body = AssignRoleToServiceAccountRequest,
    responses(
        (status = 409, description = "`already_exists`: the subject already holds this role on this resource, or tenant-wide when the request names none, whatever `inherit` and `tenant_scope` say; the same role on another resource is another assignment. Or `conflict` with `reason_code` `stale_version`: the role or its assignments changed since they were read, or the network gate refused the write as stale", body = crate::handlers::network::NetworkConflictResponse),
        (status = 403, description = "The caller lacks the permission, the approver of the tenant (`grant.pre_assign`) refused, or the role or the service account is not of this tenant"),
        (status = 204, description = "Role assigned to service account"),
        (status = 404, description = "`not_found`: the tenant has no such `resource_id`"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn assign_to_service_account<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: DeferredJson<AssignRoleToServiceAccountRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("roles:assign", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let req = read_or_return!(body).into_inner();
    let role_id = path.into_inner();

    // X1 `grant.pre_assign` — the same veto-only four-eyes hook the user and
    // group paths fire, with `grantee_kind` naming which. A rule that reviews
    // human grants and silently ignores machine ones reviews the easier half.
    let scope = pre_assign_and_scope(
        state.get_ref(),
        &principal,
        AssignmentGrantee {
            kind: "service_account",
            id_key: "service_account_id",
            id: req.service_account_id,
        },
        role_id,
        req.resource_id,
        req.tenant_scope,
        req.inherit,
    )
    .await?;
    // §5.3 / §4.2: this is how a device is given `network:join`.
    let write = NetworkWrite::RoleAssign {
        role_id,
        grantee: Grantee::ServiceAccount(req.service_account_id),
        resource_id: req.resource_id,
        inherit: scope.inherit,
    };
    let cleared =
        network_gate::authorize(&principal, authz.get_ref().as_ref(), &state, write).await?;
    let repo = state.role_repo.clone();
    let tenant_id = principal.tenant_id;
    let service_account_id = req.service_account_id;
    let claim = cleared.role_claim();
    // R111W4-02 / R112W4-01: the write, its row and the D7 flush run as one
    // task, which a client that goes away does not cancel.
    // D7: the machine's own effective permissions changed — targeted flush, on
    // the same terms as the user path. The engine caches by `(tenant, subject)`
    // and does not care which table the subject came from.
    record_role_write(
        &principal,
        authz.get_ref(),
        state.get_ref(),
        write,
        &cleared,
        network_gate::CacheFlush::Subject(req.service_account_id),
        async move {
            repo.assign_to_service_account_claimed(
                tenant_id,
                service_account_id,
                role_id,
                scope,
                claim,
            )
            .await
        },
    )
    .await
}

/// `DELETE /api/v1/roles/{role_id}/service-accounts/{service_account_id}`
#[utoipa::path(
    delete,
    path = "/api/v1/roles/{role_id}/service-accounts/{service_account_id}",
    tag = "roles",
    params(
        ("role_id" = Uuid, Path, description = "Role ID"),
        ("service_account_id" = Uuid, Path, description = "Service account ID"),
        UnassignQuery,
    ),
    responses(
        (status = 409, description = "`conflict` with `reason_code` `stale_version`: the role or its assignments changed since they were read, or the network gate refused the write as stale", body = crate::handlers::network::NetworkConflictResponse),
        (status = 403, description = "The caller lacks the permission, or the approver of the tenant (`grant.pre_assign`) refused"),
        (status = 204, description = "Role unassigned from service account"),
        (status = 404, description = "`not_found`: the service account does not hold this role on this resource, or tenant-wide when the request names none; nothing was removed"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn unassign_from_service_account<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<RoleServiceAccountPath>,
    query: web::Query<UnassignQuery>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("roles:unassign", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let p = path.into_inner();
    // §5.3: releasing a device from a quarantine deny widens access.
    let write = NetworkWrite::RoleUnassign {
        role_id: p.role_id,
        grantee: Grantee::ServiceAccount(p.service_account_id),
        resource_id: query.resource_id,
    };
    let cleared =
        network_gate::authorize(&principal, authz.get_ref().as_ref(), &state, write).await?;
    let removal = DenyRemoval::Assignment {
        role_id: p.role_id,
        holder_kind: "service_account",
        holder_id: p.service_account_id,
        resource_id: query.resource_id,
    };
    grant_approval::approve_role_removal(&state, (&principal).into(), removal).await?;
    let repo = state.role_repo.clone();
    let tenant_id = principal.tenant_id;
    let service_account_id = p.service_account_id;
    let role_id = p.role_id;
    let resource_id = query.resource_id;
    let claim = cleared.role_claim();
    // R111W4-02 / R112W4-01: the write, its row and the D7 flush run as one
    // task, which a client that goes away does not cancel.
    // D7 (REVOCATION — security critical): a cached allow must not outlive the
    // grant. See `unassign_from_user` for why this direction of staleness is the
    // dangerous one.
    record_role_write(
        &principal,
        authz.get_ref(),
        state.get_ref(),
        write,
        &cleared,
        network_gate::CacheFlush::Subject(p.service_account_id),
        async move {
            let removed = repo
                .unassign_from_service_account_claimed(
                    tenant_id,
                    service_account_id,
                    role_id,
                    resource_id,
                    claim,
                )
                .await?;
            require_removed(removed, role_id)
        },
    )
    .await
}

/// `GET /api/v1/roles/{role_id}/service-accounts`
#[utoipa::path(
    get,
    path = "/api/v1/roles/{role_id}/service-accounts",
    tag = "roles",
    params(("role_id" = Uuid, Path, description = "Role ID")),
    responses(
        (status = 200, description = "Service-account assignments of this role",
         body = [RoleServiceAccountAssignment]),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list_service_accounts<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("roles:get", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let role_id = path.into_inner();
    let assignments = state
        .role_repo
        .get_role_service_account_assignments(principal.tenant_id, role_id)
        .await?;
    let mut rows = Vec::with_capacity(assignments.len());
    for a in assignments {
        rows.push(RoleServiceAccountAssignment {
            service_account: ServiceAccountResponse::from(
                state
                    .service_account_repo
                    .get_by_id(principal.tenant_id, a.subject_id)
                    .await?,
            ),
            resource_id: a.resource_id,
            tenant_scope: a.tenant_scope.clone(),
            inherit: a.inherit,
        });
    }
    Ok(HttpResponse::Ok().json(rows))
}

/// `GET /api/v1/service-accounts/{service_account_id}/roles`
#[utoipa::path(
    get,
    path = "/api/v1/service-accounts/{service_account_id}/roles",
    tag = "roles",
    params(("service_account_id" = Uuid, Path, description = "Service account ID")),
    responses(
        (status = 200, description = "Role assignments of this service account, \
                                      direct and inherited through groups",
         body = [RoleAssignment]),
        (status = 404, description = "Service account not found in this tenant"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list_service_account_roles<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("roles:get", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let target = path.into_inner();
    // Confine the lookup to the caller's tenant first, for the same reason
    // `list_user_roles` does: a missing account must read as 404 rather than as
    // an empty role list, which would say "this account has no roles" about an
    // account belonging to some other tenant.
    state
        .service_account_repo
        .get_by_id(principal.tenant_id, target)
        .await?;
    let assignments = state
        .role_repo
        .get_user_role_assignments(principal.tenant_id, target)
        .await?;
    Ok(HttpResponse::Ok().json(assignments))
}

// -----------------------------------------------------------------------
// Handlers — Role ↔ Group assignment
// -----------------------------------------------------------------------

/// `POST /api/v1/roles/{role_id}/groups`
#[utoipa::path(
    post,
    path = "/api/v1/roles/{role_id}/groups",
    tag = "roles",
    params(("role_id" = Uuid, Path, description = "Role ID")),
    request_body = AssignRoleToGroupRequest,
    responses(
        (status = 409, description = "`already_exists`: the subject already holds this role on this resource, or tenant-wide when the request names none, whatever `inherit` and `tenant_scope` say; the same role on another resource is another assignment. Or `conflict` with `reason_code` `stale_version`: the role or its assignments changed since they were read, or the network gate refused the write as stale", body = crate::handlers::network::NetworkConflictResponse),
        (status = 403, description = "The caller lacks the permission, the approver of the tenant (`grant.pre_assign`) refused, or the role or the group is not of this tenant"),
        (status = 404, description = "`not_found`: the tenant has no such `resource_id`"),
        (status = 204, description = "Role assigned to group"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn assign_to_group<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: DeferredJson<AssignRoleToGroupRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("roles:assign", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let req = read_or_return!(body).into_inner();
    let role_id = path.into_inner();

    // X1 `grant.pre_assign` — the group half. A role assigned to a group is
    // inherited by every member, so it is the *wider* of the two assignment
    // paths and the one a four-eyes rule most needs to see.
    let scope = pre_assign_and_scope(
        state.get_ref(),
        &principal,
        AssignmentGrantee {
            kind: "group",
            id_key: "group_id",
            id: req.group_id,
        },
        role_id,
        req.resource_id,
        req.tenant_scope,
        req.inherit,
    )
    .await?;
    // §4.2 rule 2: a network-sensitive role is never assigned to a group.
    let write = NetworkWrite::RoleAssign {
        role_id,
        grantee: Grantee::Group(req.group_id),
        resource_id: req.resource_id,
        inherit: scope.inherit,
    };
    let cleared =
        network_gate::authorize(&principal, authz.get_ref().as_ref(), &state, write).await?;
    let repo = state.role_repo.clone();
    let tenant_id = principal.tenant_id;
    let group_id = req.group_id;
    let claim = cleared.role_claim();
    // R111W4-02 / R112W4-01: the write, its row and the D7 flush run as one
    // task, which a client that goes away does not cancel.
    // D7: the affected subjects are every member of the group (set unknown
    // without a query) — conservative per-tenant flush.
    record_role_write(
        &principal,
        authz.get_ref(),
        state.get_ref(),
        write,
        &cleared,
        network_gate::CacheFlush::Tenant,
        async move {
            repo.assign_to_group_claimed(tenant_id, group_id, role_id, scope, claim)
                .await
        },
    )
    .await
}

/// `DELETE /api/v1/roles/{role_id}/groups/{group_id}`
#[utoipa::path(
    delete,
    path = "/api/v1/roles/{role_id}/groups/{group_id}",
    tag = "roles",
    params(
        ("role_id" = Uuid, Path, description = "Role ID"),
        ("group_id" = Uuid, Path, description = "Group ID"),
        UnassignQuery,
    ),
    responses(
        (status = 409, description = "`conflict` with `reason_code` `stale_version`: the role or its assignments changed since they were read, or the network gate refused the write as stale", body = crate::handlers::network::NetworkConflictResponse),
        (status = 403, description = "The caller lacks the permission, or the approver of the tenant (`grant.pre_assign`) refused"),
        (status = 204, description = "Role unassigned from group"),
        (status = 404, description = "`not_found`: the group does not hold this role on this resource, or tenant-wide when the request names none; nothing was removed"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn unassign_from_group<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<RoleGroupPath>,
    query: web::Query<UnassignQuery>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("roles:unassign", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let p = path.into_inner();
    // Rule 2 keeps network roles off groups; checked anyway, so that a group
    // edge that predates the rule cannot be released around §5.3.
    let write = NetworkWrite::RoleUnassign {
        role_id: p.role_id,
        grantee: Grantee::Group(p.group_id),
        resource_id: query.resource_id,
    };
    let cleared =
        network_gate::authorize(&principal, authz.get_ref().as_ref(), &state, write).await?;
    let removal = DenyRemoval::Assignment {
        role_id: p.role_id,
        holder_kind: "group",
        holder_id: p.group_id,
        resource_id: query.resource_id,
    };
    grant_approval::approve_role_removal(&state, (&principal).into(), removal).await?;
    let repo = state.role_repo.clone();
    let tenant_id = principal.tenant_id;
    let group_id = p.group_id;
    let role_id = p.role_id;
    let resource_id = query.resource_id;
    let claim = cleared.role_claim();
    // R111W4-02 / R112W4-01: the write, its row and the D7 flush run as one
    // task, which a client that goes away does not cancel.
    // D7 (REVOCATION — security critical): unassigning a role from a group
    // revokes it from every member. The member set isn't known here without a
    // query, so flush the whole tenant — this must never leave a stale allow.
    record_role_write(
        &principal,
        authz.get_ref(),
        state.get_ref(),
        write,
        &cleared,
        network_gate::CacheFlush::Tenant,
        async move {
            let removed = repo
                .unassign_from_group_claimed(tenant_id, group_id, role_id, resource_id, claim)
                .await?;
            require_removed(removed, role_id)
        },
    )
    .await
}

/// `GET /api/v1/roles/{role_id}/users`
///
/// Lists this role's user assignments (the inverse of
/// `GET /users/{user_id}/roles`). Used by the role detail page's members panel.
///
/// Directly-assigned users only — a user who reaches this role through a group
/// is not a member of it and has no grant here to revoke. `resource_id` says
/// whether the grant is global or applies only under one resource. A user who
/// holds the role on several resources appears once per assignment.
#[utoipa::path(
    get,
    path = "/api/v1/roles/{role_id}/users",
    tag = "roles",
    params(("role_id" = Uuid, Path, description = "Role ID")),
    responses(
        (status = 200, description = "User assignments of this role",
         body = [RoleUserAssignment]),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list_users<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("roles:get", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let role_id = path.into_inner();
    let assignments = state
        .role_repo
        .get_role_user_assignments(principal.tenant_id, role_id)
        .await?;
    let mut rows = Vec::with_capacity(assignments.len());
    for a in assignments {
        rows.push(RoleUserAssignment {
            user: UserResponse::from(
                state
                    .user_repo
                    .get_by_id(principal.tenant_id, a.subject_id)
                    .await?,
            ),
            resource_id: a.resource_id,
            tenant_scope: a.tenant_scope.clone(),
            inherit: a.inherit,
        });
    }
    Ok(HttpResponse::Ok().json(rows))
}

/// `GET /api/v1/roles/{role_id}/groups`
///
/// Lists this role's group assignments (the inverse of
/// `GET /groups/{group_id}/roles`), each with the resource it is scoped to —
/// see [`list_users`] for why that field is here.
#[utoipa::path(
    get,
    path = "/api/v1/roles/{role_id}/groups",
    tag = "roles",
    params(("role_id" = Uuid, Path, description = "Role ID")),
    responses(
        (status = 200, description = "Group assignments of this role",
         body = [RoleGroupAssignment]),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list_groups<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("roles:get", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let role_id = path.into_inner();
    let assignments = state
        .role_repo
        .get_role_group_assignments(principal.tenant_id, role_id)
        .await?;
    let mut rows = Vec::with_capacity(assignments.len());
    for a in assignments {
        rows.push(RoleGroupAssignment {
            group: state
                .group_repo
                .get_by_id(principal.tenant_id, a.subject_id)
                .await?,
            resource_id: a.resource_id,
            tenant_scope: a.tenant_scope.clone(),
            inherit: a.inherit,
        });
    }
    Ok(HttpResponse::Ok().json(rows))
}

/// `GET /api/v1/users/{user_id}/roles`
///
/// Lists a user's role assignments with the resource each is scoped to.
///
/// Includes roles reaching the user **through group membership**, not only the
/// ones assigned to them directly — that is what a user's effective role list
/// is, and splitting the two would give a caller a list that disagrees with the
/// authorization decision. Anything the role detail page's members panel shows
/// as a group assignment therefore also appears here for each member.
///
/// Each row carries `source` (`direct` or `group`) and, for group rows,
/// `group_id` and `group_name`, so a caller can tell what it may unassign from
/// the user and what has to be changed on the group. The group's id and name
/// are included only when the caller also holds `groups:get` (U-bundle review
/// L2); without it a group row says `source: group` and nothing more.
#[utoipa::path(
    get,
    path = "/api/v1/users/{user_id}/roles",
    tag = "roles",
    params(("user_id" = Uuid, Path, description = "User ID")),
    responses(
        (status = 200, description = "Role assignments of this user, each with its source",
         body = [UserRoleAssignment]),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list_user_roles<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("roles:get", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let target = path.into_inner();
    // Confine the lookup to the caller's tenant before touching the edges: the
    // repository predicate does the same, but a missing user must read as 404
    // rather than as an empty role list, which would say "this user has no
    // roles" about a user of some other tenant.
    state
        .user_repo
        .get_by_id(principal.tenant_id, target)
        .await?;
    // U-bundle review L1: the repository answers the two halves apart, each
    // inherited row with the group it comes through — no matching of one list
    // against another, which mixed up a direct and a group assignment of the
    // same role on the same resource.
    let (direct, inherited) = state
        .role_repo
        .get_user_role_assignments_by_source(principal.tenant_id, target)
        .await?;

    // U-bundle review L2: which groups a user belongs to is the groups
    // resource's to disclose. A caller without `groups:get` still sees that a
    // row comes from a group, never which one.
    let group_names: Option<std::collections::HashMap<Uuid, String>> =
        if RequirePermission::new("groups:get", Uuid::nil())
            .check(&principal, authz.get_ref().as_ref())
            .await
            .is_ok()
        {
            Some(
                state
                    .group_repo
                    .get_user_groups(principal.tenant_id, target)
                    .await?
                    .into_iter()
                    .map(|g| (g.id, g.name))
                    .collect(),
            )
        } else {
            None
        };

    let mut rows = Vec::with_capacity(direct.len() + inherited.len());
    for assignment in direct {
        rows.push(UserRoleAssignment {
            assignment,
            source: UserRoleSource::Direct,
            group_id: None,
            group_name: None,
        });
    }
    for (group_id, assignment) in inherited {
        let (group_id, group_name) = match &group_names {
            Some(names) => (Some(group_id), names.get(&group_id).cloned()),
            None => (None, None),
        };
        rows.push(UserRoleAssignment {
            assignment,
            source: UserRoleSource::Group,
            group_id,
            group_name,
        });
    }
    Ok(HttpResponse::Ok().json(rows))
}

/// `GET /api/v1/groups/{group_id}/roles`
///
/// Lists a group's role assignments with the resource each is scoped to. Every
/// member of the group inherits these.
#[utoipa::path(
    get,
    path = "/api/v1/groups/{group_id}/roles",
    tag = "roles",
    params(("group_id" = Uuid, Path, description = "Group ID")),
    responses(
        (status = 200, description = "Role assignments of this group",
         body = [RoleAssignment]),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list_group_roles<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("roles:get", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let group_id = path.into_inner();
    // Same reason as `list_user_roles`: 404 for a group of another tenant, not
    // an empty list.
    state
        .group_repo
        .get_by_id(principal.tenant_id, group_id)
        .await?;
    let assignments = state
        .role_repo
        .get_group_role_assignments(principal.tenant_id, group_id)
        .await?;
    Ok(HttpResponse::Ok().json(assignments))
}
