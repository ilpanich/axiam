//! Integration tests for the authorization engine.

use axiam_authz::{AccessDecision, AccessRequest, AuthorizationEngine, types::SubjectScope};
use axiam_core::models::group::CreateGroup;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::permission::{CreatePermission, PermissionEffect};
use axiam_core::models::resource::CreateResource;
use axiam_core::models::role::AssignmentScope;
use axiam_core::models::role::CreateRole;
use axiam_core::models::scope::CreateScope;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::CreateUser;
use axiam_core::repository::{
    GroupRepository, OrganizationRepository, PermissionRepository, ResourceRepository,
    RoleRepository, ScopeRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealGroupRepository, SurrealOrganizationRepository, SurrealPermissionRepository,
    SurrealResourceRepository, SurrealRoleRepository, SurrealScopeRepository,
    SurrealTenantRepository, SurrealUserRepository,
};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;
type TestEngine = AuthorizationEngine<
    SurrealRoleRepository<TestDb>,
    SurrealPermissionRepository<TestDb>,
    SurrealResourceRepository<TestDb>,
    SurrealScopeRepository<TestDb>,
    SurrealGroupRepository<TestDb>,
>;

/// Spin up in-memory DB, run migrations, create org + tenant + user.
async fn setup() -> (
    Surreal<TestDb>,
    Uuid, // tenant_id
    Uuid, // user_id
) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org = org_repo
        .create(CreateOrganization {
            name: "Test Org".into(),
            slug: "test-org".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let tenant = tenant_repo
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Test Tenant".into(),
            slug: "test-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let user_repo = SurrealUserRepository::new(db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "alice".into(),
            email: "alice@example.com".into(),
            password: "pass123456789".into(),
            metadata: None,
        })
        .await
        .unwrap();

    (db, tenant.id, user.id)
}

/// Build an AuthorizationEngine from a db handle.
fn make_engine(db: &Surreal<TestDb>) -> TestEngine {
    AuthorizationEngine::new(
        SurrealRoleRepository::new(db.clone()),
        SurrealPermissionRepository::new(db.clone()),
        SurrealResourceRepository::new(db.clone()),
        SurrealScopeRepository::new(db.clone()),
        SurrealGroupRepository::new(db.clone()),
    )
}

/// Helper: create a resource.
async fn create_resource(
    db: &Surreal<TestDb>,
    tenant_id: Uuid,
    name: &str,
    parent_id: Option<Uuid>,
) -> Uuid {
    let repo = SurrealResourceRepository::new(db.clone());
    let res = repo
        .create(CreateResource {
            tenant_id,
            name: name.into(),
            resource_type: "service".into(),
            parent_id,
            metadata: None,
        })
        .await
        .unwrap();
    res.id
}

/// Helper: create a role, permission, grant permission to role, and assign role to user.
async fn grant_user_role_permission(
    db: &Surreal<TestDb>,
    tenant_id: Uuid,
    user_id: Uuid,
    role_name: &str,
    is_global: bool,
    action: &str,
    resource_id: Option<Uuid>,
) -> (Uuid, Uuid) {
    let role_repo = SurrealRoleRepository::new(db.clone());
    let perm_repo = SurrealPermissionRepository::new(db.clone());

    let role = role_repo
        .create(CreateRole {
            tenant_id,
            name: role_name.into(),
            description: format!("Role: {role_name}"),
            is_global,
        })
        .await
        .unwrap();

    let perm = perm_repo
        .create(CreatePermission {
            tenant_id,
            action: action.into(),
            description: format!("Can {action}"),
        })
        .await
        .unwrap();

    perm_repo
        .grant_to_role(tenant_id, role.id, perm.id)
        .await
        .unwrap();

    role_repo
        .assign_to_user(tenant_id, user_id, role.id, resource_id.into())
        .await
        .unwrap();

    (role.id, perm.id)
}

/// Helper: create role + permission, grant with scope constraints, assign to user.
async fn grant_user_role_permission_with_scopes(
    db: &Surreal<TestDb>,
    tenant_id: Uuid,
    user_id: Uuid,
    role_name: &str,
    action: &str,
    resource_id: Uuid,
    scope_ids: Vec<Uuid>,
) -> (Uuid, Uuid) {
    let role_repo = SurrealRoleRepository::new(db.clone());
    let perm_repo = SurrealPermissionRepository::new(db.clone());

    let role = role_repo
        .create(CreateRole {
            tenant_id,
            name: role_name.into(),
            description: format!("Role: {role_name}"),
            is_global: false,
        })
        .await
        .unwrap();

    let perm = perm_repo
        .create(CreatePermission {
            tenant_id,
            action: action.into(),
            description: format!("Can {action}"),
        })
        .await
        .unwrap();

    perm_repo
        .grant_to_role_with_scopes(tenant_id, role.id, perm.id, scope_ids)
        .await
        .unwrap();

    role_repo
        .assign_to_user(
            tenant_id,
            user_id,
            role.id,
            AssignmentScope::resource(resource_id),
        )
        .await
        .unwrap();

    (role.id, perm.id)
}

// -----------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------

#[tokio::test]
async fn direct_role_grants_access() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-a", None).await;
    grant_user_role_permission(
        &db,
        tenant_id,
        user_id,
        "viewer",
        false,
        "read",
        Some(resource_id),
    )
    .await;

    let engine = make_engine(&db);
    let decision = engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id,
            scope: None,
        })
        .await
        .unwrap();

    assert_eq!(decision, AccessDecision::Allow);
}

#[tokio::test]
async fn default_deny_no_role() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-a", None).await;

    let engine = make_engine(&db);
    let decision = engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id,
            scope: None,
        })
        .await
        .unwrap();

    assert!(matches!(decision, AccessDecision::Deny(_)));
}

#[tokio::test]
async fn default_deny_wrong_action() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-a", None).await;
    grant_user_role_permission(
        &db,
        tenant_id,
        user_id,
        "viewer",
        false,
        "read",
        Some(resource_id),
    )
    .await;

    let engine = make_engine(&db);
    let decision = engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "write".into(), // user only has "read"
            resource_id,
            scope: None,
        })
        .await
        .unwrap();

    assert!(matches!(decision, AccessDecision::Deny(_)));
}

#[tokio::test]
async fn group_membership_inherits_roles() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-a", None).await;

    let group_repo = SurrealGroupRepository::new(db.clone());
    let group = group_repo
        .create(CreateGroup {
            tenant_id,
            name: "devs".into(),
            description: "developers".into(),
            metadata: None,
        })
        .await
        .unwrap();

    // Add user to group.
    group_repo
        .add_member(tenant_id, user_id, group.id)
        .await
        .unwrap();

    // Assign role to group (not user directly).
    let role_repo = SurrealRoleRepository::new(db.clone());
    let perm_repo = SurrealPermissionRepository::new(db.clone());

    let role = role_repo
        .create(CreateRole {
            tenant_id,
            name: "group-reader".into(),
            description: "read via group".into(),
            is_global: false,
        })
        .await
        .unwrap();

    let perm = perm_repo
        .create(CreatePermission {
            tenant_id,
            action: "read".into(),
            description: "read".into(),
        })
        .await
        .unwrap();

    perm_repo
        .grant_to_role(tenant_id, role.id, perm.id)
        .await
        .unwrap();

    role_repo
        .assign_to_group(
            tenant_id,
            group.id,
            role.id,
            AssignmentScope::resource(resource_id),
        )
        .await
        .unwrap();

    let engine = make_engine(&db);
    let decision = engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id,
            scope: None,
        })
        .await
        .unwrap();

    assert_eq!(decision, AccessDecision::Allow);
}

#[tokio::test]
async fn global_role_applies_to_any_resource() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-a", None).await;

    // Assign a global role (no resource scope).
    grant_user_role_permission(
        &db, tenant_id, user_id, "admin", true, "read", None, // global assignment
    )
    .await;

    let engine = make_engine(&db);
    let decision = engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id,
            scope: None,
        })
        .await
        .unwrap();

    assert_eq!(decision, AccessDecision::Allow);
}

#[tokio::test]
async fn resource_scoped_role_denied_on_unrelated_resource() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_a = create_resource(&db, tenant_id, "svc-a", None).await;
    let resource_b = create_resource(&db, tenant_id, "svc-b", None).await;

    // Role scoped to resource_a only.
    grant_user_role_permission(
        &db,
        tenant_id,
        user_id,
        "viewer",
        false,
        "read",
        Some(resource_a),
    )
    .await;

    let engine = make_engine(&db);
    let decision = engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id: resource_b, // different resource
            scope: None,
        })
        .await
        .unwrap();

    assert!(matches!(decision, AccessDecision::Deny(_)));
}

#[tokio::test]
async fn hierarchy_inheritance() {
    let (db, tenant_id, user_id) = setup().await;

    // Create: parent -> child
    let parent_id = create_resource(&db, tenant_id, "project-a", None).await;
    let child_id = create_resource(&db, tenant_id, "service-x", Some(parent_id)).await;

    // Assign role scoped to parent.
    grant_user_role_permission(
        &db,
        tenant_id,
        user_id,
        "project-admin",
        false,
        "deploy",
        Some(parent_id),
    )
    .await;

    let engine = make_engine(&db);

    // Access child → should be allowed (inherits from parent).
    let decision = engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "deploy".into(),
            resource_id: child_id,
            scope: None,
        })
        .await
        .unwrap();

    assert_eq!(decision, AccessDecision::Allow);
}

#[tokio::test]
async fn hierarchy_does_not_go_up() {
    let (db, tenant_id, user_id) = setup().await;

    let parent_id = create_resource(&db, tenant_id, "project-a", None).await;
    let child_id = create_resource(&db, tenant_id, "service-x", Some(parent_id)).await;

    // Assign role scoped to child only.
    grant_user_role_permission(
        &db,
        tenant_id,
        user_id,
        "svc-viewer",
        false,
        "read",
        Some(child_id),
    )
    .await;

    let engine = make_engine(&db);

    // Access parent → should be denied (child role doesn't propagate up).
    let decision = engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id: parent_id,
            scope: None,
        })
        .await
        .unwrap();

    assert!(matches!(decision, AccessDecision::Deny(_)));
}

#[tokio::test]
async fn scope_validation() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "api", None).await;

    grant_user_role_permission(
        &db,
        tenant_id,
        user_id,
        "api-user",
        false,
        "read",
        Some(resource_id),
    )
    .await;

    // Define a scope on the resource.
    let scope_repo = SurrealScopeRepository::new(db.clone());
    scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id,
            name: "users:list".into(),
            description: "list users".into(),
        })
        .await
        .unwrap();

    let engine = make_engine(&db);

    // Valid scope.
    let allowed = engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id,
            scope: Some("users:list".into()),
        })
        .await
        .unwrap();
    assert_eq!(allowed, AccessDecision::Allow);

    // Invalid scope.
    let denied = engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id,
            scope: Some("admin:nuke".into()),
        })
        .await
        .unwrap();
    assert!(matches!(denied, AccessDecision::Deny(_)));
}

#[tokio::test]
async fn scoped_permission_grants_matching_scope() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "api", None).await;

    // Define two scopes on the resource.
    let scope_repo = SurrealScopeRepository::new(db.clone());
    let scope_a = scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id,
            name: "users:list".into(),
            description: "list users".into(),
        })
        .await
        .unwrap();
    let _scope_b = scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id,
            name: "users:write".into(),
            description: "write users".into(),
        })
        .await
        .unwrap();

    // Grant with scope constraint: only scope_a.
    grant_user_role_permission_with_scopes(
        &db,
        tenant_id,
        user_id,
        "scoped-reader",
        "read",
        resource_id,
        vec![scope_a.id],
    )
    .await;

    let engine = make_engine(&db);

    // Request matching scope → Allow.
    let decision = engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id,
            scope: Some("users:list".into()),
        })
        .await
        .unwrap();
    assert_eq!(decision, AccessDecision::Allow);
}

#[tokio::test]
async fn scoped_permission_denies_wrong_scope() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "api", None).await;

    let scope_repo = SurrealScopeRepository::new(db.clone());
    let scope_a = scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id,
            name: "users:list".into(),
            description: "list users".into(),
        })
        .await
        .unwrap();
    let _scope_b = scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id,
            name: "users:write".into(),
            description: "write users".into(),
        })
        .await
        .unwrap();

    // Grant limited to scope_a only.
    grant_user_role_permission_with_scopes(
        &db,
        tenant_id,
        user_id,
        "scoped-reader-2",
        "read",
        resource_id,
        vec![scope_a.id],
    )
    .await;

    let engine = make_engine(&db);

    // Request different scope → Deny.
    let decision = engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id,
            scope: Some("users:write".into()),
        })
        .await
        .unwrap();
    assert!(matches!(decision, AccessDecision::Deny(_)));
}

#[tokio::test]
async fn wildcard_permission_grants_any_scope() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "api", None).await;

    let scope_repo = SurrealScopeRepository::new(db.clone());
    scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id,
            name: "anything".into(),
            description: "any scope".into(),
        })
        .await
        .unwrap();

    // Grant with empty scope_ids (wildcard).
    grant_user_role_permission_with_scopes(
        &db,
        tenant_id,
        user_id,
        "wildcard-reader",
        "read",
        resource_id,
        vec![], // wildcard
    )
    .await;

    let engine = make_engine(&db);

    let decision = engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id,
            scope: Some("anything".into()),
        })
        .await
        .unwrap();
    assert_eq!(decision, AccessDecision::Allow);
}

#[tokio::test]
async fn multiple_scopes_in_grant() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "api", None).await;

    let scope_repo = SurrealScopeRepository::new(db.clone());
    let scope_x = scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id,
            name: "scope-x".into(),
            description: "x".into(),
        })
        .await
        .unwrap();
    let scope_y = scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id,
            name: "scope-y".into(),
            description: "y".into(),
        })
        .await
        .unwrap();

    // Grant with both scope_x and scope_y.
    grant_user_role_permission_with_scopes(
        &db,
        tenant_id,
        user_id,
        "multi-scoped",
        "read",
        resource_id,
        vec![scope_x.id, scope_y.id],
    )
    .await;

    let engine = make_engine(&db);

    // Access scope-y → Allow.
    let decision = engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id,
            scope: Some("scope-y".into()),
        })
        .await
        .unwrap();
    assert_eq!(decision, AccessDecision::Allow);

    // Access scope-x → Allow.
    let decision = engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id,
            scope: Some("scope-x".into()),
        })
        .await
        .unwrap();
    assert_eq!(decision, AccessDecision::Allow);
}

#[tokio::test]
async fn tenant_isolation() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-a", None).await;

    grant_user_role_permission(
        &db,
        tenant_id,
        user_id,
        "viewer",
        false,
        "read",
        Some(resource_id),
    )
    .await;

    let engine = make_engine(&db);

    // Query with a different tenant_id → should deny.
    let other_tenant = Uuid::new_v4();
    let decision = engine
        .check_access(&AccessRequest {
            tenant_id: other_tenant,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id,
            scope: None,
        })
        .await
        .unwrap();

    assert!(matches!(decision, AccessDecision::Deny(_)));
}

/// A subject can have two applicable roles where one has NO permissions
/// granted at all (so it has no entry in the batched grants map) and the
/// other grants the requested action. `grants_allow` must skip the
/// grants-less role (its `grants_by_role.get` lookup misses) and still find
/// the match on the second role, rather than short-circuiting on the first.
#[tokio::test]
async fn one_of_two_applicable_roles_has_no_grants_still_allows() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-a", None).await;

    // Role #1: assigned to the user on this resource, but never granted any
    // permission — absent from `get_role_permission_grants_for_roles`'s map.
    let role_repo = SurrealRoleRepository::new(db.clone());
    let empty_role = role_repo
        .create(CreateRole {
            tenant_id,
            name: "empty".into(),
            description: "no grants".into(),
            is_global: false,
        })
        .await
        .unwrap();
    role_repo
        .assign_to_user(
            tenant_id,
            user_id,
            empty_role.id,
            AssignmentScope::resource(resource_id),
        )
        .await
        .unwrap();

    // Role #2: same resource, grants "read".
    grant_user_role_permission(
        &db,
        tenant_id,
        user_id,
        "viewer",
        false,
        "read",
        Some(resource_id),
    )
    .await;

    let engine = make_engine(&db);
    let decision = engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id,
            scope: None,
        })
        .await
        .unwrap();

    assert_eq!(decision, AccessDecision::Allow);
}

// -----------------------------------------------------------------------
// B1 deny-override — the precedence table, END TO END
// (claude_dev/deny-override-design.md §2.2)
//
// The unit tests in `engine.rs` assert this table against `evaluate_grants`,
// which takes the applicable role IDs as an argument. That is the right place
// to pin the precedence rule, but it assumes away the layer the table's most
// important rows are actually *about*: rows 3, 4, 7 and 8 are claims that a
// deny arriving through the hierarchy, through a group, or through a global
// role survives `applicable_role_ids` and reaches the evaluator at all. A
// regression there would silently invert row 4 from deny to allow — a
// privilege escalation — while every unit test stayed green, because each one
// hands the evaluator two role IDs that are applicable by construction.
//
// These go through the real repositories, the real hierarchy walk and the real
// group/global applicability filter. They are the tests that would fail.
// -----------------------------------------------------------------------

/// Create the permission for `action`, or return the existing one.
///
/// Permissions are unique per (tenant, action), and every one of these tests
/// needs two *grants* of the same action with opposite effects — which is the
/// whole point of the table. So the permission is shared and the two grant
/// edges differ, which is also how a real tenant would express it.
async fn ensure_permission(db: &Surreal<TestDb>, tenant_id: Uuid, action: &str) -> Uuid {
    let perm_repo = SurrealPermissionRepository::new(db.clone());
    match perm_repo
        .create(CreatePermission {
            tenant_id,
            action: action.into(),
            description: format!("Can {action}"),
        })
        .await
    {
        Ok(perm) => perm.id,
        Err(_) => {
            perm_repo
                .list(tenant_id, Default::default())
                .await
                .unwrap()
                .items
                .into_iter()
                .find(|p| p.action == action)
                .expect("permission exists after AlreadyExists")
                .id
        }
    }
}

/// One role's worth of grant: what it permits or refuses, and where it applies.
struct RoleSpec<'a> {
    name: &'a str,
    action: &'a str,
    effect: PermissionEffect,
    /// Empty means wildcard — see `deny-override-design.md` §2.3.
    scope_ids: Vec<Uuid>,
    /// `None` assigns the role globally (§2.2 row 8).
    resource_id: Option<Uuid>,
    /// `false` stops the assignment at `resource_id` (§2.2 rows 9–11).
    inherit: bool,
}

impl<'a> RoleSpec<'a> {
    fn allow(name: &'a str, action: &'a str, resource_id: Uuid) -> Self {
        Self {
            name,
            action,
            effect: PermissionEffect::Allow,
            scope_ids: Vec::new(),
            resource_id: Some(resource_id),
            inherit: true,
        }
    }

    fn deny(name: &'a str, action: &'a str, resource_id: Uuid) -> Self {
        Self {
            name,
            action,
            effect: PermissionEffect::Deny,
            scope_ids: Vec::new(),
            resource_id: Some(resource_id),
            inherit: true,
        }
    }

    fn global(mut self) -> Self {
        self.resource_id = None;
        self
    }

    fn scoped(mut self, scope_ids: Vec<Uuid>) -> Self {
        self.scope_ids = scope_ids;
        self
    }

    /// Assign it `inherit: false` — at its resource, and no further.
    fn here_only(mut self) -> Self {
        self.inherit = false;
        self
    }
}

/// Create a role carrying a single grant with an explicit effect, and assign it
/// to `user_id` where `spec` says.
async fn assign_role_with_effect(
    db: &Surreal<TestDb>,
    tenant_id: Uuid,
    user_id: Uuid,
    spec: RoleSpec<'_>,
) -> Uuid {
    let RoleSpec {
        name: role_name,
        action,
        effect,
        scope_ids,
        resource_id,
        inherit,
    } = spec;
    let is_global = resource_id.is_none();
    let role_repo = SurrealRoleRepository::new(db.clone());
    let perm_repo = SurrealPermissionRepository::new(db.clone());

    let role = role_repo
        .create(CreateRole {
            tenant_id,
            name: role_name.into(),
            description: format!("Role: {role_name}"),
            is_global,
        })
        .await
        .unwrap();

    let permission_id = ensure_permission(db, tenant_id, action).await;

    perm_repo
        .grant_to_role_with_effect(tenant_id, role.id, permission_id, scope_ids, effect)
        .await
        .unwrap();

    role_repo
        .assign_to_user(
            tenant_id,
            user_id,
            role.id,
            AssignmentScope {
                inherit,
                ..resource_id.into()
            },
        )
        .await
        .unwrap();

    role.id
}

async fn check(
    engine: &TestEngine,
    tenant_id: Uuid,
    user_id: Uuid,
    action: &str,
    resource_id: Uuid,
    scope: Option<&str>,
) -> AccessDecision {
    engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: action.into(),
            resource_id,
            scope: scope.map(Into::into),
        })
        .await
        .unwrap()
}

/// Row 3: allow on `/fleet`, deny on `/fleet/decommissioned`. The deny cascades
/// down to `unit-7` and beats the ancestor allow.
#[tokio::test]
async fn deny_on_an_ancestor_cascades_down_and_beats_a_higher_allow() {
    let (db, tenant_id, user_id) = setup().await;
    let fleet = create_resource(&db, tenant_id, "fleet", None).await;
    let decommissioned = create_resource(&db, tenant_id, "decommissioned", Some(fleet)).await;
    let unit7 = create_resource(&db, tenant_id, "unit-7", Some(decommissioned)).await;

    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::allow("fleet-reader", "read", fleet),
    )
    .await;
    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::deny("decom-blocked", "read", decommissioned),
    )
    .await;

    let engine = make_engine(&db);

    // The allow alone still works one level up, which is what makes the deny
    // below a *change* rather than an absence.
    assert_eq!(
        check(&engine, tenant_id, user_id, "read", fleet, None).await,
        AccessDecision::Allow
    );
    assert!(matches!(
        check(&engine, tenant_id, user_id, "read", unit7, None).await,
        AccessDecision::DeniedByRule(_)
    ));
}

/// Row 4 — **the row to read twice.** Deny on `/fleet`, allow on
/// `/fleet/decommissioned`. A child allow does NOT override an inherited deny.
///
/// This is the row that distinguishes deny-override from most-specific-wins:
/// under most-specific-wins the nearer allow would win and the check would
/// return Allow. If this test ever goes green with `AccessDecision::Allow`, the
/// engine has silently switched semantics.
#[tokio::test]
async fn a_child_allow_does_not_override_an_inherited_deny_end_to_end() {
    let (db, tenant_id, user_id) = setup().await;
    let fleet = create_resource(&db, tenant_id, "fleet", None).await;
    let decommissioned = create_resource(&db, tenant_id, "decommissioned", Some(fleet)).await;

    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::deny("fleet-blocked", "read", fleet),
    )
    .await;
    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::allow("decom-reader", "read", decommissioned),
    )
    .await;

    let engine = make_engine(&db);

    assert!(
        matches!(
            check(&engine, tenant_id, user_id, "read", decommissioned, None).await,
            AccessDecision::DeniedByRule(_)
        ),
        "a nearer allow must not overturn an inherited deny — that is \
         most-specific-wins, which this engine deliberately does not implement"
    );
}

/// Row 7: the deny arrives through a group-inherited role while the allow is
/// assigned directly. Denies inherit through groups exactly as allows do.
#[tokio::test]
async fn a_group_inherited_deny_beats_a_directly_assigned_allow() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-a", None).await;

    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::allow("direct-reader", "read", resource_id),
    )
    .await;

    let group_repo = SurrealGroupRepository::new(db.clone());
    let group = group_repo
        .create(CreateGroup {
            tenant_id,
            name: "quarantined".into(),
            description: "membership refuses read".into(),
            metadata: None,
        })
        .await
        .unwrap();
    group_repo
        .add_member(tenant_id, user_id, group.id)
        .await
        .unwrap();

    let role_repo = SurrealRoleRepository::new(db.clone());
    let perm_repo = SurrealPermissionRepository::new(db.clone());
    let role = role_repo
        .create(CreateRole {
            tenant_id,
            name: "quarantine".into(),
            description: "deny read".into(),
            is_global: false,
        })
        .await
        .unwrap();
    let perm_id = ensure_permission(&db, tenant_id, "read").await;
    perm_repo
        .grant_to_role_with_effect(tenant_id, role.id, perm_id, vec![], PermissionEffect::Deny)
        .await
        .unwrap();
    role_repo
        .assign_to_group(
            tenant_id,
            group.id,
            role.id,
            AssignmentScope::resource(resource_id),
        )
        .await
        .unwrap();

    let engine = make_engine(&db);

    assert!(matches!(
        check(&engine, tenant_id, user_id, "read", resource_id, None).await,
        AccessDecision::DeniedByRule(_)
    ));
}

/// Row 8: a global deny against a resource-scoped allow. Global vs
/// resource-scoped changes applicability, not precedence — and a global role is
/// applicable to *every* resource, so the deny reaches a resource the allow was
/// scoped to.
#[tokio::test]
async fn a_global_deny_beats_a_resource_scoped_allow() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-a", None).await;

    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::allow("svc-a-reader", "read", resource_id),
    )
    .await;
    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::deny("org-wide-block", "read", Uuid::nil()).global(),
    )
    .await;

    let engine = make_engine(&db);

    assert!(matches!(
        check(&engine, tenant_id, user_id, "read", resource_id, None).await,
        AccessDecision::DeniedByRule(_)
    ));
}

/// Row 5, end to end: denies are per action. A deny on `write` says nothing
/// about `read`, even when it sits on the same node.
#[tokio::test]
async fn a_deny_on_one_action_does_not_mask_another_end_to_end() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-a", None).await;

    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::allow("reader", "read", resource_id),
    )
    .await;
    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::deny("no-write", "write", resource_id),
    )
    .await;

    let engine = make_engine(&db);

    assert_eq!(
        check(&engine, tenant_id, user_id, "read", resource_id, None).await,
        AccessDecision::Allow
    );
    assert!(matches!(
        check(&engine, tenant_id, user_id, "write", resource_id, None).await,
        AccessDecision::DeniedByRule(_)
    ));
}

/// §2.3, end to end: an unscoped deny is a wildcard that masks the action for
/// every scope, while a scoped deny masks only the scope it names.
///
/// Both halves run against real `Scope` rows, so the scope-name → scope-id
/// resolution the engine does before evaluating is exercised rather than
/// assumed.
#[tokio::test]
async fn scope_interaction_end_to_end() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "api", None).await;

    let scope_repo = SurrealScopeRepository::new(db.clone());
    let pii = scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id,
            name: "pii".into(),
            description: "personal data".into(),
        })
        .await
        .unwrap();
    let billing = scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id,
            name: "billing".into(),
            description: "billing data".into(),
        })
        .await
        .unwrap();

    // Wildcard allow (no scopes) + a deny scoped to `pii` only.
    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::allow("reader", "read", resource_id),
    )
    .await;
    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::deny("no-pii", "read", resource_id).scoped(vec![pii.id]),
    )
    .await;

    let engine = make_engine(&db);

    assert!(matches!(
        check(
            &engine,
            tenant_id,
            user_id,
            "read",
            resource_id,
            Some("pii")
        )
        .await,
        AccessDecision::DeniedByRule(_)
    ));
    assert_eq!(
        check(
            &engine,
            tenant_id,
            user_id,
            "read",
            resource_id,
            Some("billing")
        )
        .await,
        AccessDecision::Allow,
        "a deny scoped to `pii` must not touch `billing`"
    );
    // An unscoped request against a scoped deny still matches it: the request
    // names no scope, so the grant applies. Getting this wrong in the deny
    // direction is a silent privilege escalation.
    assert!(matches!(
        check(&engine, tenant_id, user_id, "read", resource_id, None).await,
        AccessDecision::DeniedByRule(_)
    ));

    let _ = billing;
}

/// The batch path must produce byte-identical decisions to the single path,
/// including deny-override and its reason. `evaluate_batch` re-derives
/// applicability from its own coalesced lookups rather than calling
/// `check_access`, so this is a genuinely separate code path through the same
/// precedence table — the one place the two could drift.
#[tokio::test]
async fn the_batch_path_applies_deny_override_identically() {
    let (db, tenant_id, user_id) = setup().await;
    let fleet = create_resource(&db, tenant_id, "fleet", None).await;
    let unit7 = create_resource(&db, tenant_id, "unit-7", Some(fleet)).await;

    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::allow("fleet-reader", "read", fleet),
    )
    .await;
    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::deny("unit7-blocked", "read", unit7),
    )
    .await;

    let engine = make_engine(&db);

    let requests = vec![
        AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id: fleet,
            scope: None,
        },
        AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id: unit7,
            scope: None,
        },
    ];

    let batched = engine.check_access_batch(&requests).await.unwrap();
    let mut singly = Vec::new();
    for req in &requests {
        singly.push(engine.check_access(req).await.unwrap());
    }

    assert_eq!(batched, singly, "batch and single paths must not diverge");
    assert_eq!(batched[0], AccessDecision::Allow);
    assert!(matches!(batched[1], AccessDecision::DeniedByRule(_)));
}

// ---------------------------------------------------------------------------
// Reported regression: a role reaching a subject only through a group, with
// everything resource-scoped, then with every scope removed.
// ---------------------------------------------------------------------------
//
// Reproduces an operator report verbatim: build a resource hierarchy, create
// permissions, put them on a new role scoped to the top resource's default
// scope, assign that role to a group the user belongs to (scoped to the same
// resource) — and get no grant at any level. Then remove every scope and still
// get nothing.
//
// The two halves are separate tests because they failed for different reasons,
// and only one of them was a bug.

/// The scoped half. This is the configuration the operator described, and it
/// resolves — so a `no_grant` here is about the *action string*, not the
/// group, the hierarchy or the scope.
#[tokio::test]
async fn a_group_role_scoped_to_the_top_resource_grants_down_the_hierarchy() {
    let (db, tenant_id, user_id) = setup().await;

    // A three-level hierarchy: the operator's "top element" and two below it.
    let top = create_resource(&db, tenant_id, "platform", None).await;
    let middle = create_resource(&db, tenant_id, "platform/billing", Some(top)).await;
    let leaf = create_resource(&db, tenant_id, "platform/billing/invoices", Some(middle)).await;

    let group_repo = SurrealGroupRepository::new(db.clone());
    let role_repo = SurrealRoleRepository::new(db.clone());
    let perm_repo = SurrealPermissionRepository::new(db.clone());
    let scope_repo = SurrealScopeRepository::new(db.clone());

    // "default scope" on the top resource.
    let default_scope = scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id: top,
            name: "default".into(),
            description: "default scope".into(),
        })
        .await
        .unwrap();

    let group = group_repo
        .create(CreateGroup {
            tenant_id,
            name: "platform-team".into(),
            description: "platform team".into(),
            metadata: None,
        })
        .await
        .unwrap();
    group_repo
        .add_member(tenant_id, user_id, group.id)
        .await
        .unwrap();

    let role = role_repo
        .create(CreateRole {
            tenant_id,
            name: "platform-operator".into(),
            description: "operates the platform".into(),
            // Not global: the operator scoped it to a resource instead.
            is_global: false,
        })
        .await
        .unwrap();

    let perm = perm_repo
        .create(CreatePermission {
            tenant_id,
            action: "invoices:read".into(),
            description: "read invoices".into(),
        })
        .await
        .unwrap();

    // The permission constrained to the top resource's default scope.
    perm_repo
        .grant_to_role_with_scopes(tenant_id, role.id, perm.id, vec![default_scope.id])
        .await
        .unwrap();

    role_repo
        .assign_to_group(tenant_id, group.id, role.id, AssignmentScope::resource(top))
        .await
        .unwrap();

    let engine = make_engine(&db);
    let check = |resource_id| AccessRequest {
        tenant_id,
        subject_scope: SubjectScope::Tenant,
        subject_id: user_id,
        action: "invoices:read".into(),
        resource_id,
        scope: None,
    };

    // The top resource itself, and both levels below it: a resource-scoped
    // assignment cascades downward.
    for (label, resource_id) in [("top", top), ("middle", middle), ("leaf", leaf)] {
        assert_eq!(
            engine.check_access(&check(resource_id)).await.unwrap(),
            AccessDecision::Allow,
            "the group-inherited role must reach the {label} resource",
        );
    }

    // And the action really is the discriminator: the same subject, the same
    // resource, one character different in the action, is a no-grant. This is
    // the trap the report fell into — the preview panel's action box defaults
    // to `read`, which is not the permission's name.
    let mut wrong_action = check(top);
    wrong_action.action = "read".into();
    assert_eq!(
        engine.check_access(&wrong_action).await.unwrap(),
        AccessDecision::Deny("no permission grants action 'read'".into()),
    );
}

/// The unscoped half — the real defect.
///
/// The operator then removed every scope, which is the documented way to say
/// "everywhere": `AssignmentScope`'s `resource_id: None` is defined as "assigns
/// the role globally — every resource in reach", and `RoleAssignment`'s as
/// "the role was assigned globally (no resource scope)".
///
/// It granted nothing, anywhere, silently — `applicable_role_ids` accepted an
/// unscoped assignment only when the *role* carried `is_global`, so an
/// unscoped assignment of an ordinary role matched no resource at all. Not a
/// narrower grant: no grant, with a "no applicable roles for this resource"
/// that reads as if the resource were at fault.
#[tokio::test]
async fn an_unscoped_group_assignment_reaches_every_resource_in_the_tenant() {
    let (db, tenant_id, user_id) = setup().await;

    let top = create_resource(&db, tenant_id, "platform", None).await;
    let leaf = create_resource(&db, tenant_id, "platform/invoices", Some(top)).await;
    let unrelated = create_resource(&db, tenant_id, "warehouse", None).await;

    let group_repo = SurrealGroupRepository::new(db.clone());
    let role_repo = SurrealRoleRepository::new(db.clone());
    let perm_repo = SurrealPermissionRepository::new(db.clone());

    let group = group_repo
        .create(CreateGroup {
            tenant_id,
            name: "platform-team".into(),
            description: "platform team".into(),
            metadata: None,
        })
        .await
        .unwrap();
    group_repo
        .add_member(tenant_id, user_id, group.id)
        .await
        .unwrap();

    let role = role_repo
        .create(CreateRole {
            tenant_id,
            name: "platform-operator".into(),
            description: "operates the platform".into(),
            is_global: false,
        })
        .await
        .unwrap();

    let perm = perm_repo
        .create(CreatePermission {
            tenant_id,
            action: "invoices:read".into(),
            description: "read invoices".into(),
        })
        .await
        .unwrap();

    // No scope on the grant, and no resource on the assignment.
    perm_repo
        .grant_to_role(tenant_id, role.id, perm.id)
        .await
        .unwrap();
    role_repo
        .assign_to_group(tenant_id, group.id, role.id, AssignmentScope::global())
        .await
        .unwrap();

    let engine = make_engine(&db);
    for (label, resource_id) in [("top", top), ("leaf", leaf), ("unrelated", unrelated)] {
        assert_eq!(
            engine
                .check_access(&AccessRequest {
                    tenant_id,
                    subject_scope: SubjectScope::Tenant,
                    subject_id: user_id,
                    action: "invoices:read".into(),
                    resource_id,
                    scope: None,
                })
                .await
                .unwrap(),
            AccessDecision::Allow,
            "an unscoped assignment must reach the {label} resource",
        );
    }
}

// ---------------------------------------------------------------------------
// Scope inheritance down the resource hierarchy
// ---------------------------------------------------------------------------
//
// Characterisation first: these record what the engine does TODAY for a grant
// scoped to a scope that lives on an ancestor resource. A scope belongs to
// exactly one resource (`Scope::resource_id`) and scope names are unique per
// resource, so an ancestor's scope and a descendant's are always different
// rows with different ids — which is what makes this a real question rather
// than a naming coincidence.

/// A grant scoped to the TOP resource's scope, checked at the top resource
/// naming that same scope. The base case: this must work, and does.
#[tokio::test]
async fn a_scoped_grant_matches_its_own_scope_on_its_own_resource() {
    let (db, tenant_id, user_id) = setup().await;
    let top = create_resource(&db, tenant_id, "platform", None).await;

    let scope_repo = SurrealScopeRepository::new(db.clone());
    let top_scope = scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id: top,
            name: "default".into(),
            description: "default scope".into(),
        })
        .await
        .unwrap();

    grant_user_role_permission_with_scopes(
        &db,
        tenant_id,
        user_id,
        "platform-operator",
        "invoices:read",
        top,
        vec![top_scope.id],
    )
    .await;

    let engine = make_engine(&db);
    assert_eq!(
        engine
            .check_access(&AccessRequest {
                tenant_id,
                subject_scope: SubjectScope::Tenant,
                subject_id: user_id,
                action: "invoices:read".into(),
                resource_id: top,
                scope: Some("default".into()),
            })
            .await
            .unwrap(),
        AccessDecision::Allow,
    );
}

/// The reported case: the same grant, checked at a CHILD resource that has its
/// own scope. The child's scope is a different row with a different id, so the
/// grant's `scope_ids` does not contain it.
#[tokio::test]
async fn a_scope_on_an_ancestor_reaches_a_child_resources_own_scope() {
    let (db, tenant_id, user_id) = setup().await;
    let top = create_resource(&db, tenant_id, "platform", None).await;
    let child = create_resource(&db, tenant_id, "platform/billing", Some(top)).await;

    let scope_repo = SurrealScopeRepository::new(db.clone());
    let top_scope = scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id: top,
            name: "default".into(),
            description: "top scope".into(),
        })
        .await
        .unwrap();
    scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id: child,
            name: "invoices".into(),
            description: "child scope".into(),
        })
        .await
        .unwrap();

    grant_user_role_permission_with_scopes(
        &db,
        tenant_id,
        user_id,
        "platform-operator",
        "invoices:read",
        top,
        vec![top_scope.id],
    )
    .await;

    let engine = make_engine(&db);
    assert_eq!(
        engine
            .check_access(&AccessRequest {
                tenant_id,
                subject_scope: SubjectScope::Tenant,
                subject_id: user_id,
                action: "invoices:read".into(),
                resource_id: child,
                scope: Some("invoices".into()),
            })
            .await
            .unwrap(),
        AccessDecision::Allow,
        "a grant on an ancestor's scope must reach a descendant's scopes",
    );
}

/// The same grant, checked at the child with NO scope named. The resource
/// hierarchy alone should carry it.
#[tokio::test]
async fn a_scoped_grant_reaches_a_child_resource_when_no_scope_is_named() {
    let (db, tenant_id, user_id) = setup().await;
    let top = create_resource(&db, tenant_id, "platform", None).await;
    let child = create_resource(&db, tenant_id, "platform/billing", Some(top)).await;

    let scope_repo = SurrealScopeRepository::new(db.clone());
    let top_scope = scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id: top,
            name: "default".into(),
            description: "top scope".into(),
        })
        .await
        .unwrap();

    grant_user_role_permission_with_scopes(
        &db,
        tenant_id,
        user_id,
        "platform-operator",
        "invoices:read",
        top,
        vec![top_scope.id],
    )
    .await;

    let engine = make_engine(&db);
    assert_eq!(
        engine
            .check_access(&AccessRequest {
                tenant_id,
                subject_scope: SubjectScope::Tenant,
                subject_id: user_id,
                action: "invoices:read".into(),
                resource_id: child,
                scope: None,
            })
            .await
            .unwrap(),
        AccessDecision::Allow,
    );
}

/// A scope name that exists on the ancestor but not on the resource being
/// checked. `resolve_scope` only looks at the target resource's own scopes.
#[tokio::test]
async fn a_scope_name_defined_only_on_an_ancestor_resolves_at_a_descendant() {
    let (db, tenant_id, user_id) = setup().await;
    let top = create_resource(&db, tenant_id, "platform", None).await;
    let child = create_resource(&db, tenant_id, "platform/billing", Some(top)).await;

    let scope_repo = SurrealScopeRepository::new(db.clone());
    let top_scope = scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id: top,
            name: "default".into(),
            description: "top scope".into(),
        })
        .await
        .unwrap();

    grant_user_role_permission_with_scopes(
        &db,
        tenant_id,
        user_id,
        "platform-operator",
        "invoices:read",
        top,
        vec![top_scope.id],
    )
    .await;

    let engine = make_engine(&db);
    assert_eq!(
        engine
            .check_access(&AccessRequest {
                tenant_id,
                subject_scope: SubjectScope::Tenant,
                subject_id: user_id,
                action: "invoices:read".into(),
                resource_id: child,
                scope: Some("default".into()),
            })
            .await
            .unwrap(),
        AccessDecision::Allow,
        "a scope inherited from an ancestor must resolve at a descendant",
    );
}

/// The guard on the widening: a grant scoped to a scope on an **unrelated**
/// resource must still match nothing here.
///
/// Inheritance follows the resource hierarchy, so "the grant's scope is not one
/// of mine" cannot be read as "therefore unconstrained" — that would turn every
/// scoped grant in the tenant into a wildcard everywhere else.
#[tokio::test]
async fn a_scope_on_an_unrelated_resource_grants_nothing_here() {
    let (db, tenant_id, user_id) = setup().await;
    let target = create_resource(&db, tenant_id, "platform", None).await;
    let unrelated = create_resource(&db, tenant_id, "warehouse", None).await;

    let scope_repo = SurrealScopeRepository::new(db.clone());
    let unrelated_scope = scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id: unrelated,
            name: "stock".into(),
            description: "unrelated scope".into(),
        })
        .await
        .unwrap();
    scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id: target,
            name: "default".into(),
            description: "target scope".into(),
        })
        .await
        .unwrap();

    // The role is assigned globally, so only the grant's scope constrains it.
    let role_repo = SurrealRoleRepository::new(db.clone());
    let perm_repo = SurrealPermissionRepository::new(db.clone());
    let role = role_repo
        .create(CreateRole {
            tenant_id,
            name: "warehouse-operator".into(),
            description: "warehouse".into(),
            is_global: true,
        })
        .await
        .unwrap();
    let perm = perm_repo
        .create(CreatePermission {
            tenant_id,
            action: "invoices:read".into(),
            description: "read invoices".into(),
        })
        .await
        .unwrap();
    perm_repo
        .grant_to_role_with_scopes(tenant_id, role.id, perm.id, vec![unrelated_scope.id])
        .await
        .unwrap();
    role_repo
        .assign_to_user(tenant_id, user_id, role.id, AssignmentScope::global())
        .await
        .unwrap();

    let engine = make_engine(&db);
    assert_eq!(
        engine
            .check_access(&AccessRequest {
                tenant_id,
                subject_scope: SubjectScope::Tenant,
                subject_id: user_id,
                action: "invoices:read".into(),
                resource_id: target,
                scope: Some("default".into()),
            })
            .await
            .unwrap(),
        AccessDecision::Deny("no permission grants action 'invoices:read'".into()),
        "a scope on an unrelated resource must not become a wildcard here",
    );
}

/// Scoping still bites on the scope's OWN resource: a grant on one scope does
/// not reach a sibling scope of the same resource. Inheritance is downward
/// only.
#[tokio::test]
async fn a_scoped_grant_does_not_reach_a_sibling_scope_on_the_same_resource() {
    let (db, tenant_id, user_id) = setup().await;
    let top = create_resource(&db, tenant_id, "platform", None).await;

    let scope_repo = SurrealScopeRepository::new(db.clone());
    let billing = scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id: top,
            name: "billing".into(),
            description: "billing".into(),
        })
        .await
        .unwrap();
    scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id: top,
            name: "payroll".into(),
            description: "payroll".into(),
        })
        .await
        .unwrap();

    grant_user_role_permission_with_scopes(
        &db,
        tenant_id,
        user_id,
        "billing-operator",
        "records:read",
        top,
        vec![billing.id],
    )
    .await;

    let engine = make_engine(&db);
    assert_eq!(
        engine
            .check_access(&AccessRequest {
                tenant_id,
                subject_scope: SubjectScope::Tenant,
                subject_id: user_id,
                action: "records:read".into(),
                resource_id: top,
                scope: Some("payroll".into()),
            })
            .await
            .unwrap(),
        AccessDecision::Deny("no permission grants action 'records:read'".into()),
    );
}

/// Deny inherits the same way, which is the "if not explicitly denied" half of
/// the rule: a deny scoped on an ancestor masks the whole subtree beneath it,
/// beating an allow granted lower down.
#[tokio::test]
async fn a_deny_scoped_on_an_ancestor_masks_a_descendants_scopes() {
    let (db, tenant_id, user_id) = setup().await;
    let top = create_resource(&db, tenant_id, "platform", None).await;
    let child = create_resource(&db, tenant_id, "platform/billing", Some(top)).await;

    let scope_repo = SurrealScopeRepository::new(db.clone());
    let top_scope = scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id: top,
            name: "default".into(),
            description: "top scope".into(),
        })
        .await
        .unwrap();
    let child_scope = scope_repo
        .create(CreateScope {
            tenant_id,
            resource_id: child,
            name: "invoices".into(),
            description: "child scope".into(),
        })
        .await
        .unwrap();

    let role_repo = SurrealRoleRepository::new(db.clone());
    let perm_repo = SurrealPermissionRepository::new(db.clone());
    let perm = perm_repo
        .create(CreatePermission {
            tenant_id,
            action: "invoices:read".into(),
            description: "read invoices".into(),
        })
        .await
        .unwrap();

    // Allow on the child's own scope ...
    let allow_role = role_repo
        .create(CreateRole {
            tenant_id,
            name: "child-allow".into(),
            description: "allow".into(),
            is_global: false,
        })
        .await
        .unwrap();
    perm_repo
        .grant_to_role_with_scopes(tenant_id, allow_role.id, perm.id, vec![child_scope.id])
        .await
        .unwrap();
    role_repo
        .assign_to_user(
            tenant_id,
            user_id,
            allow_role.id,
            AssignmentScope::resource(child),
        )
        .await
        .unwrap();

    // ... and a deny on the ancestor's scope.
    let deny_role = role_repo
        .create(CreateRole {
            tenant_id,
            name: "top-deny".into(),
            description: "deny".into(),
            is_global: false,
        })
        .await
        .unwrap();
    perm_repo
        .grant_to_role_with_effect(
            tenant_id,
            deny_role.id,
            perm.id,
            vec![top_scope.id],
            PermissionEffect::Deny,
        )
        .await
        .unwrap();
    role_repo
        .assign_to_user(
            tenant_id,
            user_id,
            deny_role.id,
            AssignmentScope::resource(top),
        )
        .await
        .unwrap();

    let engine = make_engine(&db);
    let decision = engine
        .check_access(&AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "invoices:read".into(),
            resource_id: child,
            scope: Some("invoices".into()),
        })
        .await
        .unwrap();
    assert!(
        matches!(decision, AccessDecision::DeniedByRule(_)),
        "an ancestor-scoped deny must reach the descendant's scopes too, got {decision:?}",
    );
}

// -----------------------------------------------------------------------
// T22.11 — `inherit: false`, END TO END
// (claude_dev/deny-override-design.md §2.2 rows 9–11)
//
// The flag is read by `applicable_role_ids`, the one function whose
// regressions only these tests see (§5.1): the unit tests in `engine.rs` pin
// the rule, these prove the real repositories deliver the flag to it — for a
// direct assignment and for one inherited through a group, which reach the
// engine through two different SELECTs.
//
// Every row is decided twice, by `check_access` (`evaluate`) and by
// `check_access_batch` under `Coalesced` (`evaluate_batch`), which re-derives
// applicability from its own lookups. The two must agree item for item.
// -----------------------------------------------------------------------

/// `/fleet` → `/fleet/decommissioned` → `/fleet/decommissioned/unit-7`.
async fn fleet_tree(db: &Surreal<TestDb>, tenant_id: Uuid) -> [Uuid; 3] {
    let fleet = create_resource(db, tenant_id, "fleet", None).await;
    let decommissioned = create_resource(db, tenant_id, "decommissioned", Some(fleet)).await;
    let unit7 = create_resource(db, tenant_id, "unit-7", Some(decommissioned)).await;
    [fleet, decommissioned, unit7]
}

/// Decide `read` on each of `nodes` through BOTH engine paths, assert they
/// agree, and return the decisions in node order.
async fn decide_both_ways(
    engine: TestEngine,
    tenant_id: Uuid,
    user_id: Uuid,
    nodes: &[Uuid],
) -> Vec<AccessDecision> {
    let engine = engine.with_batch_config(axiam_authz::BatchStrategy::Coalesced, 1);
    let requests: Vec<AccessRequest> = nodes
        .iter()
        .map(|&resource_id| AccessRequest {
            tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: user_id,
            action: "read".into(),
            resource_id,
            scope: None,
        })
        .collect();

    let mut singly = Vec::new();
    for req in &requests {
        singly.push(engine.check_access(req).await.unwrap());
    }
    let batched = engine.check_access_batch(&requests).await.unwrap();
    assert_eq!(
        batched, singly,
        "evaluate and evaluate_batch must agree on every node"
    );
    singly
}

fn reason_codes(decisions: &[AccessDecision]) -> Vec<&'static str> {
    decisions.iter().map(AccessDecision::reason_code).collect()
}

/// Row 9: an allow on `/fleet` with `inherit: false` applies at `/fleet` and
/// stops there — `unit-7` is `no_grant`.
#[tokio::test]
async fn row_9_a_non_inheritable_allow_stops_at_its_node_end_to_end() {
    let (db, tenant_id, user_id) = setup().await;
    let nodes = fleet_tree(&db, tenant_id).await;

    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::allow("fleet-reader", "read", nodes[0]).here_only(),
    )
    .await;

    let decisions = decide_both_ways(make_engine(&db), tenant_id, user_id, &nodes).await;
    assert_eq!(
        reason_codes(&decisions),
        ["allowed", "no_grant", "no_grant"],
        "a non-inheritable allow on /fleet must not reach its descendants"
    );
}

/// Row 9's I1 twin: the same allow with the flag left at its default is row 1,
/// reaching `unit-7` as it always has.
#[tokio::test]
async fn an_assignment_without_the_flag_still_inherits_end_to_end() {
    let (db, tenant_id, user_id) = setup().await;
    let nodes = fleet_tree(&db, tenant_id).await;

    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::allow("fleet-reader", "read", nodes[0]),
    )
    .await;

    let decisions = decide_both_ways(make_engine(&db), tenant_id, user_id, &nodes).await;
    assert_eq!(reason_codes(&decisions), ["allowed", "allowed", "allowed"]);
}

/// Row 10: a non-inheritable deny on `/fleet` beside an inheritable allow on
/// `/fleet`. The deny holds at `/fleet` (`denied_by_rule`) and reaches nothing
/// below it, so the allow stands at `unit-7`.
///
/// This is the row where the flag *widens* relative to an inheritable deny —
/// which is why changing it is an unassign-and-assign, never an in-place edit.
#[tokio::test]
async fn row_10_a_non_inheritable_deny_denies_at_its_node_only_end_to_end() {
    let (db, tenant_id, user_id) = setup().await;
    let nodes = fleet_tree(&db, tenant_id).await;

    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::deny("fleet-blocked-here", "read", nodes[0]).here_only(),
    )
    .await;
    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::allow("fleet-reader", "read", nodes[0]),
    )
    .await;

    let decisions = decide_both_ways(make_engine(&db), tenant_id, user_id, &nodes).await;
    assert_eq!(
        reason_codes(&decisions),
        ["denied_by_rule", "allowed", "allowed"],
        "a non-inheritable deny must hold at its node and not below it"
    );
}

/// Row 11: an allow on `unit-7` itself, `inherit: false`. The node is always
/// in scope; the flag only ever removes descendants.
#[tokio::test]
async fn row_11_the_node_itself_is_always_in_scope_end_to_end() {
    let (db, tenant_id, user_id) = setup().await;
    let nodes = fleet_tree(&db, tenant_id).await;

    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::allow("unit7-reader", "read", nodes[2]).here_only(),
    )
    .await;

    let decisions = decide_both_ways(make_engine(&db), tenant_id, user_id, &nodes).await;
    assert_eq!(
        reason_codes(&decisions),
        ["no_grant", "no_grant", "allowed"],
        "inherit: false must never remove the node the assignment names"
    );
}

/// A non-inheritable deny still beats an allow at its own node, and a
/// non-inheritable deny on an ancestor does not — row 4 is not reopened for
/// an inheritable deny, only for one the operator stopped.
#[tokio::test]
async fn row_4_still_holds_for_an_inheritable_deny_beside_a_non_inheritable_one() {
    let (db, tenant_id, user_id) = setup().await;
    let nodes = fleet_tree(&db, tenant_id).await;

    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::deny("fleet-blocked", "read", nodes[0]),
    )
    .await;
    assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::allow("decom-reader", "read", nodes[1]).here_only(),
    )
    .await;

    let decisions = decide_both_ways(make_engine(&db), tenant_id, user_id, &nodes).await;
    assert_eq!(
        reason_codes(&decisions),
        ["denied_by_rule", "denied_by_rule", "denied_by_rule"],
        "an inherited deny must still beat a nearer allow, inheritable or not"
    );
}

/// The flag on a GROUP's assignment. A role reaches a member through the
/// group-inherited SELECT, a different statement from the direct one, so the
/// flag has to be read there as well — or a non-inheritable group allow would
/// silently cascade to every descendant for every member.
#[tokio::test]
async fn a_non_inheritable_group_assignment_stops_at_its_node_end_to_end() {
    let (db, tenant_id, user_id) = setup().await;
    let nodes = fleet_tree(&db, tenant_id).await;

    let group_repo = SurrealGroupRepository::new(db.clone());
    let group = group_repo
        .create(CreateGroup {
            tenant_id,
            name: "fleet-ops".into(),
            description: "fleet operators".into(),
            metadata: None,
        })
        .await
        .unwrap();
    group_repo
        .add_member(tenant_id, user_id, group.id)
        .await
        .unwrap();

    let role_repo = SurrealRoleRepository::new(db.clone());
    let perm_repo = SurrealPermissionRepository::new(db.clone());
    let role = role_repo
        .create(CreateRole {
            tenant_id,
            name: "fleet-reader".into(),
            description: "read /fleet, and only /fleet".into(),
            is_global: false,
        })
        .await
        .unwrap();
    let permission_id = ensure_permission(&db, tenant_id, "read").await;
    perm_repo
        .grant_to_role(tenant_id, role.id, permission_id)
        .await
        .unwrap();
    role_repo
        .assign_to_group(
            tenant_id,
            group.id,
            role.id,
            AssignmentScope::resource_only(nodes[0]),
        )
        .await
        .unwrap();

    let decisions = decide_both_ways(make_engine(&db), tenant_id, user_id, &nodes).await;
    assert_eq!(
        reason_codes(&decisions),
        ["allowed", "no_grant", "no_grant"],
        "a non-inheritable group assignment must not reach the node's descendants"
    );

    // And the listing reads the flag back, so an operator can see it.
    let listed = role_repo
        .get_group_role_assignments(tenant_id, group.id)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert!(!listed[0].inherit);
}

/// Changing the flag is an unassign-and-assign. An assignment is keyed on
/// (subject, role, resource), so assigning the same role again on the same
/// resource with a different flag is refused rather than silently producing a
/// second edge or overwriting the first.
#[tokio::test]
async fn the_flag_changes_only_through_unassign_and_assign() {
    let (db, tenant_id, user_id) = setup().await;
    let nodes = fleet_tree(&db, tenant_id).await;

    let role_id = assign_role_with_effect(
        &db,
        tenant_id,
        user_id,
        RoleSpec::allow("fleet-reader", "read", nodes[0]),
    )
    .await;
    let role_repo = SurrealRoleRepository::new(db.clone());

    let again = role_repo
        .assign_to_user(
            tenant_id,
            user_id,
            role_id,
            AssignmentScope::resource_only(nodes[0]),
        )
        .await;
    assert!(
        matches!(
            again,
            Err(axiam_core::error::AxiamError::AlreadyExists { .. })
        ),
        "a second assignment of the same role must be refused, got {again:?}"
    );
    let decisions = decide_both_ways(make_engine(&db), tenant_id, user_id, &nodes).await;
    assert_eq!(reason_codes(&decisions), ["allowed", "allowed", "allowed"]);

    role_repo
        .unassign_from_user(tenant_id, user_id, role_id, Some(nodes[0]))
        .await
        .unwrap();
    role_repo
        .assign_to_user(
            tenant_id,
            user_id,
            role_id,
            AssignmentScope::resource_only(nodes[0]),
        )
        .await
        .unwrap();
    let decisions = decide_both_ways(make_engine(&db), tenant_id, user_id, &nodes).await;
    assert_eq!(
        reason_codes(&decisions),
        ["allowed", "no_grant", "no_grant"]
    );
}

// -----------------------------------------------------------------------
// RS-1 — one role on several scopes
//
// The engine deduplicates role ids after it has judged every assignment, so
// each edge's own resource, `inherit` and `tenant_scope` count. Held directly
// and through a group, singly and in a batch.
// -----------------------------------------------------------------------

/// Hold `role_id` at each of `scopes`, directly or through a new group.
async fn hold_at(
    db: &Surreal<TestDb>,
    tenant_id: Uuid,
    user_id: Uuid,
    role_id: Uuid,
    through_group: bool,
    scopes: Vec<AssignmentScope>,
) {
    let role_repo = SurrealRoleRepository::new(db.clone());
    let group_id = if through_group {
        let group_repo = SurrealGroupRepository::new(db.clone());
        let group = group_repo
            .create(CreateGroup {
                tenant_id,
                name: format!("g-{role_id}"),
                description: String::new(),
                metadata: None,
            })
            .await
            .unwrap();
        group_repo
            .add_member(tenant_id, user_id, group.id)
            .await
            .unwrap();
        Some(group.id)
    } else {
        None
    };
    for scope in scopes {
        match group_id {
            Some(id) => {
                role_repo
                    .assign_to_group(tenant_id, id, role_id, scope)
                    .await
            }
            None => {
                role_repo
                    .assign_to_user(tenant_id, user_id, role_id, scope)
                    .await
            }
        }
        .unwrap();
    }
}

/// A role holding `read` with `effect`, assigned to nobody.
async fn unassigned_role(
    db: &Surreal<TestDb>,
    tenant_id: Uuid,
    name: &str,
    effect: PermissionEffect,
) -> Uuid {
    let role = SurrealRoleRepository::new(db.clone())
        .create(CreateRole {
            tenant_id,
            name: name.into(),
            description: String::new(),
            is_global: false,
        })
        .await
        .unwrap();
    let permission_id = ensure_permission(db, tenant_id, "read").await;
    SurrealPermissionRepository::new(db.clone())
        .grant_to_role_with_effect(tenant_id, role.id, permission_id, vec![], effect)
        .await
        .unwrap();
    role.id
}

/// An allow on two sites reaches both, each with its own `inherit`, and not a
/// third; the order the assignments were made in does not matter.
#[tokio::test]
async fn one_role_on_two_scopes_allows_at_each_with_its_own_inherit() {
    for through_group in [false, true] {
        for reversed in [false, true] {
            let (db, tenant_id, user_id) = setup().await;
            let mut nodes = Vec::new();
            for site in ["site-1", "site-2", "site-3"] {
                let parent = create_resource(&db, tenant_id, site, None).await;
                nodes.push(parent);
                let child = format!("{site}-door");
                nodes.push(create_resource(&db, tenant_id, &child, Some(parent)).await);
            }
            let role = unassigned_role(&db, tenant_id, "reader", PermissionEffect::Allow).await;
            let mut scopes = vec![
                AssignmentScope::resource(nodes[0]),
                AssignmentScope::resource_only(nodes[2]),
            ];
            if reversed {
                scopes.reverse();
            }
            hold_at(&db, tenant_id, user_id, role, through_group, scopes).await;

            let decisions = decide_both_ways(make_engine(&db), tenant_id, user_id, &nodes).await;
            assert_eq!(
                reason_codes(&decisions),
                [
                    "allowed", "allowed", "allowed", "no_grant", "no_grant", "no_grant"
                ],
                "through_group: {through_group}, reversed: {reversed}"
            );
        }
    }
}

/// A deny on two of three sites wins there, over a tenant-wide allow, and
/// nowhere else; lifting one leaves the other.
#[tokio::test]
async fn one_role_denying_on_two_scopes_wins_there_and_only_there() {
    for through_group in [false, true] {
        let (db, tenant_id, user_id) = setup().await;
        let mut nodes = Vec::new();
        for site in ["site-1", "site-2", "site-3"] {
            nodes.push(create_resource(&db, tenant_id, site, None).await);
        }
        let allow = unassigned_role(&db, tenant_id, "reader", PermissionEffect::Allow).await;
        let deny = unassigned_role(&db, tenant_id, "blocked", PermissionEffect::Deny).await;
        let anywhere = vec![AssignmentScope::global()];
        hold_at(&db, tenant_id, user_id, allow, false, anywhere).await;
        let two = vec![
            AssignmentScope::resource(nodes[0]),
            AssignmentScope::resource(nodes[1]),
        ];
        hold_at(&db, tenant_id, user_id, deny, through_group, two).await;

        let decisions = decide_both_ways(make_engine(&db), tenant_id, user_id, &nodes).await;
        assert_eq!(
            reason_codes(&decisions),
            ["denied_by_rule", "denied_by_rule", "allowed"],
            "through_group: {through_group}"
        );

        if !through_group {
            SurrealRoleRepository::new(db.clone())
                .unassign_from_user(tenant_id, user_id, deny, Some(nodes[0]))
                .await
                .unwrap();
            let decisions = decide_both_ways(make_engine(&db), tenant_id, user_id, &nodes).await;
            assert_eq!(
                reason_codes(&decisions),
                ["allowed", "denied_by_rule", "allowed"]
            );
        }
    }
}

/// `tenant_scope` is each assignment's own: one that does not reach this tenant
/// does not hide the one that does.
#[tokio::test]
async fn tenant_scope_is_judged_per_assignment_of_one_role() {
    let (db, tenant_id, user_id) = setup().await;
    let elsewhere = create_resource(&db, tenant_id, "site-1", None).await;
    let here = create_resource(&db, tenant_id, "site-2", None).await;
    let role = unassigned_role(&db, tenant_id, "reader", PermissionEffect::Allow).await;
    let scoped_to = |resource: Uuid, tenant: Uuid| AssignmentScope {
        resource_id: Some(resource),
        tenant_scope: Some(vec![tenant]),
        inherit: true,
    };
    let scopes = vec![
        scoped_to(elsewhere, Uuid::new_v4()),
        scoped_to(here, tenant_id),
    ];
    hold_at(&db, tenant_id, user_id, role, false, scopes).await;

    let nodes = [elsewhere, here];
    let decisions = decide_both_ways(make_engine(&db), tenant_id, user_id, &nodes).await;
    assert_eq!(reason_codes(&decisions), ["no_grant", "allowed"]);
}
