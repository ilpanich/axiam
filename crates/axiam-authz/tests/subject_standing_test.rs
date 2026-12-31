//! #1113: a check about a subject that may not act is refused, whatever roles
//! it still holds. The status is read with the role assignments, so every
//! caller of the engine (REST, gRPC, AMQP, UMA) gets it, for single and batched
//! checks alike.

use axiam_authz::{AccessRequest, AuthorizationEngine, BatchStrategy, types::SubjectScope};
use axiam_core::models::group::CreateGroup;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::permission::CreatePermission;
use axiam_core::models::role::{AssignmentScope, CreateRole};
use axiam_core::models::service_account::CreateServiceAccount;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::CreateUser;
use axiam_core::repository::{
    GroupRepository, OrganizationRepository, PermissionRepository, RoleRepository,
    ServiceAccountRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealGroupRepository, SurrealOrganizationRepository, SurrealPermissionRepository,
    SurrealResourceRepository, SurrealRoleRepository, SurrealScopeRepository,
    SurrealServiceAccountRepository, SurrealTenantRepository, SurrealUserRepository,
};
use axiam_test_support::test_password;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

const ACTION: &str = "documents:read";

type Engine = AuthorizationEngine<
    SurrealRoleRepository<Db>,
    SurrealPermissionRepository<Db>,
    SurrealResourceRepository<Db>,
    SurrealScopeRepository<Db>,
    SurrealGroupRepository<Db>,
>;

/// A user and a service account of one tenant. Each holds a global role that
/// allows [`ACTION`] twice: directly, and through one group.
struct World {
    db: Surreal<Db>,
    /// The organization's own tenant, with an administrator holding the same.
    org_tenant: Uuid,
    org_admin: Uuid,
    tenant: Uuid,
    user: Uuid,
    account: Uuid,
}

async fn world() -> World {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Standing".into(),
            slug: "standing".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenants = SurrealTenantRepository::new(db.clone());
    let org_tenant = tenants
        .create(CreateTenant::organization_scope(org.id))
        .await
        .unwrap()
        .id;
    let tenant = tenants
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Tenant".into(),
            slug: "tenant".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;

    let user = user(&db, tenant, "alice").await;
    let org_admin = user_with_role(&db, org_tenant, "root").await;
    let account = SurrealServiceAccountRepository::new(db.clone())
        .create(CreateServiceAccount {
            tenant_id: tenant,
            name: "worker".into(),
            description: None,
        })
        .await
        .unwrap()
        .0
        .id;

    let role = role(&db, tenant).await;
    let roles = SurrealRoleRepository::new(db.clone());
    let groups = SurrealGroupRepository::new(db.clone());
    let group = groups
        .create(CreateGroup {
            tenant_id: tenant,
            name: "readers".into(),
            description: String::new(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let everywhere = AssignmentScope::global;
    roles
        .assign_to_group(tenant, group, role, everywhere())
        .await
        .unwrap();
    roles
        .assign_to_user(tenant, user, role, everywhere())
        .await
        .unwrap();
    roles
        .assign_to_service_account(tenant, account, role, everywhere())
        .await
        .unwrap();
    groups.add_member(tenant, user, group).await.unwrap();
    groups
        .add_service_account_member(tenant, account, group)
        .await
        .unwrap();

    World {
        db,
        org_tenant,
        org_admin,
        tenant,
        user,
        account,
    }
}

async fn user(db: &Surreal<Db>, tenant: Uuid, name: &str) -> Uuid {
    SurrealUserRepository::new(db.clone())
        .create(CreateUser {
            tenant_id: tenant,
            username: name.into(),
            email: format!("{name}@example.test"),
            password: test_password(),
            metadata: None,
        })
        .await
        .unwrap()
        .id
}

async fn user_with_role(db: &Surreal<Db>, tenant: Uuid, name: &str) -> Uuid {
    let id = user(db, tenant, name).await;
    let role = role(db, tenant).await;
    SurrealRoleRepository::new(db.clone())
        .assign_to_user(tenant, id, role, AssignmentScope::global())
        .await
        .unwrap();
    id
}

async fn role(db: &Surreal<Db>, tenant: Uuid) -> Uuid {
    let role = SurrealRoleRepository::new(db.clone())
        .create(CreateRole {
            tenant_id: tenant,
            name: "reader".into(),
            description: String::new(),
            is_global: true,
        })
        .await
        .unwrap()
        .id;
    let permissions = SurrealPermissionRepository::new(db.clone());
    let permission = permissions
        .create(CreatePermission {
            tenant_id: tenant,
            action: ACTION.into(),
            description: String::new(),
        })
        .await
        .unwrap()
        .id;
    permissions
        .grant_to_role(tenant, role, permission)
        .await
        .unwrap();
    role
}

fn engine(db: &Surreal<Db>, strategy: BatchStrategy) -> Engine {
    AuthorizationEngine::new(
        SurrealRoleRepository::new(db.clone()),
        SurrealPermissionRepository::new(db.clone()),
        SurrealResourceRepository::new(db.clone()),
        SurrealScopeRepository::new(db.clone()),
        SurrealGroupRepository::new(db.clone()),
    )
    .with_batch_config(strategy, 4)
}

impl World {
    fn request(&self, subject: Uuid) -> AccessRequest {
        AccessRequest {
            tenant_id: self.tenant,
            subject_scope: SubjectScope::Tenant,
            subject_id: subject,
            action: ACTION.into(),
            resource_id: Uuid::nil(),
            scope: None,
        }
    }

    /// The answer of every entry point of the engine; they must agree.
    async fn allowed(&self, request: AccessRequest) -> bool {
        let coalesced = engine(&self.db, BatchStrategy::Coalesced);
        let concurrent = engine(&self.db, BatchStrategy::Concurrent);
        let single = coalesced.check_access(&request).await.unwrap();
        assert_eq!(
            coalesced.check_access_uncached(&request).await.unwrap(),
            single,
            "uncached"
        );
        let batch = [request.clone(), request];
        for engine in [&coalesced, &concurrent] {
            assert_eq!(
                engine.check_access_batch(&batch).await.unwrap(),
                [single.clone(), single.clone()],
                "batched and single answers"
            );
        }
        single.is_allowed()
    }

    async fn set(&self, table: &str, id: Uuid, assignment: &str) {
        self.db
            .query(format!(
                "UPDATE type::record('{table}', $id) SET {assignment}"
            ))
            .bind(("id", id.to_string()))
            .await
            .unwrap()
            .check()
            .unwrap();
    }
}

#[tokio::test]
async fn a_user_that_is_shut_out_is_refused() {
    let w = world().await;
    assert!(w.allowed(w.request(w.user)).await);
    for status in ["Inactive", "Locked", "Deleted", "Anonymized"] {
        w.set("user", w.user, &format!("status = '{status}'")).await;
        assert!(!w.allowed(w.request(w.user)).await, "{status}");
    }
    w.set("user", w.user, "status = 'Active'").await;
    assert!(w.allowed(w.request(w.user)).await, "reactivated");
}

/// Neither says that the account may not act: the first is lifted by time, and
/// an unverified account signs in.
#[tokio::test]
async fn a_failed_login_lockout_and_an_unverified_address_are_no_refusal() {
    let w = world().await;
    w.set("user", w.user, "status = 'PendingVerification'")
        .await;
    assert!(w.allowed(w.request(w.user)).await, "PendingVerification");
    w.set(
        "user",
        w.user,
        "status = 'Active', locked_until = time::now() + 1h, failed_login_attempts = 9",
    )
    .await;
    assert!(w.allowed(w.request(w.user)).await, "locked_until");
}

#[tokio::test]
async fn a_disabled_service_account_is_refused() {
    let w = world().await;
    assert!(w.allowed(w.request(w.account)).await);
    for status in ["Inactive", "Locked"] {
        w.set(
            "service_account",
            w.account,
            &format!("status = '{status}'"),
        )
        .await;
        assert!(!w.allowed(w.request(w.account)).await, "{status}");
    }
}

/// Deleting the account takes its group memberships along, not only its roles.
#[tokio::test]
async fn a_deleted_service_account_is_refused_and_leaves_no_membership() {
    let w = world().await;
    SurrealServiceAccountRepository::new(w.db.clone())
        .delete(w.tenant, w.account)
        .await
        .unwrap();
    assert!(!w.allowed(w.request(w.account)).await);
    let mut left =
        w.db.query(
            "SELECT VALUE meta::id(id) FROM member_of \
             WHERE in = type::record('service_account', $id)",
        )
        .bind(("id", w.account.to_string()))
        .await
        .unwrap();
    let left: Vec<String> = left.take(0).unwrap();
    assert!(left.is_empty(), "group memberships of the deleted account");
}

/// An edge without its account, as an import or a restore can leave one.
#[tokio::test]
async fn edges_of_a_subject_without_a_record_grant_nothing() {
    let w = world().await;
    // Written directly: the datastore drops a record's edges with the record.
    let orphan = Uuid::new_v4();
    w.db.query(
        "LET $groups = (SELECT VALUE out FROM member_of \
             WHERE in = type::record('service_account', $from)); \
         INSERT RELATION INTO member_of \
             { in: type::record('service_account', $orphan), out: $groups[0] };",
    )
    .bind(("from", w.account.to_string()))
    .bind(("orphan", orphan.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();
    let assignments = SurrealRoleRepository::new(w.db.clone())
        .get_user_role_assignments(w.tenant, orphan)
        .await
        .unwrap();
    assert_eq!(assignments.len(), 1, "the edge is there");
    assert!(!w.allowed(w.request(orphan)).await);
}

/// An organization-level principal's record is in the organization's tenant,
/// not in the one acted on: its standing is read there.
#[tokio::test]
async fn an_organization_principal_is_judged_by_its_own_record() {
    let w = world().await;
    let request = AccessRequest {
        subject_scope: SubjectScope::Organization {
            tenant_id: w.org_tenant,
        },
        ..w.request(w.org_admin)
    };
    assert!(w.allowed(request.clone()).await);
    w.set("user", w.org_admin, "status = 'Inactive'").await;
    assert!(!w.allowed(request).await);
}

/// One subject's standing does not decide for another in the same batch.
#[tokio::test]
async fn a_batch_judges_each_subject_by_itself() {
    let w = world().await;
    w.set("user", w.user, "status = 'Inactive'").await;
    for strategy in [BatchStrategy::Coalesced, BatchStrategy::Concurrent] {
        let decisions = engine(&w.db, strategy)
            .check_access_batch(&[w.request(w.user), w.request(w.account)])
            .await
            .unwrap();
        let allowed: Vec<bool> = decisions.iter().map(|d| d.is_allowed()).collect();
        assert_eq!(allowed, [false, true]);
    }
}
