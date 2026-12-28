//! RS-1 — a role assignment is keyed on (subject, role, resource): schema v130
//! and v131, and the repository behaviour that rests on them.

mod common;

use axiam_core::error::AxiamError;
use axiam_core::models::role::{AssignmentScope, CreateRole, RoleAssignment};
use axiam_core::repository::{RoleRepository, ServiceAccountRepository};
use axiam_db::{SurrealRoleRepository, SurrealServiceAccountRepository};
use std::collections::HashSet;
use surrealdb::engine::local::Mem;
use surrealdb::{Connection, Surreal};
use uuid::Uuid;

const KINDS: [&str; 3] = ["user", "group", "service_account"];

async fn mem() -> Surreal<surrealdb::engine::local::Db> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

async fn exec<C: Connection>(db: &Surreal<C>, sql: &str) -> Result<(), String> {
    db.query(sql)
        .await
        .map_err(|e| e.to_string())?
        .check()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// A subject row carrying what the assignment's tenant guard reads. The tables
/// are SCHEMAFULL with many required columns this test has no use for, so the
/// row is made through a relaxed copy of the definition.
async fn subject<C: Connection>(db: &Surreal<C>, kind: &str, tenant: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    let tail = id.simple();
    let columns = match kind {
        "user" => format!(
            "username = 'u-{tail}', email = '{tail}@example.com', password_hash = 'x', \
             status = 'Active', mfa_enabled = false, failed_login_attempts = 0, metadata = {{}}"
        ),
        "group" => format!("name = 'g-{tail}', description = '', metadata = {{}}"),
        _ => format!(
            "name = 's-{tail}', client_id = 'c-{tail}', client_secret_hash = 'x', status = 'Active'"
        ),
    };
    exec(
        db,
        &format!("CREATE {kind}:`{id}` SET tenant_id = '{tenant}', {columns}"),
    )
    .await
    .unwrap();
    id
}

async fn role<C: Connection>(repo: &SurrealRoleRepository<C>, tenant: Uuid) -> Uuid {
    repo.create(CreateRole {
        tenant_id: tenant,
        name: format!("r-{}", Uuid::new_v4().simple()),
        description: "d".into(),
        is_global: false,
    })
    .await
    .unwrap()
    .id
}

async fn assign<C: Connection>(
    repo: &SurrealRoleRepository<C>,
    kind: &str,
    tenant: Uuid,
    subject: Uuid,
    role: Uuid,
    scope: AssignmentScope,
) -> Result<(), AxiamError> {
    match kind {
        "user" => repo.assign_to_user(tenant, subject, role, scope).await,
        "group" => repo.assign_to_group(tenant, subject, role, scope).await,
        _ => {
            repo.assign_to_service_account(tenant, subject, role, scope)
                .await
        }
    }
}

async fn unassign<C: Connection>(
    repo: &SurrealRoleRepository<C>,
    kind: &str,
    tenant: Uuid,
    subject: Uuid,
    role: Uuid,
    resource: Option<Uuid>,
) {
    match kind {
        "user" => repo
            .unassign_from_user(tenant, subject, role, resource)
            .await
            .map(|_| ()),
        "group" => {
            repo.unassign_from_group(tenant, subject, role, resource)
                .await
        }
        _ => {
            repo.unassign_from_service_account(tenant, subject, role, resource)
                .await
        }
    }
    .unwrap();
}

async fn held<C: Connection>(
    repo: &SurrealRoleRepository<C>,
    kind: &str,
    tenant: Uuid,
    subject: Uuid,
) -> Vec<RoleAssignment> {
    if kind == "group" {
        repo.get_group_role_assignments(tenant, subject).await
    } else {
        repo.get_user_role_assignments(tenant, subject).await
    }
    .unwrap()
}

fn scopes(assignments: &[RoleAssignment]) -> HashSet<Option<Uuid>> {
    let set: HashSet<_> = assignments.iter().map(|a| a.resource_id).collect();
    assert_eq!(set.len(), assignments.len(), "one edge per scope");
    set
}

/// Why `scope_key` exists: with a `NONE` in the tuple, SurrealDB does not
/// enforce a composite unique index, so `(in, out, resource_id)` would accept
/// any number of tenant-wide assignments. If this test ever fails, the engine
/// changed and the derived column is no longer needed.
#[tokio::test]
async fn a_none_in_a_composite_unique_index_is_not_enforced() {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("t").use_db("t").await.unwrap();
    exec(
        &db,
        "DEFINE TABLE e TYPE RELATION SCHEMAFULL; \
         DEFINE FIELD resource_id ON TABLE e TYPE option<string>; \
         DEFINE INDEX i ON TABLE e FIELDS in, out, resource_id UNIQUE; \
         CREATE a:1; CREATE b:1;",
    )
    .await
    .unwrap();
    exec(&db, "RELATE a:1->e->b:1 SET resource_id = 'x'")
        .await
        .unwrap();
    assert!(
        exec(&db, "RELATE a:1->e->b:1 SET resource_id = 'x'")
            .await
            .is_err(),
        "a tuple with no NONE is enforced"
    );
    exec(&db, "RELATE a:1->e->b:1").await.unwrap();
    exec(&db, "RELATE a:1->e->b:1")
        .await
        .expect("a tuple with a NONE is exempt");
}

#[tokio::test]
async fn a_role_is_held_once_per_scope_and_unassigned_one_scope_at_a_time() {
    let db = mem().await;
    let repo = SurrealRoleRepository::new(db.clone());
    let tenant = Uuid::new_v4();
    for kind in KINDS {
        let who = subject(&db, kind, tenant).await;
        let role = role(&repo, tenant).await;
        let (site_1, site_2) = (Uuid::new_v4(), Uuid::new_v4());
        let all = HashSet::from([None, Some(site_1), Some(site_2)]);

        for resource in &all {
            let scope: AssignmentScope = (*resource).into();
            assign(&repo, kind, tenant, who, role, scope)
                .await
                .unwrap_or_else(|e| panic!("{kind} at {resource:?}: {e}"));
        }
        // The same scope again, whatever the other attributes say.
        for resource in &all {
            for (inherit, tenant_scope) in [
                (true, None),
                (false, None),
                (true, Some(vec![Uuid::new_v4()])),
            ] {
                let again = assign(
                    &repo,
                    kind,
                    tenant,
                    who,
                    role,
                    AssignmentScope {
                        resource_id: *resource,
                        tenant_scope,
                        inherit,
                    },
                )
                .await;
                assert!(
                    matches!(again, Err(AxiamError::AlreadyExists { .. })),
                    "{kind}: the same scope is refused as existing"
                );
            }
        }
        assert_eq!(scopes(&held(&repo, kind, tenant, who).await), all);

        // Each unassignment removes the scope it names and no other.
        unassign(&repo, kind, tenant, who, role, None).await;
        assert_eq!(
            scopes(&held(&repo, kind, tenant, who).await),
            HashSet::from([Some(site_1), Some(site_2)])
        );
        // Naming none again matches nothing: not a wildcard.
        unassign(&repo, kind, tenant, who, role, None).await;
        unassign(&repo, kind, tenant, who, role, Some(Uuid::new_v4())).await;
        unassign(&repo, kind, tenant, who, role, Some(site_1)).await;
        assert_eq!(
            scopes(&held(&repo, kind, tenant, who).await),
            HashSet::from([Some(site_2)])
        );
    }
}

/// The role lists, which name roles and not assignments, name each role once.
#[tokio::test]
async fn a_role_held_on_several_scopes_is_one_role() {
    let db = mem().await;
    let repo = SurrealRoleRepository::new(db.clone());
    let tenant = Uuid::new_v4();
    for kind in KINDS {
        let who = subject(&db, kind, tenant).await;
        let role = role(&repo, tenant).await;
        for scope in [
            AssignmentScope::global(),
            AssignmentScope::resource(Uuid::new_v4()),
            AssignmentScope::resource(Uuid::new_v4()),
        ] {
            assign(&repo, kind, tenant, who, role, scope).await.unwrap();
        }
        let (roles, holders) = match kind {
            "user" => (
                repo.get_user_roles(tenant, who).await.unwrap(),
                repo.get_role_user_ids(tenant, role).await.unwrap(),
            ),
            "group" => (
                repo.get_group_roles(tenant, who).await.unwrap(),
                repo.get_role_group_ids(tenant, role).await.unwrap(),
            ),
            _ => (
                repo.get_service_account_roles(tenant, who).await.unwrap(),
                vec![who],
            ),
        };
        assert_eq!(roles.len(), 1, "{kind}: one role");
        assert_eq!(holders, [who], "{kind}: one holder");
    }
}

/// Deleting the role, or the service account, takes every assignment with it.
#[tokio::test]
async fn deleting_a_role_or_a_service_account_removes_every_scope() {
    let db = mem().await;
    let repo = SurrealRoleRepository::new(db.clone());
    let tenant = Uuid::new_v4();
    let who = subject(&db, "service_account", tenant).await;
    let (gone, kept) = (role(&repo, tenant).await, role(&repo, tenant).await);
    for role in [gone, kept] {
        for scope in [
            AssignmentScope::global(),
            AssignmentScope::resource(Uuid::new_v4()),
        ] {
            assign(&repo, "service_account", tenant, who, role, scope)
                .await
                .unwrap();
        }
    }
    repo.delete(tenant, gone).await.unwrap();
    let left = held(&repo, "user", tenant, who).await;
    assert_eq!(left.len(), 2);
    assert!(left.iter().all(|a| a.role.id == kept));
    SurrealServiceAccountRepository::new(db.clone())
        .delete(tenant, who)
        .await
        .unwrap();
    assert_eq!(count(&db, "").await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_assignments_of_one_scope_make_one_edge() {
    let db = common::serialising_db().await;
    let repo = SurrealRoleRepository::new(db.handle());
    let tenant = Uuid::new_v4();
    for kind in KINDS {
        for resource in [None, Some(Uuid::new_v4())] {
            let who = subject(&db, kind, tenant).await;
            let role = role(&repo, tenant).await;
            let mut racers = tokio::task::JoinSet::new();
            for _ in 0..6 {
                let repo = repo.clone();
                racers.spawn(async move {
                    assign(&repo, kind, tenant, who, role, resource.into()).await
                });
            }
            let mut won = 0;
            while let Some(outcome) = racers.join_next().await {
                match outcome.unwrap() {
                    Ok(()) => won += 1,
                    Err(AxiamError::AlreadyExists { .. }) => {}
                    Err(e) => panic!("{kind} at {resource:?}: {e}"),
                }
            }
            assert_eq!(won, 1, "{kind} at {resource:?}");
            assert_eq!(held(&repo, kind, tenant, who).await.len(), 1);
        }
    }
}

// ---------------------------------------------------------------------------
// The upgrade
// ---------------------------------------------------------------------------

/// Put `has_role` back to what v129 left: no key column, the old index.
async fn back_to_v129<C: Connection>(db: &Surreal<C>) {
    exec(
        db,
        "REMOVE INDEX idx_has_role_scope_unique ON TABLE has_role; \
         REMOVE FIELD scope_key ON TABLE has_role; \
         DEFINE INDEX idx_has_role_unique ON TABLE has_role FIELDS in, out UNIQUE; \
         DELETE _migration WHERE version >= 130;",
    )
    .await
    .unwrap();
}

async fn count<C: Connection>(db: &Surreal<C>, condition: &str) -> usize {
    let mut r = db
        .query(format!(
            "SELECT VALUE meta::id(id) FROM has_role {condition}"
        ))
        .await
        .unwrap();
    r.take::<Vec<String>>(0).unwrap().len()
}

async fn indexes<C: Connection>(db: &Surreal<C>) -> String {
    let mut r = db.query("INFO FOR TABLE has_role").await.unwrap();
    let info: Option<surrealdb_types::Value> = r.take(0).unwrap();
    format!("{info:?}")
}

#[tokio::test]
async fn upgrading_keeps_every_edge_and_enforces_the_new_key_on_it() {
    let db = mem().await;
    let repo = SurrealRoleRepository::new(db.clone());
    let tenant = Uuid::new_v4();
    back_to_v129(&db).await;

    let (role_a, role_b) = (role(&repo, tenant).await, role(&repo, tenant).await);
    let site = Uuid::new_v4();
    let reach = vec![Uuid::new_v4()];
    let mut subjects = Vec::new();
    for kind in KINDS {
        let who = subject(&db, kind, tenant).await;
        assign(
            &repo,
            kind,
            tenant,
            who,
            role_a,
            AssignmentScope {
                resource_id: None,
                tenant_scope: Some(reach.clone()),
                inherit: true,
            },
        )
        .await
        .unwrap();
        assign(
            &repo,
            kind,
            tenant,
            who,
            role_b,
            AssignmentScope {
                resource_id: Some(site),
                tenant_scope: None,
                inherit: false,
            },
        )
        .await
        .unwrap();
        subjects.push((kind, who));
    }
    assert_eq!(count(&db, "WHERE scope_key = NONE").await, 6, "no key yet");

    axiam_db::run_migrations(&db).await.unwrap();
    // Safe to run again from either version.
    for from in [131, 130] {
        exec(&db, &format!("DELETE _migration WHERE version >= {from}"))
            .await
            .unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
    }

    assert_eq!(count(&db, "").await, 6);
    assert_eq!(count(&db, "WHERE scope_key = NONE").await, 0);
    assert!(!indexes(&db).await.contains("idx_has_role_unique"));
    for (kind, who) in subjects {
        let before = held(&repo, kind, tenant, who).await;
        assert_eq!(before.len(), 2, "{kind}");
        for a in &before {
            if a.role.id == role_a {
                assert_eq!(a.resource_id, None);
                assert_eq!(a.tenant_scope.as_ref(), Some(&reach));
                assert!(a.inherit);
            } else {
                assert_eq!(a.resource_id, Some(site));
                assert_eq!(a.tenant_scope, None);
                assert!(!a.inherit);
            }
            // An edge older than the key is as unique as a new one.
            let again = assign(&repo, kind, tenant, who, a.role.id, a.resource_id.into()).await;
            assert!(
                matches!(again, Err(AxiamError::AlreadyExists { .. })),
                "{kind}: an older edge is refused as existing"
            );
            // And no longer stands in the way of another scope.
            assign(
                &repo,
                kind,
                tenant,
                who,
                a.role.id,
                AssignmentScope::resource(Uuid::new_v4()),
            )
            .await
            .unwrap();
        }
    }
}

/// Stopped between v130 and v131, the old index still enforces, an edge an
/// older replica writes gets its key from the datastore, and the next start
/// finishes.
#[tokio::test]
async fn an_upgrade_stopped_between_the_two_versions_is_enforced_and_resumed() {
    let db = mem().await;
    let repo = SurrealRoleRepository::new(db.clone());
    let tenant = Uuid::new_v4();
    back_to_v129(&db).await;
    let role = role(&repo, tenant).await;
    let before = subject(&db, "user", tenant).await;
    assign(
        &repo,
        "user",
        tenant,
        before,
        role,
        AssignmentScope::global(),
    )
    .await
    .unwrap();

    // v131 fails: its record cannot be written, so all of it rolls back.
    exec(
        &db,
        "DEFINE EVENT stop ON TABLE _migration WHEN $after.version = 131 \
         THEN { THROW 'stopped' };",
    )
    .await
    .unwrap();
    assert!(axiam_db::run_migrations(&db).await.is_err());
    assert_eq!(count(&db, "WHERE scope_key = NONE").await, 1);
    let state = indexes(&db).await;
    assert!(state.contains("idx_has_role_unique") && state.contains("idx_has_role_scope_unique"));

    // What a 1.7 replica runs: an edge with no mention of the key.
    let during = subject(&db, "user", tenant).await;
    let old_write =
        format!("RELATE user:`{during}`->has_role->role:`{role}` SET resource_id = NONE");
    exec(&db, &old_write).await.unwrap();
    assert_eq!(count(&db, "WHERE scope_key = ''").await, 1);
    for who in [before, during] {
        let again = assign(&repo, "user", tenant, who, role, AssignmentScope::global()).await;
        assert!(matches!(again, Err(AxiamError::AlreadyExists { .. })));
    }

    exec(&db, "REMOVE EVENT stop ON TABLE _migration")
        .await
        .unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    assert_eq!(count(&db, "WHERE scope_key = NONE").await, 0);
    assert!(!indexes(&db).await.contains("idx_has_role_unique"));
    assert!(exec(&db, &old_write).await.is_err(), "still a duplicate");
}

/// Assignments keep landing while the migration runs, as an older replica's do
/// in a rolling upgrade: none may be left without a key, and none may be
/// invisible to the index the authorization reads go through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn assignments_made_during_the_upgrade_all_get_a_key() {
    let db = common::serialising_db().await;
    let repo = SurrealRoleRepository::new(db.handle());
    let tenant = Uuid::new_v4();
    back_to_v129(&db).await;
    let role = role(&repo, tenant).await;
    for _ in 0..100 {
        let who = subject(&db, "user", tenant).await;
        assign(&repo, "user", tenant, who, role, AssignmentScope::global())
            .await
            .unwrap();
    }

    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut writers = tokio::task::JoinSet::new();
    for _ in 0..3 {
        let (db, repo, stop) = (db.handle(), repo.clone(), stop.clone());
        writers.spawn(async move {
            let mut made = Vec::new();
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let who = subject(&db, "user", tenant).await;
                assign(&repo, "user", tenant, who, role, AssignmentScope::global())
                    .await
                    .unwrap();
                let again =
                    assign(&repo, "user", tenant, who, role, AssignmentScope::global()).await;
                assert!(matches!(again, Err(AxiamError::AlreadyExists { .. })));
                made.push(who);
            }
            made
        });
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    axiam_db::run_migrations(&db.handle()).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);

    let mut made = 0;
    while let Some(users) = writers.join_next().await {
        for who in users.unwrap() {
            made += 1;
            assert_eq!(held(&repo, "user", tenant, who).await.len(), 1);
        }
    }
    assert!(made > 0, "the writers ran");
    assert_eq!(count(&db, "WHERE scope_key = NONE").await, 0);
    assert_eq!(count(&db, "").await, 100 + made);
}
