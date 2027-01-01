//! TA-02 — v158: a user name is found in every letter case, and accounts that
//! already differ only in case keep working across the upgrade.

use axiam_core::models::user::{CreateUser, UpdateUser};
use axiam_core::repository::UserRepository;
use axiam_db::SurrealUserRepository;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

#[tokio::test]
async fn names_that_differ_in_case_survive_the_upgrade() {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    // Back to the schema before v158, then write the rows as that one did.
    db.query(
        "REMOVE INDEX idx_user_tenant_username_folded ON TABLE user; \
         REMOVE FIELD username_folded ON TABLE user; \
         DELETE _migration WHERE version >= 155",
    )
    .await
    .unwrap()
    .check()
    .unwrap();
    let users = SurrealUserRepository::new(db.clone());
    let tenant = Uuid::new_v4();
    let mut ids = Vec::new();
    for (name, email) in [("alice", "a@x.test"), ("Alice", "b@x.test")] {
        let user = users
            .create(CreateUser {
                tenant_id: tenant,
                username: name.into(),
                email: email.into(),
                password: axiam_test_support::test_password(),
                metadata: None,
            })
            .await
            .unwrap();
        ids.push(user.id);
    }

    axiam_db::run_migrations(&db).await.unwrap();

    // The exact spelling names its own account, any other names both.
    for (id, name) in ids.iter().zip(["alice", "Alice"]) {
        let found = users.find_by_user_name(tenant, name).await.unwrap();
        assert_eq!(found.iter().map(|u| u.id).collect::<Vec<_>>(), [*id]);
        // And the account is still written.
        let input = UpdateUser {
            username: Some(name.into()),
            ..Default::default()
        };
        users.update(tenant, *id, input).await.unwrap();
    }
    assert_eq!(
        users
            .find_by_user_name(tenant, "ALICE")
            .await
            .unwrap()
            .len(),
        2
    );
}
