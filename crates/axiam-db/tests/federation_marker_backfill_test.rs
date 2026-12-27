//! H-137 — schema v132: the pre-v128 marker `metadata.provisioned_by`, which
//! the account's owner can write, is copied once into
//! `user.federation_provisioned_at`, for the accounts whose federation link
//! shows that a federated sign-in created them.

use axiam_core::models::federation::CreateFederationLink;
use axiam_core::models::user::{CreateUser, User};
use axiam_core::repository::{FederationLinkRepository, UserRepository};
use axiam_db::{SurrealFederationLinkRepository, SurrealUserRepository};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

struct World {
    db: Surreal<Db>,
    tenant_id: Uuid,
    users: SurrealUserRepository<Db>,
}

impl World {
    async fn new() -> Self {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        Self {
            users: SurrealUserRepository::new(db.clone()),
            tenant_id: Uuid::new_v4(),
            db,
        }
    }

    async fn user(&self, name: &str, metadata: serde_json::Value) -> User {
        self.users
            .create(CreateUser {
                tenant_id: self.tenant_id,
                username: name.into(),
                email: format!("{name}@example.com"),
                password: axiam_test_support::test_password(),
                metadata: Some(metadata),
            })
            .await
            .unwrap()
    }

    async fn link(&self, user: &User) {
        SurrealFederationLinkRepository::new(self.db.clone())
            .create(CreateFederationLink {
                tenant_id: self.tenant_id,
                user_id: user.id,
                federation_config_id: Uuid::new_v4(),
                external_subject: user.username.clone(),
                external_email: None,
            })
            .await
            .unwrap();
    }

    async fn exec(&self, sql: &str) {
        self.db.query(sql).await.unwrap().check().unwrap();
    }

    /// Start again on a datastore that has not run v132.
    async fn upgrade(&self) {
        self.exec("DELETE _migration WHERE version >= 132").await;
        axiam_db::run_migrations(&self.db).await.unwrap();
    }

    async fn marked(&self, user: &User) -> bool {
        self.users
            .has_no_own_password(self.tenant_id, user.id)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn the_marker_is_copied_only_where_a_link_corroborates_it() {
    let w = World::new().await;
    let legacy = |value: &str| serde_json::json!({ "provisioned_by": value, "note": "kept" });
    let oidc = w.user("oidc", legacy("oidc_federation")).await;
    w.link(&oidc).await;
    let saml = w.user("saml", legacy("saml_federation")).await;
    w.link(&saml).await;
    // A password account that wrote the marker itself.
    let forged = w.user("forged", legacy("oidc_federation")).await;
    // …and one that linked an identity to itself later on.
    let linked_later = w.user("linked-later", legacy("oidc_federation")).await;
    w.exec(&format!(
        "UPDATE user:`{}` SET created_at = time::now() - 2d",
        linked_later.id
    ))
    .await;
    w.link(&linked_later).await;
    // Created by a provider and given a password since: a failed attempt on it
    // goes on being counted (S2-R1).
    let with_history = w.user("with-history", legacy("oidc_federation")).await;
    w.link(&with_history).await;
    w.exec(&format!(
        "CREATE password_history SET tenant_id = '{}', user_id = '{}', password_hash = 'old'",
        w.tenant_id, with_history.id
    ))
    .await;
    // Linked at birth, no marker or not one of the two.
    let unmarked = w.user("unmarked", serde_json::json!({})).await;
    w.link(&unmarked).await;
    let other = w
        .user("other", serde_json::json!({ "provisioned_by": 7 }))
        .await;
    w.link(&other).await;

    w.upgrade().await;

    assert!(w.marked(&oidc).await);
    assert!(w.marked(&saml).await);
    for (i, user) in [&forged, &linked_later, &with_history, &unmarked, &other]
        .into_iter()
        .enumerate()
    {
        assert!(!w.marked(user).await, "row #{i} is not marked");
    }
    let after = w.users.get_by_id(w.tenant_id, oidc.id).await.unwrap();
    assert_eq!(after.metadata, oidc.metadata, "the metadata is not touched");
    assert_eq!(after.updated_at, oidc.updated_at);
}

#[tokio::test]
async fn a_marker_already_there_keeps_its_time_and_a_second_run_changes_nothing() {
    let w = World::new().await;
    let user = w
        .user(
            "fed",
            serde_json::json!({ "provisioned_by": "oidc_federation" }),
        )
        .await;
    w.link(&user).await;
    w.exec("UPDATE user SET federation_provisioned_at = d'2026-01-02T03:04:05Z'")
        .await;
    w.upgrade().await;
    w.upgrade().await;
    let mut result =
        w.db.query("SELECT VALUE federation_provisioned_at = d'2026-01-02T03:04:05Z' FROM user")
            .await
            .unwrap();
    let same: Vec<bool> = result.take(0).unwrap();
    assert_eq!(same, [true]);
}
