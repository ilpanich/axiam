//! SB-14 (audit leads N12, N13) at the repository: a tombstone holds no
//! credential and cannot be written back to life.
//!
//! The REST and purge paths end every credential before they tombstone
//! (`axiam_core::subject_credentials`); these tests pin the repository's own
//! half, which holds whatever a caller does: the tombstone and the
//! anonymization delete the OPAQUE record and the SCIM tokens in their own
//! transaction, and no status write moves a `Deleted` or `Anonymized` row.

use axiam_core::error::AxiamError;
use axiam_core::models::opaque::{CreateOpaqueCredential, OpaqueKsf, OpaqueKsfParams, OpaqueSuite};
use axiam_core::models::scim_token::CreateScimToken;
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{OpaqueCredentialRepository, ScimTokenRepository, UserRepository};
use axiam_db::repository::{
    SurrealOpaqueCredentialRepository, SurrealScimTokenRepository, SurrealUserRepository,
};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

/// A password minted at runtime (see `opaque_coverage_test`).
fn a_password() -> String {
    format!("Pw1-{}", Uuid::new_v4().simple())
}

async fn setup() -> Surreal<TestDb> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

/// An active account with an OPAQUE record and a SCIM token.
async fn account(db: &Surreal<TestDb>, tenant_id: Uuid, name: &str) -> Uuid {
    let users = SurrealUserRepository::new(db.clone());
    let user = users
        .create(CreateUser {
            tenant_id,
            username: name.into(),
            email: format!("{name}@example.com"),
            password: a_password(),
            metadata: None,
        })
        .await
        .unwrap();
    users
        .update(
            tenant_id,
            user.id,
            UpdateUser {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    SurrealOpaqueCredentialRepository::new(db.clone())
        .upsert(CreateOpaqueCredential {
            tenant_id,
            user_id: user.id,
            credential_identifier: "ab".repeat(32),
            suite: OpaqueSuite::default(),
            ksf_params: OpaqueKsfParams::defaults_for(OpaqueKsf::Argon2id),
            record: "cd".repeat(192),
        })
        .await
        .unwrap();
    SurrealScimTokenRepository::new(db.clone())
        .create(CreateScimToken {
            tenant_id,
            user_id: user.id,
            name: name.into(),
            token_hash: format!("{:064x}", Uuid::new_v4().as_u128()),
            created_by: user.id,
            expires_at: chrono::Utc::now() + chrono::Duration::days(30),
        })
        .await
        .unwrap();
    user.id
}

async fn credentials_left(db: &Surreal<TestDb>, tenant_id: Uuid, user_id: Uuid) -> (bool, usize) {
    let record = SurrealOpaqueCredentialRepository::new(db.clone())
        .get_by_user(tenant_id, user_id)
        .await
        .is_ok();
    let tokens = SurrealScimTokenRepository::new(db.clone())
        .list_for_tenant(tenant_id)
        .await
        .unwrap()
        .into_iter()
        .filter(|t| t.user_id == user_id)
        .count();
    (record, tokens)
}

fn status(s: UserStatus) -> UpdateUser {
    UpdateUser {
        status: Some(s),
        ..Default::default()
    }
}

#[tokio::test]
async fn the_tombstone_deletes_the_opaque_record_and_scim_tokens_and_stays_deleted() {
    let db = setup().await;
    let tenant_id = Uuid::new_v4();
    let users = SurrealUserRepository::new(db.clone());
    let id = account(&db, tenant_id, "tomb").await;
    let bystander = account(&db, tenant_id, "bystander").await;

    users.delete(tenant_id, id).await.unwrap();

    assert_eq!(credentials_left(&db, tenant_id, id).await, (false, 0));
    assert_eq!(
        credentials_left(&db, tenant_id, bystander).await,
        (true, 1),
        "another account's credentials are untouched"
    );
    for to in [
        UserStatus::Active,
        UserStatus::Inactive,
        UserStatus::Locked,
        UserStatus::PendingVerification,
    ] {
        let refused = users.update(tenant_id, id, status(to.clone())).await;
        assert!(
            matches!(refused, Err(AxiamError::Conflict { .. })),
            "{to:?} over a tombstone: {refused:?}"
        );
    }
    // Writing what it already is, and writes that leave the status alone, are
    // not refused.
    users
        .update(tenant_id, id, status(UserStatus::Deleted))
        .await
        .unwrap();
    users
        .update(
            tenant_id,
            id,
            UpdateUser {
                failed_login_attempts: Some(0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    // A cancelled erasure request does not reactivate it either.
    users.clear_deletion_pending(tenant_id, id).await.unwrap();
    assert_eq!(
        users.get_by_id(tenant_id, id).await.unwrap().status,
        UserStatus::Deleted
    );
    // A live account still moves freely.
    users
        .update(tenant_id, bystander, status(UserStatus::Inactive))
        .await
        .unwrap();
    users
        .update(tenant_id, bystander, status(UserStatus::Active))
        .await
        .unwrap();
}

#[tokio::test]
async fn the_anonymization_deletes_the_opaque_record_and_scim_tokens_and_stays_anonymized() {
    let db = setup().await;
    let tenant_id = Uuid::new_v4();
    let users = SurrealUserRepository::new(db.clone());
    let id = account(&db, tenant_id, "erased").await;

    users
        .anonymize_user(tenant_id, id, &"00".repeat(32), "pseudonym-n13")
        .await
        .unwrap();

    assert_eq!(credentials_left(&db, tenant_id, id).await, (false, 0));
    let refused = users
        .update(tenant_id, id, status(UserStatus::Active))
        .await;
    assert!(
        matches!(refused, Err(AxiamError::Conflict { .. })),
        "{refused:?}"
    );
    assert_eq!(
        users.get_by_id(tenant_id, id).await.unwrap().status,
        UserStatus::Anonymized
    );
}
