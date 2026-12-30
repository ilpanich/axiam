//! Integration tests for ServiceAccount and Session repositories.

use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::service_account::{CreateServiceAccount, UpdateServiceAccount};
use axiam_core::models::session::CreateSession;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UserStatus};
use axiam_core::repository::{
    OrganizationRepository, Pagination, ServiceAccountRepository, SessionRepository,
    TenantRepository, UserRepository,
};
use axiam_db::client_secret::{self, ClientSecretVerdict, V2_PREFIX};

/// Hash a client secret exactly as the repository does (OBS-1: keyed
/// HMAC-SHA256 under the process pepper).
fn hash_client_secret(secret: &str) -> String {
    client_secret::global()
        .expect("debug-build test binary resolves the dev-default pepper")
        .hash(secret)
}
use axiam_db::repository::{
    SurrealOrganizationRepository, SurrealServiceAccountRepository, SurrealSessionRepository,
    SurrealTenantRepository, SurrealUserRepository,
};
use chrono::{Duration, Utc};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;

/// Helper: spin up in-memory DB, run migrations, create org + tenant + 1 user.
async fn setup() -> (
    Surreal<surrealdb::engine::local::Db>,
    uuid::Uuid, // tenant_id
    uuid::Uuid, // user_id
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
            password: "pass123".into(),
            metadata: None,
        })
        .await
        .unwrap();

    (db, tenant.id, user.id)
}

// ---------------------------------------------------------------------------
// ServiceAccount tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn create_and_get_service_account() {
    let (db, tenant_id, _) = setup().await;
    let repo = SurrealServiceAccountRepository::new(db);

    let (sa, raw_secret) = repo
        .create(CreateServiceAccount {
            tenant_id,
            name: "my-service".into(),
            description: None,
        })
        .await
        .unwrap();

    assert_eq!(sa.tenant_id, tenant_id);
    assert_eq!(sa.name, "my-service");
    assert!(sa.client_id.starts_with("sa_"));
    assert!(!raw_secret.is_empty());
    assert_eq!(sa.status, UserStatus::Active);

    let fetched = repo.get_by_id(tenant_id, sa.id).await.unwrap();
    assert_eq!(fetched.id, sa.id);
    assert_eq!(fetched.client_id, sa.client_id);
}

#[tokio::test]
async fn get_by_client_id() {
    let (db, tenant_id, _) = setup().await;
    let repo = SurrealServiceAccountRepository::new(db);

    let (sa, _) = repo
        .create(CreateServiceAccount {
            tenant_id,
            name: "lookup-test".into(),
            description: None,
        })
        .await
        .unwrap();

    let fetched = repo
        .get_by_client_id(tenant_id, &sa.client_id)
        .await
        .unwrap();
    assert_eq!(fetched.id, sa.id);
}

#[tokio::test]
async fn update_service_account() {
    let (db, tenant_id, _) = setup().await;
    let repo = SurrealServiceAccountRepository::new(db);

    let (sa, _) = repo
        .create(CreateServiceAccount {
            tenant_id,
            name: "original".into(),
            description: None,
        })
        .await
        .unwrap();

    let updated = repo
        .update(
            tenant_id,
            sa.id,
            UpdateServiceAccount {
                name: Some("renamed".into()),
                description: None,
                status: Some(UserStatus::Inactive),
            },
        )
        .await
        .unwrap();

    assert_eq!(updated.name, "renamed");
    assert_eq!(updated.status, UserStatus::Inactive);
}

#[tokio::test]
async fn delete_service_account() {
    let (db, tenant_id, _) = setup().await;
    let repo = SurrealServiceAccountRepository::new(db);

    let (sa, _) = repo
        .create(CreateServiceAccount {
            tenant_id,
            name: "to-delete".into(),
            description: None,
        })
        .await
        .unwrap();

    repo.delete(tenant_id, sa.id).await.unwrap();

    let result = repo.get_by_id(tenant_id, sa.id).await;
    assert!(result.is_err(), "deleted SA should not be found");
}

#[tokio::test]
async fn list_service_accounts_with_pagination() {
    let (db, tenant_id, _) = setup().await;
    let repo = SurrealServiceAccountRepository::new(db);

    for i in 0..5 {
        repo.create(CreateServiceAccount {
            tenant_id,
            name: format!("sa-{i}"),
            description: None,
        })
        .await
        .unwrap();
    }

    let page1 = repo
        .list(
            tenant_id,
            Pagination {
                offset: 0,
                limit: 3,
                search: None,
            },
        )
        .await
        .unwrap();

    assert_eq!(page1.items.len(), 3);
    assert_eq!(page1.total, 5);
}

#[tokio::test]
async fn rotate_secret() {
    let (db, tenant_id, _) = setup().await;
    let repo = SurrealServiceAccountRepository::new(db);

    let (sa, original_secret) = repo
        .create(CreateServiceAccount {
            tenant_id,
            name: "rotate-test".into(),
            description: None,
        })
        .await
        .unwrap();

    let new_secret = repo.rotate_secret(tenant_id, sa.id).await.unwrap();
    assert_ne!(new_secret, original_secret);

    // Verify the new hash matches the new secret.
    let fetched = repo.get_by_id(tenant_id, sa.id).await.unwrap();
    assert_eq!(fetched.client_secret_hash, hash_client_secret(&new_secret));
    assert!(
        fetched.client_secret_hash.starts_with(V2_PREFIX),
        "a rotated secret must also be stored in the keyed scheme (OBS-1)"
    );

    // Old secret should no longer match.
    assert_ne!(
        fetched.client_secret_hash,
        hash_client_secret(&original_secret)
    );
}

/// #1112: a rotation on a replica whose clock is behind keeps the later cut-off
/// of the rotation before, or the tokens that one ended would be good again.
#[tokio::test]
async fn a_rotation_never_moves_the_cut_off_back() {
    let (db, tenant_id, _) = setup().await;
    let repo = SurrealServiceAccountRepository::new(db.clone());
    let sa = service_account(&repo, tenant_id).await;
    let cut_off = async || {
        let account = repo.get_by_id(tenant_id, sa).await.unwrap();
        account.tokens_valid_after.expect("rotated")
    };

    repo.rotate_secret(tenant_id, sa).await.unwrap();
    let first = cut_off().await;
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    repo.rotate_secret(tenant_id, sa).await.unwrap();
    assert!(cut_off().await > first, "a later rotation moves it on");

    let ahead = Utc::now() + Duration::seconds(30);
    db.query("UPDATE type::record('service_account', $id) SET tokens_valid_after = $ahead")
        .bind(("id", sa.to_string()))
        .bind(("ahead", ahead))
        .await
        .unwrap()
        .check()
        .unwrap();
    repo.rotate_secret(tenant_id, sa).await.unwrap();
    assert_eq!(cut_off().await, ahead);
}

/// #1112: a rotation that is slow to commit still ends what a sign-in with the
/// old secret can issue until then: one that read the account just before the
/// commit issues for another half second.
#[tokio::test]
async fn a_slow_rotation_covers_the_sign_ins_until_its_commit() {
    let (db, tenant_id, _) = setup().await;
    let repo = SurrealServiceAccountRepository::new(db.clone());
    let sa = service_account(&repo, tenant_id).await;
    // Runs in the transaction of the rotation's own write.
    db.query(
        "DEFINE EVENT slow ON TABLE service_account \
         WHEN $before.client_secret_hash != $after.client_secret_hash \
         THEN { sleep(1200ms) }",
    )
    .await
    .unwrap()
    .check()
    .unwrap();

    let started = Utc::now();
    repo.rotate_secret(tenant_id, sa).await.unwrap();
    let returned = Utc::now();
    assert!(returned - started > Duration::seconds(1), "the slow write");
    let account = repo.get_by_id(tenant_id, sa).await.unwrap();
    let covered = account.tokens_valid_after.expect("rotated") - returned;
    assert!(covered > Duration::milliseconds(500), "{covered}");
}

/// A new service account of `tenant_id`.
async fn service_account(
    repo: &SurrealServiceAccountRepository<surrealdb::engine::local::Db>,
    tenant_id: uuid::Uuid,
) -> uuid::Uuid {
    repo.create(CreateServiceAccount {
        tenant_id,
        name: "rotated".into(),
        description: None,
    })
    .await
    .unwrap()
    .0
    .id
}

#[tokio::test]
async fn verify_client_secret_hash() {
    let (db, tenant_id, _) = setup().await;
    let repo = SurrealServiceAccountRepository::new(db);

    let (sa, raw_secret) = repo
        .create(CreateServiceAccount {
            tenant_id,
            name: "hash-test".into(),
            description: None,
        })
        .await
        .unwrap();

    // The stored hash should match hashing the raw secret...
    assert_eq!(sa.client_secret_hash, hash_client_secret(&raw_secret));
    // ...and it must be stored in the current (v2) scheme, not the legacy
    // unsalted SHA-256 one (OBS-1).
    assert!(
        sa.client_secret_hash.starts_with(V2_PREFIX),
        "new service accounts must be stored in the keyed scheme: {}",
        sa.client_secret_hash
    );
    let hasher = client_secret::global().unwrap();
    assert_eq!(
        hasher.verify(&raw_secret, &sa.client_secret_hash),
        ClientSecretVerdict::Match,
        "a freshly created secret must verify with no migration"
    );
    assert_eq!(
        hasher.verify("wrong", &sa.client_secret_hash),
        ClientSecretVerdict::Mismatch
    );
}

// ---------------------------------------------------------------------------
// Session tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn create_and_get_session() {
    let (db, tenant_id, user_id) = setup().await;
    let repo = SurrealSessionRepository::new(db);

    let expires = Utc::now() + Duration::hours(1);
    let session = repo
        .create(CreateSession {
            tenant_id,
            user_id,
            token_hash: "abc123hash".into(),
            ip_address: Some("127.0.0.1".into()),
            user_agent: Some("TestAgent/1.0".into()),
            expires_at: expires,
            authenticated_at: Utc::now(),
            amr: vec![],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap();

    assert_eq!(session.tenant_id, tenant_id);
    assert_eq!(session.user_id, user_id);
    assert_eq!(session.token_hash, "abc123hash");
    assert_eq!(session.ip_address.as_deref(), Some("127.0.0.1"));

    let fetched = repo.get_by_id(tenant_id, session.id).await.unwrap();
    assert_eq!(fetched.id, session.id);
}

#[tokio::test]
async fn get_by_token_hash() {
    let (db, tenant_id, user_id) = setup().await;
    let repo = SurrealSessionRepository::new(db);

    let expires = Utc::now() + Duration::hours(1);
    let session = repo
        .create(CreateSession {
            tenant_id,
            user_id,
            token_hash: "unique_token_hash".into(),
            ip_address: None,
            user_agent: None,
            expires_at: expires,
            authenticated_at: Utc::now(),
            amr: vec![],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap();

    let fetched = repo
        .get_by_token_hash(tenant_id, "unique_token_hash")
        .await
        .unwrap();
    assert_eq!(fetched.id, session.id);
}

#[tokio::test]
async fn invalidate_session() {
    let (db, tenant_id, user_id) = setup().await;
    let repo = SurrealSessionRepository::new(db);

    let expires = Utc::now() + Duration::hours(1);
    let session = repo
        .create(CreateSession {
            tenant_id,
            user_id,
            token_hash: "to_invalidate".into(),
            ip_address: None,
            user_agent: None,
            expires_at: expires,
            authenticated_at: Utc::now(),
            amr: vec![],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap();

    repo.invalidate(tenant_id, session.id).await.unwrap();

    let result = repo.get_by_id(tenant_id, session.id).await;
    assert!(result.is_err(), "invalidated session should not be found");
}

#[tokio::test]
async fn invalidate_user_sessions() {
    let (db, tenant_id, user_id) = setup().await;
    let repo = SurrealSessionRepository::new(db);

    let expires = Utc::now() + Duration::hours(1);
    for i in 0..3 {
        repo.create(CreateSession {
            tenant_id,
            user_id,
            token_hash: format!("session_{i}"),
            ip_address: None,
            user_agent: None,
            expires_at: expires,
            authenticated_at: Utc::now(),
            amr: vec![],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap();
    }

    repo.invalidate_user_sessions(tenant_id, user_id)
        .await
        .unwrap();

    // All sessions for this user should be gone.
    let result = repo.get_by_token_hash(tenant_id, "session_0").await;
    assert!(result.is_err());
    let result = repo.get_by_token_hash(tenant_id, "session_1").await;
    assert!(result.is_err());
    let result = repo.get_by_token_hash(tenant_id, "session_2").await;
    assert!(result.is_err());
}

#[tokio::test]
async fn cleanup_expired() {
    let (db, tenant_id, user_id) = setup().await;
    let repo = SurrealSessionRepository::new(db);

    // Create 2 expired sessions and 1 valid session.
    let past = Utc::now() - Duration::hours(1);
    let future = Utc::now() + Duration::hours(1);

    for i in 0..2 {
        repo.create(CreateSession {
            tenant_id,
            user_id,
            token_hash: format!("expired_{i}"),
            ip_address: None,
            user_agent: None,
            expires_at: past,
            authenticated_at: Utc::now(),
            amr: vec![],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap();
    }

    let valid = repo
        .create(CreateSession {
            tenant_id,
            user_id,
            token_hash: "valid_session".into(),
            ip_address: None,
            user_agent: None,
            expires_at: future,
            authenticated_at: Utc::now(),
            amr: vec![],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap();

    let deleted = repo.cleanup_expired(tenant_id).await.unwrap();
    assert_eq!(deleted, 2);

    // The valid session should still exist.
    let fetched = repo.get_by_id(tenant_id, valid.id).await.unwrap();
    assert_eq!(fetched.token_hash, "valid_session");
}
