//! Integration tests for `RefreshTokenRepository::revoke_all_for_user`.
//!
//! Verifies user-wide revocation, cross-user isolation, and idempotency.

use axiam_core::models::oauth2_client::{CreateDeviceGrant, CreateRefreshToken};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::CreateUser;
use axiam_core::repository::{
    DeviceGrantRepository, OrganizationRepository, RefreshTokenRepository, TenantRepository,
    UserRepository,
};
use axiam_db::repository::{
    SurrealDeviceGrantRepository, SurrealOrganizationRepository, SurrealRefreshTokenRepository,
    SurrealTenantRepository, SurrealUserRepository,
};
use chrono::{Duration, Utc};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

/// Spin up in-memory DB and run migrations; create org + tenant + 2 users.
async fn setup() -> (
    Surreal<surrealdb::engine::local::Db>,
    uuid::Uuid, // tenant_id
    uuid::Uuid, // user_id_u
    uuid::Uuid, // user_id_v
) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org = org_repo
        .create(CreateOrganization {
            name: "Test Org".into(),
            slug: "test-org-rra".into(),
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
            slug: "test-tenant-rra".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let user_repo = SurrealUserRepository::new(db.clone());
    let u = user_repo
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "user-u-rra".into(),
            email: "u-rra@example.com".into(),
            password: "pass".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let v = user_repo
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "user-v-rra".into(),
            email: "v-rra@example.com".into(),
            password: "pass".into(),
            metadata: None,
        })
        .await
        .unwrap();

    (db, tenant.id, u.id, v.id)
}

/// Helper: insert a refresh token for a user and return its hash.
async fn insert_token(
    repo: &SurrealRefreshTokenRepository<surrealdb::engine::local::Db>,
    tenant_id: Uuid,
    user_id: Uuid,
) -> String {
    let hash = Uuid::new_v4().to_string();
    repo.create(CreateRefreshToken {
        tenant_id,
        user_id: Some(user_id),
        token_hash: hash.clone(),
        client_id: "test-client".into(),
        scopes: vec![],
        session_id: None,
        requested_userinfo_claims: Vec::new(),
        dpop_jkt: None,
        expires_at: Utc::now() + Duration::days(30),
        resource: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        lineage_id: None,
        family_id: None,
        approved_singly: false,
    })
    .await
    .unwrap();
    hash
}

// ---------------------------------------------------------------------------
// Test: revoke_all_for_user revokes U's tokens, leaves V's alone
// ---------------------------------------------------------------------------

#[tokio::test]
async fn oauth2_revoke_all_for_user() {
    let (db, tenant_id, user_u, user_v) = setup().await;
    let repo = SurrealRefreshTokenRepository::new(db);

    let _hash_u1 = insert_token(&repo, tenant_id, user_u).await;
    let _hash_u2 = insert_token(&repo, tenant_id, user_u).await;
    let hash_v = insert_token(&repo, tenant_id, user_v).await;

    // Revoke all for U.
    let count = repo.revoke_all_for_user(tenant_id, user_u).await.unwrap();
    assert_eq!(count, 2, "should have revoked 2 tokens for user U");

    // V's token should still be valid (not revoked).
    let v_token = repo.get_by_token_hash(tenant_id, &hash_v).await;
    assert!(v_token.is_ok(), "user V's token should still be valid");
}

// ---------------------------------------------------------------------------
// Test: second call returns 0 (idempotent)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn oauth2_revoke_all_idempotent() {
    let (db, tenant_id, user_u, _user_v) = setup().await;
    let repo = SurrealRefreshTokenRepository::new(db);

    insert_token(&repo, tenant_id, user_u).await;

    // First call revokes the token.
    let first = repo.revoke_all_for_user(tenant_id, user_u).await.unwrap();
    assert_eq!(first, 1);

    // Second call — all tokens already revoked — returns 0.
    let second = repo.revoke_all_for_user(tenant_id, user_u).await.unwrap();
    assert_eq!(
        second, 0,
        "second call should be idempotent (no newly-revoked tokens)"
    );
}

// ---------------------------------------------------------------------------
// TA-07: the device grants of the user, or of the tenant, go first
// ---------------------------------------------------------------------------

/// A device grant that `user_id` approved; returns the hash of its code.
async fn approved_device_grant(
    repo: &SurrealDeviceGrantRepository<surrealdb::engine::local::Db>,
    tenant_id: Uuid,
    user_id: Uuid,
) -> String {
    let hash = Uuid::new_v4().to_string();
    let user_code = hash[..8].to_uppercase();
    repo.create(CreateDeviceGrant {
        tenant_id,
        client_id: "tv".into(),
        device_code_hash: hash.clone(),
        user_code: user_code.clone(),
        scopes: vec![],
        expires_at: Utc::now() + Duration::minutes(10),
        interval_secs: 5,
        resource: None,
    })
    .await
    .unwrap();
    assert!(
        repo.decide(tenant_id, &user_code, true, user_id)
            .await
            .unwrap()
    );
    hash
}

#[tokio::test]
async fn ta07_a_revocation_deletes_the_device_grants_in_its_scope() {
    let (db, tenant_id, user_u, user_v) = setup().await;
    let tokens = SurrealRefreshTokenRepository::new(db.clone());
    let devices = SurrealDeviceGrantRepository::new(db);
    let of_u = approved_device_grant(&devices, tenant_id, user_u).await;
    let of_v = approved_device_grant(&devices, tenant_id, user_v).await;
    let elsewhere = Uuid::new_v4();
    let of_other_tenant = approved_device_grant(&devices, elsewhere, user_u).await;
    let exists = async |tenant, hash: &str| {
        devices
            .get_by_device_code_hash(tenant, hash)
            .await
            .unwrap()
            .is_some()
    };

    tokens.revoke_all_for_user(tenant_id, user_u).await.unwrap();
    assert!(!exists(tenant_id, &of_u).await);
    assert!(exists(tenant_id, &of_v).await, "another user's stays");

    tokens.revoke_all_for_tenant(tenant_id).await.unwrap();
    assert!(!exists(tenant_id, &of_v).await);
    assert!(
        exists(elsewhere, &of_other_tenant).await,
        "another tenant's stays"
    );
}

// ---------------------------------------------------------------------------
// TA-08 (N-097): a revocation outlasts a write conflict
// ---------------------------------------------------------------------------

/// Every write to a refresh token conflicts for the next 150 ms, as it does
/// while another transaction that wrote the same rows is being committed.
async fn conflict_for_a_moment(db: &Surreal<surrealdb::engine::local::Db>) {
    let until = (Utc::now() + Duration::milliseconds(150)).to_rfc3339();
    db.query(format!(
        "DEFINE EVENT OVERWRITE ta08_conflict ON TABLE oauth2_refresh_token \
         WHEN time::now() < d'{until}' \
         THEN {{ THROW 'Transaction conflict: This transaction can be retried' }}"
    ))
    .await
    .unwrap()
    .check()
    .unwrap();
}

#[tokio::test]
async fn ta08_every_bulk_revocation_is_retried_on_a_write_conflict() {
    let (db, tenant_id, user_id, _) = setup().await;
    let repo = SurrealRefreshTokenRepository::new(db.clone());
    for which in ["user", "client", "session", "lineage", "tenant"] {
        let _ = db
            .query("REMOVE EVENT ta08_conflict ON TABLE oauth2_refresh_token")
            .await;
        let session_id = Uuid::new_v4();
        let hash = insert_token(&repo, tenant_id, user_id).await;
        db.query("UPDATE oauth2_refresh_token SET session_id = $s WHERE token_hash = $h")
            .bind(("s", session_id.to_string()))
            .bind(("h", hash.clone()))
            .await
            .unwrap()
            .check()
            .unwrap();
        conflict_for_a_moment(&db).await;
        let revoked = match which {
            "user" => repo.revoke_all_for_user(tenant_id, user_id).await,
            "client" => repo.revoke_all_for_client(tenant_id, "test-client").await,
            "session" => repo.revoke_all_for_session(tenant_id, session_id).await,
            "lineage" => {
                repo.revoke_all_for_lineage(tenant_id, session_id, session_id)
                    .await
            }
            _ => repo.revoke_all_for_tenant(tenant_id).await,
        };
        assert_eq!(revoked.map_err(|e| e.to_string()), Ok(1), "{which}");
        assert!(
            repo.get_by_token_hash(tenant_id, &hash).await.is_err(),
            "{which}"
        );
    }
}

/// The retirement at a rotation too: the loser of a race then reads "already
/// retired" and not a datastore error.
#[tokio::test]
async fn ta08_a_retirement_is_retried_on_a_write_conflict() {
    let (db, tenant_id, user_id, _) = setup().await;
    let repo = SurrealRefreshTokenRepository::new(db.clone());
    for which in ["revoke", "revoke_rotated", "supersede"] {
        let _ = db
            .query("REMOVE EVENT ta08_conflict ON TABLE oauth2_refresh_token")
            .await;
        let hash = insert_token(&repo, tenant_id, user_id).await;
        conflict_for_a_moment(&db).await;
        let done = match which {
            "revoke" => repo.revoke(tenant_id, &hash).await,
            "revoke_rotated" => repo.revoke_rotated(tenant_id, &hash).await,
            _ => repo.supersede(tenant_id, &hash, Utc::now()).await,
        };
        assert_eq!(done.map_err(|e| e.to_string()), Ok(()), "{which}");
        assert!(repo.get_by_token_hash(tenant_id, &hash).await.is_err());
    }
}

// ---------------------------------------------------------------------------
// TA-08: the family of a grant without a session
// ---------------------------------------------------------------------------

/// A family is one grant of one client; a rotation stays in it, and a token of
/// a session is in none.
#[tokio::test]
async fn ta08_a_family_is_one_grant() {
    let (db, tenant_id, user_id, other_user) = setup().await;
    let repo = SurrealRefreshTokenRepository::new(db.clone());
    let read = async |hash: &str| repo.get_by_token_hash(tenant_id, hash).await;

    let first = read(&insert_token(&repo, tenant_id, user_id).await)
        .await
        .unwrap();
    let second = read(&insert_token(&repo, tenant_id, user_id).await)
        .await
        .unwrap();
    assert!(first.family_id.is_some());
    assert_ne!(first.family_id, second.family_id);
    assert_eq!(repo.revoke_family(&first).await.unwrap(), 1);
    assert_eq!(repo.revoke_family(&first).await.unwrap(), 0);
    assert!(read(&second.token_hash).await.is_ok());

    // Rows of 1.9.0, of two users, two clients and a session.
    let theirs = insert_token(&repo, tenant_id, other_user).await;
    let elsewhere = insert_token(&repo, tenant_id, user_id).await;
    let in_a_session = insert_token(&repo, tenant_id, user_id).await;
    db.query(
        "UPDATE oauth2_refresh_token UNSET family_id; \
         UPDATE oauth2_refresh_token SET client_id = 'other' WHERE token_hash = $elsewhere; \
         UPDATE oauth2_refresh_token SET session_id = $sid WHERE token_hash = $in_a_session",
    )
    .bind(("elsewhere", elsewhere.clone()))
    .bind(("in_a_session", in_a_session.clone()))
    .bind(("sid", Uuid::new_v4().to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();
    let old = read(&second.token_hash).await.unwrap();
    assert_eq!(old.family_id, Some(user_id));
    assert_eq!(read(&in_a_session).await.unwrap().family_id, None);
    assert_eq!(repo.revoke_family(&old).await.unwrap(), 1);
    assert!(read(&second.token_hash).await.is_err());
    for kept in [&theirs, &elsewhere, &in_a_session] {
        assert!(read(kept).await.is_ok());
    }
    assert_eq!(
        repo.revoke_family(&read(&in_a_session).await.unwrap())
            .await
            .unwrap(),
        0
    );

    // A replay is something a client can cause: it must not read every token
    // of the client.
    let mut plan = db
        .query(
            "EXPLAIN UPDATE oauth2_refresh_token WITH INDEX idx_refresh_token_family \
             SET revoked = true WHERE tenant_id = 't' AND family_id = 'f' \
               AND client_id = 'c' AND revoked = false",
        )
        .await
        .unwrap();
    let plan: Option<String> = plan.take(0).unwrap();
    let plan = plan.expect("a plan");
    assert!(
        plan.contains("index: idx_refresh_token_family, access: ['t', 'f']"),
        "{plan}"
    );
}

// ---------------------------------------------------------------------------
// TA-19: what one user granted to one client
// ---------------------------------------------------------------------------

/// Codes, device grants, CIBA requests and refresh tokens of exactly this
/// tenant, user and client end; each of the three keys spares its neighbour.
#[tokio::test]
async fn ta19_a_withdrawal_ends_one_users_grants_to_one_client() {
    let (db, tenant_id, user_id, other_user) = setup().await;
    let repo = SurrealRefreshTokenRepository::new(db.clone());
    const TABLES: [&str; 4] = [
        "oauth2_auth_code",
        "device_grant",
        "ciba_request",
        "oauth2_refresh_token",
    ];
    // The four tables need nothing of each other here, so bare rows do.
    for table in &TABLES[..3] {
        db.query(format!("REMOVE TABLE {table}")).await.unwrap();
    }
    let elsewhere = Uuid::new_v4();
    for (tenant, user, client) in [
        (tenant_id, user_id, "app"),
        (tenant_id, other_user, "app"),
        (tenant_id, user_id, "other-app"),
        (elsewhere, user_id, "app"),
    ] {
        let hash = insert_token(&repo, tenant, user).await;
        db.query(
            "UPDATE oauth2_refresh_token SET client_id = $c WHERE token_hash = $h; \
             FOR $table IN ['oauth2_auth_code', 'device_grant', 'ciba_request'] { \
                 CREATE type::table($table) SET \
                     tenant_id = $t, user_id = $u, client_id = $c; \
             }",
        )
        .bind(("h", hash))
        .bind(("t", tenant.to_string()))
        .bind(("u", user.to_string()))
        .bind(("c", client))
        .await
        .unwrap()
        .check()
        .unwrap();
    }

    let revoke = || repo.revoke_all_for_user_and_client(tenant_id, user_id, "app");
    conflict_for_a_moment(&db).await;
    assert_eq!(revoke().await.unwrap(), 1, "also against a write conflict");
    assert_eq!(revoke().await.unwrap(), 0, "idempotent");

    for table in TABLES {
        let mut left = db
            .query(format!(
                "SELECT VALUE [tenant_id, user_id, client_id] FROM {table} \
                 WHERE revoked != true"
            ))
            .await
            .unwrap();
        let left: Vec<Vec<String>> = left.take(0).unwrap();
        assert_eq!(left.len(), 3, "{table}");
        let ended = vec![tenant_id.to_string(), user_id.to_string(), "app".into()];
        assert!(!left.contains(&ended), "{table}");
    }
}

/// Who approved the grant survives storage. A row from before v162 reads as a
/// device grant if it names no session, and otherwise as one that needs a
/// consent.
#[tokio::test]
async fn ta19_a_row_from_before_v162_is_read_by_its_session() {
    let (db, tenant_id, user_id, _) = setup().await;
    let repo = SurrealRefreshTokenRepository::new(db.clone());
    let hash = insert_token(&repo, tenant_id, user_id).await;
    for (stored, session, expected) in [
        ("true", "'0190a000-0000-7000-8000-000000000001'", true),
        ("false", "NONE", false),
        ("NONE", "NONE", true),
        ("NONE", "'0190a000-0000-7000-8000-000000000001'", false),
    ] {
        db.query(format!(
            "UPDATE oauth2_refresh_token SET approved_singly = {stored}, session_id = {session}"
        ))
        .await
        .unwrap()
        .check()
        .unwrap();
        let row = repo.get_by_token_hash(tenant_id, &hash).await.unwrap();
        assert_eq!(row.approved_singly, expected, "{stored}, {session}");
    }
}
