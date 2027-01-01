//! Integration tests for `SurrealFederationLoginStateRepository`.
//!
//! Covers insert + consume semantics, expiry enforcement, single-use
//! guarantee, cleanup_expired, and duplicate-state rejection (D-24).

use axiam_core::error::AxiamError;
use axiam_core::repository::{FederationLoginState, FederationLoginStateRepository};
use axiam_db::repository::SurrealFederationLoginStateRepository;
use chrono::{Duration, Utc};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

/// Spin up an in-memory SurrealDB and run migrations.
async fn setup() -> Surreal<surrealdb::engine::local::Db> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

fn fresh_row() -> FederationLoginState {
    FederationLoginState {
        state: Uuid::new_v4().to_string(),
        nonce: Uuid::new_v4().to_string(),
        tenant_id: Uuid::new_v4(),
        federation_config_id: Uuid::new_v4(),
        redirect_uri: "https://app.example.com/callback".into(),
        expires_at: Utc::now() + Duration::minutes(10),
        request_id: String::new(),
        code_verifier: None,
        idp_redirect_uri: None,
        browser_binding_hash: None,
        reauthenticate_after: None,
        link_user_id: None,
        purpose: None,
        step_up_link_id: None,
        lineage_id: None,
    }
}

// ---------------------------------------------------------------------------
// Test: insert + consume returns the same row; second consume returns None
// ---------------------------------------------------------------------------

#[tokio::test]
async fn insert_then_consume_returns_row_second_consume_returns_none() {
    let db = setup().await;
    let repo = SurrealFederationLoginStateRepository::new(db);

    let row = fresh_row();
    let state = row.state.clone();

    repo.insert(&row).await.expect("insert should succeed");

    let consumed = repo
        .consume_by_state(&state)
        .await
        .expect("first consume should not error")
        .expect("first consume should return Some");

    assert_eq!(consumed.state, state);
    assert_eq!(consumed.nonce, row.nonce);
    assert_eq!(consumed.tenant_id, row.tenant_id);
    assert_eq!(consumed.federation_config_id, row.federation_config_id);
    assert_eq!(consumed.redirect_uri, row.redirect_uri);

    // Second consume must return None (row was deleted).
    let second = repo
        .consume_by_state(&state)
        .await
        .expect("second consume should not error");
    assert!(
        second.is_none(),
        "second consume must return None (single-use)"
    );
}

// ---------------------------------------------------------------------------
// Test: expired row → consume returns None AND row is deleted
// ---------------------------------------------------------------------------

#[tokio::test]
async fn expired_row_consume_returns_none_and_row_is_deleted() {
    let db = setup().await;
    let repo = SurrealFederationLoginStateRepository::new(db);

    let mut row = fresh_row();
    row.expires_at = Utc::now() - Duration::seconds(1); // already expired
    let state = row.state.clone();

    repo.insert(&row).await.expect("insert expired row");

    let result = repo
        .consume_by_state(&state)
        .await
        .expect("consume should not error on expired row");
    assert!(result.is_none(), "expired row should return None");

    // Row must be gone — re-insert with the same state must succeed.
    let mut fresh = fresh_row();
    fresh.state = state.clone();
    repo.insert(&fresh)
        .await
        .expect("re-insert after expire+delete should succeed");
}

// ---------------------------------------------------------------------------
// Test: cleanup_expired deletes expired rows and leaves fresh ones
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cleanup_expired_deletes_one_expired_leaves_one_fresh() {
    let db = setup().await;
    let repo = SurrealFederationLoginStateRepository::new(db);

    let mut expired = fresh_row();
    expired.expires_at = Utc::now() - Duration::hours(1);
    let expired_state = expired.state.clone();

    let fresh = fresh_row();
    let fresh_state = fresh.state.clone();

    repo.insert(&expired).await.expect("insert expired row");
    repo.insert(&fresh).await.expect("insert fresh row");

    let deleted = repo
        .cleanup_expired()
        .await
        .expect("cleanup_expired failed");
    assert_eq!(deleted, 1, "expected 1 expired row deleted, got {deleted}");

    // Fresh row still consumable.
    let result = repo
        .consume_by_state(&fresh_state)
        .await
        .expect("consume fresh row");
    assert!(result.is_some(), "fresh row should still be present");

    // Expired row should be gone — re-insert must succeed.
    let mut re = fresh_row();
    re.state = expired_state;
    repo.insert(&re)
        .await
        .expect("re-insert of expired state should succeed after cleanup");
}

// ---------------------------------------------------------------------------
// Test: duplicate state value → AlreadyExists error
// ---------------------------------------------------------------------------

#[tokio::test]
async fn duplicate_state_returns_already_exists() {
    let db = setup().await;
    let repo = SurrealFederationLoginStateRepository::new(db);

    let row = fresh_row();
    let mut dup = fresh_row();
    dup.state = row.state.clone(); // same state, different record ID

    repo.insert(&row)
        .await
        .expect("first insert should succeed");

    let err = repo
        .insert(&dup)
        .await
        .expect_err("duplicate state should fail");

    assert!(
        matches!(err, AxiamError::AlreadyExists { .. }),
        "expected AlreadyExists, got: {err:?}"
    );
}

/// H-134 — a row's purpose, the link it steps up at and the session that
/// started it come back as they were written.
#[tokio::test]
async fn a_step_up_row_keeps_its_purpose_link_and_session() {
    let repo = SurrealFederationLoginStateRepository::new(setup().await);
    let row = FederationLoginState {
        link_user_id: Some(Uuid::new_v4()),
        purpose: Some(axiam_core::repository::LOGIN_STATE_LINK_STEP_UP.into()),
        step_up_link_id: Some(Uuid::new_v4()),
        lineage_id: Some(Uuid::new_v4()),
        ..fresh_row()
    };
    repo.insert(&row).await.unwrap();
    let read = repo.consume_by_state(&row.state).await.unwrap().unwrap();
    assert_eq!(read.purpose, row.purpose);
    assert_eq!(read.step_up_link_id, row.step_up_link_id);
    assert_eq!(read.lineage_id, row.lineage_id);
}

/// F1 — a row with a purpose does not name its account where 1.7.1 looks: the
/// column holds the nil UUID, so that release takes the row neither for a
/// link of the account nor for a sign-in. The account comes back all the same.
#[tokio::test]
async fn a_row_with_a_purpose_names_its_account_in_a_column_of_its_own() {
    use axiam_core::repository::{LOGIN_STATE_LINK_STEP_UP, LOGIN_STATE_NATIVE_LINK};

    let db = setup().await;
    let repo = SurrealFederationLoginStateRepository::new(db.clone());
    let account = Uuid::new_v4();
    for (purpose, stored) in [
        (Some(LOGIN_STATE_LINK_STEP_UP), Uuid::nil()),
        (Some(LOGIN_STATE_NATIVE_LINK), Uuid::nil()),
        (None, account),
    ] {
        let row = FederationLoginState {
            link_user_id: Some(account),
            purpose: purpose.map(Into::into),
            ..fresh_row()
        };
        repo.insert(&row).await.unwrap();
        let mut res = db
            .query("SELECT VALUE link_user_id FROM federation_login_state")
            .await
            .unwrap();
        let named: Vec<String> = res.take(0).unwrap();
        assert_eq!(named, [stored.to_string()], "{purpose:?}");
        let read = repo.consume_by_state(&row.state).await.unwrap().unwrap();
        assert_eq!(read.link_user_id, Some(account), "{purpose:?}");
    }
}

/// F1 — a row whose account is missing or nil belongs to nobody.
#[tokio::test]
async fn a_row_without_its_account_belongs_to_nobody() {
    let db = setup().await;
    let repo = SurrealFederationLoginStateRepository::new(db.clone());
    for (purpose, stored) in [
        (
            Some(axiam_core::repository::LOGIN_STATE_LINK_STEP_UP),
            "NONE",
        ),
        (
            Some(axiam_core::repository::LOGIN_STATE_LINK_STEP_UP),
            "'00000000-0000-0000-0000-000000000000'",
        ),
    ] {
        let row = FederationLoginState {
            link_user_id: Some(Uuid::new_v4()),
            purpose: purpose.map(Into::into),
            ..fresh_row()
        };
        repo.insert(&row).await.unwrap();
        db.query(format!(
            "UPDATE federation_login_state SET purpose_user_id = {stored}"
        ))
        .await
        .unwrap()
        .check()
        .unwrap();
        let read = repo.consume_by_state(&row.state).await.unwrap().unwrap();
        assert_eq!(read.link_user_id, None, "{stored}");
        assert_eq!(read.purpose, row.purpose, "{stored}");
    }
}

// ---------------------------------------------------------------------------
// Test: a lookup (T-65) answers the same row and leaves it to be consumed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_lookup_leaves_the_row_and_finds_no_expired_one() {
    let repo = SurrealFederationLoginStateRepository::new(setup().await);
    let mut row = fresh_row();
    row.idp_redirect_uri = Some("https://app.example.com/callback/own".into());
    repo.insert(&row).await.unwrap();
    for _ in 0..2 {
        let found = repo.find_by_state(&row.state).await.unwrap().unwrap();
        assert_eq!(found.federation_config_id, row.federation_config_id);
        assert_eq!(found.idp_redirect_uri, row.idp_redirect_uri);
    }
    assert!(repo.consume_by_state(&row.state).await.unwrap().is_some());
    assert!(repo.find_by_state(&row.state).await.unwrap().is_none());

    let mut expired = fresh_row();
    expired.expires_at = Utc::now() - Duration::seconds(1);
    repo.insert(&expired).await.unwrap();
    assert!(repo.find_by_state(&expired.state).await.unwrap().is_none());
}
