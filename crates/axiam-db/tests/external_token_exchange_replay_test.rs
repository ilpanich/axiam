//! Integration tests for `SurrealExternalTokenReplayRepository` (H-092): the
//! external token exchange's single-use store.

use axiam_core::error::AxiamError;
use axiam_core::repository::ExternalTokenReplayRepository;
use axiam_db::SurrealExternalTokenReplayRepository;
use chrono::{Duration, Utc};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

mod common;

async fn setup() -> Surreal<surrealdb::engine::local::Db> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

/// A hex digest-shaped value; the store never sees a token.
fn hash(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

const TENANT: Uuid = Uuid::from_u128(1);
const GOOGLE: &str = "https://accounts.google.com";
const APPLE: &str = "https://appleid.apple.com";

#[tokio::test]
async fn a_second_insert_of_the_same_token_hash_is_a_replay() {
    let repo = SurrealExternalTokenReplayRepository::new(setup().await);
    let exp = Utc::now() + Duration::minutes(5);

    repo.insert_subject_token(TENANT, GOOGLE, &hash(1), exp)
        .await
        .expect("first sighting is recorded");
    let err = repo
        .insert_subject_token(TENANT, GOOGLE, &hash(1), exp)
        .await
        .expect_err("second sighting is refused");
    assert!(matches!(err, AxiamError::ReplayDetected), "{err:?}");
}

/// The key is the tenant, the issuer and the token together.
#[tokio::test]
async fn another_tenant_issuer_or_token_is_another_row() {
    let repo = SurrealExternalTokenReplayRepository::new(setup().await);
    let exp = Utc::now() + Duration::minutes(5);
    let other_tenant = Uuid::from_u128(2);

    for (tenant, issuer, token) in [
        (TENANT, GOOGLE, hash(2)),
        (other_tenant, GOOGLE, hash(2)),
        (TENANT, APPLE, hash(2)),
        (TENANT, GOOGLE, hash(3)),
    ] {
        repo.insert_subject_token(tenant, issuer, &token, exp)
            .await
            .expect("a pair of its own");
    }
    assert!(matches!(
        repo.insert_subject_token(TENANT, GOOGLE, &hash(2), exp)
            .await,
        Err(AxiamError::ReplayDetected)
    ));
}

/// On `surrealkv`, the engine production runs (see `tests/common`).
#[tokio::test]
async fn concurrent_inserts_of_one_token_have_exactly_one_winner() {
    const RACERS: usize = 8;
    let db = common::serialising_db().await;
    let repo = SurrealExternalTokenReplayRepository::new(db.handle());
    let exp = Utc::now() + Duration::minutes(5);

    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(RACERS));
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..RACERS {
        let repo = repo.clone();
        let barrier = std::sync::Arc::clone(&barrier);
        set.spawn(async move {
            barrier.wait().await;
            repo.insert_subject_token(TENANT, GOOGLE, &hash(4), exp)
                .await
        });
    }
    let mut wins = 0;
    while let Some(result) = set.join_next().await {
        match result.unwrap() {
            Ok(()) => wins += 1,
            Err(AxiamError::ReplayDetected) => {}
            Err(other) => panic!("a loser is a replay, not an error: {other:?}"),
        }
    }
    assert_eq!(wins, 1, "one presentation wins, every other is refused");
}

#[tokio::test]
async fn the_sweep_removes_only_expired_rows() {
    let repo = SurrealExternalTokenReplayRepository::new(setup().await);

    repo.insert_subject_token(TENANT, GOOGLE, &hash(5), Utc::now() - Duration::hours(1))
        .await
        .unwrap();
    repo.insert_subject_token(TENANT, GOOGLE, &hash(6), Utc::now() + Duration::minutes(5))
        .await
        .unwrap();

    assert_eq!(repo.cleanup_expired().await.unwrap(), 1);
    assert!(matches!(
        repo.insert_subject_token(TENANT, GOOGLE, &hash(6), Utc::now() + Duration::minutes(5))
            .await,
        Err(AxiamError::ReplayDetected)
    ));
    repo.insert_subject_token(TENANT, GOOGLE, &hash(5), Utc::now() + Duration::minutes(5))
        .await
        .expect("the expired row is gone");
    assert_eq!(repo.cleanup_expired().await.unwrap(), 0);
}
