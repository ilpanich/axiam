//! H-063: ending an initial access token, against a real SurrealDB engine.

mod common;

use axiam_core::models::oauth2_registration_token::{
    CreateOAuth2RegistrationToken, OAuth2RegistrationToken, RegistrationTokenRevocation,
};
use axiam_core::repository::OAuth2RegistrationTokenRepository;
use axiam_db::repository::SurrealOAuth2RegistrationTokenRepository;
use chrono::{Duration, Utc};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

type Repo = SurrealOAuth2RegistrationTokenRepository<Db>;

async fn setup() -> Repo {
    setup_with_db().await.0
}

async fn setup_with_db() -> (Repo, Surreal<Db>) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    (
        SurrealOAuth2RegistrationTokenRepository::new(db.clone()),
        db,
    )
}

async fn mint(repo: &Repo, tenant_id: Uuid) -> OAuth2RegistrationToken {
    repo.create(CreateOAuth2RegistrationToken {
        tenant_id,
        name: "h063".into(),
        token_hash: Uuid::new_v4().to_string(),
        created_by: Uuid::new_v4(),
        expires_at: Utc::now() + Duration::hours(24),
    })
    .await
    .unwrap()
}

/// A revocation records who and when, and cuts the expiry, which is what makes
/// a replica that does not know the new fields refuse the token.
#[tokio::test]
async fn a_revocation_ends_the_token_for_older_replicas_too() {
    let repo = setup().await;
    let (tenant, admin) = (Uuid::new_v4(), Uuid::new_v4());
    let token = mint(&repo, tenant).await;
    assert_eq!((token.revoked_at, token.revoked_by), (None, None));
    assert!(token.is_usable(Utc::now()));

    let elsewhere = repo.revoke(Uuid::new_v4(), token.id, admin, Utc::now());
    assert!(matches!(
        elsewhere.await.unwrap(),
        RegistrationTokenRevocation::NotFound
    ));

    let now = Utc::now();
    let RegistrationTokenRevocation::Revoked(revoked) =
        repo.revoke(tenant, token.id, admin, now).await.unwrap()
    else {
        panic!("this call ended it");
    };
    assert_eq!(revoked.revoked_by, Some(admin));
    assert_eq!(revoked.revoked_at, Some(revoked.expires_at));
    assert!(revoked.expires_at <= Utc::now());
    assert_eq!(revoked.used_at, None);
    assert!(!revoked.is_usable(now - Duration::hours(1)));

    assert!(matches!(
        repo.revoke(tenant, token.id, admin, Utc::now())
            .await
            .unwrap(),
        RegistrationTokenRevocation::AlreadyEnded
    ));
    // Even for a clock behind the one that revoked it.
    let spent = repo
        .consume_by_token_hash(tenant, &token.token_hash, now - Duration::hours(1))
        .await
        .unwrap();
    assert!(spent.is_none());
}

/// A registration and a revocation at the same moment, on two threads: exactly
/// one wins, and the revocation says which.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registration_and_a_revocation_never_both_win() {
    let repo = setup().await;
    let tenant = Uuid::new_v4();
    let mut spent = 0;
    for round in 0..40 {
        let token = mint(&repo, tenant).await;
        let (one, other) = (repo.clone(), repo.clone());
        let register = async move {
            one.consume_by_token_hash(tenant, &token.token_hash, Utc::now())
                .await
        };
        // The revocation finds the row by its id and is the faster write, so it
        // starts later from round to round: both sides win some.
        let head_start = std::time::Duration::from_micros(100 * round);
        let revoke = async move {
            tokio::time::sleep(head_start).await;
            other
                .revoke(tenant, token.id, Uuid::new_v4(), Utc::now())
                .await
        };
        let (register, revoke) = (tokio::spawn(register), tokio::spawn(revoke));
        let registered = register.await.unwrap().unwrap().is_some();
        let revoked = revoke.await.unwrap().unwrap();
        match (registered, revoked) {
            (true, RegistrationTokenRevocation::Used) => spent += 1,
            (false, RegistrationTokenRevocation::Revoked(_)) => {}
            other => panic!("round {round}: {other:?}"),
        }
    }
    eprintln!("the registration won {spent} of 40 rounds");
}

/// TA-27 (H-062): a second redemption whose write lands after this one's, which
/// the engine should have aborted. The claim is read back, so the overwritten
/// redeemer does not report a registration too.
#[tokio::test]
async fn ta27_a_redemption_overwritten_by_another_is_refused() {
    let (repo, db) = setup_with_db().await;
    let tenant = Uuid::new_v4();
    let token = mint(&repo, tenant).await;
    db.query(
        "DEFINE EVENT other_redeemer ON TABLE oauth2_registration_token \
         WHEN $event = 'UPDATE' AND $before.used_at = NONE AND $after.used_at != NONE \
         THEN { UPDATE $after.id SET redemption_id = 'the other one'; }",
    )
    .await
    .unwrap()
    .check()
    .unwrap();

    let spent = repo
        .consume_by_token_hash(tenant, &token.token_hash, Utc::now())
        .await
        .unwrap();
    assert!(spent.is_none(), "two callers would hold one token");
}

/// Redemptions that start together: one gets the token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ta27_concurrent_redemptions_have_one_winner() {
    let db = common::serialising_db().await;
    let repo = SurrealOAuth2RegistrationTokenRepository::new(db.handle());
    let tenant = Uuid::new_v4();
    for round in 0..20 {
        let token = mint(&repo, tenant).await;
        let racers: Vec<_> = (0..4)
            .map(|_| {
                let (repo, hash) = (repo.clone(), token.token_hash.clone());
                tokio::spawn(
                    async move { repo.consume_by_token_hash(tenant, &hash, Utc::now()).await },
                )
            })
            .collect();
        let mut winners = 0;
        for racer in racers {
            winners += usize::from(racer.await.unwrap().unwrap().is_some());
        }
        assert_eq!(winners, 1, "round {round}");
    }
}
