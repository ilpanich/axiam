//! CA-08: changing a webhook's secret keeps the replaced one, against a real
//! SurrealDB engine.
//!
//! The change is one `UPDATE` whose assignments read the row they write
//! (`previous_secret = secret, …, secret = $secret`). That the engine then keeps
//! the old value and not the new one twice, and that two changes at the same
//! moment lose neither the current secret nor each other, is checked here by
//! running it.

use axiam_core::error::AxiamError;
use axiam_core::models::webhook::{CreateWebhook, UpdateWebhook};
use axiam_core::repository::WebhookRepository;
use axiam_db::repository::SurrealWebhookRepository;
use chrono::{Duration, Utc};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

type Repo = SurrealWebhookRepository<Db>;

async fn setup() -> (Surreal<Db>, Repo) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    (db.clone(), SurrealWebhookRepository::new(db))
}

async fn webhook(repo: &Repo, tenant_id: Uuid, secret: &str) -> Uuid {
    repo.create(CreateWebhook {
        tenant_id,
        url: "https://hooks.example.test/axiam".into(),
        events: vec!["user.created".into()],
        secret: secret.into(),
        retry_policy: None,
    })
    .await
    .unwrap()
    .id
}

fn change(secret: &str, expected: Option<&str>, grace_secs: u32) -> UpdateWebhook {
    UpdateWebhook {
        secret: Some(secret.into()),
        expected_secret: expected.map(Into::into),
        secret_grace_secs: grace_secs,
        ..UpdateWebhook::default()
    }
}

/// The assignment reads the row as it was: the old secret is kept, not the new
/// one twice.
#[tokio::test]
async fn one_update_moves_the_secret_to_the_previous_one() {
    let (_db, repo) = setup().await;
    let tenant = Uuid::new_v4();
    let id = webhook(&repo, tenant, "one").await;
    let fresh = repo.get_by_id(tenant, id).await.unwrap();
    assert_eq!(fresh.previous_secret, None);
    assert_eq!(fresh.previous_secret_expires_at, None);

    let before = Utc::now();
    let changed = repo
        .update(tenant, id, change("two", Some("one"), 3600))
        .await
        .unwrap();
    let stored = repo.get_by_id(tenant, id).await.unwrap();
    for w in [&changed, &stored] {
        assert_eq!(w.secret, "two");
        assert_eq!(w.previous_secret.as_deref(), Some("one"));
        let grace = w.previous_secret_expires_at.unwrap() - before;
        assert!(
            grace >= Duration::seconds(3600) && grace < Duration::seconds(3610),
            "the grace window is the requested hour"
        );
    }

    // An update of something else leaves all three alone.
    let renamed = repo
        .update(
            tenant,
            id,
            UpdateWebhook {
                enabled: Some(false),
                ..UpdateWebhook::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(renamed.secret, "two");
    assert_eq!(renamed.previous_secret.as_deref(), Some("one"));
    assert_eq!(
        renamed.previous_secret_expires_at,
        stored.previous_secret_expires_at
    );

    // A second change drops the oldest; one without a window drops both.
    let third = repo
        .update(tenant, id, change("three", None, 60))
        .await
        .unwrap();
    assert_eq!(third.secret, "three");
    assert_eq!(third.previous_secret.as_deref(), Some("two"));
    let fourth = repo
        .update(tenant, id, change("four", Some("three"), 0))
        .await
        .unwrap();
    assert_eq!(fourth.secret, "four");
    assert_eq!(fourth.previous_secret, None);
    assert_eq!(fourth.previous_secret_expires_at, None);
}

/// `expected_secret` that is no longer stored writes nothing, and is not taken
/// for a webhook that does not exist.
#[tokio::test]
async fn a_change_that_expects_another_secret_writes_nothing() {
    let (_db, repo) = setup().await;
    let tenant = Uuid::new_v4();
    let id = webhook(&repo, tenant, "one").await;

    let stale = UpdateWebhook {
        enabled: Some(false),
        ..change("two", Some("zero"), 60)
    };
    let err = repo.update(tenant, id, stale).await.unwrap_err();
    assert!(matches!(err, AxiamError::Conflict { .. }), "{err:?}");
    let stored = repo.get_by_id(tenant, id).await.unwrap();
    assert_eq!(stored.secret, "one");
    assert_eq!(stored.previous_secret, None);
    assert!(stored.enabled);

    for (tenant, id) in [(Uuid::new_v4(), id), (tenant, Uuid::new_v4())] {
        let err = repo
            .update(tenant, id, change("two", Some("one"), 60))
            .await
            .unwrap_err();
        assert!(matches!(err, AxiamError::NotFound { .. }), "{err:?}");
    }
}

/// Two changes from the same secret at the same moment, on two threads: exactly
/// one is written, and the secret it replaced is the previous one. Without the
/// expectation both are written, one after the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_changes_at_once_never_lose_the_current_secret() {
    let (_db, repo) = setup().await;
    let tenant = Uuid::new_v4();
    let mut first_won = 0;
    for round in 0..40 {
        let id = webhook(&repo, tenant, "old").await;
        let run = |secret: &'static str, expected: Option<&'static str>| {
            let repo = repo.clone();
            tokio::spawn(async move { repo.update(tenant, id, change(secret, expected, 60)).await })
        };
        let (a, b) = (run("a", Some("old")), run("b", Some("old")));
        let (a, b) = (a.await.unwrap(), b.await.unwrap());
        let (winner, loser) = match (a, b) {
            (Ok(_), Err(e)) => {
                first_won += 1;
                ("a", e)
            }
            (Err(e), Ok(_)) => ("b", e),
            other => panic!("round {round}: exactly one is written: {other:?}"),
        };
        assert!(matches!(loser, AxiamError::Conflict { .. }), "{loser:?}");
        let stored = repo.get_by_id(tenant, id).await.unwrap();
        assert_eq!(stored.secret, winner, "round {round}");
        assert_eq!(
            stored.previous_secret.as_deref(),
            Some("old"),
            "round {round}"
        );

        let (c, d) = (run("c", None), run("d", None));
        c.await.unwrap().unwrap();
        d.await.unwrap().unwrap();
        let stored = repo.get_by_id(tenant, id).await.unwrap();
        let pair = (stored.secret.as_str(), stored.previous_secret.as_deref());
        assert!(
            matches!(pair, ("c", Some("d")) | ("d", Some("c"))),
            "round {round}: {pair:?}"
        );
    }
    eprintln!("the first of two won {first_won} of 40 rounds");
}

/// The sweep clears what has ended, in every tenant, and nothing else.
#[tokio::test]
async fn the_sweep_clears_only_ended_windows() {
    let (_db, repo) = setup().await;
    let (one, other) = (Uuid::new_v4(), Uuid::new_v4());
    let short = webhook(&repo, one, "s1").await;
    let elsewhere = webhook(&repo, other, "e1").await;
    let long = webhook(&repo, one, "l1").await;
    let never = webhook(&repo, one, "n1").await;
    repo.update(one, short, change("s2", None, 60))
        .await
        .unwrap();
    repo.update(other, elsewhere, change("e2", None, 60))
        .await
        .unwrap();
    repo.update(one, long, change("l2", None, 7200))
        .await
        .unwrap();

    assert_eq!(
        repo.clear_expired_previous_secrets(Utc::now())
            .await
            .unwrap(),
        0
    );
    let later = Utc::now() + Duration::seconds(120);
    assert_eq!(repo.clear_expired_previous_secrets(later).await.unwrap(), 2);
    assert_eq!(repo.clear_expired_previous_secrets(later).await.unwrap(), 0);

    for (tenant, id, secret, previous) in [
        (one, short, "s2", None),
        (other, elsewhere, "e2", None),
        (one, long, "l2", Some("l1")),
        (one, never, "n1", None),
    ] {
        let w = repo.get_by_id(tenant, id).await.unwrap();
        assert_eq!(w.secret, secret);
        assert_eq!(w.previous_secret.as_deref(), previous);
        assert_eq!(w.previous_secret_expires_at.is_some(), previous.is_some());
    }
}
