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

/// A webhook secret of this run; no literal one (CodeQL).
fn fresh_secret() -> String {
    Uuid::new_v4().to_string()
}

async fn webhook(repo: &Repo, tenant_id: Uuid, secret: &str) -> Uuid {
    repo.create(CreateWebhook {
        id: None,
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
    let one = fresh_secret();
    let two = fresh_secret();
    let three = fresh_secret();
    let four = fresh_secret();
    let tenant = Uuid::new_v4();
    let id = webhook(&repo, tenant, &one).await;
    let fresh = repo.get_by_id(tenant, id).await.unwrap();
    assert_eq!(fresh.previous_secret, None);
    assert_eq!(fresh.previous_secret_expires_at, None);

    let before = Utc::now();
    let changed = repo
        .update(tenant, id, change(&two, Some(one.as_str()), 3600))
        .await
        .unwrap();
    let stored = repo.get_by_id(tenant, id).await.unwrap();
    for w in [&changed, &stored] {
        assert_eq!(w.secret, two);
        assert_eq!(w.previous_secret.as_deref(), Some(one.as_str()));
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
    assert_eq!(renamed.secret, two);
    assert_eq!(renamed.previous_secret.as_deref(), Some(one.as_str()));
    assert_eq!(
        renamed.previous_secret_expires_at,
        stored.previous_secret_expires_at
    );

    // A second change drops the oldest; one without a window drops both.
    let third = repo
        .update(tenant, id, change(&three, None, 60))
        .await
        .unwrap();
    assert_eq!(third.secret, three);
    assert_eq!(third.previous_secret.as_deref(), Some(two.as_str()));
    let fourth = repo
        .update(tenant, id, change(&four, Some(three.as_str()), 0))
        .await
        .unwrap();
    assert_eq!(fourth.secret, four);
    assert_eq!(fourth.previous_secret, None);
    assert_eq!(fourth.previous_secret_expires_at, None);
}

/// `expected_secret` that is no longer stored writes nothing, and is not taken
/// for a webhook that does not exist.
#[tokio::test]
async fn a_change_that_expects_another_secret_writes_nothing() {
    let (_db, repo) = setup().await;
    let one = fresh_secret();
    let two = fresh_secret();
    let zero = fresh_secret();
    let tenant = Uuid::new_v4();
    let id = webhook(&repo, tenant, &one).await;

    let stale = UpdateWebhook {
        enabled: Some(false),
        ..change(&two, Some(zero.as_str()), 60)
    };
    let err = repo.update(tenant, id, stale).await.unwrap_err();
    assert!(matches!(err, AxiamError::Conflict { .. }), "{err:?}");
    let stored = repo.get_by_id(tenant, id).await.unwrap();
    assert_eq!(stored.secret, one);
    assert_eq!(stored.previous_secret, None);
    assert!(stored.enabled);

    for (tenant, id) in [(Uuid::new_v4(), id), (tenant, Uuid::new_v4())] {
        let err = repo
            .update(tenant, id, change(&two, Some(one.as_str()), 60))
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
    // Shared by the two tasks of a pair, so `'static`.
    let [old, a_secret, b_secret, c, d]: [&'static str; 5] =
        std::array::from_fn(|_| &*Box::leak(fresh_secret().into_boxed_str()));
    let mut first_won = 0;
    for round in 0..40 {
        let id = webhook(&repo, tenant, old).await;
        let run = |secret: &'static str, expected: Option<&'static str>| {
            let repo = repo.clone();
            tokio::spawn(async move { repo.update(tenant, id, change(secret, expected, 60)).await })
        };
        let (a, b) = (run(a_secret, Some(old)), run(b_secret, Some(old)));
        let (a, b) = (a.await.unwrap(), b.await.unwrap());
        let (winner, loser) = match (a, b) {
            (Ok(_), Err(e)) => {
                first_won += 1;
                (a_secret, e)
            }
            (Err(e), Ok(_)) => (b_secret, e),
            other => panic!("round {round}: exactly one is written: {other:?}"),
        };
        assert!(matches!(loser, AxiamError::Conflict { .. }), "{loser:?}");
        let stored = repo.get_by_id(tenant, id).await.unwrap();
        assert_eq!(stored.secret, winner, "round {round}");
        assert_eq!(
            stored.previous_secret.as_deref(),
            Some(old),
            "round {round}"
        );

        let (first, second) = (run(c, None), run(d, None));
        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();
        let stored = repo.get_by_id(tenant, id).await.unwrap();
        let pair = (stored.secret.as_str(), stored.previous_secret.as_deref());
        assert!(
            pair == (c, Some(d)) || pair == (d, Some(c)),
            "round {round}: the second two left another pair"
        );
    }
    eprintln!("the first of two won {first_won} of 40 rounds");
}

/// The sweep clears what has ended, in every tenant, and nothing else.
#[tokio::test]
async fn the_sweep_clears_only_ended_windows() {
    let (_db, repo) = setup().await;
    let s1 = fresh_secret();
    let e1 = fresh_secret();
    let l1 = fresh_secret();
    let n1 = fresh_secret();
    let s2 = fresh_secret();
    let e2 = fresh_secret();
    let l2 = fresh_secret();
    let (one, other) = (Uuid::new_v4(), Uuid::new_v4());
    let short = webhook(&repo, one, &s1).await;
    let elsewhere = webhook(&repo, other, &e1).await;
    let long = webhook(&repo, one, &l1).await;
    let never = webhook(&repo, one, &n1).await;
    repo.update(one, short, change(&s2, None, 60))
        .await
        .unwrap();
    repo.update(other, elsewhere, change(&e2, None, 60))
        .await
        .unwrap();
    repo.update(one, long, change(&l2, None, 7200))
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
        (one, short, s2.as_str(), None),
        (other, elsewhere, e2.as_str(), None),
        (one, long, l2.as_str(), Some(l1.as_str())),
        (one, never, n1.as_str(), None),
    ] {
        let w = repo.get_by_id(tenant, id).await.unwrap();
        assert_eq!(w.secret, secret);
        assert_eq!(w.previous_secret.as_deref(), previous);
        assert_eq!(w.previous_secret_expires_at.is_some(), previous.is_some());
    }
}
