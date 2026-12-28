//! Offers to link a provider during a sign-in (LINK-AT-SIGN-IN, schema v139).

use axiam_core::repository::{FederationLinkOffer, FederationLinkOfferRepository};
use axiam_db::SurrealFederationLinkOfferRepository;
use chrono::{Duration, Utc};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

async fn setup() -> SurrealFederationLinkOfferRepository<Db> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    SurrealFederationLinkOfferRepository::new(db)
}

fn offer(token: &str) -> FederationLinkOffer {
    FederationLinkOffer {
        id: Uuid::new_v4(),
        token_hash: token.into(),
        tenant_id: Uuid::new_v4(),
        target_user_id: Uuid::new_v4(),
        federation_config_id: Uuid::new_v4(),
        external_subject: "octo-1".into(),
        external_email: "ada@example.com".into(),
        external_name: Some("Ada".into()),
        browser_binding_hash: "browser".into(),
        created_at: Utc::now(),
        expires_at: Utc::now() + Duration::minutes(15),
    }
}

#[tokio::test]
async fn an_offer_is_read_as_written_and_as_often_as_wanted() {
    let repo = setup().await;
    let written = offer("one");
    repo.replace(written.clone()).await.unwrap();
    for _ in 0..2 {
        assert_eq!(repo.find("one").await.unwrap().unwrap(), written);
    }
    assert!(repo.find("two").await.unwrap().is_none());
}

/// One offer per account, provider, subject and browser; any other is its own.
#[tokio::test]
async fn a_new_offer_replaces_only_its_own_predecessor() {
    let repo = setup().await;
    let first = offer("first");
    repo.replace(first.clone()).await.unwrap();
    let another = |token: &str, change: fn(&mut FederationLinkOffer)| {
        let mut o = FederationLinkOffer {
            id: Uuid::new_v4(),
            token_hash: token.into(),
            ..first.clone()
        };
        change(&mut o);
        o
    };
    for o in [
        another("tenant", |o| o.tenant_id = Uuid::new_v4()),
        another("account", |o| o.target_user_id = Uuid::new_v4()),
        another("provider", |o| o.federation_config_id = Uuid::new_v4()),
        another("subject", |o| o.external_subject = "octo-2".into()),
        another("browser", |o| o.browser_binding_hash = "other".into()),
    ] {
        repo.replace(o).await.unwrap();
        assert!(repo.find("first").await.unwrap().is_some());
    }
    repo.replace(another("second", |_| {})).await.unwrap();
    assert!(repo.find("first").await.unwrap().is_none());
    for token in [
        "second", "tenant", "account", "provider", "subject", "browser",
    ] {
        assert!(repo.find(token).await.unwrap().is_some(), "{token}");
    }
}

#[tokio::test]
async fn spending_names_the_account_and_the_tenant_and_works_once() {
    let repo = setup().await;
    let o = offer("t");
    repo.replace(o.clone()).await.unwrap();
    let (tenant, user) = (o.tenant_id, o.target_user_id);
    assert!(!repo.spend(tenant, Uuid::new_v4(), "t").await.unwrap());
    assert!(!repo.spend(Uuid::new_v4(), user, "t").await.unwrap());
    assert!(!repo.spend(tenant, user, "u").await.unwrap());
    let (a, b) = tokio::join!(repo.spend(tenant, user, "t"), repo.spend(tenant, user, "t"));
    assert_ne!(a.unwrap(), b.unwrap(), "one of two spends succeeds");
    assert!(repo.find("t").await.unwrap().is_none());

    let expired = FederationLinkOffer {
        expires_at: Utc::now() - Duration::seconds(1),
        ..offer("old")
    };
    repo.replace(expired.clone()).await.unwrap();
    assert!(
        repo.find("old").await.unwrap().is_some(),
        "the caller judges it"
    );
    assert!(
        !repo
            .spend(expired.tenant_id, expired.target_user_id, "old")
            .await
            .unwrap()
    );
}

#[test]
fn debug_names_no_person_and_no_token() {
    let shown = format!("{:?}", offer("the-hash"));
    for (i, hidden) in ["the-hash", "octo-1", "ada@example.com", "Ada", "browser\""]
        .into_iter()
        .enumerate()
    {
        assert!(!shown.contains(hidden), "value #{i} is not shown");
    }
}
