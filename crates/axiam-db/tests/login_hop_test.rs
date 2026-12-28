//! The login hop's first-leg record against the real datastore (H-009, schema
//! v133): single use on the X6 arbiter (raced on `surrealkv`, the engine
//! production runs — see `tests/common`), expiry, tenant isolation, and the
//! rows going with their tenant.
//!
//! No assertion message in this file formats a handle or a digest.

mod common;

use axiam_core::models::login_hop::NewLoginHop;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::repository::{LoginHopRepository, OrganizationRepository, TenantRepository};
use axiam_db::repository::{
    SurrealLoginHopRepository, SurrealOrganizationRepository, SurrealTenantRepository,
};
use chrono::{Duration, Utc};
use sha2::{Digest, Sha256};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

async fn setup() -> Surreal<Db> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

/// A fresh 64-hex digest, as the endpoint writes one.
fn digest() -> String {
    hex::encode(Sha256::digest(Uuid::new_v4().as_bytes()))
}

fn hop(tenant_id: Uuid, handle_hash: &str, ttl_secs: i64) -> NewLoginHop {
    let now = Utc::now();
    NewLoginHop {
        tenant_id,
        client_id: "oa_test".into(),
        request_digest: digest(),
        reauthenticate: true,
        handle_hash: handle_hash.to_owned(),
        binding_hash: digest(),
        created_at: now,
        expires_at: now + Duration::seconds(ttl_secs),
    }
}

#[tokio::test]
async fn a_record_round_trips_and_is_consumed_once() {
    let repo = SurrealLoginHopRepository::new(setup().await);
    let tenant = Uuid::new_v4();
    let handle = digest();
    let input = hop(tenant, &handle, 600);
    repo.create(input.clone()).await.unwrap();

    let got = repo
        .get_pending(tenant, &handle)
        .await
        .unwrap()
        .expect("the pending row");
    assert_eq!(got.client_id, "oa_test");
    assert!(got.request_digest == input.request_digest);
    assert!(got.reauthenticate);
    assert!(got.binding_hash == input.binding_hash);
    // Stored at full precision: the comparison with `authenticated_at` relies
    // on it.
    assert_eq!(got.created_at, input.created_at);

    assert!(repo.consume(tenant, &handle).await.unwrap());
    assert!(!repo.consume(tenant, &handle).await.unwrap());
    assert!(repo.get_pending(tenant, &handle).await.unwrap().is_none());
}

#[tokio::test]
async fn another_tenant_can_neither_read_nor_consume_a_record() {
    let repo = SurrealLoginHopRepository::new(setup().await);
    let (tenant, other) = (Uuid::new_v4(), Uuid::new_v4());
    let handle = digest();
    repo.create(hop(tenant, &handle, 600)).await.unwrap();
    assert!(repo.get_pending(other, &handle).await.unwrap().is_none());
    assert!(!repo.consume(other, &handle).await.unwrap());
    // …and the failed attempt burned nothing.
    assert!(repo.consume(tenant, &handle).await.unwrap());
}

#[tokio::test]
async fn an_expired_record_is_neither_pending_nor_consumable_and_is_swept() {
    let repo = SurrealLoginHopRepository::new(setup().await);
    let tenant = Uuid::new_v4();
    let (dead, live) = (digest(), digest());
    repo.create(hop(tenant, &dead, -5)).await.unwrap();
    repo.create(hop(tenant, &live, 600)).await.unwrap();
    assert!(repo.get_pending(tenant, &dead).await.unwrap().is_none());
    assert!(!repo.consume(tenant, &dead).await.unwrap());

    assert_eq!(repo.cleanup_expired().await.unwrap(), 1);
    assert!(repo.get_pending(tenant, &live).await.unwrap().is_some());
}

#[tokio::test]
async fn the_records_go_with_their_tenant() {
    let db = setup().await;
    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Login hop".into(),
            slug: "login-hop".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenants = SurrealTenantRepository::new(db.clone());
    let tenant = tenants
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Login hop".into(),
            slug: "login-hop-t".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let repo = SurrealLoginHopRepository::new(db);
    let handle = digest();
    repo.create(hop(tenant.id, &handle, 600)).await.unwrap();

    tenants.delete(tenant.id).await.unwrap();
    assert!(
        repo.get_pending(tenant.id, &handle)
            .await
            .unwrap()
            .is_none()
    );
}

/// **Exactly one concurrent return leg wins**, on the engine production runs.
/// A failure here is a regression in the arbiter, not flakiness: see
/// `permission_ticket_test::concurrent_redemptions_yield_exactly_one_winner`
/// for the diagnosis order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_consumes_yield_exactly_one_winner() {
    const ROUNDS: usize = 100;
    const RACERS: usize = 8;

    let db = common::serialising_db().await;
    let repo = SurrealLoginHopRepository::new(db.handle());
    let tenant = Uuid::new_v4();

    for round in 0..ROUNDS {
        let handle = digest();
        repo.create(hop(tenant, &handle, 600)).await.unwrap();

        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(RACERS));
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..RACERS {
            let repo = repo.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            let handle = handle.clone();
            set.spawn(async move {
                barrier.wait().await;
                repo.consume(tenant, &handle).await.unwrap()
            });
        }
        let mut winners = 0;
        while let Some(result) = set.join_next().await {
            winners += usize::from(result.unwrap());
        }
        assert_eq!(winners, 1, "exactly one consume may win (round {round})");
    }
}

/// S2-R3 — a pending record moves to the request it is asked to serve next,
/// from the one it was written for, and only within its tenant.
#[tokio::test]
async fn a_record_is_rebound_from_its_own_request_only() {
    let repo = SurrealLoginHopRepository::new(setup().await);
    let (tenant, handle, next) = (Uuid::new_v4(), digest(), digest());
    let input = hop(tenant, &handle, 600);
    let from = input.request_digest.clone();
    repo.create(input).await.unwrap();

    let other = Uuid::new_v4();
    assert!(!repo.rebind(other, &handle, &from, &next).await.unwrap());
    assert!(
        !repo
            .rebind(tenant, &handle, &digest(), &next)
            .await
            .unwrap()
    );
    assert!(repo.rebind(tenant, &handle, &from, &next).await.unwrap());
    assert!(!repo.rebind(tenant, &handle, &from, &next).await.unwrap());
    let got = repo.get_pending(tenant, &handle).await.unwrap().unwrap();
    assert!(got.request_digest == next);

    assert!(repo.consume(tenant, &handle).await.unwrap());
    assert!(!repo.rebind(tenant, &handle, &next, &from).await.unwrap());
    let dead = digest();
    let expired = hop(tenant, &dead, -1);
    let from = expired.request_digest.clone();
    repo.create(expired).await.unwrap();
    assert!(!repo.rebind(tenant, &dead, &from, &next).await.unwrap());
}
