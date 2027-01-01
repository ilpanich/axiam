//! F-02: what one check can cost is bounded. An action or scope name above 256
//! bytes is refused before the datastore is asked, nothing of it is cached, and
//! expired cache entries are released by a sweep.

use std::time::Duration;

use axiam_authz::types::{AccessRequest, SubjectScope};
use axiam_authz::{AuthorizationEngine, AuthzConfig};
use axiam_core::error::AxiamError;
use axiam_db::repository::{
    SurrealGroupRepository, SurrealPermissionRepository, SurrealResourceRepository,
    SurrealRoleRepository, SurrealScopeRepository,
};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

type Engine = AuthorizationEngine<
    SurrealRoleRepository<Db>,
    SurrealPermissionRepository<Db>,
    SurrealResourceRepository<Db>,
    SurrealScopeRepository<Db>,
    SurrealGroupRepository<Db>,
>;

fn engine(db: &Surreal<Db>) -> Engine {
    AuthorizationEngine::new(
        SurrealRoleRepository::new(db.clone()),
        SurrealPermissionRepository::new(db.clone()),
        SurrealResourceRepository::new(db.clone()),
        SurrealScopeRepository::new(db.clone()),
        SurrealGroupRepository::new(db.clone()),
    )
}

/// A datastore that answers no query: no namespace was selected.
async fn unusable_db() -> Surreal<Db> {
    Surreal::new::<Mem>(()).await.unwrap()
}

async fn migrated_db() -> Surreal<Db> {
    let db = unusable_db().await;
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

fn request(action: String, scope: Option<String>) -> AccessRequest {
    AccessRequest {
        tenant_id: Uuid::new_v4(),
        subject_id: Uuid::new_v4(),
        subject_scope: SubjectScope::Tenant,
        action,
        resource_id: Uuid::new_v4(),
        scope,
    }
}

fn is_refusal<T>(result: &Result<T, AxiamError>) -> bool {
    matches!(result, Err(AxiamError::Validation { .. }))
}

#[tokio::test]
async fn an_over_long_action_or_scope_is_refused_without_a_read() {
    let db = unusable_db().await;
    let engine = engine(&db);
    // 129 two-byte characters: the limit counts bytes.
    for bad in [
        request("a".repeat(257), None),
        request("é".repeat(129), None),
        request("read".into(), Some("s".repeat(257))),
    ] {
        let single = engine.check_access(&bad).await;
        assert!(is_refusal(&single), "check_access: {single:?}");
        let uncached = engine.check_access_uncached(&bad).await;
        assert!(is_refusal(&uncached), "uncached: {uncached:?}");
        let batch = engine
            .check_access_batch(&[request("read".into(), None), bad])
            .await;
        assert!(is_refusal(&batch), "batch: {batch:?}");
    }
}

#[tokio::test]
async fn the_limit_itself_passes_and_a_batch_of_101_is_not_limited_by_the_engine() {
    let db = migrated_db().await;
    let engine = engine(&db);
    let at_limit = request("a".repeat(256), Some("s".repeat(256)));
    assert!(engine.check_access(&at_limit).await.is_ok());
    // The network decision asks one item per segment of a site.
    let many: Vec<_> = (0..101)
        .map(|_| request("network:join".into(), None))
        .collect();
    assert_eq!(engine.check_access_batch(&many).await.unwrap().len(), 101);
}

#[tokio::test]
async fn the_cache_holds_no_over_long_key_and_a_sweep_empties_it_once_expired() {
    let cache = AuthzConfig {
        decision_cache_enabled: true,
        decision_cache_ttl_secs: 1,
        ..AuthzConfig::default()
    }
    .build_decision_cache()
    .expect("enabled");

    let refused = axiam_authz::types::AccessDecision::Deny("no".into());
    cache.insert(&request("a".repeat(257), None), refused.clone());
    cache.insert(&request("a".into(), Some("s".repeat(257))), refused.clone());
    assert_eq!(cache.snapshot().entries, 0, "over-long keys are not cached");

    for _ in 0..3 {
        cache.insert(&request("read".into(), None), refused.clone());
    }
    assert_eq!(cache.snapshot().entries, 3);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    // The server's interval task (`axiam-server::limiter_sweep`) calls this.
    axiam_core::limiter_sweep::sweep_all();
    let stats = cache.snapshot();
    assert_eq!((stats.entries, stats.queue_slots, stats.tenants), (0, 0, 0));
}
