//! D7: authorization decision cache — integration + security tests.
//!
//! These tests exercise the [`AuthorizationEngine`] with a [`DecisionCache`]
//! attached (the feature-flagged fast path) against **mutable counting mock
//! repositories**: the mocks both (a) count DB round-trips so we can prove a
//! cache hit skips the DB, and (b) let a test mutate the seeded data at runtime
//! to simulate a revocation landing in the store.
//!
//! The headline test is [`revocation_invalidation_denies_immediately`]: it
//! proves that a removed grant is enforced **immediately** via the engine's
//! event-driven invalidation hook (`invalidate_subject`, which is exactly what
//! the REST `unassign_from_user` / group `remove_member` handlers call through
//! the `AuthzChecker` trait) — NOT after waiting for the TTL. A control case
//! (mutate the store but skip invalidation) shows the cache *would* otherwise
//! serve a stale allow within the TTL, isolating invalidation as the mechanism
//! that enforces the revocation.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axiam_authz::types::{AccessDecision, AccessRequest, SubjectScope};
use axiam_authz::{
    AuthorizationEngine, BatchStrategy, DecisionCache, DecisionCacheConfig,
    InvalidationBroadcaster, InvalidationEvent,
};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::group::{CreateGroup, Group, UpdateGroup};
use axiam_core::models::permission::{
    CreatePermission, Permission, PermissionGrant, UpdatePermission,
};
use axiam_core::models::resource::{CreateResource, Resource, UpdateResource};
use axiam_core::models::role::{
    AssignmentScope, CreateRole, Role, RoleAssignment, RoleSubjectAssignment, UpdateRole,
};
use axiam_core::models::scope::{CreateScope, Scope, UpdateScope};
use axiam_core::models::user::User;
use axiam_core::repository::{
    GroupRepository, PaginatedResult, Pagination, PermissionRepository, ResourceRepository,
    RoleRepository, ScopeRepository,
};
use chrono::Utc;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Model builders
// ---------------------------------------------------------------------------

fn role(id: Uuid, tenant: Uuid) -> Role {
    Role {
        id,
        tenant_id: tenant,
        name: "r".into(),
        description: String::new(),
        is_global: false,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

fn permission(action: &str, tenant: Uuid) -> Permission {
    Permission {
        id: Uuid::new_v4(),
        tenant_id: tenant,
        action: action.into(),
        description: String::new(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

// ---------------------------------------------------------------------------
// Mutable, counting mock repositories
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Counters {
    role_assignments: Arc<AtomicUsize>,
    ancestors: Arc<AtomicUsize>,
    grants: Arc<AtomicUsize>,
}

impl Counters {
    fn get(a: &Arc<AtomicUsize>) -> usize {
        a.load(Ordering::SeqCst)
    }
}

/// Role repo whose per-subject assignments can be mutated at runtime (to
/// simulate a role unassignment landing in the store), counting each lookup.
#[derive(Clone)]
struct MockRoleRepo {
    counter: Arc<AtomicUsize>,
    by_subject: Arc<Mutex<HashMap<Uuid, Vec<RoleAssignment>>>>,
    /// When armed, the next assignment read takes its snapshot, signals the
    /// first sender and waits on the receiver before returning it: an
    /// evaluation held between reading the store and inserting its decision.
    hold: Arc<Mutex<Option<Hold>>>,
}

type Hold = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

impl MockRoleRepo {
    /// Simulate the DB effect of unassigning every role from `subject`.
    fn revoke_all_roles(&self, subject: Uuid) {
        self.by_subject.lock().unwrap().remove(&subject);
    }

    /// Hold the next assignment read after its snapshot. Returns the
    /// receiver that fires once the read has happened, and the sender that
    /// lets the evaluation go on.
    fn hold_next_read(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (read_tx, read_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *self.hold.lock().unwrap() = Some((read_tx, release_rx));
        (read_rx, release_tx)
    }
}

impl RoleRepository for MockRoleRepo {
    async fn get_user_role_assignments(
        &self,
        _tenant_id: Uuid,
        user_id: Uuid,
    ) -> AxiamResult<Vec<RoleAssignment>> {
        self.counter.fetch_add(1, Ordering::SeqCst);
        let snapshot = self
            .by_subject
            .lock()
            .unwrap()
            .get(&user_id)
            .cloned()
            .unwrap_or_default();
        let hold = self.hold.lock().unwrap().take();
        if let Some((read, release)) = hold {
            read.send(()).unwrap();
            release.await.unwrap();
        }
        Ok(snapshot)
    }

    async fn acting_role_assignments(
        &self,
        tenant_id: Uuid,
        subject_id: Uuid,
    ) -> AxiamResult<Option<Vec<RoleAssignment>>> {
        self.get_user_role_assignments(tenant_id, subject_id)
            .await
            .map(Some)
    }

    async fn create(&self, _input: CreateRole) -> AxiamResult<Role> {
        unimplemented!()
    }
    async fn get_by_id(&self, _t: Uuid, _id: Uuid) -> AxiamResult<Role> {
        unimplemented!()
    }
    async fn update(&self, _t: Uuid, _id: Uuid, _input: UpdateRole) -> AxiamResult<Role> {
        unimplemented!()
    }
    async fn delete(&self, _t: Uuid, _id: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn list(&self, _t: Uuid, _p: Pagination) -> AxiamResult<PaginatedResult<Role>> {
        unimplemented!()
    }
    async fn assign_to_user(
        &self,
        _t: Uuid,
        _u: Uuid,
        _r: Uuid,
        _scope: AssignmentScope,
    ) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn unassign_from_user(
        &self,
        _t: Uuid,
        _u: Uuid,
        _r: Uuid,
        _res: Option<Uuid>,
    ) -> AxiamResult<bool> {
        unimplemented!()
    }
    async fn get_user_roles(&self, _t: Uuid, _u: Uuid) -> AxiamResult<Vec<Role>> {
        unimplemented!()
    }
    async fn assign_to_group(
        &self,
        _t: Uuid,
        _g: Uuid,
        _r: Uuid,
        _scope: AssignmentScope,
    ) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn unassign_from_group(
        &self,
        _t: Uuid,
        _g: Uuid,
        _r: Uuid,
        _res: Option<Uuid>,
    ) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn get_group_roles(&self, _t: Uuid, _g: Uuid) -> AxiamResult<Vec<Role>> {
        unimplemented!()
    }
    async fn get_role_user_ids(&self, _t: Uuid, _r: Uuid) -> AxiamResult<Vec<Uuid>> {
        unimplemented!()
    }
    async fn get_role_group_ids(&self, _t: Uuid, _r: Uuid) -> AxiamResult<Vec<Uuid>> {
        unimplemented!()
    }
    async fn get_group_role_assignments(
        &self,
        _t: Uuid,
        _g: Uuid,
    ) -> AxiamResult<Vec<RoleAssignment>> {
        unimplemented!()
    }
    async fn get_role_user_assignments(
        &self,
        _t: Uuid,
        _r: Uuid,
    ) -> AxiamResult<Vec<RoleSubjectAssignment>> {
        unimplemented!()
    }
    async fn get_role_group_assignments(
        &self,
        _t: Uuid,
        _r: Uuid,
    ) -> AxiamResult<Vec<RoleSubjectAssignment>> {
        unimplemented!()
    }
}

struct MockPermissionRepo {
    counter: Arc<AtomicUsize>,
    by_role: HashMap<Uuid, Vec<PermissionGrant>>,
}

impl PermissionRepository for MockPermissionRepo {
    async fn get_role_permission_grants_for_roles(
        &self,
        _tenant_id: Uuid,
        role_ids: &[Uuid],
    ) -> AxiamResult<HashMap<Uuid, Vec<PermissionGrant>>> {
        self.counter.fetch_add(1, Ordering::SeqCst);
        let mut out = HashMap::new();
        for rid in role_ids {
            if let Some(grants) = self.by_role.get(rid) {
                out.insert(*rid, grants.clone());
            }
        }
        Ok(out)
    }

    async fn create(&self, _input: CreatePermission) -> AxiamResult<Permission> {
        unimplemented!()
    }
    async fn get_by_id(&self, _t: Uuid, _id: Uuid) -> AxiamResult<Permission> {
        unimplemented!()
    }
    async fn update(
        &self,
        _t: Uuid,
        _id: Uuid,
        _input: UpdatePermission,
    ) -> AxiamResult<Permission> {
        unimplemented!()
    }
    async fn delete(&self, _t: Uuid, _id: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn list(&self, _t: Uuid, _p: Pagination) -> AxiamResult<PaginatedResult<Permission>> {
        unimplemented!()
    }
    async fn grant_to_role(&self, _t: Uuid, _r: Uuid, _p: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn revoke_from_role(&self, _t: Uuid, _r: Uuid, _p: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn get_role_permissions(&self, _t: Uuid, _r: Uuid) -> AxiamResult<Vec<Permission>> {
        unimplemented!()
    }
    async fn grant_to_role_with_scopes(
        &self,
        _t: Uuid,
        _r: Uuid,
        _p: Uuid,
        _s: Vec<Uuid>,
    ) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn grant_to_role_with_effect(
        &self,
        _t: Uuid,
        _r: Uuid,
        _p: Uuid,
        _s: Vec<Uuid>,
        _e: axiam_core::models::permission::PermissionEffect,
    ) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn get_role_permission_grants(
        &self,
        _t: Uuid,
        _r: Uuid,
    ) -> AxiamResult<Vec<PermissionGrant>> {
        unimplemented!()
    }
}

struct MockResourceRepo {
    counter: Arc<AtomicUsize>,
}

impl ResourceRepository for MockResourceRepo {
    async fn get_ancestors(&self, _tenant_id: Uuid, _id: Uuid) -> AxiamResult<Vec<Resource>> {
        self.counter.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
    }

    async fn create(&self, _input: CreateResource) -> AxiamResult<Resource> {
        unimplemented!()
    }
    async fn get_by_id(&self, _t: Uuid, _id: Uuid) -> AxiamResult<Resource> {
        unimplemented!()
    }
    async fn update(&self, _t: Uuid, _id: Uuid, _input: UpdateResource) -> AxiamResult<Resource> {
        unimplemented!()
    }
    async fn delete(&self, _t: Uuid, _id: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn list(&self, _t: Uuid, _p: Pagination) -> AxiamResult<PaginatedResult<Resource>> {
        unimplemented!()
    }
    async fn get_children(&self, _t: Uuid, _parent: Uuid) -> AxiamResult<Vec<Resource>> {
        unimplemented!()
    }
}

struct MockScopeRepo;

impl ScopeRepository for MockScopeRepo {
    async fn list_by_resource(&self, _t: Uuid, _r: Uuid) -> AxiamResult<Vec<Scope>> {
        Ok(Vec::new())
    }
    async fn create(&self, _input: CreateScope) -> AxiamResult<Scope> {
        unimplemented!()
    }
    async fn get_by_id(&self, _t: Uuid, _id: Uuid) -> AxiamResult<Scope> {
        unimplemented!()
    }
    async fn update(&self, _t: Uuid, _id: Uuid, _input: UpdateScope) -> AxiamResult<Scope> {
        unimplemented!()
    }
    async fn delete(&self, _t: Uuid, _id: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
}

struct MockGroupRepo;

impl GroupRepository for MockGroupRepo {
    async fn create(&self, _input: CreateGroup) -> AxiamResult<Group> {
        unimplemented!()
    }
    async fn get_by_id(&self, _t: Uuid, _id: Uuid) -> AxiamResult<Group> {
        unimplemented!()
    }
    async fn update(&self, _t: Uuid, _id: Uuid, _input: UpdateGroup) -> AxiamResult<Group> {
        unimplemented!()
    }
    async fn delete(&self, _t: Uuid, _id: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn list(&self, _t: Uuid, _p: Pagination) -> AxiamResult<PaginatedResult<Group>> {
        unimplemented!()
    }
    async fn add_member(&self, _t: Uuid, _u: Uuid, _g: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn remove_member(&self, _t: Uuid, _u: Uuid, _g: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn get_members(
        &self,
        _t: Uuid,
        _g: Uuid,
        _p: Pagination,
    ) -> AxiamResult<PaginatedResult<User>> {
        unimplemented!()
    }
    async fn get_user_groups(&self, _t: Uuid, _u: Uuid) -> AxiamResult<Vec<Group>> {
        unimplemented!()
    }
}

type MockEngine = AuthorizationEngine<
    MockRoleRepo,
    MockPermissionRepo,
    MockResourceRepo,
    MockScopeRepo,
    MockGroupRepo,
>;

/// Build an engine (NO cache attached) where `subject` has a role granting
/// `action` on `resource`. Returns the engine, the mutable role repo handle
/// (to simulate revocation), and the DB counters.
fn build_engine(
    tenant: Uuid,
    subject: Uuid,
    resource_id: Uuid,
    action: &str,
) -> (MockEngine, MockRoleRepo, Counters) {
    let counters = Counters::default();
    let role_id = Uuid::new_v4();

    let mut by_subject = HashMap::new();
    by_subject.insert(
        subject,
        vec![RoleAssignment {
            role: role(role_id, tenant),
            resource_id: Some(resource_id),
            tenant_scope: None,
            inherit: true,
        }],
    );

    let role_repo = MockRoleRepo {
        counter: counters.role_assignments.clone(),
        by_subject: Arc::new(Mutex::new(by_subject)),
        hold: Arc::default(),
    };

    let mut by_role = HashMap::new();
    by_role.insert(
        role_id,
        vec![PermissionGrant {
            permission: permission(action, tenant),
            scope_ids: vec![],
            effect: Default::default(),
        }],
    );

    let engine = AuthorizationEngine::new(
        role_repo.clone(),
        MockPermissionRepo {
            counter: counters.grants.clone(),
            by_role,
        },
        MockResourceRepo {
            counter: counters.ancestors.clone(),
        },
        MockScopeRepo,
        MockGroupRepo,
    );

    (engine, role_repo, counters)
}

fn cache(ttl: Duration) -> Arc<DecisionCache> {
    Arc::new(DecisionCache::new(DecisionCacheConfig {
        ttl,
        max_entries_per_tenant: 10_000,
    }))
}

fn req(tenant: Uuid, subject: Uuid, resource: Uuid, action: &str) -> AccessRequest {
    AccessRequest {
        tenant_id: tenant,
        subject_scope: SubjectScope::Tenant,
        subject_id: subject,
        action: action.into(),
        resource_id: resource,
        scope: None,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// A cache hit returns the SAME decision as a miss, for an allow — and skips
/// the DB round-trips on the second call.
#[tokio::test]
async fn cache_hit_matches_miss_allow_and_skips_db() {
    let (tenant, subject, resource) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (engine, _repo, counters) = build_engine(tenant, subject, resource, "read");
    let engine = engine.with_decision_cache(cache(Duration::from_secs(60)));
    let request = req(tenant, subject, resource, "read");

    let miss = engine.check_access(&request).await.unwrap();
    assert_eq!(miss, AccessDecision::Allow);
    assert_eq!(Counters::get(&counters.role_assignments), 1, "miss hits DB");

    let hit = engine.check_access(&request).await.unwrap();
    assert_eq!(hit, miss, "hit must equal miss");
    assert_eq!(
        Counters::get(&counters.role_assignments),
        1,
        "hit must NOT re-query the DB"
    );
}

/// A cache hit returns the SAME decision as a miss, for a deny (with its exact
/// reason preserved).
#[tokio::test]
async fn cache_hit_matches_miss_deny_with_reason() {
    let (tenant, subject, resource) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (engine, _repo, counters) = build_engine(tenant, subject, resource, "read");
    let engine = engine.with_decision_cache(cache(Duration::from_secs(60)));
    // Ask for an action the subject's role does NOT grant → deny.
    let request = req(tenant, subject, resource, "delete");

    let miss = engine.check_access(&request).await.unwrap();
    assert_eq!(
        miss,
        AccessDecision::Deny("no permission grants action 'delete'".into())
    );
    let grants_after_miss = Counters::get(&counters.grants);

    let hit = engine.check_access(&request).await.unwrap();
    assert_eq!(hit, miss, "deny decision + reason must be cached verbatim");
    assert_eq!(
        Counters::get(&counters.grants),
        grants_after_miss,
        "deny hit must not re-query"
    );
}

/// TTL expiry forces a re-evaluation (the DB is queried again after the TTL).
#[tokio::test]
async fn ttl_expiry_forces_reevaluation() {
    let (tenant, subject, resource) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (engine, _repo, counters) = build_engine(tenant, subject, resource, "read");
    let engine = engine.with_decision_cache(cache(Duration::from_millis(40)));
    let request = req(tenant, subject, resource, "read");

    engine.check_access(&request).await.unwrap();
    assert_eq!(Counters::get(&counters.role_assignments), 1);
    // Immediate second call: served from cache.
    engine.check_access(&request).await.unwrap();
    assert_eq!(Counters::get(&counters.role_assignments), 1);

    tokio::time::sleep(Duration::from_millis(60)).await;

    engine.check_access(&request).await.unwrap();
    assert_eq!(
        Counters::get(&counters.role_assignments),
        2,
        "after TTL the decision is re-evaluated against the DB"
    );
}

/// THE KEY TEST. Grant → check (allow, cached) → revoke through the mutation
/// path (store change + `invalidate_subject`) → check MUST deny immediately,
/// even though the TTL is long (60 s). Proves event-driven invalidation, not
/// TTL expiry.
#[tokio::test]
async fn revocation_invalidation_denies_immediately() {
    let (tenant, subject, resource) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (engine, repo, _counters) = build_engine(tenant, subject, resource, "read");
    // Long TTL: if enforcement relied on TTL this test would (wrongly) still
    // see an allow. Only event-driven invalidation can make it deny now.
    let engine = engine.with_decision_cache(cache(Duration::from_secs(60)));
    let request = req(tenant, subject, resource, "read");

    // 1. Granted → allow, now cached.
    assert_eq!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Allow
    );
    // Confirm it is genuinely cached (a second call would be served without DB).
    assert_eq!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Allow
    );

    // 2. Revoke through the mutation path: the store now denies AND the handler
    //    fires the invalidation hook (this is exactly what the REST
    //    `unassign_from_user` handler calls via `AuthzChecker::invalidate_subject`).
    repo.revoke_all_roles(subject);
    engine.invalidate_subject(tenant, subject).await.unwrap();

    // 3. The very next check must be denied — immediately, not after the TTL.
    assert_eq!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Deny("no roles assigned".into()),
        "a revoked grant must be enforced immediately via invalidation"
    );
}

/// Control for the test above: WITHOUT the invalidation hook, the cache serves
/// a stale allow within the TTL. This isolates invalidation (not the store
/// change alone) as the mechanism that enforces a revocation before TTL —
/// exactly why the mutation-path hooks are security-critical.
#[tokio::test]
async fn without_invalidation_stale_allow_persists_until_ttl() {
    let (tenant, subject, resource) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (engine, repo, _counters) = build_engine(tenant, subject, resource, "read");
    let engine = engine.with_decision_cache(cache(Duration::from_secs(60)));
    let request = req(tenant, subject, resource, "read");

    assert_eq!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Allow
    );

    // Store change only — NO invalidation call.
    repo.revoke_all_roles(subject);

    // The cache still (dangerously) returns the stale allow — demonstrating why
    // the immediate invalidation hooks are required, and that a missed event is
    // only bounded by the TTL.
    assert_eq!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Allow,
        "without invalidation the stale allow persists until TTL"
    );
}

/// `invalidate_tenant` (the conservative flush used for coarse revocations like
/// grant revoke / role delete) also enforces a revocation immediately.
#[tokio::test]
async fn tenant_flush_enforces_revocation_immediately() {
    let (tenant, subject, resource) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (engine, repo, _counters) = build_engine(tenant, subject, resource, "read");
    let engine = engine.with_decision_cache(cache(Duration::from_secs(60)));
    let request = req(tenant, subject, resource, "read");

    assert_eq!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Allow
    );

    repo.revoke_all_roles(subject);
    engine.invalidate_tenant(tenant).await.unwrap(); // e.g. revoke_from_role / role delete path

    assert_eq!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Deny("no roles assigned".into())
    );
}

/// Feature-flag-OFF path: with no cache attached, every check hits the DB
/// (nothing is cached) and decisions are exactly as today. Also proves a
/// revocation is enforced with zero invalidation calls (there's no cache to go
/// stale).
#[tokio::test]
async fn cache_disabled_behaves_exactly_as_today() {
    let (tenant, subject, resource) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (engine, repo, counters) = build_engine(tenant, subject, resource, "read");
    // NOTE: no `.with_decision_cache(..)` — this is the default-off path.
    let request = req(tenant, subject, resource, "read");

    assert_eq!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Allow
    );
    assert_eq!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Allow
    );
    // Both calls hit the DB — no caching happened.
    assert_eq!(
        Counters::get(&counters.role_assignments),
        2,
        "with the flag off every check re-queries the DB"
    );

    // A revocation is enforced on the next call with NO invalidation call,
    // because there is no cache.
    repo.revoke_all_roles(subject);
    assert_eq!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Deny("no roles assigned".into())
    );

    // Invalidation calls are harmless no-ops when no cache is attached.
    engine.invalidate_subject(tenant, subject).await.unwrap();
    engine.invalidate_tenant(tenant).await.unwrap();
}

/// The batch path is cached too: identical decisions on a second batch, DB
/// skipped, and a revocation via invalidation flips the cached allow to deny.
#[tokio::test]
async fn batch_path_caches_and_invalidates() {
    let (tenant, subject, resource) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (engine, repo, counters) = build_engine(tenant, subject, resource, "read");
    let engine = engine.with_decision_cache(cache(Duration::from_secs(60)));

    let batch: Vec<AccessRequest> = vec![
        req(tenant, subject, resource, "read"),
        req(tenant, subject, resource, "read"),
        req(tenant, subject, resource, "delete"), // deny
    ];

    let first = engine.check_access_batch(&batch).await.unwrap();
    assert_eq!(
        first,
        vec![
            AccessDecision::Allow,
            AccessDecision::Allow,
            AccessDecision::Deny("no permission grants action 'delete'".into()),
        ]
    );
    let ra_after_first = Counters::get(&counters.role_assignments);

    // Second identical batch: fully served from cache, no new DB round-trips.
    let second = engine.check_access_batch(&batch).await.unwrap();
    assert_eq!(second, first, "cached batch decisions identical + in order");
    assert_eq!(
        Counters::get(&counters.role_assignments),
        ra_after_first,
        "a fully-cached batch issues no DB round-trips"
    );

    // Revoke + invalidate → the previously-allowed items now deny immediately.
    repo.revoke_all_roles(subject);
    engine.invalidate_subject(tenant, subject).await.unwrap();
    let third = engine.check_access_batch(&batch).await.unwrap();
    assert_eq!(
        third,
        vec![
            AccessDecision::Deny("no roles assigned".into()),
            AccessDecision::Deny("no roles assigned".into()),
            AccessDecision::Deny("no roles assigned".into()),
        ]
    );
}

/// The [`BatchStrategy::Coalesced`] batch path with a decision cache attached
/// (`evaluate_coalesced_cached`'s cache-enabled branch, distinct from the D10
/// default `Concurrent` strategy exercised by `batch_path_caches_and_invalidates`
/// above): a batch mixing an already-cached item (hit) with a never-seen item
/// (miss) must serve the hit without touching the DB, evaluate only the miss
/// through the shared-lookup coalesced path, and backfill it into the cache so
/// a follow-up batch for that same request is then also served from cache.
#[tokio::test]
async fn coalesced_batch_with_cache_serves_hits_and_backfills_misses() {
    let (tenant, subject, resource) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (engine, _repo, counters) = build_engine(tenant, subject, resource, "read");
    let engine = engine
        .with_batch_config(BatchStrategy::Coalesced, 16)
        .with_decision_cache(cache(Duration::from_secs(60)));

    let hit_request = req(tenant, subject, resource, "read");
    // Prime the cache via a single check_access call — this becomes the
    // batch's cache HIT.
    assert_eq!(
        engine.check_access(&hit_request).await.unwrap(),
        AccessDecision::Allow
    );
    let grants_after_prime = Counters::get(&counters.grants);

    // "delete" was never checked -> a cache MISS that must go through the
    // coalesced `evaluate_batch` path.
    let miss_request = req(tenant, subject, resource, "delete");
    let batch = vec![hit_request.clone(), miss_request.clone()];

    let decisions = engine.check_access_batch(&batch).await.unwrap();
    assert_eq!(decisions[0], AccessDecision::Allow, "served from cache");
    assert_eq!(
        decisions[1],
        AccessDecision::Deny("no permission grants action 'delete'".into())
    );
    assert_eq!(
        Counters::get(&counters.grants),
        grants_after_prime + 1,
        "only the miss triggers a fresh coalesced grants round-trip"
    );

    // The miss is now backfilled: a follow-up batch containing only that
    // request must be served entirely from the cache (no new DB round-trip).
    let grants_before_second = Counters::get(&counters.grants);
    let second = engine.check_access_batch(&[miss_request]).await.unwrap();
    assert_eq!(second, vec![decisions[1].clone()]);
    assert_eq!(
        Counters::get(&counters.grants),
        grants_before_second,
        "the backfilled miss is now served from cache"
    );
}

// ---------------------------------------------------------------------------
// R112W4-06 (#791) — an invalidation landing during an evaluation
//
// The evaluation reads the store before the revocation commits and is held
// there; the revocation commits and its flush lands; the evaluation is then
// let go. Its allow is returned (it answers a check asked before the
// revocation) but must not be cached, or it would be served until the TTL.
// ---------------------------------------------------------------------------

/// Run `request` with its assignment read held, and while it is held commit a
/// revocation of `subject` and run `flush`. Returns the held check's answer.
async fn check_overtaken_by<F, Fut>(
    engine: &MockEngine,
    repo: &MockRoleRepo,
    request: &AccessRequest,
    flush: F,
) -> AccessDecision
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = ()>,
{
    let (read, release) = repo.hold_next_read();
    let subject = request.subject_id;
    let revoke = async move {
        read.await.unwrap(); // the evaluation has read the pre-revocation store
        repo.revoke_all_roles(subject); // the revocation commits
        flush().await; // and its flush lands, before the evaluation inserts
        release.send(()).unwrap();
    };
    let (decision, ()) = tokio::join!(engine.check_access(request), revoke);
    decision.unwrap()
}

#[tokio::test]
async fn r112w4_06_a_subject_flush_during_evaluation_keeps_the_stale_allow_out() {
    let (tenant, subject, resource) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (engine, repo, counters) = build_engine(tenant, subject, resource, "read");
    let cache = cache(Duration::from_secs(60));
    let engine = engine.with_decision_cache(Arc::clone(&cache));
    let request = req(tenant, subject, resource, "read");

    let held = check_overtaken_by(&engine, &repo, &request, || async {
        engine.invalidate_subject(tenant, subject).await.unwrap();
    })
    .await;
    assert_eq!(
        held,
        AccessDecision::Allow,
        "it read the pre-revocation store"
    );
    assert_eq!(
        cache.tenant_len(tenant),
        0,
        "the stale allow was not cached"
    );
    assert_eq!(cache.snapshot().overtaken, 1);

    // The next request re-evaluates and sees the revocation.
    let reads = Counters::get(&counters.role_assignments);
    assert_eq!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Deny("no roles assigned".into())
    );
    assert_eq!(Counters::get(&counters.role_assignments), reads + 1);
}

#[tokio::test]
async fn r112w4_06_a_tenant_flush_received_by_broadcast_during_evaluation_keeps_the_stale_allow_out()
 {
    let (tenant, subject, resource) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (engine, repo, counters) = build_engine(tenant, subject, resource, "read");
    let cache = cache(Duration::from_secs(60));
    let engine = engine.with_decision_cache(Arc::clone(&cache));
    let request = req(tenant, subject, resource, "read");

    // The flush arrives from another replica: the consumer applies it to the
    // cache directly, never through this engine.
    let held = check_overtaken_by(&engine, &repo, &request, || async {
        InvalidationEvent::Tenant { tenant_id: tenant }.apply(&cache);
    })
    .await;
    assert_eq!(held, AccessDecision::Allow);
    assert_eq!(
        cache.tenant_len(tenant),
        0,
        "the stale allow was not cached"
    );

    let reads = Counters::get(&counters.role_assignments);
    assert_eq!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Deny("no roles assigned".into())
    );
    assert_eq!(Counters::get(&counters.role_assignments), reads + 1);
}

// ---------------------------------------------------------------------------
// R112-04 (#797): an organization-level principal's decisions about a member
// tenant X live in shard X, while its grants live in the organization tenant
// O. A revocation in O flushes tenant O, and that flush must reach them.
// ---------------------------------------------------------------------------

/// A member tenant X and an organization tenant O whose shards fall in
/// different stripes: the cache folds a tenant id's two halves and takes the
/// result modulo the stripe count, and these differ only in their low bits.
fn member_and_org_tenants() -> (Uuid, Uuid) {
    (
        Uuid::from_u128(0x0123_4567_89ab_cdef_0000_0000_0000_0001),
        Uuid::from_u128(0x0123_4567_89ab_cdef_0000_0000_0000_0002),
    )
}

/// An engine where `admin` is an organization-level principal of `org`
/// holding a **global** role, assigned globally (the only kind that crosses
/// into a member tenant), that grants `action`, and the request it asks about
/// `member`.
fn org_admin_engine(
    member: Uuid,
    org: Uuid,
    admin: Uuid,
    action: &str,
) -> (MockEngine, MockRoleRepo, Counters, AccessRequest) {
    let resource = Uuid::new_v4();
    let (engine, repo, counters) = build_engine(org, admin, resource, action);
    // `global_role_ids`: only a global role, assigned with no resource,
    // crosses the boundary into a member tenant.
    for assignment in repo.by_subject.lock().unwrap().get_mut(&admin).unwrap() {
        assignment.resource_id = None;
        assignment.role.is_global = true;
    }
    let request = AccessRequest {
        subject_scope: SubjectScope::Organization { tenant_id: org },
        ..req(member, admin, resource, action)
    };
    (engine, repo, counters, request)
}

#[tokio::test]
async fn r112_04_a_revocation_in_the_organization_tenant_reaches_a_member_tenants_cached_allow() {
    let (member, org) = member_and_org_tenants();
    let admin = Uuid::new_v4();
    let (engine, repo, counters, request) = org_admin_engine(member, org, admin, "read");
    let cache = cache(Duration::from_secs(60));
    let engine = engine.with_decision_cache(Arc::clone(&cache));

    assert_eq!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Allow
    );
    assert_eq!(
        cache.tenant_len(member),
        1,
        "the allow is cached in X's shard"
    );

    // The grant is revoked in O; the handler flushes tenant O.
    repo.revoke_all_roles(admin);
    engine.invalidate_tenant(org).await.unwrap();

    assert_eq!(cache.tenant_len(member), 0);
    let reads = Counters::get(&counters.role_assignments);
    assert!(
        matches!(
            engine.check_access(&request).await.unwrap(),
            AccessDecision::Deny(_)
        ),
        "the revoked organization admin was served the cached allow"
    );
    assert_eq!(
        Counters::get(&counters.role_assignments),
        reads + 1,
        "the next check was evaluated, not served"
    );
}

/// The #791 race on the same path: the evaluation about X reads O's grants
/// before the revocation commits, the flush of O lands, and only then does the
/// evaluation insert. `insert_if_unchanged` must refuse it although X and O
/// are in different stripes.
#[tokio::test]
async fn r112_04_an_organization_flush_during_evaluation_keeps_the_stale_allow_out() {
    let (member, org) = member_and_org_tenants();
    let admin = Uuid::new_v4();
    let (engine, repo, counters, request) = org_admin_engine(member, org, admin, "read");
    let cache = cache(Duration::from_secs(60));
    let engine = engine.with_decision_cache(Arc::clone(&cache));

    let held = check_overtaken_by(&engine, &repo, &request, || async {
        engine.invalidate_tenant(org).await.unwrap();
    })
    .await;
    assert_eq!(
        held,
        AccessDecision::Allow,
        "it read the pre-revocation store"
    );
    assert_eq!(
        cache.tenant_len(member),
        0,
        "the stale allow was not cached"
    );
    assert_eq!(cache.snapshot().overtaken, 1);

    let reads = Counters::get(&counters.role_assignments);
    assert!(matches!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Deny(_)
    ));
    assert_eq!(Counters::get(&counters.role_assignments), reads + 1);

    // The same race with the flush received by broadcast from another replica.
    let (engine, repo, _counters, request) = org_admin_engine(member, org, admin, "write");
    let cache = self::cache(Duration::from_secs(60));
    let engine = engine.with_decision_cache(Arc::clone(&cache));
    let held = check_overtaken_by(&engine, &repo, &request, || async {
        InvalidationEvent::Tenant { tenant_id: org }.apply(&cache);
    })
    .await;
    assert_eq!(held, AccessDecision::Allow);
    assert_eq!(cache.tenant_len(member), 0);
}

#[tokio::test]
async fn r112w4_06_a_coalesced_batch_overtaken_by_a_flush_caches_none_of_it() {
    let (tenant, subject, resource) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (engine, repo, _counters) = build_engine(tenant, subject, resource, "read");
    let cache = cache(Duration::from_secs(60));
    let engine = engine
        .with_batch_config(BatchStrategy::Coalesced, 16)
        .with_decision_cache(Arc::clone(&cache));
    let batch = vec![
        req(tenant, subject, resource, "read"),
        req(tenant, subject, resource, "delete"),
    ];

    let (read, release) = repo.hold_next_read();
    let revoke = async {
        read.await.unwrap();
        repo.revoke_all_roles(subject);
        engine.invalidate_tenant(tenant).await.unwrap();
        release.send(()).unwrap();
    };
    let (decisions, ()) = tokio::join!(engine.check_access_batch(&batch), revoke);
    assert_eq!(decisions.unwrap()[0], AccessDecision::Allow);
    assert_eq!(
        cache.tenant_len(tenant),
        0,
        "no decision of the batch was cached"
    );

    assert_eq!(
        engine.check_access_batch(&batch).await.unwrap(),
        vec![
            AccessDecision::Deny("no roles assigned".into()),
            AccessDecision::Deny("no roles assigned".into()),
        ]
    );
}

// ---------------------------------------------------------------------------
// §4.2 — cross-replica invalidation, engine side
//
// The engine is the publish side of the fan-out. These tests pin the two
// properties the REST mutation handlers depend on:
//
//   1. the LOCAL cache is invalidated before, and regardless of, the broadcast
//      — a broker outage must never leave the mutating replica itself stale;
//   2. a broadcast that did not reach the broker FAILS the mutation, so the
//      operator is told the revocation did not fully take effect rather than
//      silently getting the TTL-bounded window they opted out of.
//
// The transport itself (fanout topology, signing, self-echo) is tested in
// `axiam-amqp/tests/cache_invalidation_test.rs`.
// ---------------------------------------------------------------------------

/// Records every event handed to it; always succeeds.
#[derive(Default)]
struct RecordingBroadcaster {
    events: Mutex<Vec<InvalidationEvent>>,
}

impl RecordingBroadcaster {
    fn events(&self) -> Vec<InvalidationEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl InvalidationBroadcaster for RecordingBroadcaster {
    fn broadcast<'a>(
        &'a self,
        event: InvalidationEvent,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
        Box::pin(async move {
            self.events.lock().unwrap().push(event);
            Ok(())
        })
    }
}

/// Stands in for "the broker is unreachable / did not confirm".
struct BrokerDownBroadcaster;

impl InvalidationBroadcaster for BrokerDownBroadcaster {
    fn broadcast<'a>(
        &'a self,
        _event: InvalidationEvent,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
        Box::pin(async move {
            Err(AxiamError::ServiceUnavailable(
                "broker unreachable".to_string(),
            ))
        })
    }
}

#[tokio::test]
async fn invalidation_broadcasts_exactly_the_event_the_mutation_asked_for() {
    let (tenant, subject, resource) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (engine, _repo, _counters) = build_engine(tenant, subject, resource, "read");
    let recorder = Arc::new(RecordingBroadcaster::default());
    let engine = engine
        .with_decision_cache(cache(Duration::from_secs(60)))
        .with_invalidation_broadcaster(recorder.clone());

    engine.invalidate_subject(tenant, subject).await.unwrap();
    engine.invalidate_tenant(tenant).await.unwrap();

    assert_eq!(
        recorder.events(),
        vec![
            InvalidationEvent::Subject {
                tenant_id: tenant,
                subject_id: subject
            },
            InvalidationEvent::Tenant { tenant_id: tenant },
        ],
        "the broadcast granularity must be exactly the cache's own \
         (invalidate_subject / invalidate_tenant) — no finer key is invented"
    );
}

#[tokio::test]
async fn broadcast_failure_fails_the_mutation() {
    let (tenant, subject, resource) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (engine, _repo, _counters) = build_engine(tenant, subject, resource, "read");
    let engine = engine
        .with_decision_cache(cache(Duration::from_secs(60)))
        .with_invalidation_broadcaster(Arc::new(BrokerDownBroadcaster));

    let err = engine
        .invalidate_subject(tenant, subject)
        .await
        .expect_err("an unconfirmed broadcast must fail the mutation, not be swallowed");
    assert!(
        matches!(err, AxiamError::ServiceUnavailable(_)),
        "must surface as 503 to the operator, got {err:?}"
    );

    let err = engine
        .invalidate_tenant(tenant)
        .await
        .expect_err("tenant flush must fail the same way");
    assert!(matches!(err, AxiamError::ServiceUnavailable(_)));
}

#[tokio::test]
async fn local_cache_is_invalidated_even_when_the_broadcast_fails() {
    // The mutating replica must never be the stale one: the local drop happens
    // before the publish is attempted, so a broker outage degrades the *other*
    // replicas (which is reported as an error), never this one.
    let (tenant, subject, resource) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (engine, repo, _counters) = build_engine(tenant, subject, resource, "read");
    let engine = engine
        .with_decision_cache(cache(Duration::from_secs(600)))
        .with_invalidation_broadcaster(Arc::new(BrokerDownBroadcaster));
    let request = req(tenant, subject, resource, "read");

    assert_eq!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Allow
    );

    repo.revoke_all_roles(subject);
    assert!(engine.invalidate_subject(tenant, subject).await.is_err());

    assert_eq!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Deny("no roles assigned".into()),
        "the local cache must be dropped regardless of the broadcast outcome"
    );
}

#[tokio::test]
async fn without_a_broadcaster_invalidation_is_local_only_and_infallible() {
    // Default-off path: the cache may be enabled without acquiring any AMQP
    // dependency, and `invalidate_*` behaves exactly as it did before §4.2.
    let (tenant, subject, resource) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (engine, repo, _counters) = build_engine(tenant, subject, resource, "read");
    let engine = engine.with_decision_cache(cache(Duration::from_secs(600)));
    let request = req(tenant, subject, resource, "read");

    assert_eq!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Allow
    );
    repo.revoke_all_roles(subject);
    engine
        .invalidate_subject(tenant, subject)
        .await
        .expect("no broadcaster attached — invalidation cannot fail");
    assert_eq!(
        engine.check_access(&request).await.unwrap(),
        AccessDecision::Deny("no roles assigned".into())
    );
}
