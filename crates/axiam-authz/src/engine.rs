//! Core authorization engine implementing RBAC with resource hierarchy.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::permission::PermissionGrant;
use axiam_core::models::role::RoleAssignment;
use axiam_core::repository::{
    GroupRepository, PermissionRepository, ResourceRepository, RoleRepository, ScopeRepository,
};
use tracing::Instrument;
use uuid::Uuid;

use crate::config::BatchStrategy;
use crate::decision_cache::DecisionCache;
use crate::invalidation::{InvalidationBroadcaster, InvalidationEvent};
use crate::types::{AccessDecision, AccessRequest};

/// Why a check about an account that may not act is refused (#1113): a user who
/// is locked, inactive, deleted or anonymized, or a service account that is not
/// active.
const SUBJECT_MAY_NOT_ACT: &str = "the subject's account is not active";

/// Permission evaluation engine.
///
/// Implements the design-doc algorithm:
/// 1. Fetch subject's role assignments (direct + group, with resource scope)
/// 2. Filter applicable roles (global, scoped to target resource, or ancestor)
/// 3. Collect permissions from applicable roles
/// 4. Check if requested action matches any permission
/// 5. Validate scope if specified
/// 6. Default deny
pub struct AuthorizationEngine<R, P, Res, S, G>
where
    R: RoleRepository,
    P: PermissionRepository,
    Res: ResourceRepository,
    S: ScopeRepository,
    G: GroupRepository,
{
    role_repo: R,
    permission_repo: P,
    resource_repo: Res,
    scope_repo: S,
    #[allow(dead_code)]
    group_repo: G,
    /// Optional per-tenant decision cache (D7). `None` unless
    /// `with_decision_cache` was called (feature-flagged in `axiam-server`).
    /// When `None`, `check_access` / `check_access_batch` behave exactly as a
    /// build without the cache.
    decision_cache: Option<Arc<DecisionCache>>,
    /// Optional cross-replica invalidation transport (§4.2). `None` unless
    /// `with_invalidation_broadcaster` was called — which `axiam-server` does
    /// only when the decision cache *and* the broadcast channel are both
    /// enabled. When `None`, `invalidate_*` is local-only and infallible,
    /// exactly as before.
    invalidation_broadcaster: Option<Arc<dyn InvalidationBroadcaster>>,
    /// How `check_access_batch` schedules its work (D10). Defaults to
    /// [`BatchStrategy::Concurrent`] when an engine is constructed directly via
    /// `new()`; `axiam-server` always overrides this from `AuthzConfig` via
    /// `with_batch_config` (see `AXIAM__AUTHZ__BATCH_STRATEGY`), whose own
    /// default is [`BatchStrategy::Coalesced`] as of H3/G3 — that is the
    /// shipped default in production. Never affects decisions or their order.
    batch_strategy: BatchStrategy,
    /// Bound on in-flight per-item evaluations under
    /// [`BatchStrategy::Concurrent`] (D-07 pool-safety). Ignored by
    /// `Coalesced`. Defaults to 16.
    batch_max_concurrency: usize,
}

// ---------------------------------------------------------------------------
// Pure evaluation helpers (no I/O) — shared by the single-check and coalesced
// batch paths so their decision/deny-reason semantics can never diverge.
// ---------------------------------------------------------------------------

/// Filter a subject's role assignments down to those applicable to
/// `resource_id`, returning the deduplicated list of applicable role IDs in
/// first-seen order.
///
/// An assignment applies when any of these holds:
///
/// * the **role** is global — it applies wherever it is assigned;
/// * the **assignment** names no resource — it is tenant-wide;
/// * the assignment names the target resource — always, whatever its
///   `inherit` flag says: the node itself is in scope by definition;
/// * the assignment names an ancestor of the target **and is inheritable**
///   (`inherit: true`, the default) — hierarchy inheritance.
///
/// ## `inherit: false` stops an assignment at its node
///
/// A non-inheritable assignment applies at the resource it names and nowhere
/// below it (`claude_dev/deny-override-design.md` §2.2 rows 9–11). The flag
/// governs where an *assignment* applies, not what its grants say, so it
/// filters allows and denies identically — and precedence is untouched:
/// whatever survives this filter is evaluated under deny-override exactly as
/// before.
///
/// It does not reach the other two rules. A global role applies everywhere
/// whatever the assignment says, and an assignment naming no resource has no
/// node to stop at; the REST API refuses `inherit: false` on both rather than
/// store a flag this function would ignore. Nor does it reach
/// [`global_role_ids`], which never looks at resource scope at all.
///
/// **This clause is the one whose regressions only end-to-end tests see.**
/// Deleting the ancestor term — or the `inherit` guard on it — leaves every
/// unit test of the evaluator green, because those tests hand it role ids that
/// are applicable by construction. `tests/authz_engine_test.rs` proves rows
/// 9–11 through both `evaluate` and `evaluate_batch`.
///
/// ## The second rule used to be missing
///
/// An assignment with no `resource_id` was previously applicable only when the
/// *role* also carried `is_global`, so assigning an ordinary role without
/// naming a resource granted nothing, anywhere — silently. The write succeeded,
/// the assignment was listed back, and every check against it answered "no
/// applicable roles for this resource", which reads as though the resource were
/// at fault rather than the assignment being inert.
///
/// That contradicted the meaning the model gives the field:
/// [`AssignmentScope::global`](axiam_core::models::role::AssignmentScope::global)
/// is named for it, `AssignmentScope::resource_id` is documented as "`None`
/// assigns the role globally — every resource in reach", and
/// [`RoleAssignment::resource_id`] as "`None` means the role was assigned
/// globally". Three statements of the same intent, none of them implemented.
///
/// `is_global` keeps its own meaning and is not folded into this: it is a
/// property of the *role*, so a global role applies even when the assignment
/// does name a resource. The two are independent ways to say "everywhere", and
/// this function honours both.
///
/// **Tenant-wide, not organization-wide.** [`global_role_ids`] — the
/// cross-tenant-boundary path — is deliberately left alone: there an unscoped
/// assignment still carries only when the role is global. Widening this rule
/// would let an unscoped assignment in an organization's own tenant reach every
/// tenant of that organization, which is a different and much larger claim than
/// the one the field makes.
fn applicable_role_ids(
    assignments: &[RoleAssignment],
    resource_id: Uuid,
    ancestor_ids: &HashSet<Uuid>,
) -> Vec<Uuid> {
    let mut seen = HashSet::new();
    assignments
        .iter()
        .filter(|a| {
            a.role.is_global
                || match a.resource_id {
                    None => true,
                    Some(rid) => rid == resource_id || (a.inherit && ancestor_ids.contains(&rid)),
                }
        })
        .map(|a| a.role.id)
        .filter(|role_id| seen.insert(*role_id))
        .collect()
}

/// The roles assigned globally — with no resource named — deduplicated in
/// first-seen order.
///
/// The cross-tenant half of [`applicable_role_ids`]. An organization-level
/// principal's global roles are exactly the ones that mean "anywhere in this
/// organization"; its resource-scoped ones mean "this resource, in the
/// organization tenant", and there is no coherent way to carry that meaning
/// into a different tenant's resource tree.
///
/// What a global role of the organization scope carries is therefore what the
/// organization's principals hold in every tenant. The seeded super-admin of
/// that scope holds no `network:` permission for that reason (#702, T-483):
/// the network meta permissions are an ordinary tenant's, and are not carried
/// across tenants.
fn global_role_ids(assignments: &[RoleAssignment]) -> Vec<Uuid> {
    let mut seen = HashSet::new();
    assignments
        .iter()
        .filter(|a| a.role.is_global && a.resource_id.is_none())
        .map(|a| a.role.id)
        .filter(|role_id| seen.insert(*role_id))
        .collect()
}

/// Whether a single grant applies to `action` under `scopes`.
///
/// Three ways a grant's scope constraint is satisfied:
///
/// 1. **No scope was requested.** An action match is sufficient.
/// 2. **The grant is a wildcard** (empty `scope_ids`). It matches any scope.
/// 3. **The grant names the requested scope**, or names a scope that the
///    requested one *inherits from* — see below.
///
/// **The wildcard rule is what makes a resource-level deny stronger than a
/// scope-level one** (B1 design §2.3): a deny with no scopes matches every
/// request for that action regardless of the scope named, so it masks the
/// action entirely. A scoped deny masks only the scopes it names, and the
/// scopes those inherit to.
///
/// ## Scope inheritance
///
/// A [`Scope`](axiam_core::models::scope::Scope) belongs to exactly one
/// resource, and scope names are unique per resource — the auto-seeded name
/// even embeds the resource id. So a scope on a parent resource and a scope on
/// its child are *always* different rows with different ids, and matching by id
/// alone meant a grant scoped on a parent constrained that parent and reached
/// nothing below it. Not a narrower grant below: no grant at all, answered with
/// "no permission grants action", which reads as if the permission were
/// missing.
///
/// A grant scoped to a scope on an **ancestor** of the resource being checked
/// therefore imposes no scope constraint at that resource: it covers every
/// scope there, and every descendant, until a deny says otherwise. Scope
/// granularity applies to the resource the scope lives on; below it, the grant
/// is inherited whole. `ScopeContext::inherited` is that set of ancestor scope
/// ids, and it is why this takes a context rather than a bare id.
///
/// Two consequences worth naming, because they are not symmetric:
///
/// * On the scope's **own** resource the constraint still bites — a grant on
///   `billing` does not reach `payroll` on that same resource. The existing
///   `scoped_permission_denies_wrong_scope` case is exactly this and is
///   unchanged.
/// * A grant scoped to a scope on an **unrelated** resource still matches
///   nothing here, because that scope is in neither the requested id nor the
///   inherited set.
fn grant_applies(grant: &PermissionGrant, action: &str, scopes: &ScopeContext) -> bool {
    if grant.permission.action != action {
        return false;
    }
    let Some(requested) = scopes.requested else {
        return true;
    };
    grant.scope_ids.is_empty()
        || grant.scope_ids.contains(&requested)
        || grant
            .scope_ids
            .iter()
            .any(|id| scopes.inherited.contains(id))
}

/// Outcome of evaluating the applicable grants (B1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrantOutcome {
    /// At least one allow matched and no deny did.
    Allowed,
    /// An explicit deny matched. Beats any allow, matched or not.
    DeniedByRule,
    /// Nothing matched — default deny.
    NoGrant,
}

/// Given the applicable role IDs and the (shared) grants-by-role map, decide
/// the outcome for `action` under the optional `requested_scope_id`.
///
/// # Deny-override, in one pass (B1)
///
/// A matched deny **short-circuits**; a matched allow is only remembered. Two
/// consequences worth naming:
///
/// 1. **The common case pays one enum comparison per grant already being
///    examined.** Denies live on the same `grants` edge as allows and arrive in
///    the same batched fetch that already happens, so a tenant with no deny
///    rules issues exactly the queries it issued before. There is no
///    deny-specific round trip, and therefore no need for a per-tenant
///    `has_denies` flag to gate one — which would have been a second source of
///    truth able to go stale.
/// 2. **The result does not depend on grant order.** Because deny
///    short-circuits and allow only accumulates, a rule set has one answer, not
///    one answer per query plan.
fn evaluate_grants(
    unique_role_ids: &[Uuid],
    grants_by_role: &HashMap<Uuid, Vec<PermissionGrant>>,
    action: &str,
    scopes: &ScopeContext,
) -> GrantOutcome {
    let mut saw_allow = false;
    for role_id in unique_role_ids {
        let Some(grants) = grants_by_role.get(role_id) else {
            continue;
        };
        for grant in grants {
            if !grant_applies(grant, action, scopes) {
                continue;
            }
            if grant.effect.is_deny() {
                // Deny wins over every allow, matched or not, at any depth of
                // the hierarchy and at equal specificity. There is nothing
                // later in the scan that could overturn this.
                return GrantOutcome::DeniedByRule;
            }
            saw_allow = true;
        }
    }
    if saw_allow {
        GrantOutcome::Allowed
    } else {
        GrantOutcome::NoGrant
    }
}

/// Turn a [`GrantOutcome`] into the engine's public decision, with the deny
/// reason text the single-check and coalesced-batch paths must share.
fn decision_for(outcome: GrantOutcome, action: &str) -> AccessDecision {
    match outcome {
        GrantOutcome::Allowed => AccessDecision::Allow,
        GrantOutcome::DeniedByRule => {
            AccessDecision::DeniedByRule(format!("an explicit deny rule refuses action '{action}'"))
        }
        GrantOutcome::NoGrant => {
            AccessDecision::Deny(format!("no permission grants action '{action}'"))
        }
    }
}

impl<R, P, Res, S, G> AuthorizationEngine<R, P, Res, S, G>
where
    R: RoleRepository,
    P: PermissionRepository,
    Res: ResourceRepository,
    S: ScopeRepository,
    G: GroupRepository,
{
    /// Build an engine over the five repositories it reads.
    ///
    /// The engine is generic over `axiam-core`'s repository *traits*, never
    /// over a datastore: that is what lets the same evaluation logic serve the
    /// REST, gRPC and AMQP entry points, and what keeps this crate at layer 1
    /// with no dependency on `axiam-db`.
    ///
    /// The optional collaborators -- a decision cache and an invalidation
    /// broadcaster -- are absent by default and added with
    /// [`Self::with_decision_cache`] and
    /// [`Self::with_invalidation_broadcaster`]. Absent means every check is
    /// evaluated from the datastore, which is the conservative default: §11.2
    /// rule 6 bans decision caching unless a deployment opts into it.
    pub fn new(
        role_repo: R,
        permission_repo: P,
        resource_repo: Res,
        scope_repo: S,
        group_repo: G,
    ) -> Self {
        Self {
            role_repo,
            permission_repo,
            resource_repo,
            scope_repo,
            group_repo,
            decision_cache: None,
            invalidation_broadcaster: None,
            batch_strategy: BatchStrategy::Concurrent,
            batch_max_concurrency: 16,
        }
    }

    /// Set the batch-evaluation strategy and its concurrency bound (D10).
    /// Consumed builder style so existing `new(..)` call sites are unaffected;
    /// `axiam-server` calls this once per engine from `AuthzConfig`. Neither
    /// value changes decisions or result order — only DB scheduling.
    #[must_use]
    pub fn with_batch_config(
        mut self,
        strategy: BatchStrategy,
        batch_max_concurrency: usize,
    ) -> Self {
        self.batch_strategy = strategy;
        self.batch_max_concurrency = batch_max_concurrency.max(1);
        self
    }

    /// Attach a shared [`DecisionCache`] to this engine (D7). Consumed builder
    /// style so existing `new(..)` call sites are unaffected. `axiam-server`
    /// calls this only when `AXIAM__AUTHZ__DECISION_CACHE_ENABLED=true`, and
    /// passes the **same** `Arc<DecisionCache>` to every engine (REST, gRPC,
    /// AMQP) so a REST-triggered invalidation is seen by all read paths.
    #[must_use]
    pub fn with_decision_cache(mut self, cache: Arc<DecisionCache>) -> Self {
        self.decision_cache = Some(cache);
        self
    }

    /// Attach a cross-replica [`InvalidationBroadcaster`] (§4.2). Consumed
    /// builder style, like [`Self::with_decision_cache`]. `axiam-server`
    /// calls this only when **both**
    /// `AXIAM__AUTHZ__DECISION_CACHE_ENABLED=true` and
    /// `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED=true`; when it is not
    /// called, [`Self::invalidate_tenant`] / [`Self::invalidate_subject`]
    /// behave exactly as before (local-only, infallible) and the documented
    /// TTL-bounded multi-replica staleness applies unchanged.
    #[must_use]
    pub fn with_invalidation_broadcaster(
        mut self,
        broadcaster: Arc<dyn InvalidationBroadcaster>,
    ) -> Self {
        self.invalidation_broadcaster = Some(broadcaster);
        self
    }

    /// Immediately drop every cached decision for `tenant_id`, **locally and
    /// on every other replica**. No local effect when no cache is attached.
    /// Called by the REST mutation handlers for coarse, access-narrowing
    /// changes whose affected-subject set isn't known without a query (grant
    /// revoke, role/permission delete or update, group-role unassignment,
    /// resource reparent/delete).
    ///
    /// # Errors
    ///
    /// Only when a broadcaster is attached and the broadcast could **not** be
    /// confirmed by the broker — see [`Self::broadcast`]. With no broadcaster
    /// (the default) this is infallible.
    pub async fn invalidate_tenant(&self, tenant_id: Uuid) -> AxiamResult<()> {
        self.invalidate(InvalidationEvent::Tenant { tenant_id })
            .await
    }

    /// Immediately drop every cached decision for a single `subject_id` within
    /// `tenant_id`, **locally and on every other replica**. No local effect
    /// when no cache is attached. Called by the REST mutation handlers when
    /// exactly one subject's effective permissions change (user role
    /// unassign/assign, group membership add/remove).
    ///
    /// # Errors
    ///
    /// As [`Self::invalidate_tenant`].
    pub async fn invalidate_subject(&self, tenant_id: Uuid, subject_id: Uuid) -> AxiamResult<()> {
        self.invalidate(InvalidationEvent::Subject {
            tenant_id,
            subject_id,
        })
        .await
    }

    /// Local-then-remote invalidation.
    ///
    /// Order is deliberate: the **local** cache is dropped first and
    /// unconditionally, so a broadcast failure can never leave the replica
    /// that handled the mutation serving its own stale decision. Only then is
    /// the fan-out attempted.
    async fn invalidate(&self, event: InvalidationEvent) -> AxiamResult<()> {
        if let Some(cache) = self.decision_cache.as_ref() {
            event.apply(cache);
        }
        self.broadcast(event).await
    }

    /// Fan the event out to the other replicas, if a broadcaster is attached.
    ///
    /// # Errors
    ///
    /// Propagates the broadcaster's error, which the REST mutation handlers
    /// turn into a **503**. That is the deliberate posture for §4.2: the
    /// operator asked for a revocation, the database write is durable, but the
    /// invalidation did **not** reach the other replicas — so it is reported as
    /// a failure rather than silently degrading to the TTL-bounded window the
    /// operator opted out of by enabling this channel. Retrying the mutation is
    /// safe (all of these handlers are idempotent in the narrowing direction),
    /// and the broadcaster `axiam-server` attaches retries the event on its own
    /// ([`RetryingBroadcaster`](crate::RetryingBroadcaster)).
    async fn broadcast(&self, event: InvalidationEvent) -> AxiamResult<()> {
        match self.invalidation_broadcaster.as_ref() {
            Some(b) => b.broadcast(event).await,
            None => Ok(()),
        }
    }

    /// Evaluate whether the subject can perform the requested action.
    ///
    /// Issues 3–4 sequential DB round-trips (role assignments, ancestors,
    /// optional scope lookup, batched grants). For batches that repeat the same
    /// subject/resource, prefer [`Self::check_access_batch`], which resolves the
    /// shared lookups once.
    #[tracing::instrument(
        name = "authz.check_access",
        skip(self, request),
        fields(
            tenant_id = %request.tenant_id,
            subject_id = %request.subject_id,
            resource_id = %request.resource_id,
            action = %request.action,
            scope = request.scope.as_deref().unwrap_or("")
        )
    )]
    pub async fn check_access(&self, request: &AccessRequest) -> AxiamResult<AccessDecision> {
        // D7 fast path: when a decision cache is attached (feature-flagged),
        // a fresh cached decision skips the DB round-trips entirely. When no
        // cache is attached the call returns here and is identical to a
        // build without the cache.
        request.check_lengths()?;
        let Some(cache) = self.decision_cache.as_ref() else {
            return self.evaluate(request).await;
        };
        if let Some(decision) = cache.get(request) {
            return Ok(decision);
        }
        // Read before evaluating, so a revocation whose flush lands while
        // this evaluation reads the pre-revocation store refuses the insert
        // below (R112W4-06; `decision_cache` module docs).
        let generation = cache.generation(request.tenant_id);
        let decision = self.evaluate(request).await?;
        // Cache the FULL decision (allow *or* deny-with-reason), so a hit is
        // byte-identical to a miss.
        cache.insert_if_unchanged(request, decision.clone(), generation);
        Ok(decision)
    }

    /// Evaluate a check **from the datastore**, bypassing the decision cache.
    ///
    /// For write-time gates (`crate::network_gate`): a decision that authorizes
    /// a *write* must reflect the grants as they are now. The cache is
    /// invalidated by every mutation on the replica that made it, but across
    /// replicas without the broadcast channel it is only TTL-bounded, and a
    /// write cleared on a stale allow is a grant made on authority already
    /// revoked. Same algorithm, same deny-override, same answer as a cache miss
    /// of [`Self::check_access`]; the result is not inserted into the cache.
    pub async fn check_access_uncached(
        &self,
        request: &AccessRequest,
    ) -> AxiamResult<AccessDecision> {
        request.check_lengths()?;
        self.evaluate(request).await
    }

    /// Uncached RBAC evaluation — the actual algorithm (3–4 sequential DB
    /// round-trips). Kept as a separate method so the [`Self::check_access`]
    /// cache wrapper can never alter decision or deny-reason semantics: a cache
    /// hit returns exactly what this would have produced.
    async fn evaluate(&self, request: &AccessRequest) -> AxiamResult<AccessDecision> {
        // 1. Fetch all role assignments (direct + group) with resource scope.
        //
        //    Read from the tenant the *subject* lives in, which is the tenant
        //    being acted upon for every ordinary principal. It differs only for
        //    an organization-level principal reaching into one of its
        //    organization's tenants: its grants are in the organization tenant
        //    and the resource is not.
        //
        //    When the role repository offers it, the three reads of this
        //    method (assignments, ancestors, grants) come back from ONE round
        //    trip (`RoleRepository::authorization_inputs`), and every step
        //    below takes its input from that answer instead of reading. Each
        //    part carries its own outcome, so a step raises exactly the error
        //    its read would have raised, at the same point, and a step this
        //    method never reaches raises nothing.
        let prefetched = self
            .role_repo
            .authorization_inputs(
                request.assignment_tenant_id(),
                request.subject_id,
                request.tenant_id,
                request.resource_id,
            )
            .instrument(tracing::debug_span!("db.authorization_inputs"))
            .await?;
        let (assignments, mut prefetched) = match prefetched {
            Some(inputs) => (
                inputs.assignments,
                Some((inputs.ancestors, inputs.grants_by_role)),
            ),
            None => (
                self.role_repo
                    .acting_role_assignments(request.assignment_tenant_id(), request.subject_id)
                    .instrument(tracing::debug_span!("db.acting_role_assignments"))
                    .await?,
                None,
            ),
        };

        // #1113: an account that may not act holds nothing, on every path that
        // asks this engine.
        let Some(assignments) = assignments else {
            return Ok(AccessDecision::Deny(SUBJECT_MAY_NOT_ACT.into()));
        };

        if assignments.is_empty() {
            return Ok(AccessDecision::Deny("no roles assigned".into()));
        }

        // 1b. Drop assignments that do not reach the tenant being acted on.
        //
        //     An assignment carrying a `tenant_scope` names the tenants it
        //     applies to and applies nowhere else. This is the only axis on
        //     which an organization-level principal can be given less than the
        //     whole organization: its roles live in the organization's own
        //     tenant and its global assignments otherwise carry into every
        //     tenant of it.
        //
        //     Filtered against `request.tenant_id` — the tenant being acted
        //     upon — and NOT against `assignment_tenant_id`. Those differ for
        //     exactly the principal this exists to restrict, and using the
        //     latter would compare the scope against the tenant the grants live
        //     in, which is the organization tenant every time and would make
        //     every restriction vacuous.
        //
        //     The filter is applied before the boundary split below rather than
        //     inside one of its branches, because it holds on both sides: a
        //     restricted assignment does not apply in the organization's own
        //     scope either. An account restricted to two tenants is not an
        //     organization-wide administrator, and letting its grants apply
        //     with no tenant selected would hand back the reach the restriction
        //     removed.
        let assignments: Vec<RoleAssignment> = assignments
            .into_iter()
            .filter(|a| a.reaches_tenant(request.tenant_id))
            .collect();

        if assignments.is_empty() {
            return Ok(AccessDecision::Deny(
                "no roles assigned that reach this tenant".into(),
            ));
        }

        // 2. Build the set of ancestor resource IDs for hierarchy inheritance.
        //    Always from the *target* tenant: the resource being reached for
        //    lives there, and so does its hierarchy.
        let ancestors = match prefetched.as_mut() {
            Some((ancestors, _)) => std::mem::replace(ancestors, Ok(Vec::new()))?,
            None => {
                self.resource_repo
                    .get_ancestors(request.tenant_id, request.resource_id)
                    .instrument(tracing::debug_span!("db.get_ancestors"))
                    .await?
            }
        };
        let ancestor_ids: HashSet<Uuid> = ancestors.iter().map(|r| r.id).collect();

        // 3. Filter applicable roles (global / target-scoped / ancestor-scoped),
        //    deduplicated in first-seen order.
        //
        //    Across a tenant boundary only *global* assignments carry — the one
        //    rule organization scope adds, and it is stated here. A
        //    resource-scoped assignment names a resource in the organization
        //    tenant; a resource with that id does not exist in the target
        //    tenant, and one that happened to share a *name* would be a
        //    different thing entirely. Letting either match would turn an
        //    organization-level grant on one resource into a grant on an
        //    unrelated resource inside an isolated tenant.
        let unique_role_ids = if request.crosses_tenant_boundary() {
            global_role_ids(&assignments)
        } else {
            applicable_role_ids(&assignments, request.resource_id, &ancestor_ids)
        };

        if unique_role_ids.is_empty() {
            return Ok(AccessDecision::Deny(
                "no applicable roles for this resource".into(),
            ));
        }

        // 4. Resolve the requested scope against the resource's lineage. The
        //    ancestors fetched in step 2 are reused, so inheritance costs no
        //    extra hierarchy walk.
        let scopes = match self.resolve_scope(request, &ancestors).await? {
            ScopeResolution::Resolved(ctx) => ctx,
            ScopeResolution::NotFound(deny) => return Ok(deny),
        };

        // 5. Fetch every applicable role's grants in a SINGLE batched query
        //    (CQ-B13 N+1 fix), then evaluate action + scope constraints.
        let grants_by_role = match prefetched {
            // Every assigned role's grants were read; keep the applicable
            // ones — the set the three-read path asks for — and surface a
            // role's read error only if that role is one of them.
            Some((_, mut by_role)) => {
                let mut grants_by_role = HashMap::with_capacity(unique_role_ids.len());
                for role_id in &unique_role_ids {
                    if let Some(grants) = by_role.remove(role_id) {
                        grants_by_role.insert(*role_id, grants?);
                    }
                }
                grants_by_role
            }
            None => {
                self.permission_repo
                    .get_role_permission_grants_for_roles(
                        request.assignment_tenant_id(),
                        &unique_role_ids,
                    )
                    .instrument(tracing::debug_span!(
                        "db.get_role_permission_grants_for_roles"
                    ))
                    .await?
            }
        };

        Ok(decision_for(
            evaluate_grants(&unique_role_ids, &grants_by_role, &request.action, &scopes),
            &request.action,
        ))
    }

    /// Resolve the request's optional scope name against the target resource
    /// **and its ancestors**, and collect the ancestor scope ids that grants
    /// may be inherited from. Shared by [`Self::check_access`] and the batch
    /// path.
    ///
    /// `ancestors` must be nearest-first, which is what
    /// `ResourceRepository::get_ancestors` returns and what makes name
    /// resolution well-defined: the resource's own scope wins over an
    /// ancestor's of the same name, and a nearer ancestor over a further one.
    /// Without a defined order a name that appears twice in a lineage would
    /// resolve arbitrarily, and an authorization answer that depends on row
    /// order is not an answer.
    ///
    /// Resolving against ancestors at all is the second half of scope
    /// inheritance ([`grant_applies`] is the first). A scope lives on one
    /// resource, so a caller asking about a scope its parent defines used to
    /// get "scope not found on resource" — a refusal phrased as if the request
    /// were malformed, for a scope the resource does in fact inherit.
    ///
    /// One query for the whole lineage, not one per level: this is on the hot
    /// path of every scoped check.
    async fn resolve_scope(
        &self,
        request: &AccessRequest,
        ancestors: &[axiam_core::models::resource::Resource],
    ) -> AxiamResult<ScopeResolution> {
        let Some(ref scope_name) = request.scope else {
            return Ok(ScopeResolution::Resolved(ScopeContext::default()));
        };

        // Nearest-first: the resource itself, then its ancestors in order.
        let mut lineage = Vec::with_capacity(ancestors.len() + 1);
        lineage.push(request.resource_id);
        lineage.extend(ancestors.iter().map(|r| r.id));

        let scopes = self
            .scope_repo
            .list_by_resources(request.tenant_id, &lineage)
            .instrument(tracing::debug_span!("db.list_by_resources"))
            .await?;

        let inherited: HashSet<Uuid> = scopes
            .iter()
            .filter(|s| s.resource_id != request.resource_id)
            .map(|s| s.id)
            .collect();

        // `lineage` order decides, not the order the rows came back in.
        let resolved = lineage.iter().find_map(|resource_id| {
            scopes
                .iter()
                .find(|s| s.resource_id == *resource_id && s.name == *scope_name)
                .map(|s| s.id)
        });

        match resolved {
            Some(id) => Ok(ScopeResolution::Resolved(ScopeContext {
                requested: Some(id),
                inherited,
            })),
            None => Ok(ScopeResolution::NotFound(AccessDecision::Deny(format!(
                "scope '{}' not found on resource",
                scope_name
            )))),
        }
    }

    /// Evaluate an ordered batch of authorization checks.
    ///
    /// The returned `Vec` has the same length and order as `requests`; result
    /// `i` is the decision for `requests[i]` and is byte-identical to what
    /// [`Self::check_access`] would return for that request in isolation — this
    /// holds for **both** [`BatchStrategy`] variants, which differ only in how
    /// the DB work is scheduled:
    ///
    /// - [`BatchStrategy::Coalesced`] (default since H3/G3, D1) — shared
    ///   role-assignment/ancestor/grant lookups resolved once per (tenant,
    ///   subject|resource): 15 round-trips → 3 for the benchmark's 5-item
    ///   shape. On the G3 settled-protocol re-measurement this wins decisively
    ///   (4.98× repeated single checks over REST; gRPC batch p95 74 ms) —
    ///   the run-2 serialization concern only applied to the contaminated
    ///   cells (see `claude_dev/authz-batch-investigation.md`).
    /// - [`BatchStrategy::Concurrent`] (D10) — each item is an independent
    ///   cache-aware [`Self::check_access`], run concurrently (bounded by
    ///   `batch_max_concurrency`). Recovers per-item DB parallelism; still
    ///   beats repeated single checks (1.37×) but by a smaller margin than
    ///   `Coalesced`. Retained as a selectable opt-in strategy.
    pub async fn check_access_batch(
        &self,
        requests: &[AccessRequest],
    ) -> AxiamResult<Vec<AccessDecision>> {
        // Every item before any read. The number of items is not limited here
        // (see `axiam_core::limits::MAX_BATCH_CHECK_ITEMS`).
        requests.iter().try_for_each(AccessRequest::check_lengths)?;
        match self.batch_strategy {
            BatchStrategy::Concurrent => self.evaluate_concurrent(requests).await,
            BatchStrategy::Coalesced => self.evaluate_coalesced_cached(requests).await,
        }
    }

    /// **D10 opt-in strategy** — evaluate each item as an independent,
    /// cache-aware [`Self::check_access`], run **concurrently** with a bound of
    /// `batch_max_concurrency` in-flight, preserving input order.
    ///
    /// This was the run-2-era default (run-2 evidence): the coalesced path
    /// ([`Self::evaluate_batch`]) minimizes round-trips but resolves the whole
    /// batch on a single task, which appeared to serialize on the database (DB
    /// pinned at ~1 core, ~1 s p50, everything else idle) and did not beat
    /// repeated single checks. Single `check_access` calls, by contrast,
    /// saturated the DB (2 cores, 745 req/s) precisely because 50 of them ran
    /// concurrently. Evaluating a batch's items the same way recovers that
    /// parallelism. **G3 re-measured both strategies on the settled protocol**
    /// and found the run-2 coalesced numbers were contaminated by the post-seed
    /// clamp: `Coalesced` in fact wins decisively (4.98× vs this strategy's
    /// 1.37×), so `Coalesced` is the default as of H3 and this strategy is now
    /// opt-in. `check_access` is reused verbatim, so every item's decision,
    /// deny reason, cache lookup and cache insert are identical to a standalone
    /// call — `buffered` keeps results in request order.
    async fn evaluate_concurrent(
        &self,
        requests: &[AccessRequest],
    ) -> AxiamResult<Vec<AccessDecision>> {
        use futures::stream::{StreamExt, TryStreamExt};

        // Build the per-item futures EAGERLY into a Vec before handing them to
        // the stream. Mapping `requests.iter()` lazily inside `stream::iter`
        // would store the `|req| self.check_access(req)` closure in the stream
        // adapter, and when the whole `check_access_batch` future is erased
        // behind the `AuthzChecker` trait object (`Pin<Box<dyn Future + Send>>`
        // in axiam-api-rest / the gRPC async-trait), the borrow checker cannot
        // prove that closure is `for<'a> FnMut(&'a AccessRequest) -> …`
        // ("implementation of `FnOnce` is not general enough"). Collecting
        // first applies the closure in this concrete-lifetime scope, so the
        // boxed future holds only already-built item futures — no HRTB closure.
        let item_futures: Vec<_> = requests.iter().map(|req| self.check_access(req)).collect();

        futures::stream::iter(item_futures)
            .buffered(self.batch_max_concurrency.max(1))
            .try_collect()
            .await
    }

    /// **D1 path** (default since H3/G3; `AXIAM__AUTHZ__BATCH_STRATEGY=coalesced`,
    /// or the unset default) — coalesced evaluation with the D7 decision cache
    /// layered on top: serve hits from the cache, evaluate only the misses
    /// through the shared-lookup batch path, then backfill. Input order is
    /// preserved.
    async fn evaluate_coalesced_cached(
        &self,
        requests: &[AccessRequest],
    ) -> AxiamResult<Vec<AccessDecision>> {
        // With no cache attached, this is exactly the D1 coalesced path —
        // zero behaviour change.
        let Some(cache) = self.decision_cache.as_ref() else {
            return self.evaluate_batch(requests).await;
        };

        // Cache-enabled path: serve hits from the cache, evaluate only the
        // misses (still via the coalesced batch path so shared lookups are
        // resolved once), then backfill the cache. Input order is preserved.
        let mut results: Vec<Option<AccessDecision>> =
            requests.iter().map(|r| cache.get(r)).collect();

        let miss_indices: Vec<usize> = results
            .iter()
            .enumerate()
            .filter_map(|(i, slot)| slot.is_none().then_some(i))
            .collect();

        if !miss_indices.is_empty() {
            let miss_requests: Vec<AccessRequest> =
                miss_indices.iter().map(|&i| requests[i].clone()).collect();
            // One generation per miss, read before the batch evaluates (as in
            // `check_access`).
            let generations: Vec<_> = miss_requests
                .iter()
                .map(|r| cache.generation(r.tenant_id))
                .collect();
            let miss_decisions = self.evaluate_batch(&miss_requests).await?;
            for (slot, &i) in miss_indices.iter().enumerate() {
                let decision = miss_decisions[slot].clone();
                cache.insert_if_unchanged(&requests[i], decision.clone(), generations[slot]);
                results[i] = Some(decision);
            }
        }

        // Every slot is now filled (hit or freshly evaluated).
        Ok(results.into_iter().map(|d| d.expect("filled")).collect())
    }

    /// Uncached coalesced batch evaluation (the D1 fast path). Separated from
    /// [`Self::check_access_batch`] so the D7 cache wrapper cannot alter
    /// decision/deny-reason semantics.
    #[tracing::instrument(
        name = "authz.check_access_batch",
        skip(self, requests),
        fields(batch_size = requests.len())
    )]
    async fn evaluate_batch(&self, requests: &[AccessRequest]) -> AxiamResult<Vec<AccessDecision>> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }

        // --- Coalesce round-trip 1: role assignments, once per
        //     (assignment tenant, subject). Keyed by the tenant the subject's
        //     grants live in rather than the tenant being acted upon, so an
        //     organization-level principal checked against five tenants in one
        //     batch resolves its assignments once, not five times — and, more
        //     importantly, so the cache key names the tenant actually queried.
        //     `None` is a subject whose account may not act (#1113).
        let mut assignments_by_subject: HashMap<(Uuid, Uuid), Option<Vec<RoleAssignment>>> =
            HashMap::new();
        for req in requests {
            let key = (req.assignment_tenant_id(), req.subject_id);
            if let std::collections::hash_map::Entry::Vacant(slot) =
                assignments_by_subject.entry(key)
            {
                let assignments = self
                    .role_repo
                    .acting_role_assignments(req.assignment_tenant_id(), req.subject_id)
                    .instrument(tracing::debug_span!(
                        "db.acting_role_assignments",
                        tenant_id = %req.assignment_tenant_id(),
                        subject_id = %req.subject_id
                    ))
                    .await?;
                slot.insert(assignments);
            }
        }

        // Only items whose subject actually has role assignments proceed past
        // the first gate — so ancestors/scopes/grants are fetched ONLY for
        // resources those items target. This keeps the batch's round-trip
        // profile identical to per-item `check_access` (no wasted ancestor walk
        // for a subject that would deny at "no roles assigned").
        let has_roles = |req: &AccessRequest| {
            assignments_by_subject
                .get(&(req.assignment_tenant_id(), req.subject_id))
                .and_then(Option::as_ref)
                .is_some_and(|a| !a.is_empty())
        };

        // --- Coalesce round-trip 2: ancestors, once per (tenant, resource).
        //
        //     Both the ordered list and the set are kept. The set answers "is
        //     this assignment's resource an ancestor" (`applicable_role_ids`);
        //     the order is what makes scope-name resolution deterministic —
        //     nearest ancestor wins, and the single-check path promises the
        //     same, so the two must agree.
        let mut ancestors_by_resource: AncestorsByResource = HashMap::new();
        for req in requests.iter().filter(|r| has_roles(r)) {
            let key = (req.tenant_id, req.resource_id);
            if let std::collections::hash_map::Entry::Vacant(slot) =
                ancestors_by_resource.entry(key)
            {
                let ancestors = self
                    .resource_repo
                    .get_ancestors(req.tenant_id, req.resource_id)
                    .instrument(tracing::debug_span!(
                        "db.get_ancestors",
                        tenant_id = %req.tenant_id,
                        resource_id = %req.resource_id
                    ))
                    .await?;
                let ordered: Vec<Uuid> = ancestors.iter().map(|r| r.id).collect();
                let set: HashSet<Uuid> = ordered.iter().copied().collect();
                slot.insert((ordered, set));
            }
        }

        // --- Coalesce round-trip 3: scope lists, once per (tenant, resource)
        //     that any scoped, role-bearing item targets.
        let mut scopes_by_resource: HashMap<(Uuid, Uuid), Vec<axiam_core::models::scope::Scope>> =
            HashMap::new();
        for req in requests
            .iter()
            .filter(|r| r.scope.is_some() && has_roles(r))
        {
            let key = (req.tenant_id, req.resource_id);
            if scopes_by_resource.contains_key(&key) {
                continue;
            }
            // The resource AND its ancestors, because a scope grant inherits
            // down the hierarchy — same rule and same single query as
            // `resolve_scope` on the single-check path.
            let mut lineage = vec![req.resource_id];
            if let Some((ordered, _)) = ancestors_by_resource.get(&key) {
                lineage.extend(ordered.iter().copied());
            }
            let scopes = self
                .scope_repo
                .list_by_resources(req.tenant_id, &lineage)
                .instrument(tracing::debug_span!(
                    "db.list_by_resources",
                    tenant_id = %req.tenant_id,
                    resource_id = %req.resource_id
                ))
                .await?;
            scopes_by_resource.insert(key, scopes);
        }

        // --- Per-item: compute applicable roles from the shared lookups, and
        //     accumulate the union of role IDs so grants can be fetched ONCE.
        //     `PreDecision` short-circuits (deny) are recorded here so the final
        //     pass need not re-derive them.
        enum PreDecision {
            Decided(AccessDecision),
            NeedsGrants {
                unique_role_ids: Vec<Uuid>,
                scopes: ScopeContext,
            },
        }

        let mut pre: Vec<PreDecision> = Vec::with_capacity(requests.len());
        // Union of (tenant, role_id) that we must fetch grants for, deduped.
        let mut grant_role_ids: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        let mut grant_role_seen: HashSet<(Uuid, Uuid)> = HashSet::new();

        for (i, req) in requests.iter().enumerate() {
            let _item_span = tracing::debug_span!(
                "authz.batch.item",
                index = i,
                resource_id = %req.resource_id,
                action = %req.action
            )
            .entered();

            // Every subject of the batch was read above; one that was not is
            // refused like one that may not act.
            let Some(assignments) = assignments_by_subject
                .get(&(req.assignment_tenant_id(), req.subject_id))
                .and_then(Option::as_deref)
            else {
                pre.push(PreDecision::Decided(AccessDecision::Deny(
                    SUBJECT_MAY_NOT_ACT.into(),
                )));
                continue;
            };
            if assignments.is_empty() {
                pre.push(PreDecision::Decided(AccessDecision::Deny(
                    "no roles assigned".into(),
                )));
                continue;
            }

            // Tenant-scope filter, per ITEM rather than on the shared vector.
            //
            // `assignments_by_subject` is keyed by the tenant the grants live
            // in, so one entry is shared by every request in the batch — and
            // for an organization-level principal those requests may name
            // different tenants. Filtering the cached vector would apply the
            // first item's tenant to all of them. The same reason the single
            // path filters on `request.tenant_id`.
            let reaching: Vec<RoleAssignment> = assignments
                .iter()
                .filter(|a| a.reaches_tenant(req.tenant_id))
                .cloned()
                .collect();
            if reaching.is_empty() {
                pre.push(PreDecision::Decided(AccessDecision::Deny(
                    "no roles assigned that reach this tenant".into(),
                )));
                continue;
            }
            let assignments = reaching.as_slice();

            let (ancestor_order, ancestor_ids) =
                ancestors_of(&ancestors_by_resource, req.tenant_id, req.resource_id)?;

            // Same rule as the single-check path: across a tenant boundary
            // only global assignments carry. Sharing `global_role_ids` with
            // `evaluate` is what keeps a batched decision byte-identical to the
            // per-item one, which is a property this method's docs promise.
            let unique_role_ids = if req.crosses_tenant_boundary() {
                global_role_ids(assignments)
            } else {
                applicable_role_ids(assignments, req.resource_id, ancestor_ids)
            };
            if unique_role_ids.is_empty() {
                pre.push(PreDecision::Decided(AccessDecision::Deny(
                    "no applicable roles for this resource".into(),
                )));
                continue;
            }

            // Resolve scope against the coalesced lineage scope list (no I/O
            // here). Mirrors `resolve_scope` exactly, including nearest-first
            // name resolution, so a batched decision stays byte-identical to
            // the per-item one.
            let scopes = if let Some(ref scope_name) = req.scope {
                let lineage_scopes = scopes_by_resource
                    .get(&(req.tenant_id, req.resource_id))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);

                let inherited: HashSet<Uuid> = lineage_scopes
                    .iter()
                    .filter(|s| s.resource_id != req.resource_id)
                    .map(|s| s.id)
                    .collect();

                let resolved = std::iter::once(req.resource_id)
                    .chain(ancestor_order.iter().copied())
                    .find_map(|resource_id| {
                        lineage_scopes
                            .iter()
                            .find(|s| s.resource_id == resource_id && s.name == *scope_name)
                            .map(|s| s.id)
                    });

                match resolved {
                    Some(id) => ScopeContext {
                        requested: Some(id),
                        inherited,
                    },
                    None => {
                        pre.push(PreDecision::Decided(AccessDecision::Deny(format!(
                            "scope '{}' not found on resource",
                            scope_name
                        ))));
                        continue;
                    }
                }
            } else {
                ScopeContext::default()
            };

            for rid in &unique_role_ids {
                // Grants hang off the role, and the role lives in the tenant
                // the assignment came from — the organization tenant for an
                // organization-level principal. Fetching them from the target
                // tenant would find nothing and deny an administrator who has
                // the grant.
                if grant_role_seen.insert((req.assignment_tenant_id(), *rid)) {
                    grant_role_ids
                        .entry(req.assignment_tenant_id())
                        .or_default()
                        .push(*rid);
                }
            }

            pre.push(PreDecision::NeedsGrants {
                unique_role_ids,
                scopes,
            });
        }

        // --- Coalesce round-trip 4: fetch grants for every applicable role in
        //     the batch, one batched query per tenant.
        //
        // Keyed per-tenant (outer map keyed by `tenant_id`, inner by
        // `role_id`) rather than by bare `role_id` across the whole batch —
        // isomorphic to keying the flat map by `(tenant_id, role_id)`, and
        // mirrors the `(Uuid, Uuid)` key `grant_role_seen` already uses a few
        // lines above. `get_role_permission_grants_for_roles` returns a
        // `role_id`-keyed map for a *single* tenant per call (it is invoked
        // once per `tenant_id` in `grant_role_ids`), so a bare
        // `grants_by_role.extend(map)` here would merge those per-tenant maps
        // into one flat `role_id`-keyed map, and a `role_id` collision across
        // two tenants in the same batch would silently overwrite one tenant's
        // grants with another's. Nesting under `tenant_id` removes that
        // reliance on UUIDv4 role-id uniqueness for cross-tenant batch
        // isolation — a same-named `role_id` in two tenants' `Vec<Uuid>` below
        // simply lands in two different inner maps and can never collide.
        let mut grants_by_role: HashMap<Uuid, HashMap<Uuid, Vec<PermissionGrant>>> = HashMap::new();
        for (tenant_id, role_ids) in &grant_role_ids {
            let map = self
                .permission_repo
                .get_role_permission_grants_for_roles(*tenant_id, role_ids)
                .instrument(tracing::debug_span!(
                    "db.get_role_permission_grants_for_roles",
                    tenant_id = %tenant_id,
                    role_count = role_ids.len()
                ))
                .await?;
            grants_by_role.entry(*tenant_id).or_default().extend(map);
        }
        let empty_role_grants: HashMap<Uuid, Vec<PermissionGrant>> = HashMap::new();

        // --- Final pass: evaluate each item against the shared grants map,
        //     preserving input order.
        let mut decisions = Vec::with_capacity(requests.len());
        for (item, req) in pre.into_iter().zip(requests.iter()) {
            match item {
                PreDecision::Decided(d) => decisions.push(d),
                PreDecision::NeedsGrants {
                    unique_role_ids,
                    scopes,
                } => {
                    // Same two helpers the single-check path uses, so the
                    // batch path's deny-override semantics and reason codes
                    // cannot diverge from it. Scoped to the tenant the *grants*
                    // were fetched from — the assignment tenant, matching the
                    // key `grant_role_ids` was built under — before handing
                    // off, so `evaluate_grants` (shared with the single-check
                    // path, which is inherently single-tenant) never sees
                    // another tenant's role ids. Reading `req.tenant_id` here
                    // instead would look up a map entry that was never
                    // populated for an organization-level principal and deny it
                    // with "no permission grants action".
                    let tenant_grants = grants_by_role
                        .get(&req.assignment_tenant_id())
                        .unwrap_or(&empty_role_grants);
                    decisions.push(decision_for(
                        evaluate_grants(&unique_role_ids, tenant_grants, &req.action, &scopes),
                        &req.action,
                    ));
                }
            }
        }

        Ok(decisions)
    }
}

/// A resource's ancestors: nearest-first for scope resolution, and as a set
/// for role applicability.
type Ancestors = (Vec<Uuid>, HashSet<Uuid>);

/// The ancestors a batch has read, by `(tenant_id, resource_id)`.
type AncestorsByResource = HashMap<(Uuid, Uuid), Ancestors>;

/// The ancestors [`AuthorizationEngine::evaluate_batch`] read for a resource.
///
/// A resource with no entry was not read, which is not the same as a root:
/// deciding without its ancestors would drop an ancestor's deny. It is the
/// error a failed `get_ancestors` is, and like that one it fails the call.
fn ancestors_of(
    read: &AncestorsByResource,
    tenant_id: Uuid,
    resource_id: Uuid,
) -> AxiamResult<&Ancestors> {
    read.get(&(tenant_id, resource_id)).ok_or_else(|| {
        AxiamError::Internal(format!(
            "the ancestors of resource {resource_id} were not read"
        ))
    })
}

/// The scope facts a set of grants is evaluated against.
///
/// Built once per request from the target resource's lineage, and passed to
/// [`grant_applies`] rather than a bare id, because a grant can satisfy the
/// request either by naming the requested scope or by naming one the requested
/// scope inherits from.
#[derive(Debug, Clone, Default)]
struct ScopeContext {
    /// The scope the request named, resolved to an id. `None` means no scope
    /// was requested, which no grant's scope list can fail to satisfy.
    requested: Option<Uuid>,
    /// Every scope id belonging to a **strict ancestor** of the target
    /// resource. A grant naming one of these is inherited down to here.
    ///
    /// Empty when no scope was requested — it is only ever read in that case,
    /// so populating it would be work for an answer nobody asks for.
    inherited: HashSet<Uuid>,
}

/// Outcome of resolving an optional scope name against the target resource's
/// lineage.
enum ScopeResolution {
    /// Resolved (or no scope was requested).
    Resolved(ScopeContext),
    /// Scope name was requested but exists neither on the resource nor on any
    /// of its ancestors — carries the ready-made deny decision.
    NotFound(AccessDecision),
}

#[cfg(test)]
mod tests {
    use super::{
        GrantOutcome, ScopeContext, ancestors_of, applicable_role_ids, decision_for,
        evaluate_grants,
    };
    use crate::types::AccessDecision;
    use axiam_core::models::permission::{PermissionEffect, PermissionGrant};
    use axiam_core::models::role::{Role, RoleAssignment};
    use chrono::Utc;
    use std::collections::HashMap;
    use std::collections::HashSet;
    use uuid::Uuid;

    fn grant_with(action: &str, effect: PermissionEffect, scope_ids: Vec<Uuid>) -> PermissionGrant {
        PermissionGrant {
            permission: axiam_core::models::permission::Permission {
                id: Uuid::new_v4(),
                tenant_id: Uuid::new_v4(),
                action: action.into(),
                description: String::new(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
            },
            scope_ids,
            effect,
        }
    }

    /// A request that names no scope: every grant's scope list is satisfied.
    fn unscoped() -> ScopeContext {
        ScopeContext::default()
    }

    /// A request naming `id`, on a resource with no ancestors carrying scopes.
    /// Scope *inheritance* has its own end-to-end cases in
    /// `tests/authz_engine_test.rs`, where a real hierarchy exists; these unit
    /// tests are about the matching rule at one resource.
    fn scoped(id: Uuid) -> ScopeContext {
        ScopeContext {
            requested: Some(id),
            inherited: HashSet::new(),
        }
    }

    fn allow(action: &str) -> PermissionGrant {
        grant_with(action, PermissionEffect::Allow, vec![])
    }

    fn deny(action: &str) -> PermissionGrant {
        grant_with(action, PermissionEffect::Deny, vec![])
    }

    /// Build a `(role_ids, grants_by_role)` pair from `(role, grants)` groups,
    /// preserving the order the roles are listed in — which is how these tests
    /// control whether a deny is scanned before or after an allow.
    fn roles(
        groups: Vec<Vec<PermissionGrant>>,
    ) -> (Vec<Uuid>, HashMap<Uuid, Vec<PermissionGrant>>) {
        let mut ids = Vec::new();
        let mut map = HashMap::new();
        for grants in groups {
            let id = Uuid::new_v4();
            ids.push(id);
            map.insert(id, grants);
        }
        (ids, map)
    }

    // -----------------------------------------------------------------
    // H-042 — a batch never guesses a resource's ancestors
    // -----------------------------------------------------------------

    /// A resource the batch holds no ancestor entry for is not a root. Read as
    /// one, the ancestor-scoped deny below stops applying and the global allow
    /// answers.
    #[test]
    fn a_missing_ancestor_entry_is_an_error_and_never_an_allow() {
        let (tenant_id, target, parent) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let now = Utc::now();
        let assignment = |resource_id: Option<Uuid>| RoleAssignment {
            role: Role {
                id: Uuid::new_v4(),
                tenant_id,
                name: String::new(),
                description: String::new(),
                is_global: resource_id.is_none(),
                created_at: now,
                updated_at: now,
            },
            resource_id,
            tenant_scope: None,
            inherit: true,
        };
        let assignments = [assignment(None), assignment(Some(parent))];
        let grants = HashMap::from([
            (assignments[0].role.id, vec![allow("read")]),
            (assignments[1].role.id, vec![deny("read")]),
        ]);

        let decided = ancestors_of(&HashMap::new(), tenant_id, target).map(|(_, ids)| {
            let roles = applicable_role_ids(&assignments, target, ids);
            evaluate_grants(&roles, &grants, "read", &unscoped())
        });

        assert!(
            decided.is_err(),
            "decided without the ancestors: {decided:?}"
        );
    }

    /// A root (or a resource that does not exist) is an entry holding no
    /// ancestors, and reads as before.
    #[test]
    fn an_empty_ancestor_entry_is_a_root() {
        let (tenant_id, root) = (Uuid::new_v4(), Uuid::new_v4());
        let read = HashMap::from([((tenant_id, root), Default::default())]);

        let (ordered, ids) = ancestors_of(&read, tenant_id, root).unwrap();
        assert!(ordered.is_empty() && ids.is_empty());
    }

    // -----------------------------------------------------------------
    // Pre-B1 behaviour, unchanged
    // -----------------------------------------------------------------

    /// A role with NO entry at all in the grants-by-role map must be skipped
    /// (the `grants_by_role.get(role_id)` lookup misses) rather than stopping
    /// the scan, so a later applicable role still matches. Order is controlled
    /// here so the grants-less role is scanned first.
    #[test]
    fn skips_a_role_with_no_grants_entry_and_checks_the_next() {
        let matching = Uuid::new_v4();
        let mut map = HashMap::new();
        map.insert(matching, vec![allow("read")]);
        let ids = vec![Uuid::new_v4(), matching];

        assert_eq!(
            evaluate_grants(&ids, &map, "read", &unscoped()),
            GrantOutcome::Allowed
        );
    }

    #[test]
    fn no_role_granting_the_action_is_no_grant_not_denied_by_rule() {
        let (ids, map) = roles(vec![vec![allow("write")]]);

        assert_eq!(
            evaluate_grants(&ids, &map, "read", &unscoped()),
            GrantOutcome::NoGrant,
            "absence of a grant must not masquerade as an explicit deny — the \
             two mean opposite things to the caller"
        );
    }

    // -----------------------------------------------------------------
    // B1 — the deny-override precedence table
    // (claude_dev/deny-override-design.md §2.2)
    // -----------------------------------------------------------------

    /// Row 6: allow and deny of the same action at equal specificity. Deny
    /// wins — there is no tie to break.
    #[test]
    fn deny_beats_allow_on_the_same_role() {
        let (ids, map) = roles(vec![vec![allow("read"), deny("read")]]);
        assert_eq!(
            evaluate_grants(&ids, &map, "read", &unscoped()),
            GrantOutcome::DeniedByRule
        );
    }

    /// The result must not depend on the order grants are scanned in — a rule
    /// set has one answer, not one answer per query plan.
    #[test]
    fn deny_wins_regardless_of_scan_order() {
        let deny_first = roles(vec![vec![deny("read")], vec![allow("read")]]);
        let allow_first = roles(vec![vec![allow("read")], vec![deny("read")]]);

        assert_eq!(
            evaluate_grants(&deny_first.0, &deny_first.1, "read", &unscoped()),
            GrantOutcome::DeniedByRule
        );
        assert_eq!(
            evaluate_grants(&allow_first.0, &allow_first.1, "read", &unscoped()),
            GrantOutcome::DeniedByRule,
            "an allow scanned before a deny must still lose to it"
        );
    }

    /// Rows 3 and 4: hierarchy direction does not matter. Both an
    /// ancestor-scoped and a descendant-scoped role reach this function as
    /// applicable roles, so "deny on the parent, allow on the child" and its
    /// mirror both reduce to the same set here — and both deny.
    ///
    /// Row 4 is the one to read twice: **a child allow does not override an
    /// inherited deny.**
    #[test]
    fn a_child_allow_does_not_override_an_inherited_deny() {
        // The ancestor-scoped role carries the deny; the target-scoped role
        // carries the allow.
        let (ids, map) = roles(vec![vec![deny("read")], vec![allow("read")]]);
        assert_eq!(
            evaluate_grants(&ids, &map, "read", &unscoped()),
            GrantOutcome::DeniedByRule
        );
    }

    /// Row 7/8: a deny arriving via a group-inherited or global role is still
    /// a deny. Applicability decides which roles are in the set; it does not
    /// decide precedence within it.
    #[test]
    fn deny_from_any_applicable_role_wins() {
        let (ids, map) = roles(vec![
            vec![allow("read")], // directly assigned
            vec![allow("read")], // global
            vec![deny("read")],  // group-inherited
        ]);
        assert_eq!(
            evaluate_grants(&ids, &map, "read", &unscoped()),
            GrantOutcome::DeniedByRule
        );
    }

    /// Row 5: denies are per action. A deny on `write` says nothing about
    /// `read`.
    #[test]
    fn a_deny_on_another_action_does_not_leak() {
        let (ids, map) = roles(vec![vec![allow("read"), deny("write")]]);
        assert_eq!(
            evaluate_grants(&ids, &map, "read", &unscoped()),
            GrantOutcome::Allowed
        );
        assert_eq!(
            evaluate_grants(&ids, &map, "write", &unscoped()),
            GrantOutcome::DeniedByRule
        );
    }

    // -----------------------------------------------------------------
    // B1 §2.3 — scope interaction
    // -----------------------------------------------------------------

    /// A deny with NO scopes is a wildcard: it masks the action for every
    /// scope, and for unscoped checks too.
    #[test]
    fn an_unscoped_deny_masks_every_scope() {
        let pii = Uuid::new_v4();
        let billing = Uuid::new_v4();
        let (ids, map) = roles(vec![vec![
            grant_with("read", PermissionEffect::Allow, vec![pii, billing]),
            deny("read"),
        ]]);

        for scope in [unscoped(), scoped(pii), scoped(billing)] {
            assert_eq!(
                evaluate_grants(&ids, &map, "read", &scope),
                GrantOutcome::DeniedByRule,
                "a resource-level deny is stronger than any scope-level allow"
            );
        }
    }

    /// A scoped deny masks only the scopes it names.
    #[test]
    fn a_scoped_deny_masks_only_that_scope() {
        let pii = Uuid::new_v4();
        let billing = Uuid::new_v4();
        let (ids, map) = roles(vec![vec![
            allow("read"), // wildcard allow
            grant_with("read", PermissionEffect::Deny, vec![pii]),
        ]]);

        assert_eq!(
            evaluate_grants(&ids, &map, "read", &scoped(pii)),
            GrantOutcome::DeniedByRule
        );
        assert_eq!(
            evaluate_grants(&ids, &map, "read", &scoped(billing)),
            GrantOutcome::Allowed,
            "a deny scoped to `pii` must not touch `billing`"
        );
    }

    /// An unscoped *request* against a scoped deny: the deny's scope list does
    /// not contain "no scope", but the request names no scope either, so the
    /// grant applies. This is the same rule allows have always followed —
    /// stated as a test because getting it wrong in the deny direction is a
    /// silent privilege escalation.
    #[test]
    fn an_unscoped_request_matches_a_scoped_deny() {
        let pii = Uuid::new_v4();
        let (ids, map) = roles(vec![vec![
            allow("read"),
            grant_with("read", PermissionEffect::Deny, vec![pii]),
        ]]);

        assert_eq!(
            evaluate_grants(&ids, &map, "read", &unscoped()),
            GrantOutcome::DeniedByRule
        );
    }

    // -----------------------------------------------------------------
    // B1 §5 — the property that motivates deny-override
    // -----------------------------------------------------------------

    /// **Adding a deny rule can never widen access.**
    ///
    /// This is the one guarantee deny-override buys over most-specific-wins,
    /// and it is what a future "most-specific-wins" refactor would break. The
    /// search is exhaustive over a small rule space rather than randomised, so
    /// it fails deterministically.
    #[test]
    fn adding_a_deny_can_never_widen_access() {
        let scope_a = Uuid::new_v4();
        let scope_b = Uuid::new_v4();

        let candidate_grants = [
            allow("read"),
            allow("write"),
            grant_with("read", PermissionEffect::Allow, vec![scope_a]),
            deny("read"),
            grant_with("read", PermissionEffect::Deny, vec![scope_a]),
            grant_with("write", PermissionEffect::Deny, vec![scope_b]),
        ];
        let requests = [
            ("read", None),
            ("read", Some(scope_a)),
            ("read", Some(scope_b)),
            ("write", None),
            ("write", Some(scope_b)),
        ];

        // Every subset of the candidate grants, as a base rule set.
        for mask in 0u32..(1 << candidate_grants.len()) {
            let base: Vec<PermissionGrant> = candidate_grants
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, g)| g.clone())
                .collect();

            // Every possible additional DENY rule.
            for extra in candidate_grants.iter().filter(|g| g.effect.is_deny()) {
                let mut widened = base.clone();
                widened.push(extra.clone());

                let (base_ids, base_map) = roles(vec![base.clone()]);
                let (wide_ids, wide_map) = roles(vec![widened]);

                for (action, scope) in requests {
                    let ctx = match scope {
                        Some(id) => scoped(id),
                        None => unscoped(),
                    };
                    let before = evaluate_grants(&base_ids, &base_map, action, &ctx);
                    let after = evaluate_grants(&wide_ids, &wide_map, action, &ctx);

                    if before != GrantOutcome::Allowed {
                        assert_ne!(
                            after,
                            GrantOutcome::Allowed,
                            "adding a deny turned a non-allow into an allow for \
                             ({action}, {scope:?}) — deny-override is broken"
                        );
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------
    // T22.11 — `inherit: false` (deny-override-design.md §2.2 rows 9–11)
    //
    // These compose `applicable_role_ids` with `evaluate_grants`, which is the
    // layer the flag lives in. They are NOT a substitute for the end-to-end
    // rows in `tests/authz_engine_test.rs` (§5.1): they pin the rule, those
    // prove that the real repositories deliver the flag to it.
    // -----------------------------------------------------------------

    /// `/fleet` → `/fleet/decommissioned` → `/fleet/decommissioned/unit-7`,
    /// in that order.
    const FLEET: usize = 0;
    const DECOMMISSIONED: usize = 1;
    const UNIT_7: usize = 2;

    /// One assignment of a single-grant role: at `node`, with `effect` on
    /// `read`, inheritable or not.
    #[derive(Clone, Copy, Debug)]
    struct Placed {
        node: usize,
        effect: PermissionEffect,
        inherit: bool,
    }

    impl Placed {
        fn allow(node: usize, inherit: bool) -> Self {
            Self {
                node,
                effect: PermissionEffect::Allow,
                inherit,
            }
        }

        fn deny(node: usize, inherit: bool) -> Self {
            Self {
                node,
                effect: PermissionEffect::Deny,
                inherit,
            }
        }
    }

    /// Decide `read` on `nodes[target]` for a subject holding `placed`, one
    /// role per entry, through the same two functions `evaluate` and
    /// `evaluate_batch` call.
    fn decide(nodes: &[Uuid; 3], placed: &[Placed], target: usize) -> GrantOutcome {
        let now = Utc::now();
        let mut assignments = Vec::new();
        let mut grants = HashMap::new();
        for p in placed {
            let role_id = Uuid::new_v4();
            assignments.push(RoleAssignment {
                role: Role {
                    id: role_id,
                    tenant_id: Uuid::nil(),
                    name: String::new(),
                    description: String::new(),
                    is_global: false,
                    created_at: now,
                    updated_at: now,
                },
                resource_id: Some(nodes[p.node]),
                tenant_scope: None,
                inherit: p.inherit,
            });
            grants.insert(role_id, vec![grant_with("read", p.effect, vec![])]);
        }
        // Ancestors are every node above the target in the chain.
        let ancestors: HashSet<Uuid> = nodes[..target].iter().copied().collect();
        let ids = applicable_role_ids(&assignments, nodes[target], &ancestors);
        evaluate_grants(&ids, &grants, "read", &unscoped())
    }

    fn fleet() -> [Uuid; 3] {
        [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()]
    }

    /// Row 9: an allow on `/fleet` with `inherit: false` stops at `/fleet`.
    #[test]
    fn row_9_a_non_inheritable_allow_stops_at_its_node() {
        let nodes = fleet();
        let rules = [Placed::allow(FLEET, false)];
        assert_eq!(decide(&nodes, &rules, FLEET), GrantOutcome::Allowed);
        assert_eq!(
            decide(&nodes, &rules, DECOMMISSIONED),
            GrantOutcome::NoGrant
        );
        assert_eq!(decide(&nodes, &rules, UNIT_7), GrantOutcome::NoGrant);
        // I1: the same allow, inheritable, is row 1.
        let rules = [Placed::allow(FLEET, true)];
        assert_eq!(decide(&nodes, &rules, UNIT_7), GrantOutcome::Allowed);
    }

    /// Row 10: a non-inheritable deny on `/fleet` beside an inheritable allow
    /// there. The deny holds at `/fleet` and does not reach `unit-7`, where the
    /// allow therefore stands.
    #[test]
    fn row_10_a_non_inheritable_deny_denies_at_its_node_only() {
        let nodes = fleet();
        let rules = [Placed::deny(FLEET, false), Placed::allow(FLEET, true)];
        assert_eq!(decide(&nodes, &rules, FLEET), GrantOutcome::DeniedByRule);
        assert_eq!(
            decide(&nodes, &rules, DECOMMISSIONED),
            GrantOutcome::Allowed
        );
        assert_eq!(decide(&nodes, &rules, UNIT_7), GrantOutcome::Allowed);
    }

    /// Row 11: `inherit: false` never removes the node itself.
    #[test]
    fn row_11_the_node_itself_is_always_in_scope() {
        let nodes = fleet();
        assert_eq!(
            decide(&nodes, &[Placed::allow(UNIT_7, false)], UNIT_7),
            GrantOutcome::Allowed
        );
        assert_eq!(
            decide(&nodes, &[Placed::deny(UNIT_7, false)], UNIT_7),
            GrantOutcome::DeniedByRule
        );
    }

    /// Every assignment the property tests draw from: each node × each effect
    /// × each value of the flag.
    fn candidates() -> Vec<Placed> {
        let mut out = Vec::new();
        for node in [FLEET, DECOMMISSIONED, UNIT_7] {
            for inherit in [true, false] {
                out.push(Placed::allow(node, inherit));
                out.push(Placed::deny(node, inherit));
            }
        }
        out
    }

    /// Run `check(base, target)` over every subset of [`candidates`] and every
    /// node of the chain.
    fn for_every_rule_set(mut check: impl FnMut(&[Placed], usize)) {
        let all = candidates();
        for mask in 0u32..(1 << all.len()) {
            let base: Vec<Placed> = all
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, p)| *p)
                .collect();
            for target in [FLEET, DECOMMISSIONED, UNIT_7] {
                check(&base, target);
            }
        }
    }

    /// §2.1's property with the flag as a dimension: adding a deny — inheritable
    /// or not, at any node — never turns a non-allow into an allow. A
    /// non-inheritable deny is a deny that reaches fewer nodes, never a
    /// widening of any allow.
    #[test]
    fn adding_a_deny_never_widens_access_whatever_its_inherit_flag() {
        let nodes = fleet();
        let extras: Vec<Placed> = candidates()
            .into_iter()
            .filter(|p| p.effect.is_deny())
            .collect();
        for_every_rule_set(|base, target| {
            if decide(&nodes, base, target) == GrantOutcome::Allowed {
                return;
            }
            for extra in &extras {
                let mut widened = base.to_vec();
                widened.push(*extra);
                assert_ne!(
                    decide(&nodes, &widened, target),
                    GrantOutcome::Allowed,
                    "adding {extra:?} to {base:?} widened access at node {target}"
                );
            }
        });
    }

    /// The clause the flag adds to §2.1: setting `inherit: false` on an
    /// **allow** never widens access — it only takes nodes away from the allow.
    #[test]
    fn making_an_allow_non_inheritable_never_widens_access() {
        let nodes = fleet();
        for_every_rule_set(|base, target| {
            if decide(&nodes, base, target) == GrantOutcome::Allowed {
                return;
            }
            for (i, p) in base.iter().enumerate() {
                if p.effect.is_deny() || !p.inherit {
                    continue;
                }
                let mut narrowed = base.to_vec();
                narrowed[i].inherit = false;
                assert_ne!(
                    decide(&nodes, &narrowed, target),
                    GrantOutcome::Allowed,
                    "making {p:?} non-inheritable in {base:?} widened access at node {target}"
                );
            }
        });
    }

    /// …and on a **deny** it can, which is why the design document says so and
    /// why changing the flag is an unassign-and-assign (both invalidate the
    /// subject's cached decisions). Asserted in both directions: the converse —
    /// making a deny inheritable — never widens, and a witness exists for the
    /// widening, which is row 10.
    #[test]
    fn making_a_deny_non_inheritable_can_widen_access_and_row_10_is_the_witness() {
        let nodes = fleet();
        let mut widened_somewhere = false;
        for_every_rule_set(|base, target| {
            for (i, p) in base.iter().enumerate() {
                if !p.effect.is_deny() || !p.inherit {
                    continue;
                }
                let mut narrowed = base.to_vec();
                narrowed[i].inherit = false;
                let before = decide(&nodes, base, target);
                let after = decide(&nodes, &narrowed, target);
                if before != GrantOutcome::Allowed && after == GrantOutcome::Allowed {
                    widened_somewhere = true;
                }
                // The converse: turning `narrowed` back into `base` extends a
                // deny's reach, and that can never widen.
                if after != GrantOutcome::Allowed {
                    assert_ne!(
                        before,
                        GrantOutcome::Allowed,
                        "making {p:?} inheritable again widened access at node {target}"
                    );
                }
            }
        });
        assert!(
            widened_somewhere,
            "no rule set in which a non-inheritable deny re-opens access was found — \
             row 10 says one exists"
        );
    }

    // -----------------------------------------------------------------
    // Reason codes (SDK contract §11)
    // -----------------------------------------------------------------

    #[test]
    fn reason_codes_distinguish_the_two_denials() {
        assert_eq!(
            decision_for(GrantOutcome::Allowed, "read").reason_code(),
            "allowed"
        );
        assert_eq!(
            decision_for(GrantOutcome::NoGrant, "read").reason_code(),
            "no_grant"
        );
        assert_eq!(
            decision_for(GrantOutcome::DeniedByRule, "read").reason_code(),
            "denied_by_rule"
        );
    }

    #[test]
    fn both_denials_refuse_access() {
        for outcome in [GrantOutcome::NoGrant, GrantOutcome::DeniedByRule] {
            assert!(!decision_for(outcome, "read").is_allowed());
        }
        assert!(decision_for(GrantOutcome::Allowed, "read").is_allowed());
    }

    #[test]
    fn deny_reasons_name_the_action() {
        for outcome in [GrantOutcome::NoGrant, GrantOutcome::DeniedByRule] {
            assert!(
                decision_for(outcome, "publish")
                    .reason()
                    .contains("publish"),
                "a deny reason must name the action it refused"
            );
        }
        assert_eq!(AccessDecision::Allow.reason(), "");
    }
}
