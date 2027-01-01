//! Applying the group-mapping table to AXIAM's memberships (G-3, T23.3.4,
//! D-30): the half of group mapping that writes.
//!
//! [`RepositoryGroupMapper`] is the [`DirectoryGroupMapper`] the composition
//! root hands to the sign-in path, and the **same function** the sync job
//! (T23.3.5) calls per user: [`DirectoryGroupMapper::apply_for_user`].
//!
//! # What it does
//!
//! 1. Asks the directory which AXIAM groups the user's directory groups map to
//!    ([`RepositoryDirectoryAuthenticator::resolve_mapped_groups`]) — the
//!    *backed* set.
//! 2. Makes the user's **directory-sourced** memberships equal to it
//!    ([`apply_backed_groups`]): every directory-sourced edge no longer backed
//!    is removed, every backed group the user is not yet in is added with
//!    `source = directory`.
//!
//! # What it never does
//!
//! * **Touch a manual membership.** Only edges marked `source = directory` are
//!   ever removed. A backed group the user already belongs to by hand is
//!   reported ([`GroupMappingOutcome::left_manual`]) and left exactly as it is:
//!   no second edge, no change of owner — so the directory can never take a
//!   membership away that an administrator gave.
//! * **Grant by name.** Which AXIAM group a directory group reaches is the
//!   mapping table's say alone (see [`crate::groups::mapped_group_ids`]).
//! * **Act on a partial answer.** A lookup that fails or hits the cap is an
//!   error and **changes nothing**: the memberships stay as they were and the
//!   caller refuses the sign-in.
//!
//! # The four-eyes question
//!
//! Membership of a group that holds a role is an assignment, so a reactor on
//! `grant.pre_assign` is asked first ([`RepositoryGroupMapper::with_reactor_gate`],
//! TA-03), one question per group. A refusal, or a `fail_closed` reactor that
//! cannot be reached, leaves that membership out and nothing else: not the
//! sign-in, not the other groups, and never a removal, which nobody is asked
//! about. A refused membership is asked about again after [`REFUSAL_RETRY`], and
//! later each time it is refused again, so that it costs neither a question nor
//! an audit row at every sign-in and every sync run.
//!
//! # Order, and why a failure partway is safe
//!
//! Removals first, additions second. The two are independent writes, and the
//! function can stop between them (or midway through either): stopping after
//! the removals leaves the user with *less* than the directory backs, never
//! more. It is idempotent, so the next sign-in finishes the work.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::membership_approval::{MembershipQuestion, ask, roles_to_approve};
use axiam_core::models::directory::{
    DirectoryAuthError, DirectoryFuture, DirectoryGroupMapper, GroupMappingOutcome,
};
use axiam_core::models::group::DirectoryMembershipWrite;
use axiam_core::models::reactor::SharedReactorGate;
use axiam_core::repository::{DirectoryConfigRepository, GroupRepository};
use std::sync::Arc;
use uuid::Uuid;

use crate::authenticator::RepositoryDirectoryAuthenticator;

/// Which memberships to write and which to remove, given what the directory
/// backs and what the directory already owns.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MembershipPlan {
    /// Backed groups the user holds no directory-sourced membership of. Each
    /// may turn out to be a manual membership already; the repository decides.
    pub add: Vec<Uuid>,
    /// Directory-sourced memberships the directory no longer backs.
    pub remove: Vec<Uuid>,
}

/// The pure part: `backed` is what the mapping says the user should hold;
/// `directory_owned` is the directory-sourced memberships the user holds now.
///
/// Both lists are sorted, so the plan is deterministic.
#[must_use]
pub fn plan_memberships(backed: &BTreeSet<Uuid>, directory_owned: &[Uuid]) -> MembershipPlan {
    let owned: BTreeSet<Uuid> = directory_owned.iter().copied().collect();
    MembershipPlan {
        add: backed.difference(&owned).copied().collect(),
        remove: owned.difference(backed).copied().collect(),
    }
}

/// How long a refused membership is left alone before the reactor is asked
/// again. Doubled with each further refusal, up to [`REFUSAL_RETRY_MAX`].
pub const REFUSAL_RETRY: Duration = Duration::from_secs(15 * 60);
/// The longest time between two questions about one membership.
pub const REFUSAL_RETRY_MAX: Duration = Duration::from_secs(6 * 60 * 60);
/// Refused memberships remembered. Beyond it they are asked about every time.
const MAX_REFUSALS: usize = 100_000;
/// How long the questions about one user may take together before the remaining
/// groups are left for the next time: somebody is waiting to sign in.
const MAX_WAIT_PER_USER: Duration = Duration::from_secs(5);
/// How long the questions of one tenant may take together in [`WAIT_WINDOW`]. A
/// slow reactor must not use up the deadline of a sync run, which also takes
/// access away.
const MAX_WAIT_PER_TENANT: Duration = Duration::from_secs(5 * 60);
/// The length of a sync run's deadline.
const WAIT_WINDOW: Duration = Duration::from_secs(15 * 60);

/// `(tenant, user, group)`.
type Membership = (Uuid, Uuid, Uuid);

/// What the mapper remembers of its questions, in this process.
#[derive(Default)]
struct Asked {
    /// When to ask again, and how often it was refused.
    refused: HashMap<Membership, (Instant, u32)>,
    /// Since when, and how long, a tenant's questions were waited for.
    waited: HashMap<Uuid, (Instant, Duration)>,
}

/// Asks `grant.pre_assign` before a membership is written.
struct MembershipApproval {
    gate: SharedReactorGate,
    retry: Duration,
    asked: Mutex<Asked>,
}

/// What to do about one membership the directory backs.
enum Approval {
    /// Nobody has to be asked, or it was approved.
    Write,
    /// The reactor was asked and did not approve.
    Refused,
    /// Not asked this time; the next sign-in or sync run looks again.
    Later,
}

impl MembershipApproval {
    fn asked(&self) -> std::sync::MutexGuard<'_, Asked> {
        self.asked.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the question may be asked now.
    fn is_due(&self, membership: Membership) -> bool {
        let mut asked = self.asked();
        let waited = asked
            .waited
            .entry(membership.0)
            .or_insert_with(|| (Instant::now(), Duration::ZERO));
        if waited.0.elapsed() >= WAIT_WINDOW {
            *waited = (Instant::now(), Duration::ZERO);
        }
        if waited.1 >= MAX_WAIT_PER_TENANT {
            return false;
        }
        asked
            .refused
            .get(&membership)
            .is_none_or(|(again, _)| *again <= Instant::now())
    }

    fn answered(&self, membership: Membership, approved: bool, took: Duration) {
        let mut asked = self.asked();
        if let Some(waited) = asked.waited.get_mut(&membership.0) {
            waited.1 += took;
        }
        let before = asked.refused.remove(&membership).map_or(0, |(_, n)| n);
        if approved {
            return;
        }
        let now = Instant::now();
        if asked.refused.len() >= MAX_REFUSALS {
            asked.refused.retain(|_, (again, _)| *again > now);
        }
        if asked.refused.len() < MAX_REFUSALS {
            let wait = self
                .retry
                .saturating_mul(1 << before.min(16))
                .min(REFUSAL_RETRY_MAX);
            asked.refused.insert(membership, (now + wait, before + 1));
        }
    }

    /// `waited` is how long this user's questions took so far. `before_asking`
    /// runs if a question is asked, before it.
    async fn decide<G: GroupRepository>(
        &self,
        groups: &G,
        membership: Membership,
        waited: &mut Duration,
        before_asking: impl Future<Output = ()>,
    ) -> AxiamResult<Approval> {
        let (tenant_id, user_id, group_id) = membership;
        let Some(role_ids) = roles_to_approve(&self.gate, groups, tenant_id, group_id).await?
        else {
            return Ok(Approval::Write);
        };
        if *waited >= MAX_WAIT_PER_USER || !self.is_due(membership) {
            return Ok(Approval::Later);
        }
        // A manual membership is there already; the write reports it.
        let held = groups.get_user_groups(tenant_id, user_id).await?;
        if held.iter().any(|group| group.id == group_id) {
            return Ok(Approval::Write);
        }
        before_asking.await;
        let started = Instant::now();
        let answer = ask(
            &self.gate,
            MembershipQuestion {
                tenant_id,
                group_id,
                role_ids: &role_ids,
                member_kind: "user",
                member_ids: &[user_id],
                door: "directory",
                actor_id: None,
                actor_type: "directory",
            },
        )
        .await;
        let took = started.elapsed();
        *waited += took;
        self.answered(membership, answer.is_ok(), took);
        let Err(reason) = answer else {
            return Ok(Approval::Write);
        };
        tracing::info!(
            target: "axiam::directory",
            %tenant_id,
            %user_id,
            %group_id,
            %reason,
            "a reactor refused a membership the directory backs; it is left out for now"
        );
        Ok(Approval::Refused)
    }
}

/// Make `user_id`'s directory-sourced memberships equal `backed`, asking no
/// reactor ([`RepositoryGroupMapper`] does).
///
/// See the module documentation for the rules. `outcome.directory_groups_*`
/// are left at their defaults for the caller to fill; everything else is what
/// this call did.
///
/// A backed group that no longer exists (a mapping row outliving its group) is
/// skipped with a warning: it grants nothing, and one stale row must not lock
/// every member of its directory group out.
///
/// # Errors
///
/// [`DirectoryAuthError::Unavailable`] when a repository call fails. Memberships
/// removed before the failure stay removed (see the module documentation).
pub async fn apply_backed_groups<G: GroupRepository>(
    groups: &G,
    tenant_id: Uuid,
    user_id: Uuid,
    backed: &BTreeSet<Uuid>,
) -> Result<GroupMappingOutcome, DirectoryAuthError> {
    let unset = MembershipChangeSlot::new();
    apply(groups, None, &unset, tenant_id, user_id, backed).await
}

async fn apply<G: GroupRepository>(
    groups: &G,
    approval: Option<&MembershipApproval>,
    on_change: &MembershipChangeSlot,
    tenant_id: Uuid,
    user_id: Uuid,
    backed: &BTreeSet<Uuid>,
) -> Result<GroupMappingOutcome, DirectoryAuthError> {
    let unavailable = |stage: &'static str, error: AxiamError| {
        tracing::error!(
            target: "axiam::directory",
            %tenant_id,
            %user_id,
            stage,
            %error,
            "applying the directory group mapping failed"
        );
        DirectoryAuthError::Unavailable
    };

    let owned = groups
        .get_user_directory_group_ids(tenant_id, user_id)
        .await
        .map_err(|e| unavailable("read_directory_memberships", e))?;
    let plan = plan_memberships(backed, &owned);
    let mut outcome = GroupMappingOutcome::default();

    // Removals first: stopping partway then leaves less access, never more.
    for group_id in plan.remove {
        let removed = groups
            .remove_directory_member(tenant_id, user_id, group_id)
            .await
            .map_err(|e| unavailable("remove_membership", e))?;
        if removed {
            outcome.removed.push(group_id);
        }
    }

    let mut waited = Duration::ZERO;
    for group_id in plan.add {
        if let Some(approval) = approval {
            // No cached allow may outlive a removal while an approver thinks.
            let removed = !outcome.removed.is_empty();
            let flush = async {
                if removed {
                    on_change.notify(tenant_id, user_id).await;
                }
            };
            match approval
                .decide(groups, (tenant_id, user_id, group_id), &mut waited, flush)
                .await
                .map_err(|e| unavailable("approve_membership", e))?
            {
                Approval::Write => {}
                Approval::Refused => {
                    outcome.refused.push(group_id);
                    continue;
                }
                Approval::Later => continue,
            }
        }
        match groups
            .add_directory_member(tenant_id, user_id, group_id)
            .await
        {
            Ok(DirectoryMembershipWrite::Created) => outcome.added.push(group_id),
            // Another sign-in of this user wrote it a moment ago.
            Ok(DirectoryMembershipWrite::AlreadyDirectory) => {}
            Ok(DirectoryMembershipWrite::AlreadyManual) => outcome.left_manual.push(group_id),
            Err(AxiamError::NotFound { ref entity, .. }) if entity == "group" => {
                tracing::warn!(
                    target: "axiam::directory",
                    %tenant_id,
                    %group_id,
                    "a group-mapping row names a group that no longer exists; skipped"
                );
            }
            Err(error) => return Err(unavailable("add_membership", error)),
        }
    }
    Ok(outcome)
}

/// What the mapper calls after it has changed a user's memberships, and the
/// sync job after it has deactivated an account: `(tenant_id, user_id)`. The
/// composition root sets it to flush the authorization engine's decision cache
/// for that subject, exactly as the group-membership routes do — a membership the directory removed must not
/// leave a cached *allow* behind.
pub type MembershipChangeHook =
    Arc<dyn Fn(Uuid, Uuid) -> DirectoryFuture<'static, ()> + Send + Sync>;

/// A hook that may be set **after** the mapper is built.
///
/// The composition root builds the sign-in path (and with it the mapper) before
/// the authorization engine and its decision cache exist, so the hook cannot be
/// handed over at construction. Clones share one slot; it can be set once, and
/// an unset slot does nothing (a deployment without a decision cache has
/// nothing to flush).
#[derive(Clone, Default)]
pub struct MembershipChangeSlot {
    hook: Arc<OnceLock<MembershipChangeHook>>,
}

impl MembershipChangeSlot {
    /// An empty slot.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the hook. `false` when one was already set (the first stays).
    pub fn set(&self, hook: MembershipChangeHook) -> bool {
        self.hook.set(hook).is_ok()
    }

    pub(crate) async fn notify(&self, tenant_id: Uuid, user_id: Uuid) {
        if let Some(hook) = self.hook.get() {
            hook(tenant_id, user_id).await;
        }
    }
}

/// The production [`DirectoryGroupMapper`]: the directory authenticator (which
/// owns the configuration, the bind secret and the pooled client) and a group
/// repository.
pub struct RepositoryGroupMapper<R, G> {
    authenticator: Arc<RepositoryDirectoryAuthenticator<R>>,
    groups: G,
    on_change: MembershipChangeSlot,
    approval: Option<MembershipApproval>,
}

impl<R, G> RepositoryGroupMapper<R, G> {
    /// A mapper over `authenticator` — share the one the sign-in path uses, so
    /// both read the same configuration and draw on the same bounded pool — and
    /// `groups`.
    pub fn new(authenticator: Arc<RepositoryDirectoryAuthenticator<R>>, groups: G) -> Self {
        Self {
            authenticator,
            groups,
            on_change: MembershipChangeSlot::new(),
            approval: None,
        }
    }

    /// Call the slot's hook whenever a user's memberships change (see
    /// [`MembershipChangeHook`]). The slot is shared with the caller, who sets
    /// it when the thing it flushes exists.
    #[must_use]
    pub fn with_change_slot(mut self, slot: MembershipChangeSlot) -> Self {
        self.on_change = slot;
        self
    }

    /// Ask `gate` before a membership that confers a role is written (TA-03;
    /// see the module documentation).
    #[must_use]
    pub fn with_reactor_gate(mut self, gate: SharedReactorGate) -> Self {
        self.approval = Some(MembershipApproval {
            gate,
            retry: REFUSAL_RETRY,
            asked: Mutex::default(),
        });
        self
    }

    /// Another waiting time than [`REFUSAL_RETRY`], for the tests. To be called
    /// after [`Self::with_reactor_gate`].
    #[must_use]
    pub fn with_refusal_retry(mut self, retry: Duration) -> Self {
        if let Some(approval) = &mut self.approval {
            approval.retry = retry;
        }
        self
    }
}

impl<R, G> DirectoryGroupMapper for RepositoryGroupMapper<R, G>
where
    R: DirectoryConfigRepository,
    G: GroupRepository,
{
    fn apply_for_user<'a>(
        &'a self,
        tenant_id: Uuid,
        user_id: Uuid,
        user_dn: &'a str,
    ) -> DirectoryFuture<'a, Result<GroupMappingOutcome, DirectoryAuthError>> {
        Box::pin(async move {
            let mapped = self
                .authenticator
                .resolve_mapped_groups(tenant_id, user_dn)
                .await?;
            let applied = apply(
                &self.groups,
                self.approval.as_ref(),
                &self.on_change,
                tenant_id,
                user_id,
                &mapped.group_ids,
            )
            .await;
            // After the writes and before the caller issues anything. Also on a
            // failure: removals made before it already narrowed the user's
            // access, and a cached allow must not outlive them.
            if applied.as_ref().map_or(true, GroupMappingOutcome::changed) {
                self.on_change.notify(tenant_id, user_id).await;
            }
            let mut outcome = applied?;
            outcome.directory_groups_resolved = mapped.directory_groups_resolved;
            outcome.directory_groups_mapped = mapped.group_ids.len();
            Ok(outcome)
        })
    }

    /// The sync job's half (T23.3.5, D-31): an account whose entry has vanished
    /// or been disabled is backed by **no** group, so the backed set is empty
    /// and the directory is not asked. Same function, same rules, same decision
    /// cache flush as [`Self::apply_for_user`].
    fn remove_directory_memberships<'a>(
        &'a self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> DirectoryFuture<'a, Result<GroupMappingOutcome, DirectoryAuthError>> {
        Box::pin(async move {
            let applied =
                apply_backed_groups(&self.groups, tenant_id, user_id, &BTreeSet::new()).await;
            if applied.as_ref().map_or(true, GroupMappingOutcome::changed) {
                self.on_change.notify(tenant_id, user_id).await;
            }
            applied
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(n: usize) -> Vec<Uuid> {
        (0..n).map(|_| Uuid::new_v4()).collect()
    }

    #[test]
    fn the_plan_adds_what_is_missing_and_removes_what_is_no_longer_backed() {
        let [a, b, c] = ids(3)[..] else {
            unreachable!()
        };
        let backed = BTreeSet::from([a, b]);
        let plan = plan_memberships(&backed, &[b, c]);
        assert_eq!(plan.add, vec![a]);
        assert_eq!(plan.remove, vec![c]);
    }

    /// Each refusal doubles the waiting time up to the maximum, an approval
    /// forgets them, and a tenant whose reactor was waited for long enough is
    /// asked nothing until the window is over.
    #[test]
    fn a_refusal_waits_longer_each_time_and_a_slow_reactor_is_left_alone() {
        let approval = MembershipApproval {
            gate: axiam_core::models::reactor::noop_reactor_gate(),
            retry: REFUSAL_RETRY,
            asked: Mutex::default(),
        };
        let [tenant, user, group, other] = ids(4)[..] else {
            unreachable!()
        };
        let membership = (tenant, user, group);
        let mut expected = REFUSAL_RETRY;
        for _ in 0..8 {
            approval.answered(membership, false, Duration::ZERO);
            let again = approval.asked().refused[&membership].0;
            let wait = again - Instant::now();
            assert!(wait <= expected && wait > expected - Duration::from_secs(60));
            assert!(!approval.is_due(membership));
            assert!(approval.is_due((tenant, user, other)));
            expected = (expected * 2).min(REFUSAL_RETRY_MAX);
        }
        approval.answered(membership, true, Duration::ZERO);
        assert!(approval.is_due(membership));

        approval.answered(membership, true, MAX_WAIT_PER_TENANT);
        assert!(!approval.is_due((tenant, user, other)));
        assert!(approval.is_due((other, user, group)), "another tenant");
    }

    #[test]
    fn an_unchanged_directory_plans_nothing() {
        let [a, b] = ids(2)[..] else { unreachable!() };
        let plan = plan_memberships(&BTreeSet::from([a, b]), &[b, a]);
        assert_eq!(plan, MembershipPlan::default());
    }

    #[test]
    fn an_empty_backed_set_removes_every_directory_membership() {
        let owned = ids(3);
        let plan = plan_memberships(&BTreeSet::new(), &owned);
        assert!(plan.add.is_empty());
        assert_eq!(plan.remove.len(), 3);
    }

    #[test]
    fn no_directory_membership_and_a_backed_set_adds_all() {
        let backed: BTreeSet<Uuid> = ids(3).into_iter().collect();
        let plan = plan_memberships(&backed, &[]);
        assert_eq!(plan.add.len(), 3);
        assert!(plan.remove.is_empty());
    }
}
