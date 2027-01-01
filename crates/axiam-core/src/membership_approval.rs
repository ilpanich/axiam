//! The `grant.pre_assign` question about group membership (TA-03, F-04, M-4).
//!
//! A group confers its roles on its members, so adding somebody to a group that
//! holds a role is an assignment, and the four-eyes hook is asked about it. The
//! REST routes, SCIM and the directory mapping each write memberships; the rule
//! and the payload are here, so that the three cannot drift apart.
//!
//! Removing a member is never asked about, also where the group holds a deny:
//! offboarding must not wait for an approver.

use uuid::Uuid;

use crate::error::AxiamResult;
use crate::models::reactor::{
    ReactorGate, ReactorOutcome, SharedReactorGate, events::GRANT_PRE_ASSIGN,
};
use crate::repository::GroupRepository;

/// What the approver is told: who is about to become a member of which group,
/// what that gives them, and who asks.
#[derive(Debug, Clone, Copy)]
pub struct MembershipQuestion<'a> {
    pub tenant_id: Uuid,
    pub group_id: Uuid,
    /// The roles the members are about to hold, from [`roles_to_approve`].
    pub role_ids: &'a [Uuid],
    /// `"user"` or `"service_account"`.
    pub member_kind: &'static str,
    /// Only those who are not members yet.
    pub member_ids: &'a [Uuid],
    /// `"rest"`, `"scim"` or `"directory"`.
    pub door: &'static str,
    /// `None` for the directory mapping, which nobody asked for.
    pub actor_id: Option<Uuid>,
    /// `"user"`, `"service_account"` or `"directory"`.
    pub actor_type: &'static str,
}

/// The roles that membership of `group_id` confers, when somebody has to be
/// asked about it; `None` when no reactor intercepts the event or the group
/// holds no role. Without a reactor this reads nothing from the datastore.
///
/// # Errors
///
/// What the read of the group's roles returns.
pub async fn roles_to_approve<G: GroupRepository>(
    gate: &SharedReactorGate,
    groups: &G,
    tenant_id: Uuid,
    group_id: Uuid,
) -> AxiamResult<Option<Vec<Uuid>>> {
    if !gate.has_interceptors(tenant_id, GRANT_PRE_ASSIGN).await {
        return Ok(None);
    }
    let roles = groups.get_held_role_ids(tenant_id, group_id).await?;
    Ok((!roles.is_empty()).then_some(roles))
}

/// Ask. To be called before anything of the request is written.
///
/// # Errors
///
/// The reason of the refusal. An answer that a veto-only event does not have
/// (a mutation, a step-up) refuses too.
pub async fn ask(gate: &SharedReactorGate, question: MembershipQuestion<'_>) -> Result<(), String> {
    let payload = serde_json::json!({
        // A value of its own: a reactor that knows only the assignment of one
        // role must not take this for one. For the same reason there is no
        // `role_id`.
        "grantee_kind": "group_members",
        "group_id": question.group_id,
        "role_ids": question.role_ids,
        "member_kind": question.member_kind,
        "member_ids": question.member_ids,
        "door": question.door,
        "tenant_id": question.tenant_id,
        "actor_id": question.actor_id,
        "actor_type": question.actor_type,
    });
    match gate
        .intercept(question.tenant_id, GRANT_PRE_ASSIGN, payload)
        .await
    {
        ReactorOutcome::Allow => Ok(()),
        ReactorOutcome::Deny { reason } => Err(reason),
        ReactorOutcome::Mutate { .. } | ReactorOutcome::RequireMfa => {
            Err("the reactor gave an answer this event does not have".into())
        }
    }
}
