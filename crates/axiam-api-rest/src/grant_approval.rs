//! The doors of `grant.pre_assign` other than a role assignment (TA-03, F-04,
//! M-4, N-001, N-002).
//!
//! The four-eyes hook is a veto over what widens access, and a role assignment
//! (`handlers::roles`) is one way of several: a permission granted to a role
//! reaches every holder of it, a group passes its roles on to a new member, a
//! role made global reaches the whole tenant, under deny-override a deny taken
//! away is access given, also by deleting the scope it names, and a renamed
//! action or scope or a moved resource changes what the existing grants reach.
//! Each function here is called after the caller's
//! permission check and the network gate and **before the first write** of the
//! request, and asks once.
//!
//! Each payload has a `grantee_kind` that no assignment has, and one without a
//! `role_id` where several roles are concerned, so a reactor that knows only
//! the assignments does not take one of these for one. The shapes are described
//! in `docs/admin/reactors.md`.
//!
//! Without a reactor on the event nothing is read from the datastore.
//!
//! Not asked: taking away a role without a deny, a permission that is only
//! allowed, a membership or a group; and a change of a description, of a
//! resource's name, type or metadata, which no check reads.

use std::collections::{BTreeSet, HashSet};

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::limits::check_name_len;
use axiam_core::membership_approval::{MembershipQuestion, ask, roles_to_approve};
use axiam_core::models::permission::PermissionEffect;
use axiam_core::models::reactor::{ReactorGate, events::GRANT_PRE_ASSIGN};
use axiam_core::models::role::{RoleClaim, RoleEpochs};
use axiam_core::models::scope::{Scope, ScopeDeny};
use axiam_core::repository::{
    GroupRepository, PermissionRepository, ResourceRepository, RoleRepository, ScopeRepository,
};
use serde_json::{Value, json};
use surrealdb::Connection;
use uuid::Uuid;

use crate::error::AxiamApiError;
use crate::extractors::auth::AuthenticatedPrincipal;
use crate::reactor_hooks::{grant_question, veto};
use crate::state::AppState;

/// Who asks for the change.
#[derive(Debug, Clone, Copy)]
pub struct Actor {
    /// The tenant the change is made in.
    pub tenant_id: Uuid,
    /// The user or service account.
    pub id: Uuid,
    /// `"user"` or `"service_account"`.
    pub kind: &'static str,
}

impl From<&AuthenticatedPrincipal> for Actor {
    fn from(principal: &AuthenticatedPrincipal) -> Self {
        Self {
            tenant_id: principal.tenant_id,
            id: principal.subject_id,
            kind: principal.actor_kind(),
        }
    }
}

async fn is_intercepted<C: Connection + Clone>(state: &AppState<C>, actor: Actor) -> bool {
    state
        .events
        .reactor_gate
        .has_interceptors(actor.tenant_id, GRANT_PRE_ASSIGN)
        .await
}

/// Ask about `change`, to which who asks is added.
async fn question<C: Connection + Clone>(
    state: &AppState<C>,
    actor: Actor,
    action: &str,
    mut change: Value,
) -> Result<(), AxiamApiError> {
    change["tenant_id"] = json!(actor.tenant_id);
    change["actor_id"] = json!(actor.id);
    change["actor_type"] = json!(actor.kind);
    grant_question(&state.events.reactor_gate, actor.tenant_id, action, change).await
}

/// A permission is about to be granted to, or denied for, a role.
pub async fn approve_grant<C: Connection + Clone>(
    state: &AppState<C>,
    actor: Actor,
    role_id: Uuid,
    permission_id: Uuid,
    scope_ids: &[Uuid],
    effect: PermissionEffect,
) -> Result<(), AxiamApiError> {
    let change = json!({
        "grantee_kind": "role",
        "role_id": role_id,
        "permission_id": permission_id,
        "scope_ids": scope_ids,
        "effect": effect,
    });
    question(state, actor, "permissions:grant", change).await
}

/// `is_global` of a role is about to be written. Making a role global widens
/// what its allows reach, making it resource-scoped narrows what its denies do.
///
/// The caller writes with the claim the network gate read before this, so a
/// role whose `is_global` changed since is not written over.
pub async fn approve_role_scope<C: Connection + Clone>(
    state: &AppState<C>,
    actor: Actor,
    role_id: Uuid,
    is_global: bool,
) -> Result<(), AxiamApiError> {
    if !is_intercepted(state, actor).await {
        return Ok(());
    }
    let role = state.role_repo.get_by_id(actor.tenant_id, role_id).await?;
    if role.is_global == is_global
        || (!is_global && denied_by(state, actor, role_id).await?.is_empty())
    {
        return Ok(());
    }
    let change = json!({
        "grantee_kind": "role_scope",
        "role_id": role_id,
        "is_global": is_global,
    });
    question(state, actor, "roles:update", change).await
}

/// What is about to take a deny away.
#[derive(Debug, Clone, Copy)]
pub enum DenyRemoval {
    /// The role is taken from one holder, on one resource or tenant-wide.
    Assignment {
        role_id: Uuid,
        /// `"user"`, `"service_account"` or `"group"`.
        holder_kind: &'static str,
        holder_id: Uuid,
        resource_id: Option<Uuid>,
    },
    /// The role is deleted.
    Role { role_id: Uuid },
}

/// A role is about to be taken away. Asked only if it denies something.
pub async fn approve_role_removal<C: Connection + Clone>(
    state: &AppState<C>,
    actor: Actor,
    removal: DenyRemoval,
) -> Result<(), AxiamApiError> {
    if !is_intercepted(state, actor).await {
        return Ok(());
    }
    let (role_id, action, mut change) = match removal {
        DenyRemoval::Assignment {
            role_id,
            holder_kind,
            holder_id,
            resource_id,
        } => (
            role_id,
            "roles:unassign",
            json!({
                "removed": "assignment",
                "holder_kind": holder_kind,
                "holder_id": holder_id,
                "resource_id": resource_id,
            }),
        ),
        DenyRemoval::Role { role_id } => (role_id, "roles:delete", json!({ "removed": "role" })),
    };
    let denied = denied_by(state, actor, role_id).await?;
    if denied.is_empty() {
        return Ok(());
    }
    change["grantee_kind"] = json!("deny_removal");
    change["role_id"] = json!(role_id);
    change["permission_ids"] = json!(denied);
    question(state, actor, action, change).await
}

/// A grant is about to be revoked. Asked only if it is a deny.
///
/// Returns the claim for the write: `claim`, or one on the effect that was read
/// here, so that a deny written since is not revoked unasked.
pub async fn approve_revocation<C: Connection + Clone>(
    state: &AppState<C>,
    actor: Actor,
    role_id: Uuid,
    permission_id: Uuid,
    claim: Option<RoleClaim>,
) -> Result<Option<RoleClaim>, AxiamApiError> {
    if !is_intercepted(state, actor).await {
        return Ok(claim);
    }
    let effect = state
        .permission_repo
        .get_role_permission_grants(actor.tenant_id, role_id)
        .await?
        .into_iter()
        .find(|grant| grant.permission.id == permission_id)
        .map(|grant| grant.effect);
    if effect == Some(PermissionEffect::Deny) {
        let change = json!({
            "grantee_kind": "deny_removal",
            "removed": "grant",
            "role_id": role_id,
            "permission_ids": [permission_id],
        });
        question(state, actor, "permissions:revoke", change).await?;
    }
    Ok(Some(RoleClaim {
        role_id,
        // Compared for a `network:` permission only, for which the gate has
        // made the claim.
        epochs: claim.map_or_else(RoleEpochs::default, |claim| claim.epochs),
        // What the gate judged wins: a later read must not let a deny it has not
        // seen be revoked.
        revoked_effect: claim
            .and_then(|claim| claim.revoked_effect)
            .or(Some(effect)),
    }))
}

/// A permission is about to be deleted, and with it every grant of it. Asked
/// only if a role denies it.
pub async fn approve_permission_removal<C: Connection + Clone>(
    state: &AppState<C>,
    actor: Actor,
    permission_id: Uuid,
) -> Result<(), AxiamApiError> {
    if !is_intercepted(state, actor).await {
        return Ok(());
    }
    let role_ids = state
        .permission_repo
        .roles_denying(actor.tenant_id, permission_id)
        .await?;
    if role_ids.is_empty() {
        return Ok(());
    }
    let change = json!({
        "grantee_kind": "deny_removal",
        "removed": "permission",
        "role_ids": role_ids,
        "permission_ids": [permission_id],
    });
    question(state, actor, "permissions:delete", change).await
}

/// Who is about to delete a scope.
#[derive(Debug, Clone, Copy)]
pub enum ScopeRemover<'a> {
    Principal(Actor),
    /// A resource server, on its own resource set. It is an OAuth2 client and
    /// has no id among the users and service accounts.
    Client {
        tenant_id: Uuid,
        client_id: &'a str,
    },
}

/// `scope_ids`, all of `resource_id`, are about to be deleted. Asked only if a
/// role denies something for one of them, and then whatever the scopes of the
/// resources above are called: the resources below inherit the deny, for every
/// scope they have, and a scope of that name can be added above later.
///
/// Returns the claim for the write: the denies that were asked about.
pub async fn approve_scope_removal<C: Connection + Clone>(
    state: &AppState<C>,
    remover: ScopeRemover<'_>,
    resource_id: Uuid,
    scope_ids: &[Uuid],
) -> Result<Option<Vec<String>>, AxiamApiError> {
    let tenant_id = match remover {
        ScopeRemover::Principal(actor) => actor.tenant_id,
        ScopeRemover::Client { tenant_id, .. } => tenant_id,
    };
    let gate = &state.events.reactor_gate;
    if !gate.has_interceptors(tenant_id, GRANT_PRE_ASSIGN).await {
        return Ok(None);
    }
    let denies = state.scope_repo.denies_naming(tenant_id, scope_ids).await?;
    if !denies.is_empty() {
        let denied = |id: &Uuid| denies.iter().any(|deny| deny.scope_ids.contains(id));
        let ids = |of: fn(&ScopeDeny) -> Uuid| denies.iter().map(of).collect::<BTreeSet<_>>();
        let mut change = json!({
            "grantee_kind": "deny_removal",
            "removed": "scope",
            "resource_id": resource_id,
            "scope_ids": scope_ids.iter().filter(|id| denied(id)).collect::<Vec<_>>(),
            "role_ids": ids(|deny| deny.role_id),
            "permission_ids": ids(|deny| deny.permission_id),
        });
        let action = "scopes:delete";
        match remover {
            ScopeRemover::Principal(actor) => question(state, actor, action, change).await?,
            ScopeRemover::Client { client_id, .. } => {
                change["tenant_id"] = json!(tenant_id);
                change["actor_id"] = Value::Null;
                change["actor_type"] = json!("oauth2_client");
                change["client_id"] = json!(client_id);
                grant_question(gate, tenant_id, action, change).await?;
            }
        }
    }
    Ok(Some(denies.into_iter().map(|deny| deny.grant_id).collect()))
}

/// A resource is about to be deleted, and with it its scopes:
/// [`approve_scope_removal`] of all of them.
pub async fn approve_resource_removal<C: Connection + Clone>(
    state: &AppState<C>,
    remover: ScopeRemover<'_>,
    tenant_id: Uuid,
    resource_id: Uuid,
) -> Result<Option<Vec<String>>, AxiamApiError> {
    let gate = &state.events.reactor_gate;
    if !gate.has_interceptors(tenant_id, GRANT_PRE_ASSIGN).await {
        return Ok(None);
    }
    let scopes = state
        .scope_repo
        .list_by_resource(tenant_id, resource_id)
        .await?;
    let scope_ids: Vec<Uuid> = scopes.iter().map(|scope| scope.id).collect();
    approve_scope_removal(state, remover, resource_id, &scope_ids).await
}

// A grant names a permission, an assignment a resource and a scoped grant a
// scope, each by id. The action, the parent and the scope name are what a check
// matches them by, so changing one changes who may do what with no grant
// written (TA-63). Each returns the old value the write has to find.

/// A permission's `action` is about to be written.
pub async fn approve_permission_action<C: Connection + Clone>(
    state: &AppState<C>,
    actor: Actor,
    permission_id: Uuid,
    action: Option<&str>,
) -> Result<Option<String>, AxiamApiError> {
    let Some(new) = action else { return Ok(None) };
    if !is_intercepted(state, actor).await {
        return Ok(None);
    }
    check_name_len("action", new)?;
    let old = state
        .permission_repo
        .get_by_id(actor.tenant_id, permission_id)
        .await?
        .action;
    if old != new {
        let change = json!({
            "grantee_kind": "permission_action",
            "permission_id": permission_id,
            "old_action": old,
            "new_action": new,
        });
        question(state, actor, "permissions:update", change).await?;
    }
    Ok(Some(old))
}

/// A resource is about to be given `parent_id` as its parent.
///
/// A move the write refuses anyway (no such parent, or a cycle) is not asked
/// about.
pub async fn approve_resource_parent<C: Connection + Clone>(
    state: &AppState<C>,
    actor: Actor,
    resource_id: Uuid,
    parent_id: Option<Option<Uuid>>,
) -> Result<Option<Option<Uuid>>, AxiamApiError> {
    let Some(new) = parent_id else {
        return Ok(None);
    };
    if !is_intercepted(state, actor).await {
        return Ok(None);
    }
    let resources = &state.resource_repo;
    let old = resources
        .get_by_id(actor.tenant_id, resource_id)
        .await?
        .parent_id;
    if old == new {
        return Ok(Some(old));
    }
    if let Some(parent) = new {
        resources.get_by_id(actor.tenant_id, parent).await?;
        let above = resources.get_ancestors(actor.tenant_id, parent).await?;
        if parent == resource_id || above.iter().any(|r| r.id == resource_id) {
            return Ok(Some(old));
        }
    }
    let change = json!({
        "grantee_kind": "resource_parent",
        "resource_id": resource_id,
        "old_parent_id": old,
        "new_parent_id": new,
    });
    question(state, actor, "resources:update", change).await?;
    Ok(Some(old))
}

/// A scope's name is about to be written.
pub async fn approve_scope_name<C: Connection + Clone>(
    state: &AppState<C>,
    actor: Actor,
    scope: &Scope,
    name: Option<&str>,
) -> Result<Option<String>, AxiamApiError> {
    let Some(new) = name else { return Ok(None) };
    if !is_intercepted(state, actor).await {
        return Ok(None);
    }
    check_name_len("name", new)?;
    if scope.name != new {
        let change = json!({
            "grantee_kind": "scope_name",
            "scope_id": scope.id,
            "resource_id": scope.resource_id,
            "old_name": scope.name,
            "new_name": new,
        });
        question(state, actor, "scopes:update", change).await?;
    }
    Ok(Some(scope.name.clone()))
}

/// The permissions the role denies.
async fn denied_by<C: Connection + Clone>(
    state: &AppState<C>,
    actor: Actor,
    role_id: Uuid,
) -> AxiamResult<Vec<Uuid>> {
    let grants = state
        .permission_repo
        .get_role_permission_grants(actor.tenant_id, role_id)
        .await?;
    Ok(grants
        .into_iter()
        .filter(|grant| grant.effect == PermissionEffect::Deny)
        .map(|grant| grant.permission.id)
        .collect())
}

/// Which principals are to become members.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberKind {
    User,
    ServiceAccount,
}

/// `wanted` are about to be members of the group: ask about those who are not
/// yet, if the group holds a role. `door` is `"rest"` or `"scim"`.
///
/// Returns who was approved, which is who may be added now; `None` when nobody
/// had to be asked. Somebody who was a member when the question was asked and
/// left before the answer was not in it, and makes the request a `409`: sent
/// again, they are asked about.
pub async fn approve_members<C: Connection + Clone>(
    state: &AppState<C>,
    actor: Actor,
    group_id: Uuid,
    kind: MemberKind,
    wanted: &HashSet<Uuid>,
    door: &'static str,
) -> Result<Option<HashSet<Uuid>>, AxiamApiError> {
    let gate = &state.events.reactor_gate;
    let groups = &state.group_repo;
    let tenant_id = actor.tenant_id;
    if wanted.is_empty() {
        return Ok(None);
    }
    let Some(role_ids) = roles_to_approve(gate, groups, tenant_id, group_id).await? else {
        return Ok(None);
    };
    let missing = missing_members(groups, tenant_id, group_id, kind, wanted).await?;
    if missing.is_empty() {
        return Ok(Some(missing));
    }
    let mut member_ids: Vec<Uuid> = missing.iter().copied().collect();
    member_ids.sort();
    ask(
        gate,
        MembershipQuestion {
            tenant_id,
            group_id,
            role_ids: &role_ids,
            member_kind: match kind {
                MemberKind::User => "user",
                MemberKind::ServiceAccount => "service_account",
            },
            member_ids: &member_ids,
            door,
            actor_id: Some(actor.id),
            actor_type: actor.kind,
        },
    )
    .await
    .map_err(|reason| veto("groups:add_member", reason))?;
    let now = missing_members(groups, tenant_id, group_id, kind, wanted).await?;
    if !now.is_subset(&missing) {
        return Err(membership_changed().into());
    }
    Ok(Some(missing))
}

/// The answer when the group's members changed between question and write.
#[must_use]
pub fn membership_changed() -> AxiamError {
    AxiamError::Conflict {
        reason: "the members of the group changed while the change was being approved; \
                 send the request again"
            .into(),
    }
}

/// Who of `wanted` is not in the group.
async fn missing_members<G: GroupRepository>(
    groups: &G,
    tenant_id: Uuid,
    group_id: Uuid,
    kind: MemberKind,
    wanted: &HashSet<Uuid>,
) -> AxiamResult<HashSet<Uuid>> {
    // One principal: their groups are fewer than the group's members.
    if kind == MemberKind::User && wanted.len() > 1 {
        let members: HashSet<Uuid> = groups
            .get_member_ids(tenant_id, group_id)
            .await?
            .into_iter()
            .collect();
        return Ok(wanted.difference(&members).copied().collect());
    }
    let mut missing = HashSet::new();
    for id in wanted {
        let held = match kind {
            MemberKind::User => groups.get_user_groups(tenant_id, *id).await?,
            MemberKind::ServiceAccount => groups.get_service_account_groups(tenant_id, *id).await?,
        };
        if !held.iter().any(|group| group.id == group_id) {
            missing.insert(*id);
        }
    }
    Ok(missing)
}
