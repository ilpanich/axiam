//! SCIM `/Groups` resource (RFC 7643 §4.2, RFC 7644 §3.2-3.6).
//!
//! Maps onto the EXISTING `GroupRepository` (B4) — no parallel storage;
//! membership is the same `member_of` graph edge
//! `add_member`/`remove_member`/`get_members` already maintain for the admin
//! UI.
//!
//! # Webhooks — intentionally none here
//!
//! B4 says "emit the SAME webhooks ... as native user/group CRUD — find
//! where native CRUD emits them and reuse that path." That path is
//! `axiam_api_rest::handlers::users` for users (`user.created`/`updated`/
//! `deleted`, reused in `users.rs`) — but `axiam_api_rest::handlers::groups`
//! emits **no** webhooks at all today (verified: zero `emit_webhook` call
//! sites in that file). Reusing "that path" for groups therefore means
//! reusing its absence, not inventing a `group.created` event native group
//! CRUD has never emitted. Audit logging is unaffected either way — it comes
//! from the global `AuditMiddleware` wrap in `axiam-server`, not from
//! per-handler calls, so `/scim/v2/Groups/*` is audited exactly like
//! `/api/v1/groups/*` regardless.

use std::collections::{BTreeSet, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use actix_web::{HttpMessage, HttpRequest, HttpResponse, web};
use axiam_core::error::AxiamError;
use axiam_core::models::group::{CreateGroup, Group, UpdateGroup};
use axiam_core::models::notification_rule::NotificationEventType;
use axiam_core::repository::{GroupRepository, Pagination, TenantRepository};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use surrealdb::Connection;
use uuid::Uuid;

use axiam_api_rest::authz::{AuthzChecker, AuthzData};
use axiam_api_rest::extractors::body::DeferredJson;
use axiam_api_rest::grant_approval::{self, Actor, MemberKind};
use axiam_api_rest::network_gate::{CacheFlush, flush_subjects};
use axiam_api_rest::read_or_return;
use axiam_api_rest::state::AppState;

use crate::auth::{ScimPrincipal, require_scim_provision};
use crate::error::ScimError;
use crate::patch::{
    GroupPatchDelta, MAX_MEMBER_ACTIONS, MemberAction, PatchRequest, parse_group_patch,
};
use crate::schema::GROUP_SCHEMA;
use crate::scim_metadata;
use crate::users::{
    ScimListQuery, ScimListResponse, ScimMeta, clamp_count, location_url, start_index_to_offset,
};

/// Cap on the members embedded in an answer, a documented limitation
/// (`docs/api/scim-provisioning.md`). Only ever for answers: what a write removes is
/// worked out from [`GroupRepository::get_member_ids`] (SCIM-1000). A group
/// with more members than this shows only the first [`MEMBER_EMBED_CAP`] (by creation order) in the `members` array; SCIM's
/// own answer to this (`excludedAttributes=members` + a separate
/// `/Groups/{id}/members`-style fetch) is out of B4's scope.
const MEMBER_EMBED_CAP: u64 = 1000;

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ScimMemberInput {
    pub value: Uuid,
}

#[derive(Debug, Deserialize)]
pub struct ScimGroupWrite {
    #[serde(rename = "displayName")]
    pub display_name: String,
    #[serde(rename = "externalId", default)]
    pub external_id: Option<String>,
    #[serde(default)]
    pub members: Vec<ScimMemberInput>,
}

#[derive(Debug, Serialize)]
pub struct ScimMember {
    value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    display: Option<String>,
    #[serde(rename = "type")]
    kind: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ScimGroup {
    schemas: [&'static str; 1],
    id: String,
    #[serde(rename = "externalId", skip_serializing_if = "Option::is_none")]
    external_id: Option<String>,
    #[serde(rename = "displayName")]
    display_name: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    members: Vec<ScimMember>,
    meta: ScimMeta,
}

impl ScimGroup {
    fn build(group: &Group, members: Vec<ScimMember>, req: &HttpRequest) -> Self {
        let id = group.id.to_string();
        Self {
            schemas: [GROUP_SCHEMA],
            external_id: scim_metadata::get_str(&group.metadata, "externalId"),
            display_name: group.name.clone(),
            members,
            meta: ScimMeta {
                resource_type: "Group",
                created: group.created_at,
                last_modified: group.updated_at,
                location: location_url(req, "Groups", &id),
            },
            id,
        }
    }
}

/// Fetch and shape the group's members for embedding in a `ScimGroup`
/// response, capped at [`MEMBER_EMBED_CAP`].
async fn scim_members<C: Connection + Clone>(
    state: &web::Data<AppState<C>>,
    tenant_id: Uuid,
    group_id: Uuid,
) -> Result<Vec<ScimMember>, ScimError> {
    let result = state
        .group_repo
        .get_members(
            tenant_id,
            group_id,
            Pagination {
                offset: 0,
                limit: MEMBER_EMBED_CAP,
                search: None,
            },
        )
        .await?;
    Ok(result
        .items
        .into_iter()
        .map(|u| ScimMember {
            value: u.id.to_string(),
            display: Some(u.username),
            kind: "User",
        })
        .collect())
}

/// D7: a membership write changes the member's inherited roles in either
/// direction (under deny-override an *add* to a group that holds a deny role
/// narrows access too), so the member's cached decisions are flushed, locally
/// and, when the broadcast is on, on every replica, as the native group routes
/// do (`handlers::groups`). A broadcast that cannot be confirmed fails the
/// request (`503`), the native posture; the write itself has landed and a
/// retry is idempotent (#798).
async fn flush_member(authz: &AuthzData, tenant_id: Uuid, member: Uuid) -> Result<(), ScimError> {
    authz
        .get_ref()
        .as_ref()
        .invalidate_subject(tenant_id, member)
        .await?;
    Ok(())
}

/// H-145: a create and a full replace make one repository call per member, as a
/// PATCH does, and are held to the same cap, before anything is written.
fn refuse_too_many_members(req: &ScimGroupWrite) -> Result<(), ScimError> {
    if req.members.len() > MAX_MEMBER_ACTIONS {
        return Err(ScimError::too_many(format!(
            "a group may be written with at most {MAX_MEMBER_ACTIONS} members in one \
             request; add the others with PATCH"
        )));
    }
    Ok(())
}

/// Remove every user from the group. Set-based and in bounded steps; an error
/// half way is an error, and the request again removes the rest.
async fn remove_all_members<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    group_id: Uuid,
) -> Result<(), AxiamError> {
    let members = state.group_repo.get_member_ids(tenant_id, group_id).await?;
    state
        .group_repo
        .remove_members(tenant_id, group_id, &members)
        .await
}

/// Four eyes on who joins a group that holds a role (TA-03): one question with
/// everybody of `wanted` who is not in it yet, before anything of the request is
/// written. Returns who was approved, `None` when nobody had to be asked.
async fn approve_members<C: Connection + Clone>(
    state: &AppState<C>,
    user: &ScimPrincipal,
    group_id: Uuid,
    wanted: &HashSet<Uuid>,
) -> Result<Option<HashSet<Uuid>>, ScimError> {
    let actor = Actor {
        tenant_id: user.tenant_id(),
        id: user.user_id(),
        kind: "user",
    };
    let kind = MemberKind::User;
    Ok(grant_approval::approve_members(state, actor, group_id, kind, wanted, "scim").await?)
}

/// File a provisioning token's membership write under the token's tenant, so
/// that the tenant's notification rules see it (F-14). A JWT caller's row is
/// there already.
pub(crate) async fn attribute_token_write<C: Connection + Clone>(
    state: &AppState<C>,
    req: &HttpRequest,
    user: &ScimPrincipal,
) {
    if user.token_id().is_some()
        && let Ok(tenant) = state.tenant_repo.get_by_id(user.tenant_id()).await
    {
        req.extensions_mut().insert(axiam_audit::AuditAttribution {
            tenant_id: tenant.id,
            org_id: tenant.organization_id,
        });
    }
}

/// Every membership is `role_assigned` (M-12). The route cannot say whether a
/// SCIM write changed one, so each write that did says so.
fn membership_added(req: &HttpRequest) {
    axiam_audit::raise_notification(req, NotificationEventType::RoleAssigned);
}

fn membership_removed(req: &HttpRequest) {
    axiam_audit::raise_notification(req, NotificationEventType::RoleUnassigned);
}

fn build_scim_metadata(external_id: &Option<String>) -> Value {
    let mut metadata = json!({});
    if let Some(ext) = external_id {
        scim_metadata::set_str(&mut metadata, "externalId", Some(ext.clone()));
    }
    metadata
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `GET /scim/v2/Groups`
pub async fn list<C: Connection + Clone>(
    http_req: HttpRequest,
    user: ScimPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    query: web::Query<ScimListQuery>,
) -> Result<HttpResponse, ScimError> {
    require_scim_provision(&user, authz.get_ref().as_ref()).await?;
    let query = query.into_inner();
    let start_index = query.start_index.unwrap_or(1).max(1);
    let offset = start_index_to_offset(query.start_index);
    let limit = clamp_count(query.count);

    let paging = Pagination {
        offset,
        limit,
        search: None,
    };
    let result = match query.filter {
        None => state.group_repo.list(user.tenant_id(), paging).await?,
        Some(raw) => {
            // Groups only support `externalId eq` (B4: `userName eq` is a
            // User-only attribute).
            let filter = crate::filter::parse_eq_filter(&raw, &["externalid"])?;
            state
                .group_repo
                .list_by_external_id(user.tenant_id(), &filter.value, paging)
                .await?
        }
    };
    let mut resources = Vec::with_capacity(result.items.len());
    for g in &result.items {
        let members = scim_members(&state, user.tenant_id(), g.id).await?;
        resources.push(ScimGroup::build(g, members, &http_req));
    }
    Ok(HttpResponse::Ok().json(ScimListResponse::new(resources, result.total, start_index)))
}

/// `GET /scim/v2/Groups/{id}`
pub async fn get<C: Connection + Clone>(
    http_req: HttpRequest,
    user: ScimPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ScimError> {
    require_scim_provision(&user, authz.get_ref().as_ref()).await?;
    let id = path.into_inner();
    let group = state.group_repo.get_by_id(user.tenant_id(), id).await?;
    let members = scim_members(&state, user.tenant_id(), id).await?;
    Ok(HttpResponse::Ok().json(ScimGroup::build(&group, members, &http_req)))
}

/// `POST /scim/v2/Groups`
pub async fn create<C: Connection + Clone>(
    http_req: HttpRequest,
    user: ScimPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<ScimGroupWrite>,
) -> Result<HttpResponse, ScimError> {
    require_scim_provision(&user, authz.get_ref().as_ref()).await?;
    let req = read_or_return!(body).into_inner();
    refuse_too_many_members(&req)?;
    attribute_token_write(&state, &http_req, &user).await;

    let created = state
        .group_repo
        .create(CreateGroup {
            tenant_id: user.tenant_id(),
            name: req.display_name.clone(),
            description: String::new(),
            metadata: Some(build_scim_metadata(&req.external_id)),
        })
        .await?;

    // No four-eyes question here: a group that is this new holds no role, and
    // giving it one is asked about.
    //
    // Best-effort, in request order — not wrapped in a transaction. A member
    // id that doesn't resolve (wrong tenant, unknown user) fails the whole
    // request with that id named in the error, but any members already
    // added before it stay added: `add_member` has no batch/rollback form to
    // build on (out of scope per B4: "explicitly out of scope: bulk
    // operations" — this crate does not introduce a new transaction
    // boundary `axiam-db`'s repositories don't already have).
    for member in &req.members {
        state
            .group_repo
            .add_member(user.tenant_id(), member.value, created.id)
            .await?;
        membership_added(&http_req);
        flush_member(&authz, user.tenant_id(), member.value).await?;
    }

    let members = scim_members(&state, user.tenant_id(), created.id).await?;
    let scim_group = ScimGroup::build(&created, members, &http_req);
    let location = scim_group.meta.location.clone();
    Ok(HttpResponse::Created()
        .append_header(("Location", location))
        .json(scim_group))
}

/// The groups whose last `PUT` failed without saying whether its membership
/// write landed, as `(tenant, group)`, in this process.
///
/// Such a write can still land after the `PUT` has flushed. The retry then finds
/// nothing to change and could not name the members it has to flush.
struct UnsettledWrites {
    groups: BTreeSet<(Uuid, Uuid)>,
    /// More than [`MAX_UNSETTLED`]: from then on it is every group.
    all: bool,
}

/// It takes that many groups a failing datastore and no successful `PUT` of
/// theirs since.
const MAX_UNSETTLED: usize = 10_000;

static UNSETTLED: Mutex<UnsettledWrites> = Mutex::new(UnsettledWrites {
    groups: BTreeSet::new(),
    all: false,
});

fn unsettled() -> MutexGuard<'static, UnsettledWrites> {
    UNSETTLED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The membership write of one `PUT`. Unsettled again when dropped before
/// [`Self::settled`].
struct MembershipWrite {
    group: (Uuid, Uuid),
    follows_unsettled: bool,
    settled: bool,
}

impl MembershipWrite {
    fn begin(tenant_id: Uuid, group_id: Uuid) -> Self {
        let group = (tenant_id, group_id);
        let mut unsettled = unsettled();
        // Taken, not read: another `PUT` of the group that fails while this one
        // runs leaves an entry of its own, which this one must not clear.
        let taken = unsettled.groups.remove(&group);
        Self {
            group,
            follows_unsettled: taken || unsettled.all,
            settled: false,
        }
    }

    fn settled(mut self) {
        self.settled = true;
    }
}

impl Drop for MembershipWrite {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        let mut unsettled = unsettled();
        if unsettled.groups.len() < MAX_UNSETTLED {
            unsettled.groups.insert(self.group);
        } else {
            unsettled.all = true;
        }
    }
}

/// Make `requested` the group's user members, and flush the cached decisions of
/// those that were added or removed (D7, #1119).
///
/// They are flushed when the write failed, too, before that is answered: a part
/// of it may have landed. The tenant is flushed in one case only, after a `PUT`
/// of the group that left it unknown what landed ([`UnsettledWrites`]).
///
/// With `approved`, nobody else is added: a member who was in the group when the
/// four-eyes question was asked and has left since makes it a `409`.
///
/// A broadcast that is not confirmed answers `503`. This replica is flushed by
/// then, and the broadcaster retries the event for the others
/// (`axiam_authz::RetryingBroadcaster`, #1120); so a repeated request, which
/// finds nothing left to change, need not flush again.
async fn replace_members<G: GroupRepository>(
    group_repo: G,
    authz: std::sync::Arc<dyn AuthzChecker>,
    tenant_id: Uuid,
    group_id: Uuid,
    requested: HashSet<Uuid>,
    approved: Option<HashSet<Uuid>>,
) -> (Changed, Result<(), AxiamError>) {
    let mut changed = Changed::default();
    let write = MembershipWrite::begin(tenant_id, group_id);
    // Every member, not a page of them (SCIM-1000): one that is not seen here
    // keeps the rights of the group, or is added a second time.
    let current: HashSet<Uuid> = match group_repo.get_member_ids(tenant_id, group_id).await {
        Ok(ids) => ids.into_iter().collect(),
        Err(error) => return (changed, Err(error)),
    };
    let to_add: Vec<Uuid> = requested.difference(&current).copied().collect();
    let to_remove: Vec<Uuid> = current.difference(&requested).copied().collect();
    if let Some(approved) = approved
        && !to_add.iter().all(|member| approved.contains(member))
    {
        return (changed, Err(grant_approval::membership_changed()));
    }

    let written = async {
        for member in &to_add {
            group_repo.add_member(tenant_id, *member, group_id).await?;
            changed.added = true;
        }
        group_repo
            .remove_members(tenant_id, group_id, &to_remove)
            .await?;
        changed.removed = !to_remove.is_empty();
        Ok::<(), AxiamError>(())
    }
    .await;

    let flushed = if write.follows_unsettled {
        authz.invalidate_tenant(tenant_id).await
    } else {
        flush_subjects(authz.as_ref(), tenant_id, &[to_add, to_remove].concat()).await
    };
    // The errors by which the datastore says that the statement wrote nothing;
    // what went before it is flushed above.
    if matches!(
        written,
        Ok(())
            | Err(AxiamError::NotFound { .. }
                | AxiamError::AlreadyExists { .. }
                | AxiamError::WriteContention)
    ) {
        write.settled();
    }
    (changed, flushed.and(written))
}

/// What a membership replacement wrote.
#[derive(Default)]
struct Changed {
    added: bool,
    removed: bool,
}

/// `PUT /scim/v2/Groups/{id}` — full replace, including membership
/// (RFC 7644 §3.5.1): the requested `members` array becomes the group's
/// entire membership, computed as an add/remove diff against the current
/// set.
pub async fn replace<C: Connection + Clone>(
    http_req: HttpRequest,
    user: ScimPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: DeferredJson<ScimGroupWrite>,
) -> Result<HttpResponse, ScimError> {
    require_scim_provision(&user, authz.get_ref().as_ref()).await?;
    let id = path.into_inner();
    let req = read_or_return!(body).into_inner();
    refuse_too_many_members(&req)?;
    let current = state.group_repo.get_by_id(user.tenant_id(), id).await?;
    attribute_token_write(&state, &http_req, &user).await;
    let requested = req.members.iter().map(|m| m.value).collect();
    let approved = approve_members(&state, &user, id, &requested).await?;

    let mut metadata = current.metadata.clone();
    if let Some(obj) = metadata.as_object_mut() {
        obj.remove("scim");
    }
    if let Some(ext) = &req.external_id {
        scim_metadata::set_str(&mut metadata, "externalId", Some(ext.clone()));
    }

    let updated = state
        .group_repo
        .update(
            user.tenant_id(),
            id,
            UpdateGroup {
                name: Some(req.display_name.clone()),
                metadata: Some(metadata),
                ..Default::default()
            },
        )
        .await?;

    // A task of its own: actix drops this future when the client goes away, and
    // a write that landed without its flush could not be made good by a retry,
    // which finds nothing to change (#1119).
    let task = state.network_writes.spawn(replace_members(
        state.group_repo.clone(),
        std::sync::Arc::clone(authz.get_ref()),
        user.tenant_id(),
        id,
        requested,
        approved,
    ));
    match task.await {
        Ok((changed, replaced)) => {
            if changed.added {
                membership_added(&http_req);
            }
            if changed.removed {
                membership_removed(&http_req);
            }
            replaced?;
        }
        Err(join) if join.is_panic() => std::panic::resume_unwind(join.into_panic()),
        Err(join) => {
            return Err(AxiamError::Internal(format!(
                "a group membership write was cancelled by the runtime: {join}"
            ))
            .into());
        }
    }

    let members = scim_members(&state, user.tenant_id(), id).await?;
    Ok(HttpResponse::Ok().json(ScimGroup::build(&updated, members, &http_req)))
}

fn group_patch_is_noop(u: &UpdateGroup, actions: &[MemberAction]) -> bool {
    u.name.is_none() && u.metadata.is_none() && actions.is_empty()
}

/// `PATCH /scim/v2/Groups/{id}` (RFC 7644 §3.5.2) — op subset in
/// [`crate::patch`], including the Okta/Entra `members[value eq "<uuid>"]`
/// single-member-removal shape.
pub async fn patch<C: Connection + Clone>(
    http_req: HttpRequest,
    user: ScimPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: DeferredJson<PatchRequest>,
) -> Result<HttpResponse, ScimError> {
    require_scim_provision(&user, authz.get_ref().as_ref()).await?;
    let id = path.into_inner();
    let body = read_or_return!(body);
    let current = state.group_repo.get_by_id(user.tenant_id(), id).await?;
    let delta: GroupPatchDelta = parse_group_patch(&body.into_inner())?;
    attribute_token_write(&state, &http_req, &user).await;
    let wanted = delta
        .member_actions
        .iter()
        .filter_map(|action| match action {
            MemberAction::Add(member_id) => Some(*member_id),
            MemberAction::Remove(_) | MemberAction::RemoveAll => None,
        })
        .collect();
    approve_members(&state, &user, id, &wanted).await?;

    let mut metadata_update: Option<Value> = None;
    if let Some(ext) = &delta.external_id {
        let mut metadata = current.metadata.clone();
        scim_metadata::set_str(&mut metadata, "externalId", ext.clone());
        metadata_update = Some(metadata);
    }

    let update = UpdateGroup {
        name: delta.display_name.clone(),
        metadata: metadata_update,
        ..Default::default()
    };

    let group = if group_patch_is_noop(&update, &delta.member_actions) {
        current
    } else if update.name.is_some() || update.metadata.is_some() {
        state
            .group_repo
            .update(user.tenant_id(), id, update)
            .await?
    } else {
        current
    };

    for action in &delta.member_actions {
        match action {
            MemberAction::Add(member_id) => {
                let written = state
                    .group_repo
                    .add_member(user.tenant_id(), *member_id, id)
                    .await;
                if written.is_ok() {
                    membership_added(&http_req);
                }
                CacheFlush::Subject(*member_id)
                    .after(authz.get_ref().as_ref(), user.tenant_id(), written)
                    .await?;
            }
            MemberAction::Remove(member_id) => {
                state
                    .group_repo
                    .remove_member(user.tenant_id(), *member_id, id)
                    .await?;
                membership_removed(&http_req);
                flush_member(&authz, user.tenant_id(), *member_id).await?;
            }
            MemberAction::RemoveAll => {
                let written = remove_all_members(&state, user.tenant_id(), id).await;
                // D7 (REVOCATION): the tenant. The members were read before the
                // write, and a retry finds them gone and cannot name them
                // (S2 review N1).
                authz
                    .get_ref()
                    .as_ref()
                    .invalidate_tenant(user.tenant_id())
                    .await?;
                written?;
                membership_removed(&http_req);
            }
        }
    }

    let members = scim_members(&state, user.tenant_id(), id).await?;
    Ok(HttpResponse::Ok().json(ScimGroup::build(&group, members, &http_req)))
}

/// `DELETE /scim/v2/Groups/{id}`
pub async fn delete<C: Connection + Clone>(
    user: ScimPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ScimError> {
    require_scim_provision(&user, authz.get_ref().as_ref()).await?;
    let id = path.into_inner();
    // SEC-104: the `get_by_id` pre-check that used to stand here is gone.
    // `GroupRepository::delete` now runs the existence guard itself, inside
    // the same transaction as the deletes, and returns `NotFound` — which
    // `ScimError` renders as the `404` RFC 7644 §3.6 asks for. Keeping a
    // SCIM-local copy of that check would have been the second of four: the
    // native `/api/v1/groups/{id}` handler needed the same fix, and the third
    // and fourth copies arrive with the next two resource types.
    let written = state.group_repo.delete(user.tenant_id(), id).await;
    // D7 (#798): deleting a group drops every member's inherited roles, and
    // the member set is gone with it, so the tenant is flushed, as the native
    // `DELETE /api/v1/groups/{id}` does.
    CacheFlush::Tenant
        .after(authz.get_ref().as_ref(), user.tenant_id(), written)
        .await?;
    Ok(HttpResponse::NoContent().finish())
}
