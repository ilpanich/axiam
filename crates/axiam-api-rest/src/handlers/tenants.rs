//! Tenant management endpoints (nested under organizations).
//!
//! # Deleting a tenant destroys its audit trail (T-118)
//!
//! Tenant data is tenant-scoped all the way down, and `audit_log` is no
//! exception: the rows that record what happened inside a tenant carry that
//! tenant's id and go when it goes. That is the evidence disappearing at
//! exactly the moment it matters, and until beta03 the threat model resolved
//! it by telling operators to "export to a WORM sink first" — a rule nothing
//! checked.
//!
//! It is now checked. [`export_audit`] streams a tenant's complete audit trail
//! and records that it did so *in that tenant's own audit log*; [`delete`]
//! refuses with `409` unless such a record exists and is less than
//! [`AUDIT_EXPORT_MAX_AGE_HOURS`] hours old. The window is deliberately short
//! and deliberately not configurable: the point is that the export is
//! contemporaneous with the deletion, not that one was taken at some time in
//! the tenant's history.
//!
//! What the purge then destroys is what the export holds and no more
//! (R1W1-04): the rows at or before the instant the export started, which the
//! deletion record carries as `audit_exported_through`. Rows written after it —
//! the receipt, the deletion's own revocations, refusals until the purge — stay
//! under the tenant id until the retention sweep (T-119) takes them (see
//! `axiam_db::repository::tenant_purge`).
//!
//! The receipt is the server's alone (R101W3-03, #637). It is an ordinary
//! audit row, and the AMQP audit ingestion appends rows a tenant's own
//! producers sign, so that ingestion refuses every action in the `tenants.`
//! and `gdpr.` namespaces ([`axiam_core::models::audit::RESERVED_ACTION_NAMESPACES`]).
//! [`delete`] also refuses (`409`) a receipt whose `exported_through` is later
//! than its own `timestamp` — an export starts before its receipt is written —
//! and the purge clamps the bound to that timestamp, so a receipt can never
//! make the purge delete a row written after it. The bound is read from the
//! audit datastore's clock, the one that stamps the rows
//! ([`axiam_core::repository::AuditLogRepository::datastore_now`], R101W3-07,
//! #640), so an application host whose clock leads the datastore's neither
//! claims rows it did not page nor writes a receipt `delete` refuses.
//!
//! ## What this does and does not prove
//!
//! It proves that a named principal asked this server for the whole trail, and
//! that the server produced it, minutes before the deletion. It does **not**
//! prove the bytes were kept — an operator can stream the export to
//! `/dev/null`. Nothing in-product can prove custody of a file it handed to
//! someone else; what changes is that destroying a tenant's audit trail is now
//! a deliberate two-step act by an identified principal, recorded twice (the
//! export receipt, and the deletion record written to the *system* audit log,
//! which survives the tenant).
//!
//! ## GDPR Art. 17
//!
//! The gate delays an erasure by the length of one export, and does not block
//! it: there is no `?force` and no configuration that turns the requirement
//! off, because the export is the thing that makes erasure safe rather than an
//! obstacle to it. Art. 17(3)(b)/(e) already permit retention where processing
//! is necessary for legal obligations or the defence of legal claims, which is
//! what an exported audit trail is for; and the export contains no more
//! personal data than the tenant already held. A deployment whose lawful basis
//! does not permit keeping the export simply deletes the file — the receipt
//! records that an export happened, never its contents.

use actix_web::http::header;
use actix_web::{HttpResponse, web};
use axiam_core::error::AxiamError;
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::tenant::{CreateTenant, Tenant, TenantKind, TenantStatus, UpdateTenant};
use axiam_core::repository::{
    AuditLogFilter, AuditLogRepository, PaginatedResult, Pagination, TenantRepository,
};
use axiam_db::seeder::{seed_default_roles, seed_permissions};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use surrealdb::Connection;
use uuid::Uuid;

use crate::authz::{AuthzData, RequirePermission};
use crate::error::AxiamApiError;
use crate::extractors::auth::AuthenticatedUser;
use crate::handlers::gdpr::write_audit_with_dead_letter;
use crate::permissions::PERMISSION_REGISTRY;
use crate::state::AppState;
use axiam_authz::types::SubjectScope;

// ---------------------------------------------------------------------------
// T-118: the audit-export gate on tenant deletion
// ---------------------------------------------------------------------------

/// Audit action recorded by [`export_audit`], and the one [`delete`] looks for.
///
/// Namespaced under `tenants.` like the rest of the management surface. It is
/// written with `outcome = Success` only after the whole trail has been
/// streamed, so a half-finished download leaves no receipt behind.
pub const AUDIT_EXPORT_ACTION: &str = axiam_db::repository::tenant_purge::AUDIT_EXPORT_ACTION;

/// Audit action recorded — in the **system** log, not the tenant's — when a
/// tenant is deleted. The tenant's own entries the export holds are purged with
/// the rest of its data (#523, R1W1-04); this is what is left to say the
/// deletion happened, who did it, which export receipt authorised it, and the
/// time that export covered up to (`audit_exported_through`), which bounds
/// what the purge may delete of the tenant's trail.
pub const TENANT_DELETED_ACTION: &str = axiam_db::repository::tenant_purge::TENANT_DELETED_ACTION;

/// Audit action the cleanup job records in the **system** log when it has
/// purged a deleted tenant's data (#523, D-4) — the evidence that the deletion
/// recorded by [`TENANT_DELETED_ACTION`] was carried out, as an erasure proof
/// is for one account. `metadata.orphan` is `true` for a tenant id whose row
/// a deletion made before the tombstone existed had already removed;
/// `audit_exported_through`, `audit_rows_deleted` and `audit_rows_kept` say
/// which of the tenant's audit rows went and how many stay for the retention
/// sweep (R1W1-04).
pub const TENANT_PURGED_ACTION: &str = axiam_db::repository::tenant_purge::TENANT_PURGED_ACTION;

/// How recent the export receipt must be for [`delete`] to accept it.
///
/// Six hours: long enough that an operator can export, verify the file landed
/// in their archive, and get an approval before deleting; short enough that
/// the export is unmistakably *about this deletion* rather than a routine dump
/// from last quarter. Not configurable — a deployment that could set this to a
/// year would have the rule without the property the rule exists for.
pub const AUDIT_EXPORT_MAX_AGE_HOURS: i64 = 6;

/// Rows fetched from the datastore per round trip while streaming an export.
///
/// The export is streamed rather than assembled because a tenant's audit trail
/// has no upper bound — the retention sweep (T-119) bounds its *age*, not its
/// size — and materialising one in the response buffer would make a large
/// tenant's export an out-of-memory condition on the server.
const AUDIT_EXPORT_PAGE_SIZE: u64 = 500;

/// One step of the export stream.
enum ExportPhase {
    /// Still draining `audit_log`, `offset` rows in.
    Rows {
        offset: u64,
        count: u64,
        hasher: Sha256,
    },
    /// Rows exhausted: write the receipt and emit the trailing manifest line.
    Manifest { count: u64, digest: String },
    /// Nothing further to emit.
    Done,
}

/// The most recent successful export receipt for `tenant_id`, if one falls
/// inside the freshness window: its id, when it was written, and the instant
/// the export it records covered up to (`exported_through` — when the export
/// started, which is earlier than the receipt). `None` for that instant only on
/// a receipt that does not carry it, which this version never writes.
///
/// Reads the tenant's own audit log — the receipt is an ordinary append-only
/// entry, so this needs no new table, no new retention rule and no second
/// source of truth that could disagree with the trail it is about. Only the
/// server writes one: the AMQP audit ingestion, whose messages the tenant's own
/// producers sign, refuses every `tenants.*` action (R101W3-03, #637), and
/// [`delete`] refuses a receipt whose `exported_through` is later than its own
/// `timestamp`.
async fn recent_export_receipt<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    now: DateTime<Utc>,
) -> Result<Option<(Uuid, DateTime<Utc>, Option<DateTime<Utc>>)>, AxiamError> {
    let cutoff = now - chrono::Duration::hours(AUDIT_EXPORT_MAX_AGE_HOURS);
    let page = state
        .audit_repo
        .list(
            tenant_id,
            AuditLogFilter {
                action: Some(AUDIT_EXPORT_ACTION.to_string()),
                outcome: Some(AuditOutcome::Success),
                from: Some(cutoff),
                ..Default::default()
            },
            Pagination {
                offset: 0,
                // `list` orders by timestamp DESC, so one row is the newest.
                limit: 1,
                search: None,
            },
        )
        .await?;
    Ok(page.items.into_iter().next().map(|entry| {
        let exported_through = entry
            .metadata
            .get(axiam_db::repository::tenant_purge::RECEIPT_EXPORTED_THROUGH)
            .and_then(|v| serde_json::from_value::<DateTime<Utc>>(v.clone()).ok());
        (entry.id, entry.timestamp, exported_through)
    }))
}

/// The tenant `metadata` key the server once read as "this row is an orphan
/// purge's claim marker". It has no meaning in a caller's metadata and is
/// refused there (#664).
const RESERVED_METADATA_KEY: &str = "orphan_purge";

/// `422` when `metadata` carries [`RESERVED_METADATA_KEY`] at its top level.
fn reject_reserved_metadata(metadata: Option<&serde_json::Value>) -> Option<HttpResponse> {
    metadata
        .and_then(|m| m.get(RESERVED_METADATA_KEY))
        .map(|_| {
            crate::error::unprocessable_entity(
                "reserved_metadata_key",
                format!(
                    "`{RESERVED_METADATA_KEY}` is reserved and cannot be set in tenant metadata"
                ),
            )
        })
}

/// Request body for tenant creation (organization_id comes from the URL path).
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateTenantRequest {
    pub name: String,
    pub slug: String,
    pub metadata: Option<serde_json::Value>,
}

/// Path parameters for tenant collection endpoints.
#[derive(Debug, Deserialize)]
pub struct OrgPath {
    pub org_id: Uuid,
}

/// Path parameters for single-tenant endpoints.
#[derive(Debug, Deserialize)]
pub struct TenantPath {
    pub org_id: Uuid,
    pub tenant_id: Uuid,
}

/// `POST /api/v1/organizations/{org_id}/tenants`
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org_id}/tenants",
    tag = "tenants",
    params(("org_id" = Uuid, Path, description = "Organization ID")),
    request_body = CreateTenantRequest,
    responses(
        (status = 422, description = "`reserved_metadata_key`: the metadata uses a key the server reserves"),
        (status = 409, description = "`conflict`: the organization is being deleted (its delete has started and not failed), so no tenant can be created in it; or the slug is taken"),
        (status = 201, description = "Tenant created", body = Tenant),
    ),
    security(("bearer" = []))
)]
pub async fn create<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<OrgPath>,
    body: web::Json<CreateTenantRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("tenants:create", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    // Organization-level action: the caller must live in the organization
    // scope, not merely belong to the organization. See `handlers::org_scope`.
    crate::handlers::org_scope::require_organization_principal(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        "tenants:create",
    )
    .await?;

    // Authorization: only allow creating tenants under the caller's own org.
    if path.org_id != user.org_id {
        return Err(AxiamApiError(
            axiam_core::error::AxiamError::AuthorizationDenied {
                reason: "cannot access a different organization".into(),
                action: None,
                resource_id: None,
            },
        ));
    }

    let req = body.into_inner();

    // The organization scope is created with its organization, never through
    // this endpoint. Refusing the reserved slug here turns what would be an
    // opaque unique-index violation into a message that says which name is
    // taken and why.
    if req.slug == axiam_core::models::tenant::ORGANIZATION_TENANT_SLUG {
        return Err(AxiamApiError(AxiamError::Validation {
            message: format!(
                "`{}` is reserved for the organization's own scope, which is created \
                 with the organization; choose another slug",
                axiam_core::models::tenant::ORGANIZATION_TENANT_SLUG
            ),
        }));
    }

    if let Some(refusal) = reject_reserved_metadata(req.metadata.as_ref()) {
        return Ok(refusal);
    }

    let input = CreateTenant {
        organization_id: path.org_id,
        name: req.name,
        slug: req.slug,
        // Always an ordinary tenant: `CreateTenant::kind` is
        // `skip_deserializing`, so a caller cannot ask for anything else, and
        // saying so explicitly here keeps that visible at the one call site
        // that matters.
        kind: TenantKind::Standard,
        metadata: req.metadata,
    };
    let tenant = state.tenant_repo.create(input).await?;

    // Auto-seed permissions for the new tenant so RBAC works immediately.
    seed_permissions(&state.db.current(), tenant.id, PERMISSION_REGISTRY)
        .await
        .map_err(|e| {
            tracing::error!(
                "Failed to seed permissions for new tenant {}: {}",
                tenant.id,
                e
            );
            AxiamApiError(AxiamError::Internal(
                "Failed to seed permissions for tenant".into(),
            ))
        })?;

    // …and its roles. Seeding permissions alone left the tenant holding a set
    // of actions with nothing to attach them to: no roles, no grants, no
    // assignments. The authorization engine filters every lookup by tenant, so
    // the first question anyone asked about the new tenant — including the
    // person who had just created it — resolved to `no roles assigned` and was
    // denied. A tenant nobody can administer is not a tenant.
    //
    // Not best-effort, unlike the permission seed's sibling failure paths
    // elsewhere: a tenant with permissions and no roles is exactly the
    // unreachable state this repairs, so failing here has to be visible rather
    // than leaving one behind for someone to find later.
    seed_default_roles(&state.db.current(), tenant.id, PERMISSION_REGISTRY)
        .await
        .map_err(|e| {
            tracing::error!(
                tenant_id = %tenant.id,
                error = %e,
                "Failed to seed default roles for new tenant"
            );
            AxiamApiError(AxiamError::Internal(
                "Failed to seed default roles for tenant".into(),
            ))
        })?;

    // Nothing is assigned to anyone here, deliberately. Organization-level
    // principals already reach this tenant — their global grants live in the
    // organization tenant and carry across by the rule in
    // `AuthorizationEngine::evaluate` — so fanning assignments out at creation
    // time would write rows that grant nothing new, would miss every
    // organization-level principal created afterwards, and would have to be
    // undone in every tenant to revoke. See
    // `claude_dev/organization-scope-design.md`.

    Ok(HttpResponse::Created().json(tenant))
}

/// `GET /api/v1/organizations/{org_id}/tenants`
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org_id}/tenants",
    tag = "tenants",
    params(
        ("org_id" = Uuid, Path, description = "Organization ID"),
        Pagination,
    ),
    responses(
        (status = 200, description = "List of tenants", body = inline(PaginatedResult<Tenant>)),
    ),
    security(("bearer" = []))
)]
pub async fn list<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<OrgPath>,
    query: web::Query<Pagination>,
) -> Result<HttpResponse, AxiamApiError> {
    // Authorization: only allow listing tenants under the caller's own org.
    //
    // Ahead of the permission check now, so a cross-organization caller still
    // gets "cannot access a different organization" rather than a reach message
    // about an organization that is not its own.
    if path.org_id != user.org_id {
        return Err(AxiamApiError(
            axiam_core::error::AxiamError::AuthorizationDenied {
                reason: "cannot access a different organization".into(),
                action: None,
                resource_id: None,
            },
        ));
    }

    // Reach first, because for a restricted principal it decides *where* the
    // permission question can be answered.
    //
    // `RequirePermission::check` asks in `user.tenant_id`, which with no tenant
    // selected is the organization's own reserved tenant. An organization-level
    // account restricted to particular tenants holds nothing there —
    // deliberately, and `axiam_authz`'s
    // `a_tenant_scoped_assignment_does_not_apply_in_the_organization_scope`
    // pins it — so the roster answered 403 and the filtering below, written for
    // exactly this principal, was unreachable. The account could not read the
    // one list that tells it which tenants it administers.
    //
    // Asked instead in a tenant it does reach, which is where it genuinely
    // holds `tenants:list`. One tenant is enough: a `tenant_scope` applies to a
    // whole assignment, so the same roles apply in every tenant it names and
    // each returns the same answer.
    let reachable = reachable_tenants(&user, state.get_ref(), path.org_id).await?;
    let home = state
        .tenant_repo
        .get_by_id(user.principal_tenant_id)
        .await?;
    let gate = RequirePermission::new("tenants:list", Uuid::nil());
    match reachable.as_deref() {
        // The restricted organization principal, and only it. The subject scope
        // is spelled out rather than taken from `user.subject_scope()`, which
        // reports `Tenant` unless the request named another tenant with
        // `X-Axiam-Tenant` — and this request names none. Taking it from there
        // would look for the caller's grants in `first`, where they do not
        // live, and deny for a second wrong reason.
        Some([first, ..]) if home.is_organization_scope() => {
            gate.check_subject_from(
                *first,
                SubjectScope::Organization { tenant_id: home.id },
                user.user_id,
                authz.get_ref().as_ref(),
            )
            .await?;
        }
        // Reaching nothing is nothing to list.
        Some([]) if home.is_organization_scope() => {
            return Err(AxiamApiError(
                axiam_core::error::AxiamError::AuthorizationDenied {
                    reason: "no roles assigned that reach any tenant of this organization".into(),
                    action: Some("tenants:list".into()),
                    resource_id: None,
                },
            ));
        }
        // Every other caller — an ordinary tenant principal, or an unrestricted
        // organization one — keeps the check exactly where it has always been.
        _ => gate.check(&user, authz.get_ref().as_ref()).await?,
    }

    // Only the tenants this caller can actually act on.
    //
    // `tenants:list` says the caller may see a tenant roster; it does not say
    // *which* roster. Before this, every principal holding it saw every tenant
    // of the organization — including a tenant administrator, whose reach is
    // one tenant, and a deliberately narrowed organization-level account, whose
    // reach is the few tenants it was given. Both were shown the whole list and
    // then refused when they touched anything in it.
    //
    // That is worse than a usability problem. The roster names every workspace
    // in the organization, their slugs and their creation dates; an
    // administrator of one tenant learning the shape of its siblings is a small
    // disclosure, but it is one the isolation boundary is supposed to prevent
    // and one nothing needed.
    //
    // The filter is applied here rather than in the repository because it is a
    // fact about the *caller*, not about the query — `list_by_organization` is
    // also what the organization's own administrator uses, unfiltered.
    let pagination = query.into_inner();
    let result = match reachable {
        None => {
            state
                .tenant_repo
                .list_by_organization(path.org_id, pagination)
                .await?
        }
        Some(ids) => page_of(collect_tenants(state.get_ref(), &ids).await?, &pagination),
    };
    Ok(HttpResponse::Ok().json(result))
}

/// The tenants `user` may act on within `org_id`, or `None` for "all of them".
///
/// Three answers, in the order they are decided:
///
/// * An **ordinary tenant principal** reaches exactly the tenant it lives in.
///   `resolve_active_tenant` refuses it any other, so a longer list would be a
///   list of tenants it cannot open.
/// * An **organization-level principal with tenant-scoped roles** reaches the
///   tenants those roles name.
/// * An **organization-level principal with unrestricted roles** reaches every
///   tenant of the organization — `None`, so the repository's own paginated
///   query is used unchanged.
async fn reachable_tenants<C: Connection + Clone>(
    user: &AuthenticatedUser,
    state: &AppState<C>,
    org_id: Uuid,
) -> Result<Option<Vec<Uuid>>, AxiamApiError> {
    let home = state
        .tenant_repo
        .get_by_id(user.principal_tenant_id)
        .await?;
    if !home.is_organization_scope() {
        // Its own tenant, and only if it is in the organization being listed —
        // which `list`'s own `org_id` check already established, but repeating
        // it here keeps this function correct on its own terms.
        return Ok(Some(
            (home.organization_id == org_id)
                .then_some(vec![home.id])
                .unwrap_or_default(),
        ));
    }

    match crate::handlers::org_scope::principal_tenant_reach(user, state).await? {
        axiam_core::models::role::TenantReach::Unrestricted => Ok(None),
        axiam_core::models::role::TenantReach::Restricted(tenants) => {
            Ok(Some(tenants.into_iter().collect()))
        }
    }
}

/// Load the named tenants, dropping any that no longer exist.
///
/// A tenant scope is a list of ids written when the assignment was made, and a
/// tenant can be deleted afterwards. A dangling id is not an error to report to
/// the caller — there is nothing they can do about it and the assignment is
/// still valid for the rest — so it is simply not listed.
async fn collect_tenants<C: Connection + Clone>(
    state: &AppState<C>,
    ids: &[Uuid],
) -> Result<Vec<Tenant>, AxiamApiError> {
    let mut tenants = Vec::with_capacity(ids.len());
    for id in ids {
        if let Ok(tenant) = state.tenant_repo.get_by_id(*id).await {
            tenants.push(tenant);
        }
    }
    // The repository lists by name; a filtered list that ordered differently
    // would make the same tenants appear to move when a restriction is applied.
    tenants.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(tenants)
}

/// Apply `pagination` to an already-materialised list.
///
/// `total` counts the whole reachable set rather than the page, so the pager
/// belongs to the result set it is paging — the same contract
/// [`Pagination`](axiam_core::repository::Pagination) states for the
/// repository-side queries.
fn page_of(tenants: Vec<Tenant>, pagination: &Pagination) -> PaginatedResult<Tenant> {
    let filtered: Vec<Tenant> = match pagination.search.as_deref() {
        Some(term) if !term.trim().is_empty() => {
            let needle = term.trim().to_lowercase();
            tenants
                .into_iter()
                .filter(|t| {
                    t.name.to_lowercase().contains(&needle)
                        || t.slug.to_lowercase().contains(&needle)
                        || t.id.to_string().contains(&needle)
                })
                .collect()
        }
        _ => tenants,
    };
    let total = filtered.len() as u64;
    let items = filtered
        .into_iter()
        .skip(pagination.offset as usize)
        .take(pagination.limit as usize)
        .collect();
    PaginatedResult {
        items,
        total,
        offset: pagination.offset,
        limit: pagination.limit,
    }
}

/// `GET /api/v1/organizations/{org_id}/tenants/{tenant_id}`
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org_id}/tenants/{tenant_id}",
    tag = "tenants",
    params(
        ("org_id" = Uuid, Path, description = "Organization ID"),
        ("tenant_id" = Uuid, Path, description = "Tenant ID"),
    ),
    responses(
        (status = 200, description = "Tenant found", body = Tenant),
        (status = 403, description = "The caller is not an organization-level principal, or \
                                      one whose reach does not cover the tenant, or lacks \
                                      `tenants:get`"),
        (status = 404, description = "Tenant not found"),
    ),
    security(("bearer" = []))
)]
pub async fn get<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<TenantPath>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("tenants:get", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;

    // Authorization: reject cross-org probing before touching the DB.
    if path.org_id != user.org_id {
        return Err(AxiamApiError(
            axiam_core::error::AxiamError::AuthorizationDenied {
                reason: "cannot access a different organization".into(),
                action: None,
                resource_id: None,
            },
        ));
    }

    // SA-02 (N9): the path names a tenant, and `org_id == user.org_id` is
    // passed by every principal of the organization — a tenant administrator
    // read its siblings' records here. The caller must be an organization
    // principal whose reach covers the named tenant. (An ordinary tenant
    // principal still sees its own tenant through the reach-filtered `list`.)
    crate::handlers::org_scope::require_organization_principal_for_tenant(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        path.tenant_id,
        "tenants:get",
        crate::handlers::org_scope::TenantAction::Read,
    )
    .await?;

    let tenant = state.tenant_repo.get_by_id(path.tenant_id).await?;
    if tenant.organization_id != path.org_id {
        return Err(AxiamError::NotFound {
            entity: "Tenant".into(),
            id: path.tenant_id.to_string(),
        }
        .into());
    }
    Ok(HttpResponse::Ok().json(tenant))
}

/// `PUT /api/v1/organizations/{org_id}/tenants/{tenant_id}`
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org_id}/tenants/{tenant_id}",
    tag = "tenants",
    params(
        ("org_id" = Uuid, Path, description = "Organization ID"),
        ("tenant_id" = Uuid, Path, description = "Tenant ID"),
    ),
    request_body = UpdateTenant,
    responses(
        (status = 422, description = "`reserved_metadata_key`: the metadata uses a key the server reserves"),
        (status = 200, description = "Tenant updated", body = Tenant),
        (status = 404, description = "Tenant not found"),
    ),
    security(("bearer" = []))
)]
pub async fn update<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<TenantPath>,
    body: web::Json<UpdateTenant>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("tenants:update", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    // Organization-level action: the caller must live in the organization
    // scope, not merely belong to the organization. See `handlers::org_scope`.
    crate::handlers::org_scope::require_organization_principal(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        "tenants:update",
    )
    .await?;

    // Authorization: reject cross-org probing before touching the DB.
    if path.org_id != user.org_id {
        return Err(AxiamApiError(
            axiam_core::error::AxiamError::AuthorizationDenied {
                reason: "cannot access a different organization".into(),
                action: None,
                resource_id: None,
            },
        ));
    }

    let existing = state.tenant_repo.get_by_id(path.tenant_id).await?;
    if existing.organization_id != path.org_id {
        return Err(AxiamError::NotFound {
            entity: "Tenant".into(),
            id: path.tenant_id.to_string(),
        }
        .into());
    }
    let body = body.into_inner();
    // SA-13 (OD-13b): a suspended tenant's record changes only its status —
    // the un-suspend, `{"status": "Active"}` on its own. A body that also
    // renames it, re-slugs it or rewrites its metadata is refused whole, with
    // or without `X-Axiam-Tenant`, rather than half-applied: it waits until the
    // tenant is active again. (The extractor admits this request through the
    // header for the same reason: it is the one write a suspended tenant takes.)
    if !axiam_core::models::tenant::tenant_accepts_principals(&existing)
        && (body.name.is_some() || body.slug.is_some() || body.metadata.is_some())
    {
        return Err(AxiamError::TenantSuspended.into());
    }
    if let Some(refusal) = reject_reserved_metadata(body.metadata.as_ref()) {
        return Ok(refusal);
    }
    let suspends = body.status == Some(TenantStatus::Suspended);
    // SA-13 (OD-13a): the organization's own tenant is never suspended — 409,
    // before the revocation below touches anything. The repository's status
    // write refuses it too, for any other caller.
    if suspends && existing.is_organization_scope() {
        return Err(AxiamError::OrganizationTenantNotSuspendable.into());
    }
    // SA-13 (N16, D-3): suspending a tenant refuses its principals at every
    // door (`tenant_accepts_principals`) and revokes what they hold. Nothing
    // is revoked before the status write succeeds (QR1-5): that write can
    // still fail (a slug another tenant holds, for example), and a failed
    // suspend must leave an active tenant's users signed in.
    //
    // The status write itself revokes every session and refresh token of the
    // tenant in its own transaction, atomically with the status. The session
    // ids are read first (a read, no revocation) only so they can be published
    // to the revocation feed afterwards, which the transaction does not do;
    // then the repositories' own passes drop the validity cache and catch a
    // session or token written after the commit. A session written between
    // the read and the commit is revoked by the transaction itself but is not
    // published to the feed, which never saw it; the per-request tenant check
    // at every door refuses it all the same. A failure
    // after the commit leaves the tenant suspended and revoked, and repeating
    // the PUT repeats the passes. Its data stays, and the caller — an
    // organization principal, whose own tenant this is not — keeps reading it
    // and can set it back to `Active`; sign-in then needs a new session.
    let revoked_sessions = if suspends {
        state
            .session_repo
            .tenant_session_ids_for_feed(path.tenant_id)
            .await?
    } else {
        Vec::new()
    };
    let tenant = state.tenant_repo.update(path.tenant_id, body).await?;
    if suspends {
        state
            .session_repo
            .publish_session_revocations(&revoked_sessions)
            .await;
        state
            .session_repo
            .invalidate_tenant_sessions(path.tenant_id)
            .await?;
        state
            .refresh_token_repo
            .revoke_all_for_tenant(path.tenant_id)
            .await?;
    }
    Ok(HttpResponse::Ok().json(tenant))
}

/// `DELETE /api/v1/organizations/{org_id}/tenants/{tenant_id}`
///
/// #523 (D-4): the tenant is tombstoned and its sessions, refresh tokens,
/// certificates and signing CAs are revoked before the `204` (R1W1-01: the
/// certificates go on their issuers' revocation lists and stay there until they
/// expire); its data is purged afterwards by the cleanup job's `tenant_purge`
/// sweep, on the cleanup interval.
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org_id}/tenants/{tenant_id}",
    tag = "tenants",
    params(
        ("org_id" = Uuid, Path, description = "Organization ID"),
        ("tenant_id" = Uuid, Path, description = "Tenant ID"),
    ),
    responses(
        (status = 204, description = "Tenant deleted: it is gone from every read and \
            sign-in at once, its sessions, refresh tokens, certificates and signing CAs are \
            revoked, and its data is purged by the cleanup job"),
        (status = 404, description = "Tenant not found"),
        (status = 409, description = "The tenant is the organization's own scope, which \
            holds every organization principal and ends only with the organization (DELETE \
            /api/v1/organizations/{org_id}); or its audit trail was not exported first: no \
            audit-export receipt less than 6 hours old exists, or the newest receipt claims \
            to cover rows written after itself, which no export writes (R101W3-03). Nothing \
            has changed; export again with POST \
            /api/v1/organizations/{org_id}/tenants/{tenant_id}/audit-export and retry"),
    ),
    security(("bearer" = []))
)]
pub async fn delete<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<TenantPath>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("tenants:delete", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    // Organization-level action: the caller must live in the organization
    // scope, not merely belong to the organization. See `handlers::org_scope`.
    crate::handlers::org_scope::require_organization_principal(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        "tenants:delete",
    )
    .await?;

    // Authorization: reject cross-org probing before touching the DB.
    if path.org_id != user.org_id {
        return Err(AxiamApiError(
            axiam_core::error::AxiamError::AuthorizationDenied {
                reason: "cannot access a different organization".into(),
                action: None,
                resource_id: None,
            },
        ));
    }

    let existing = state.tenant_repo.get_by_id(path.tenant_id).await?;
    if existing.organization_id != path.org_id {
        return Err(AxiamError::NotFound {
            entity: "Tenant".into(),
            id: path.tenant_id.to_string(),
        }
        .into());
    }

    // Wave-4 review of SB-13 (M1): the organization's own scope holds every
    // organization principal, the caller included. Tombstoning it here would
    // leave nobody able to delete the organization or revoke its CAs, and the
    // anchors would stay trusted. It ends only with the organization
    // (`organizations::delete`). Refused before anything changes; the
    // repository refuses it again inside the tombstone's transaction.
    if existing.is_organization_scope() {
        return Err(AxiamError::Conflict {
            reason: axiam_db::repository::ORGANIZATION_SCOPE_NOT_DELETABLE.into(),
        }
        .into());
    }

    // T-118: refuse unless the trail about to be destroyed was exported
    // recently. Checked BEFORE the delete, so a refusal leaves the tenant
    // exactly as it was.
    let now = Utc::now();
    let Some((receipt_id, exported_at, exported_through)) =
        recent_export_receipt(state.get_ref(), path.tenant_id, now).await?
    else {
        return Err(AxiamError::Conflict {
            reason: format!(
                "deleting this tenant destroys its audit trail. Export it first with \
                 POST /api/v1/organizations/{}/tenants/{}/audit-export, then retry \
                 within {AUDIT_EXPORT_MAX_AGE_HOURS} hours.",
                path.org_id, path.tenant_id
            ),
        }
        .into());
    };
    // R101W3-03 (#637): an export starts before its receipt is written, so an
    // honest receipt covers rows up to a time no later than its own datastore
    // timestamp. One that claims to cover rows written after it was not written
    // by the export, and its `exported_through` would set how much of the trail
    // the purge deletes: refused, with the same `409` as no receipt, before
    // anything changes. (The purge clamps to the receipt's timestamp too.)
    if exported_through.is_some_and(|through| through > exported_at) {
        return Err(AxiamError::Conflict {
            reason: format!(
                "the newest audit export receipt of this tenant claims to cover rows written \
                 after it, which no export writes. Export again with \
                 POST /api/v1/organizations/{}/tenants/{}/audit-export, then retry within \
                 {AUDIT_EXPORT_MAX_AGE_HOURS} hours.",
                path.org_id, path.tenant_id
            ),
        }
        .into());
    }

    // #523 (P23W2-04, D-4): revoke, tombstone — the erasure's order, its first
    // step in the request. The tenant's sessions go first, through the
    // repository that publishes them to the revocation feed and drops them from
    // the validity cache, then its refresh tokens; so its last session can no
    // longer refresh and its access tokens fail the per-request session check.
    // A failure here leaves the tenant live and the DELETE retryable. The
    // tombstone then takes the tenant out of every read path, revoking once
    // more in the same transaction (a sign-in that raced the first pass).
    state
        .session_repo
        .invalidate_tenant_sessions(path.tenant_id)
        .await?;
    state
        .refresh_token_repo
        .revoke_all_for_tenant(path.tenant_id)
        .await?;
    // R1W1-01: and its certificates, then its signing CAs — leaves first, so a
    // `vault_pki` leaf is forwarded to Vault while its issuer is still there to
    // take it. A deleted tenant's certificates go on their issuers' revocation
    // lists, through the same paths a single revocation takes; the purge then
    // keeps each revoked, unexpired row until it expires, so the lists keep
    // naming them after the tenant is gone. Each signing CA its parent signed
    // through Vault goes on the parent's list there too (#612). A Vault forward
    // that did not complete here is retried by the cleanup job's sweep.
    //
    // Wave-4 review (L2): the organization's active trust anchors before the
    // revocations, so a signing CA of this tenant that was one leaves the live
    // listener below.
    let anchors_before =
        crate::handlers::ca_certificates::organization_anchor_ids(state.get_ref(), path.org_id)
            .await;
    let certificates = state.pki.cert_service.revoke_tenant(path.tenant_id).await?;
    let signing_cas = state
        .pki
        .ca_service
        .revoke_tenant_cas(path.org_id, path.tenant_id)
        .await?;
    state.tenant_repo.delete(path.tenant_id).await?;
    // This replica stops serving the tenant from memory at once: the refresh
    // path's organization mapping and any session the second pass removed.
    state.tenant_org_cache.invalidate(path.tenant_id);
    if let Some(cache) = state.session_repo.validation_cache() {
        cache.invalidate_tenant(path.tenant_id);
    }
    crate::handlers::ca_certificates::reload_anchors_if_changed(
        state.get_ref(),
        path.org_id,
        anchors_before,
        "tenant deleted",
    )
    .await;

    // The tenant's own audit entries the export holds are removed by the
    // cleanup job's `tenant_purge` sweep with the rest of its data (T-118);
    // the ones written after the export — the receipt just checked among them
    // — stay for the retention sweep (R1W1-04). This record goes to the SYSTEM
    // log (nil tenant), which the purge never touches, and it is where the
    // purge reads `audit_exported_through` from: the instant the export
    // covered up to, and so the newest audit row the purge may delete. Without
    // it the purge deletes no audit row at all. Written through
    // the dead-lettering sink for the same reason the erasure records are:
    // this is the last chance to record it, and a transient datastore failure
    // must not be how it gets lost.
    write_audit_with_dead_letter(
        &state.audit_repo,
        CreateAuditLogEntry {
            tenant_id: Uuid::nil(),
            actor_id: user.user_id,
            actor_type: ActorType::User,
            action: TENANT_DELETED_ACTION.to_string(),
            resource_id: Some(path.tenant_id),
            outcome: AuditOutcome::Success,
            ip_address: None,
            metadata: Some(serde_json::json!({
                "organization_id": path.org_id,
                "tenant_slug": existing.slug,
                "audit_export_receipt_id": receipt_id,
                "audit_exported_at": exported_at,
                "audit_exported_through": exported_through,
                "certificates_revoked": certificates.revoked,
                "vault_revocations_pending": certificates.vault_pending,
                "signing_cas_revoked": signing_cas.revoked,
                // #612: of those, the ones the parent's list in Vault does not
                // name yet; the cleanup job's sweep forwards them.
                "signing_ca_vault_revocations_pending": signing_cas.vault_pending,
            })),
            // SA-02 (N1): the deleted tenant's organization, as its record had
            // it, so the system log shows this row to that organization only.
            organization_id: Some(existing.organization_id),
        },
    )
    .await;

    Ok(HttpResponse::NoContent().finish())
}

/// `POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/audit-export`
///
/// Streams the tenant's complete audit trail as newline-delimited JSON, one
/// [`axiam_core::models::audit::AuditLogEntry`] per line, newest first, and
/// records the export in that tenant's audit log — which is what
/// [`delete`] then requires (T-118).
///
/// The last line is not an entry but a manifest object carrying
/// `record_count`, the SHA-256 `digest` over the entry lines that precede it,
/// and `receipt_id` — the id of the audit entry this export wrote. An archive
/// can therefore be tied back to the receipt that authorised the deletion, and
/// re-hashing the file proves it is the export the receipt describes.
///
/// `POST` rather than `GET`: it is not safe and not idempotent — every call
/// appends a receipt.
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org_id}/tenants/{tenant_id}/audit-export",
    tag = "tenants",
    params(
        ("org_id" = Uuid, Path, description = "Organization ID"),
        ("tenant_id" = Uuid, Path, description = "Tenant ID"),
    ),
    responses(
        (status = 200, description = "Newline-delimited audit entries, then a \
             manifest line", content_type = "application/x-ndjson"),
        (status = 403, description = "The caller is not an organization-level principal, or \
                                      one whose reach does not cover the tenant, or lacks \
                                      `tenants:export_audit`"),
        (status = 404, description = "Tenant not found"),
    ),
    security(("bearer" = []))
)]
pub async fn export_audit<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<TenantPath>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("tenants:export_audit", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;

    // Authorization: reject cross-org probing before touching the DB.
    if path.org_id != user.org_id {
        return Err(AxiamApiError(AxiamError::AuthorizationDenied {
            reason: "cannot access a different organization".into(),
            action: None,
            resource_id: None,
        }));
    }

    // SA-02 (N9): the export streams the named tenant's whole trail and writes
    // a receipt into it. Neither the permission (seeded to every ordinary
    // tenant's admins) nor the org check above binds the path tenant to the
    // caller; this does — an organization principal whose reach covers it.
    crate::handlers::org_scope::require_organization_principal_for_tenant(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        path.tenant_id,
        "tenants:export_audit",
        // OD-13c: the export reads the trail (its receipt is the audit of
        // that read), so it stays open on a suspended tenant.
        crate::handlers::org_scope::TenantAction::Read,
    )
    .await?;

    let existing = state.tenant_repo.get_by_id(path.tenant_id).await?;
    if existing.organization_id != path.org_id {
        return Err(AxiamError::NotFound {
            entity: "Tenant".into(),
            id: path.tenant_id.to_string(),
        }
        .into());
    }

    audit_export_response(state.audit_repo.clone(), path.tenant_id, user.user_id).await
}

/// The export itself, over any audit repository: the bound is read from the
/// repository's datastore, the rows are paged up to it, and the receipt is
/// appended last. Split from [`export_audit`] so that a test can put a
/// repository behind it whose clock differs from the application host's.
pub(crate) async fn audit_export_response<R>(
    audit_repo: R,
    tenant_id: Uuid,
    actor_id: Uuid,
) -> Result<HttpResponse, AxiamApiError>
where
    R: AuditLogRepository + Clone + Send + Sync + 'static,
{
    // Fix the upper bound of the export at the moment it starts. Without it,
    // rows appended while the stream is draining would shift the offsets of
    // every page after them and the export would skip entries.
    //
    // The bound is the DATASTORE's clock, not this host's (R101W3-07, #640):
    // `audit_log.timestamp` is stamped by the datastore, so a bound read from
    // an application host whose clock leads it by δ would reach δ past the
    // datastore's present, claim rows stamped in (t0 - δ, bound] that were
    // appended during the stream and never paged, and — the purge deleting up
    // to `exported_through` — delete them unexported. Taken here, before the
    // first page is read, and the receipt below appended after the last, the
    // receipt's own stamp is never earlier than the bound it records, which is
    // what `delete` requires of it.
    let started_at = audit_repo.datastore_now().await?;

    let stream = futures::stream::unfold(
        ExportPhase::Rows {
            offset: 0,
            count: 0,
            hasher: Sha256::new(),
        },
        move |phase| {
            let audit_repo = audit_repo.clone();
            async move {
                match phase {
                    ExportPhase::Rows {
                        offset,
                        count,
                        mut hasher,
                    } => {
                        let page = audit_repo
                            .list(
                                tenant_id,
                                AuditLogFilter {
                                    to: Some(started_at),
                                    ..Default::default()
                                },
                                Pagination {
                                    offset,
                                    limit: AUDIT_EXPORT_PAGE_SIZE,
                                    search: None,
                                },
                            )
                            .await;
                        let page = match page {
                            Ok(page) => page,
                            Err(e) => {
                                tracing::error!(
                                    error = %e,
                                    %tenant_id,
                                    "tenants: audit export failed mid-stream"
                                );
                                // Ending the body with an error truncates the
                                // transfer, so the caller sees a failure rather
                                // than a short file that looks complete. No
                                // receipt is written, so `delete` still refuses.
                                return Some((
                                    Err(actix_web::error::ErrorInternalServerError(
                                        "audit export failed",
                                    )),
                                    ExportPhase::Done,
                                ));
                            }
                        };

                        if page.items.is_empty() {
                            let digest = hex::encode(hasher.finalize());
                            return Some((
                                Ok(web::Bytes::new()),
                                ExportPhase::Manifest { count, digest },
                            ));
                        }

                        let fetched = page.items.len() as u64;
                        let mut chunk = String::new();
                        for entry in &page.items {
                            match serde_json::to_string(entry) {
                                Ok(line) => {
                                    chunk.push_str(&line);
                                    chunk.push('\n');
                                }
                                Err(e) => {
                                    tracing::error!(
                                        error = %e,
                                        %tenant_id,
                                        "tenants: audit entry could not be serialized"
                                    );
                                    return Some((
                                        Err(actix_web::error::ErrorInternalServerError(
                                            "audit export failed",
                                        )),
                                        ExportPhase::Done,
                                    ));
                                }
                            }
                        }
                        hasher.update(chunk.as_bytes());
                        Some((
                            Ok(web::Bytes::from(chunk)),
                            ExportPhase::Rows {
                                offset: offset + fetched,
                                count: count + fetched,
                                hasher,
                            },
                        ))
                    }

                    ExportPhase::Manifest { count, digest } => {
                        // The receipt is written HERE — after the last row has
                        // been handed to the client — so that an export which
                        // dies half way leaves nothing behind that would let a
                        // tenant be deleted.
                        let receipt = audit_repo
                            .append(CreateAuditLogEntry {
                                tenant_id,
                                actor_id,
                                actor_type: ActorType::User,
                                action: AUDIT_EXPORT_ACTION.to_string(),
                                resource_id: Some(tenant_id),
                                outcome: AuditOutcome::Success,
                                ip_address: None,
                                metadata: Some(serde_json::json!({
                                    "record_count": count,
                                    "digest": format!("sha256:{digest}"),
                                    "exported_through": started_at,
                                })),
                                organization_id: None,
                            })
                            .await;
                        let receipt = match receipt {
                            Ok(entry) => entry,
                            Err(e) => {
                                tracing::error!(
                                    error = %e,
                                    %tenant_id,
                                    "tenants: audit export receipt could not be written"
                                );
                                // Without a receipt the export did not happen as
                                // far as `delete` is concerned, so the caller
                                // must be told rather than handed a manifest
                                // that claims otherwise.
                                return Some((
                                    Err(actix_web::error::ErrorInternalServerError(
                                        "audit export receipt could not be written",
                                    )),
                                    ExportPhase::Done,
                                ));
                            }
                        };

                        let manifest = serde_json::json!({
                            "axiam_export": "tenant_audit",
                            "tenant_id": tenant_id,
                            "exported_by": actor_id,
                            "exported_through": started_at,
                            "record_count": count,
                            "digest": format!("sha256:{digest}"),
                            "receipt_id": receipt.id,
                            "receipt_valid_for_hours": AUDIT_EXPORT_MAX_AGE_HOURS,
                        });
                        Some((
                            Ok(web::Bytes::from(format!("{manifest}\n"))),
                            ExportPhase::Done,
                        ))
                    }

                    ExportPhase::Done => None,
                }
            }
        },
    );

    let filename = format!(
        "axiam-audit-{tenant_id}-{}.ndjson",
        started_at.format("%Y%m%dT%H%M%SZ")
    );
    Ok(HttpResponse::Ok()
        .content_type("application/x-ndjson")
        .insert_header((
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        ))
        .streaming(Box::pin(stream)))
}
