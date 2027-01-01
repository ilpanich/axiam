//! Authorization check endpoints (FND-04).
//!
//! Exposes `POST /api/v1/authz/check` (single) and
//! `POST /api/v1/authz/check/batch` so the TypeScript browser SDK and
//! other REST-only clients can evaluate permissions without a gRPC channel.
//!
//! Both endpoints delegate to the **same** `AuthzChecker::check_access`
//! path as the gRPC `AuthorizationService` (D-08). Identity is derived
//! exclusively from the verified JWT (`user.tenant_id`, `user.subject_id`);
//! no identity field is accepted from the request body.
//!
//! The `subject_id` field in the body enables cross-subject ("check-as")
//! queries. Callers must hold the `authz:check_as` permission (T-15-01).
//! Every cross-subject query is written to the append-only audit log before
//! returning, regardless of the engine's decision (T-15-04, D-06).

use actix_web::{HttpResponse, web};
use axiam_authz::types::{AccessDecision, AccessRequest, SubjectScope};
use axiam_core::error::AxiamError;
use axiam_core::limits::{MAX_BATCH_CHECK_ITEMS, check_name_len};
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::repository::AuditLogRepository;
use axiam_db::SurrealAuditLogRepository;
use serde::{Deserialize, Serialize};
use surrealdb::Connection;
use uuid::Uuid;

use crate::authz::{AuthzChecker, AuthzData, RequirePermission};
use crate::error::AxiamApiError;
use crate::extractors::auth::AuthenticatedPrincipal;
use crate::extractors::body::DeferredJson;
use crate::read_or_return;
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Request / response schemas
// ---------------------------------------------------------------------------

/// Body for a single authorization check.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CheckAccessBody {
    /// The action to check (e.g. `"users:get"`). At most 256 bytes of UTF-8.
    #[schema(max_length = 256)]
    pub action: String,
    /// The resource UUID the action targets.
    pub resource_id: Uuid,
    /// Optional scope for sub-resource granularity. At most 256 bytes of UTF-8.
    #[schema(max_length = 256)]
    pub scope: Option<String>,
    /// Subject to check on behalf of.
    ///
    /// When `Some`, the caller must hold `authz:check_as` (T-15-01).
    /// When `None`, the check is performed for the authenticated caller.
    pub subject_id: Option<Uuid>,
}

/// Result of a single authorization check.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CheckAccessResponse {
    /// Whether access was granted.
    pub allowed: bool,
    /// Engine-provided deny reason (T-15-02: generic string only, no resource-structure hints).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// B1: machine-readable decision reason — `allowed`, `no_grant`, or
    /// `denied_by_rule` (SDK contract §11).
    ///
    /// Both refusals still return `allowed: false` and still map to 403, so a
    /// client that reads only `allowed` is unaffected. The distinction matters
    /// to the person on the other end: `no_grant` means "ask an admin for
    /// access", `denied_by_rule` means "an admin has already decided" — and a
    /// UI that cannot tell them apart sends users to raise tickets that will
    /// be refused.
    ///
    /// T-15-02 still holds: this is a fixed, closed vocabulary of three
    /// values. It says which *kind* of decision was made, never which rule
    /// made it or where in the resource tree it sits.
    pub reason_code: String,
}

/// Body for a batch authorization check. At most 100 checks; each `action` and
/// `scope` is at most 256 bytes.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct BatchCheckAccessBody {
    /// Ordered list of checks to evaluate. At most 100.
    #[schema(max_items = 100)]
    pub checks: Vec<CheckAccessBody>,
}

/// Result of a batch authorization check.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct BatchCheckAccessResponse {
    /// Ordered results — same length and order as the input `checks`.
    pub results: Vec<CheckAccessResponse>,
}

// ---------------------------------------------------------------------------
// Helper
// ---------------------------------------------------------------------------

fn decision_to_response(decision: AccessDecision) -> CheckAccessResponse {
    CheckAccessResponse {
        allowed: decision.is_allowed(),
        // T-15-02: reason is the engine's generic string — no structural hints
        // added, for either kind of refusal.
        reason: match &decision {
            AccessDecision::Allow => None,
            _ => Some(decision.reason().to_string()),
        },
        reason_code: decision.reason_code().to_string(),
    }
}

/// F-02: refused before the `authz:check_as` read and its audit row.
fn check_lengths(check: &CheckAccessBody) -> Result<(), AxiamApiError> {
    check_name_len("action", &check.action)?;
    if let Some(scope) = &check.scope {
        check_name_len("scope", scope)?;
    }
    Ok(())
}

/// Append an authz.check_as audit entry, fire-and-forget (legally significant).
///
/// Failures are logged at `error!` level but never propagated — the audit trail
/// must not block the caller response (T-15-04).
async fn append_check_as_audit<C: Connection + Clone>(
    audit_repo: &SurrealAuditLogRepository<C>,
    tenant_id: Uuid,
    actor_id: Uuid,
    actor_type: ActorType,
    queried_subject: Uuid,
    resource_id: Uuid,
) {
    if let Err(e) = audit_repo
        .append(CreateAuditLogEntry {
            tenant_id,
            actor_id,
            // §17.2 residual 1: these endpoints now also serve machine
            // callers, so the actor type follows the principal rather than
            // being hardcoded — a device must not be recorded as a User in a
            // legally significant trail.
            actor_type,
            action: "authz.check_as".into(),
            resource_id: Some(resource_id),
            outcome: AuditOutcome::Success,
            ip_address: None,
            metadata: Some(serde_json::json!({
                "queried_subject": queried_subject.to_string()
            })),
            organization_id: None,
        })
        .await
    {
        tracing::error!(
            error = %e,
            %tenant_id,
            %actor_id,
            %queried_subject,
            "authz_check: failed to write authz.check_as audit log (legally significant)"
        );
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `POST /api/v1/authz/check`
///
/// Evaluate a single authorization check for the authenticated caller (or, if
/// the caller holds `authz:check_as`, for an arbitrary subject).
///
/// `tenant_id` is always taken from the JWT — it cannot be supplied in the body.
#[utoipa::path(
    post,
    path = "/api/v1/authz/check",
    tag = "authz",
    request_body = CheckAccessBody,
    responses(
        (status = 200, description = "Authorization decision", body = CheckAccessResponse),
        (status = 400, description = "An action or scope above 256 bytes"),
        (status = 403, description = "Forbidden — caller lacks authz:check_as for subject_id override"),
        (status = 401, description = "Unauthenticated"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn check_access<C: Connection + Clone>(
    user: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<CheckAccessBody>,
) -> Result<HttpResponse, AxiamApiError> {
    let body = read_or_return!(body).into_inner();
    check_lengths(&body)?;
    let resource_id = body.resource_id;

    // T-15-01: subject_id override requires authz:check_as; T-15-03: tenant_id
    // is always resolved from the caller's token and the active-tenant header,
    // never from the body.
    //
    // The guard reads the caller's OWN grants, so it goes through
    // `subject_scope()` — an organization-level administrator's roles live in
    // the organization's tenant, not in the one being acted upon, and
    // `check_subject`'s fixed `SubjectScope::Tenant` would look for them in the
    // wrong place and refuse a caller that does hold the permission.
    let effective_subject = if let Some(sid) = body.subject_id {
        RequirePermission::new("authz:check_as", user.tenant_id)
            .check_subject_from(
                user.tenant_id,
                user.subject_scope(),
                user.subject_id,
                authz.get_ref().as_ref(),
            )
            .await?;
        // T-15-04: audit every cross-subject query before returning.
        append_check_as_audit(
            &state.audit_repo,
            user.tenant_id,
            user.subject_id,
            user.actor_type(),
            sid,
            resource_id,
        )
        .await;
        sid
    } else {
        user.subject_id
    };

    let access_req = AccessRequest {
        // The tenant being acted upon — the one the admin UI has selected, for
        // an organization-level caller. Reading the caller's own tenant here
        // evaluated every preview against the organization's tenant, where the
        // subject has no assignments at all: the answer was `no roles assigned`
        // however correct the rule set was.
        tenant_id: user.tenant_id,
        // Whose grants to read, and from where. A checked-as subject is an
        // ordinary member of the tenant being acted upon, so `Tenant`. The
        // caller checking their own access keeps their own scope, which for an
        // organization-level principal names the tenant their roles live in.
        subject_scope: if body.subject_id.is_some() {
            SubjectScope::Tenant
        } else {
            user.subject_scope()
        },
        subject_id: effective_subject,
        action: body.action,
        resource_id,
        scope: body.scope,
    };

    let decision = authz
        .check_access(&access_req)
        .await
        .map_err(AxiamApiError::from)?;

    Ok(HttpResponse::Ok().json(decision_to_response(decision)))
}

/// `POST /api/v1/authz/check/batch`
///
/// Evaluate an ordered list of authorization checks.  Returns results in the
/// same order and length as the input `checks` array.
///
/// If **any** check in the batch includes a `subject_id`, the caller must hold
/// `authz:check_as` — the permission is verified once up front (not per item).
#[utoipa::path(
    post,
    path = "/api/v1/authz/check/batch",
    tag = "authz",
    request_body = BatchCheckAccessBody,
    responses(
        (status = 200, description = "Ordered batch of authorization decisions", body = BatchCheckAccessResponse),
        (status = 400, description = "More than 100 checks, or an action or scope above 256 bytes"),
        (status = 403, description = "Forbidden — caller lacks authz:check_as for subject_id override"),
        (status = 401, description = "Unauthenticated"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn batch_check_access<C: Connection + Clone>(
    user: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<BatchCheckAccessBody>,
) -> Result<HttpResponse, AxiamApiError> {
    let body = read_or_return!(body).into_inner();

    // F-10, H-127: the whole batch is refused before anything is read.
    if body.checks.len() > MAX_BATCH_CHECK_ITEMS {
        return Err(AxiamError::Validation {
            message: format!("a batch holds at most {MAX_BATCH_CHECK_ITEMS} checks"),
        }
        .into());
    }
    body.checks.iter().try_for_each(check_lengths)?;

    // T-15-01: validate authz:check_as ONCE up front if any check uses subject_id override.
    // This is the batch's "reject the whole thing on a single bad item" gate
    // (T-27-12 analog) — it runs synchronously before any check_access fires.
    let has_override = body.checks.iter().any(|c| c.subject_id.is_some());
    if has_override {
        RequirePermission::new("authz:check_as", user.tenant_id)
            .check_subject_from(
                user.tenant_id,
                user.subject_scope(),
                user.subject_id,
                authz.get_ref().as_ref(),
            )
            .await?;
    }

    // D1: build the ordered AccessRequest list (resolving each item's effective
    // subject and writing the per-item check_as audit entry), then hand the
    // WHOLE batch to the engine's coalesced path in a single call. Same-subject
    // / same-resource items share their role-assignment + ancestor + grant
    // lookups instead of re-issuing them per item (the bench's batch shape).
    let checker: &dyn AuthzChecker = authz.get_ref().as_ref();
    let audit_repo_ref: &SurrealAuditLogRepository<C> = &state.audit_repo;
    let tenant_id = user.tenant_id;
    let actor_id = user.subject_id;
    let actor_kind = user.actor_type();
    // Same rule as the single check: a checked-as subject belongs to the tenant
    // being acted upon; the caller checking their own access keeps their own
    // scope.
    let caller_scope = user.subject_scope();

    let mut access_requests = Vec::with_capacity(body.checks.len());
    for check in body.checks {
        let resource_id = check.resource_id;
        let effective_subject = if let Some(sid) = check.subject_id {
            // T-15-04: audit each cross-subject item individually.
            append_check_as_audit(
                audit_repo_ref,
                tenant_id,
                actor_id,
                actor_kind.clone(),
                sid,
                resource_id,
            )
            .await;
            sid
        } else {
            actor_id
        };

        access_requests.push(AccessRequest {
            tenant_id,
            subject_scope: if check.subject_id.is_some() {
                SubjectScope::Tenant
            } else {
                caller_scope
            },
            subject_id: effective_subject,
            action: check.action,
            resource_id,
            scope: check.scope,
        });
    }

    let decisions = checker
        .check_access_batch(&access_requests)
        .await
        .map_err(AxiamApiError::from)?;

    let results = decisions.into_iter().map(decision_to_response).collect();

    Ok(HttpResponse::Ok().json(BatchCheckAccessResponse { results }))
}
