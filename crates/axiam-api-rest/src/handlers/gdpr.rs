//! GDPR Art. 15 (data export) and Art. 17 (erasure) REST endpoints.
//!
//! Endpoints:
//! - `POST /api/v1/account/export`  — enqueue an async data-export job (D-12)
//! - `GET  /api/v1/account/export/{token}` — single-use download link (D-13)
//! - `POST /api/v1/account/delete`  — request account erasure, cancellable for
//!   `privacy.deletion_grace_period_days` (30 by default) (D-07/D-08)
//! - `GET  /api/v1/auth/account/delete/cancel?token=<opaque>` — public cancel (D-09)

use std::future::Future;

use actix_web::{HttpResponse, web};
use axiam_core::at_rest::{Location, Stored};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::audit::{ActorType, AuditLogEntry, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::gdpr::CreateExportJob;
use axiam_core::models::mail::{MailType, OutboundMailMessage};
use axiam_core::repository::{
    AuditLogRepository, ExportJobRepository, TenantRepository, UserRepository,
};
use axiam_db::SurrealAuditLogRepository;
use axiam_db::repository::CancelOutcome;
use axiam_oauth2::ssf::SsfEvent;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use surrealdb::Connection;
use uuid::Uuid;

use crate::authz::{AuthzData, RequirePermission, is_own_resource, user_scope_tenant};
use crate::error::AxiamApiError;
use crate::extractors::auth::{AuthenticatedUser, ConsoleSignIn};
use crate::extractors::body::DeferredJson;
use crate::read_or_return;
use crate::ssf_emitter::{InitiatingEntity, with_cause};
use crate::state::AppState;
use axiam_authz::types::SubjectScope;

// ---------------------------------------------------------------------------
// Request types
// ---------------------------------------------------------------------------

/// Optional target for admin-acting-on-behalf requests.
#[derive(Debug, Deserialize)]
pub struct ExportRequest {
    /// The user whose data to export. Defaults to the authenticated user.
    pub user_id: Option<Uuid>,
}

/// Optional target for admin erasure requests.
#[derive(Debug, Deserialize)]
pub struct DeleteRequest {
    /// The user to erase. Defaults to the authenticated user.
    pub user_id: Option<Uuid>,
}

/// Query-string for the public cancel endpoint.
#[derive(Deserialize)]
pub struct CancelQuery {
    pub token: String,
}
axiam_core::redacted_debug!(CancelQuery);

/// Download token path parameter.
#[derive(Deserialize)]
pub struct DownloadPath {
    pub token: String,
}
axiam_core::redacted_debug!(DownloadPath);

/// Response bodies.
#[derive(Debug, Serialize)]
struct QueuedResponse {
    queued: bool,
}

#[derive(Debug, Serialize)]
struct ScheduledResponse {
    scheduled: bool,
}

#[derive(Debug, Serialize)]
struct CancelledResponse {
    cancelled: bool,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// SHA-256 hex of `raw_token`.
pub fn sha256_hex(raw: &str) -> String {
    let mut h = Sha256::new();
    h.update(raw.as_bytes());
    hex::encode(h.finalize())
}

/// Generate a cryptographically-random 256-bit (32-byte) cancel token,
/// hex-encoded as a 64-character string (CQ-B39).
///
/// Replaces the previous `Uuid::new_v4().to_string()` (128-bit) token.
fn generate_cancel_token() -> String {
    use rand::RngExt;
    let bytes: [u8; 32] = rand::rng().random();
    hex::encode(bytes)
}

/// D7 (REVOCATION, security critical): drop the account's cached decisions, for
/// a check reads its status (#1113).
///
/// A broadcast that could not be confirmed is logged and does not fail the
/// request: the status change is committed and cannot be asked for again. This
/// replica is flushed all the same, and the cache's TTL bounds the others.
async fn flush_decisions(authz: &AuthzData, tenant_id: Uuid, user_id: Uuid) {
    if let Err(error) = authz.invalidate_subject(tenant_id, user_id).await {
        tracing::error!(
            %tenant_id,
            %user_id,
            %error,
            "the decision-cache flush after a change of an account's status could not be \
             broadcast to the other replicas"
        );
    }
}

/// Record a GDPR request in the audit log. A refused append is dead-lettered,
/// never propagated.
///
/// Factored out of the individual GDPR handlers to eliminate the repeated
/// audit-append block pattern (CQ-B39).  An audit failure must not block the
/// user response, but a GDPR audit trail is legally significant (CQ-B31 /
/// T-12-01), so a record the datastore refuses goes to the dead-letter file and
/// the `axiam.audit.dlq` event through [`write_audit_with_dead_letter`], the
/// route the erasure records already take (P23W5-A8, T19.27).
async fn append_gdpr_audit<S: AuditWriteSink>(
    audit_sink: &S,
    tenant_id: Uuid,
    actor_id: Uuid,
    action: &str,
    resource_id: Option<Uuid>,
    metadata: Option<serde_json::Value>,
) {
    write_audit_with_dead_letter(
        audit_sink,
        CreateAuditLogEntry {
            tenant_id,
            actor_id,
            actor_type: ActorType::User,
            action: action.into(),
            resource_id,
            outcome: AuditOutcome::Success,
            ip_address: None,
            metadata,
            organization_id: None,
        },
    )
    .await;
}

// ---------------------------------------------------------------------------
// GDPR audit dead-letter queue (SECHRD-12 / T-24-61, T-24-62, D-02; P23W5-A8)
// ---------------------------------------------------------------------------

/// Environment variable naming the append-only dead-letter file for the GDPR
/// audit records (erasure, export and erasure requests, tenant deletion).
/// Intended to point at a mounted volume so the file survives container
/// restarts. The request-audit middleware's lost rows go to the same file
/// (T-108). Absent = the file sink is skipped for this event (the structured
/// tracing event sink, emitted ahead of the file, fires unconditionally on failure).
pub const GDPR_AUDIT_DLQ_FILE_ENV: &str = axiam_audit::dead_letter::DEAD_LETTER_FILE_ENV;

/// Injectable seam for the GDPR audit DB-write (SECHRD-12).
///
/// `SurrealAuditLogRepository<C>` is the production implementation (forwards
/// to [`AuditLogRepository::append`]); tests inject a failing double to drive
/// the dead-letter path in [`write_audit_with_dead_letter`] without a live
/// broken database. Defined here (not in `axiam-core::repository`) so it
/// stays out of the generic repository trait surface owned by another plan.
pub trait AuditWriteSink: Send + Sync {
    fn write(
        &self,
        entry: CreateAuditLogEntry,
    ) -> impl Future<Output = AxiamResult<AuditLogEntry>> + Send;
}

impl<C: Connection> AuditWriteSink for SurrealAuditLogRepository<C> {
    fn write(
        &self,
        entry: CreateAuditLogEntry,
    ) -> impl Future<Output = AxiamResult<AuditLogEntry>> + Send {
        self.append(entry)
    }
}

/// Write a GDPR audit record via `sink`. If the DB write fails, the record is
/// dead-lettered to BOTH an append-only local file AND a structured `tracing`
/// audit event (D-02), so a legally-significant event is never silently lost
/// to a transient DB failure (T-24-61).
///
/// The records that take this route: `gdpr.user_pseudonymized` (the cleanup
/// sweep), `tenants.deleted`, and the two request records
/// `gdpr.data_export_requested` and `gdpr.erasure_requested` (P23W5-A8).
///
/// Never propagates the DB error — the callers (the cleanup ticker, T-04-36,
/// and the request handlers, whose user-visible work is already done) must not
/// panic or abort on this failure path; the two dead-letter sinks ARE the
/// durability guarantee for this branch.
pub async fn write_audit_with_dead_letter<S: AuditWriteSink>(sink: &S, entry: CreateAuditLogEntry) {
    // When the event happened, for the dead-letter line (#595): the moment the
    // record was handed here, right after the action it records and before the
    // datastore write that may be refused — not when the file is appended.
    let occurred_at = Utc::now();
    let dlq_entry = entry.clone();
    if let Err(e) = sink.write(entry).await {
        tracing::error!(
            error = %e,
            tenant_id = %dlq_entry.tenant_id,
            action = %dlq_entry.action,
            "gdpr: audit DB-write failed — dead-lettering to append-only file + \
             structured event (legally significant, SECHRD-12)"
        );
        dead_letter_audit(dlq_entry, occurred_at, &e).await;
    }
}

/// Dead-letter a failed GDPR audit record to the two durable sinks (D-02).
///
/// The structured event is emitted FIRST, before the first `await` (R101W4-04,
/// #625). The file append is awaited, and a future dropped there — the cleanup
/// task's bounded join aborting the erasure's `gdpr.user_pseudonymized` write
/// (#598), the lease-loss cut, a handler dropped when its client goes — would
/// otherwise skip an event that does not depend on the file's result. Emitted
/// ahead of any suspension point, it cannot be skipped by a cancellation.
///
/// The file append runs on the runtime's blocking pool and is synced to the
/// device before it returns (#594): the handler awaits it, so a record that was
/// reported as dead-lettered is on disk, and no actix worker blocks on the file.
/// The blocking task runs to completion if its awaiter is dropped, so the file
/// sink needs no protection of its own from a cancellation.
///
/// Why the awaited write is not also spawned (#625): the callers are the cleanup
/// ticker and two request handlers, and the first is *meant* to be cut — its
/// bounded stop-join (#598) is what keeps a stop from waiting on a tenant purge
/// or an erasure. A detached `dead_letter_audit` would escape that join: no one
/// awaits it at shutdown. The event is what operators alert on and it needs no
/// task to survive. The file's own failure is logged inside the blocking task
/// (#690), so a write that fails after its awaiter was cut is still logged, with
/// the path and the I/O error; only the entry's metadata, which is in the file
/// alone, is then lost — recorded in the threat model beside the rest of T-108.
async fn dead_letter_audit(
    entry: CreateAuditLogEntry,
    occurred_at: DateTime<Utc>,
    db_error: &AxiamError,
) {
    // Sink 2 of D-02, emitted before sink 1: the structured `tracing` audit
    // event — the "audit syslog" sink (RESEARCH Assumption A4: satisfied by a
    // structured tracing JSON event captured by the container log driver, NOT a
    // literal syslog(3) socket; the distroless deployment has no local syslogd,
    // per 06-01 decisions). The fields are the ones operators' queries match.
    tracing::error!(
        target: "axiam.audit.dlq",
        tenant_id = %entry.tenant_id,
        actor_id = %entry.actor_id,
        action = %entry.action,
        resource_id = ?entry.resource_id,
        db_error = %db_error,
        "gdpr_audit_dlq"
    );

    // Sink 1: append-only local file on a mounted volume (T-24-62). Opened
    // with `.append(true)` — an existing file is never truncated/rewritten,
    // matching AXIAM's append-only audit posture. The line is the one the
    // request-audit worker's dead letters use (`axiam_audit::dead_letter`).
    // The path and the budget (the whole of it, the reserve above the request
    // rows' share included, R1W2-02) are read once, here; an invalid budget
    // failed the boot already.
    match axiam_audit::dead_letter::DeadLetterTarget::from_env() {
        Some(target) => {
            // A failed append is logged by the write itself (#690), inside the
            // blocking task, so the line survives a cut awaiter; the structured
            // event above has fired already.
            // The reason is the datastore refusing the write; its error text is
            // logged above and on the event, never written to the file.
            let record = axiam_audit::dead_letter::DeadLetterRecord::new(
                entry,
                occurred_at,
                axiam_audit::dead_letter::DeadLetterReason::DatastoreError,
            );
            let _ = axiam_audit::dead_letter::append_off_thread(target, record).await;
        }
        None => {
            tracing::warn!(
                env_var = GDPR_AUDIT_DLQ_FILE_ENV,
                "gdpr: audit dead-letter FILE sink skipped (env var not set); \
                 structured event above already fired"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// Record the request in the acting tenant's audit log: it is about somebody
/// else's account there. The session extractor keeps `/account/*` in the
/// caller's home tenant, because only the body (or the job) names the subject.
fn audit_in_acting_tenant(req: &actix_web::HttpRequest, caller: &AuthenticatedUser) {
    use actix_web::HttpMessage as _;
    req.extensions_mut().insert(axiam_audit::AuditAttribution {
        tenant_id: caller.tenant_id,
        org_id: caller.org_id,
    });
}

/// `POST /api/v1/account/export`
///
/// Enqueues an async GDPR Art. 15 data-export job.  Returns immediately with
/// `{"queued": true}`; the cleanup sweep generates the encrypted JSON, stores
/// it, and emails a single-use 24 h download link (D-12).
///
/// Self-service (own account) or admin with `gdpr:export` permission.
///
/// **The person's own act (SA-04 review S-3b).** Takes a [`ConsoleSignIn`]:
/// a token AXIAM minted for an OAuth2 client is refused `403`. The route is
/// bearer-only and so CSRF-exempt, and a relying party holding one of its
/// user's tokens must not be able to have the user's personal data exported.
#[utoipa::path(
    post,
    path = "/api/v1/account/export",
    tag = "gdpr",
    request_body = inline(serde_json::Value),
    responses(
        (status = 200, description = "Export job enqueued"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Forbidden: the token is not a console sign-in's (AXIAM minted it for an OAuth2 client), or the caller lacks the permission to act for another user"),
    ),
    security(("bearer" = []))
)]
#[allow(clippy::too_many_arguments)]
pub async fn request_account_export<C: Connection + Clone>(
    ConsoleSignIn(auth_user): ConsoleSignIn,
    http_req: actix_web::HttpRequest,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<ExportRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let req = read_or_return!(body).into_inner();
    let target_id = req.user_id.unwrap_or(auth_user.user_id);

    // Ownership check: self OR gdpr:export permission.
    if !is_own_resource(&auth_user, target_id) {
        audit_in_acting_tenant(&http_req, &auth_user);
        RequirePermission::new("gdpr:export", Uuid::nil())
            .check(&auth_user, authz.get_ref().as_ref())
            .await?;
    }

    // The subject's data lives in the subject's own tenant. For a self-service
    // request that is the caller's tenant, which is not the one an
    // organization-level principal has selected — see [`user_scope_tenant`].
    // An export job written into the selected tenant would be queued against a
    // subject that tenant does not have.
    let scope = user_scope_tenant(&auth_user, target_id);

    // CQ-B39: Deduplicate concurrent export requests — reject if a queued
    // export already exists for this user to avoid duplicate processing.
    if state
        .gdpr
        .export_job_repo
        .has_pending_for_user(scope, target_id)
        .await?
    {
        return Err(AxiamError::AlreadyExists {
            entity: "export_job".into(),
        }
        .into());
    }

    // Create a queued export job.
    state
        .gdpr
        .export_job_repo
        .create(CreateExportJob {
            tenant_id: scope,
            user_id: target_id,
        })
        .await?;

    // Audit: gdpr.data_export_requested.
    append_gdpr_audit(
        &state.audit_repo,
        scope,
        auth_user.user_id,
        "gdpr.data_export_requested",
        Some(target_id),
        Some(serde_json::json!({ "subject_id": target_id.to_string() })),
    )
    .await;

    Ok(HttpResponse::Ok().json(QueuedResponse { queued: true }))
}

/// The body of a personal data export as the OpenAPI document names it: raw
/// bytes, so that a generated client hands the file over as it was sent.
#[derive(utoipa::ToSchema)]
#[schema(value_type = String, format = Binary)]
pub struct AccountExportFile(pub Vec<u8>);

/// `GET /api/v1/account/export/{token}`
///
/// Single-use download of the GDPR export blob (D-13).  Looks up the job by
/// SHA-256(token), verifies it is ready and not expired/used, decrypts the
/// blob, marks it as downloaded, and deletes the record.
///
/// Requires authentication (self or admin with `gdpr:export`).
///
/// A [`ConsoleSignIn`], like the request (S-3b): a token AXIAM minted for an
/// OAuth2 client is refused `403` before the token is looked up, so a relying
/// party cannot spend the person's download link.
#[utoipa::path(
    get,
    path = "/api/v1/account/export/{token}",
    tag = "gdpr",
    params(("token" = String, Path, description = "Single-use download token")),
    responses(
        (status = 200, description = "The personal data export, a JSON document. The link is \
             spent once this answer is sent", content_type = "application/json",
             body = AccountExportFile),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Forbidden: the token is not a console sign-in's (AXIAM minted it for an OAuth2 client), the caller may not download another user's export, or the export was already used or has expired"),
        (status = 404, description = "Token not found or expired"),
    ),
    security(("bearer" = []))
)]
#[allow(clippy::too_many_arguments)]
pub async fn download_account_export<C: Connection + Clone>(
    ConsoleSignIn(auth_user): ConsoleSignIn,
    http_req: actix_web::HttpRequest,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<DownloadPath>,
) -> Result<HttpResponse, AxiamApiError> {
    let token = path.into_inner().token;
    let token_hash = sha256_hex(&token);

    // A download link mailed to the caller points at a job in the caller's own
    // tenant. Looking it up in the tenant an organization-level principal has
    // selected found nothing and answered 404 for a link that was perfectly
    // valid — so the search is scoped to the principal's tenant first, and only
    // falls back to the acting tenant for an administrator downloading somebody
    // else's export. `find_by_download_token_hash` matches on a SHA-256 of a
    // 256-bit token, so neither lookup can be steered by the caller.
    let job = match state
        .gdpr
        .export_job_repo
        .find_by_download_token_hash(auth_user.principal_tenant_id, &token_hash)
        .await?
    {
        Some(job) => Some(job),
        None if auth_user.tenant_id != auth_user.principal_tenant_id => {
            let job = state
                .gdpr
                .export_job_repo
                .find_by_download_token_hash(auth_user.tenant_id, &token_hash)
                .await?;
            if job.is_some() {
                audit_in_acting_tenant(&http_req, &auth_user);
            }
            job
        }
        None => None,
    };
    let job = job.ok_or_else(|| AxiamError::NotFound {
        entity: "export_job".into(),
        id: "by-token".into(),
    })?;

    // Ownership check. Somebody else's export is decided in the tenant the job
    // is in, not the one the caller has selected (N-045).
    if !is_own_resource(&auth_user, job.user_id) {
        let subject_scope = if job.tenant_id == auth_user.principal_tenant_id {
            SubjectScope::Tenant
        } else {
            auth_user.subject_scope()
        };
        RequirePermission::new("gdpr:export", Uuid::nil())
            .check_subject_from(
                job.tenant_id,
                subject_scope,
                auth_user.user_id,
                authz.get_ref().as_ref(),
            )
            .await?;
    }

    // Validate status and expiry (D-13: single-use, 24h TTL).
    use axiam_core::models::gdpr::ExportJobStatus;
    if job.status != ExportJobStatus::Ready {
        return Err(AxiamError::AuthorizationDenied {
            reason: "export token already used or not ready".into(),
            action: None,
            resource_id: None,
        }
        .into());
    }
    if let Some(expires_at) = job.expires_at
        && expires_at < Utc::now()
    {
        return Err(AxiamError::AuthorizationDenied {
            reason: "export token expired".into(),
            action: None,
            resource_id: None,
        }
        .into());
    }

    // Decrypt the blob.
    let ciphertext = job
        .encrypted_blob
        .as_deref()
        .ok_or_else(|| AxiamError::Internal("export blob missing on ready job".into()))?;
    let key = state
        .mail
        .email_encryption_key
        .as_ref()
        .ok_or_else(|| AxiamError::Internal("export encryption key not configured".into()))?;

    let stored = Stored::Split {
        nonce: job.blob_nonce.as_deref(),
        ciphertext,
    };
    let plaintext_bytes = key
        .open(&Location::export_blob(job.tenant_id, job.id), stored)
        .map_err(|e| AxiamError::Internal(format!("export decrypt failed: {e}")))?;

    // Atomic single-use consume: UPDATE WHERE status = 'ready' + DELETE.
    // If 0 rows were updated the token was already consumed (TOCTTOU-safe,
    // D-13 / CQ-B38 / REQ-14 AC-5).
    let consumed = state
        .gdpr
        .export_job_repo
        .consume_ready_and_delete(job.id)
        .await?;
    if !consumed {
        return Err(AxiamError::AuthorizationDenied {
            reason: "export token already consumed".into(),
            action: None,
            resource_id: None,
        }
        .into());
    }

    let plaintext = String::from_utf8(plaintext_bytes.to_vec())
        .map_err(|e| AxiamError::Internal(format!("export UTF-8 decode: {e}")))?;

    Ok(HttpResponse::Ok()
        .content_type("application/json")
        .body(plaintext))
}

/// `POST /api/v1/account/delete`
///
/// Initiates Art. 17 erasure: immediately disables the account, revokes all
/// sessions, emails a single-use cancel link, and schedules purge at +30 d
/// (D-07/D-08/D-09).
///
/// Self-service (own account) or admin with `users:erase` permission.
///
/// A [`ConsoleSignIn`] (S-3b): a token AXIAM minted for an OAuth2 client is
/// refused `403`. Erasure is the person's own act, and the route is
/// bearer-only and so CSRF-exempt: a relying party holding one of its user's
/// tokens must not be able to disable the account and schedule its purge.
#[utoipa::path(
    post,
    path = "/api/v1/account/delete",
    tag = "gdpr",
    request_body = inline(serde_json::Value),
    responses(
        (status = 200, description = "Deletion scheduled"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Forbidden: the token is not a console sign-in's (AXIAM minted it for an OAuth2 client), or the caller lacks the permission to act for another user"),
        (status = 409, description = "`conflict`: the account was deleted or anonymized; there is nothing left to erase, and nothing was written"),
    ),
    security(("bearer" = []))
)]
#[allow(clippy::too_many_arguments)]
pub async fn request_account_delete<C: Connection + Clone>(
    ConsoleSignIn(auth_user): ConsoleSignIn,
    http_req: actix_web::HttpRequest,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<DeleteRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let req = read_or_return!(body).into_inner();
    let target_id = req.user_id.unwrap_or(auth_user.user_id);

    // Ownership check: self OR users:erase permission.
    if !is_own_resource(&auth_user, target_id) {
        audit_in_acting_tenant(&http_req, &auth_user);
        RequirePermission::new("users:erase", Uuid::nil())
            .check(&auth_user, authz.get_ref().as_ref())
            .await?;
    }

    // The subject's record, the deletion row, the sessions and the audit entry
    // all belong to the subject's own tenant — for a self-service erasure the
    // caller's, not the one an organization-level principal has selected. See
    // [`user_scope_tenant`].
    let scope = user_scope_tenant(&auth_user, target_id);

    // Load target user to get email for the cancel mail.
    let target_user = state.user_repo.get_by_id(scope, target_id).await?;

    // Schedule the purge at the end of the tenant's grace window (D-08).
    //
    // This was a hard-coded 30 days, which left the "cancel a pending
    // deletion" control in the admin UI referring to a duration no operator
    // could see or change. It is now `privacy.deletion_grace_period_days` —
    // an org baseline a tenant may only lower — and still 30 by default, so
    // an upgrade changes nothing.
    //
    // A read failure falls back to that default rather than refusing the
    // erasure: an unavailable settings row must not stop a data subject
    // exercising Art. 17, and the default is the value every deployment had
    // until now.
    let grace_days = {
        use axiam_core::repository::{SettingsRepository as _, TenantRepository as _};
        let resolved = async {
            let tenant = state.tenant_repo.get_by_id(scope).await.ok()?;
            let settings = state
                .settings_repo
                .get_effective_settings(tenant.organization_id, scope)
                .await
                .ok()?;
            Some(settings.privacy.deletion_grace_period_days)
        }
        .await;
        resolved.unwrap_or_else(|| {
            tracing::warn!(
                tenant_id = %scope,
                "could not resolve the erasure grace window; using the 30-day default"
            );
            30
        })
    };
    let scheduled_purge_at = Utc::now() + chrono::Duration::days(i64::from(grace_days));

    // Generate cancel token: 256-bit random token, hex-encoded (CQ-B39).
    // Only the SHA-256 hash is stored in the DB; the raw token is emailed.
    let raw_cancel_token = generate_cancel_token();
    let cancel_token_hash = sha256_hex(&raw_cancel_token);

    // D-14: mark the user deletion-pending AND create the account_deletion
    // row (holding the cancel_token_hash) in ONE transaction — a create
    // failure (e.g. a duplicate pending-deletion conflict) must never
    // strand the user in deletion_pending=true with no account_deletion row
    // to hold a cancellable token (CQ-B39 residual / uncancellable purge).
    state
        .gdpr
        .account_deletion_repo
        .create_with_pending_flag(scope, target_id, scheduled_purge_at, cancel_token_hash)
        .await?;
    flush_decisions(&authz, scope, target_id).await;

    // Revoke all sessions immediately (D-08: account disabled). Kept as a
    // separate, subsequent call — not part of the D-14 strand-risk
    // transaction: a failure here leaves an unrevoked session, a lesser and
    // pre-existing concern, not an uncancellable purge.
    // N-022: the events of these revocations name who asked for the erasure.
    let initiator = if is_own_resource(&auth_user, target_id) {
        InitiatingEntity::User
    } else {
        InitiatingEntity::Admin
    };
    with_cause(
        Some(initiator),
        state.auth_service.revoke_all_sessions(scope, target_id),
    )
    .await?;

    // Resolve org_id for the mail message.
    let org_id = match state.tenant_repo.get_by_id(scope).await {
        Ok(tenant) => tenant.organization_id,
        Err(e) => {
            tracing::warn!(error = %e, "failed to resolve org_id for delete-cancel mail");
            Uuid::nil()
        }
    };

    // Enqueue the cancel-link email (D-09).
    let cancel_url = state.auth_config.public_link(&format!(
        "/api/v1/auth/account/delete/cancel?token={}",
        raw_cancel_token
    ));
    let msg = OutboundMailMessage {
        mail_type: MailType::DeletionCancel,
        tenant_id: scope,
        org_id,
        user_id: target_id,
        to_address: target_user.email.clone(),
        template_context: serde_json::json!({
            "action_url": cancel_url,
            "expiry_time": scheduled_purge_at.to_rfc3339(),
        }),
        attempt_count: 0,
        enqueued_at: Utc::now(),
    };
    if let Err(e) = state.mail.mail_outbound_publisher.publish(msg).await {
        tracing::warn!(error = %e, "failed to enqueue delete-cancel email; continuing");
    }

    // Audit: gdpr.erasure_requested.
    append_gdpr_audit(
        &state.audit_repo,
        scope,
        auth_user.user_id,
        "gdpr.erasure_requested",
        Some(target_id),
        Some(serde_json::json!({
            "subject_id": target_id.to_string(),
            "scheduled_purge_at": scheduled_purge_at.to_rfc3339(),
        })),
    )
    .await;

    Ok(HttpResponse::Ok().json(ScheduledResponse { scheduled: true }))
}

/// `GET /api/v1/auth/account/delete/cancel?token=<opaque>`
///
/// **Public endpoint** (token-authenticated; listed in `PUBLIC_PATHS`).
///
/// Validates the single-use cancel token; if the deletion is still pending
/// and within the grace window, aborts it and returns the account to its former status (D-09).
/// A second call with the same token is rejected (single-use).
#[utoipa::path(
    get,
    path = "/api/v1/auth/account/delete/cancel",
    tag = "gdpr",
    params(("token" = String, Query, description = "Single-use cancel token")),
    responses(
        (status = 200, description = "Deletion cancelled; the account is back in the status it had"),
        (status = 400, description = "Token invalid or expired"),
        (status = 403, description = "The token was already used, or the grace window has ended"),
        (status = 404, description = "No deletion request carries this token"),
        (status = 409, description = "The erasure has already started (the purge sweep claimed the request, or completed it): the deletion can no longer be cancelled, and nothing was changed"),
    )
)]
pub async fn cancel_account_delete<C: Connection + Clone>(
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    query: web::Query<CancelQuery>,
) -> Result<HttpResponse, AxiamApiError> {
    let token_hash = sha256_hex(&query.token);

    // Global lookup by token hash (no auth context — public endpoint, D-09).
    let deletion = state
        .gdpr
        .account_deletion_repo
        .find_by_token_hash_global(&token_hash)
        .await?
        .ok_or_else(|| AxiamError::NotFound {
            entity: "account_deletion".into(),
            id: "by-token".into(),
        })?;

    // Item 11 of the 1.1.0 atomicity audit: the checks and the two writes —
    // the request cancelled, the account re-enabled — are one transaction, and
    // the purge sweep claims a request before its first destructive step. A
    // cancel that loses to the sweep is told so; it is never answered
    // "cancelled" for an account that is being erased.
    let (outcome, reenabled) = state
        .gdpr
        .account_deletion_repo
        .cancel_reporting_reenabled(deletion.tenant_id, deletion.id)
        .await?;
    match outcome {
        CancelOutcome::Cancelled => {
            // Whatever status it returns to: an unverified account acts too.
            flush_decisions(&authz, deletion.tenant_id, deletion.user_id).await;
            // The receivers that were told `account-disabled` hear the end of it.
            if let Some(user_id) = reenabled {
                let emitter = &state.ssf.emitter;
                emitter
                    .emit_for_user(deletion.tenant_id, user_id, SsfEvent::AccountEnabled)
                    .await;
            }
        }
        CancelOutcome::AlreadyCancelled => {
            return Err(AxiamError::AuthorizationDenied {
                reason: "cancel token already used".into(),
                action: None,
                resource_id: None,
            }
            .into());
        }
        CancelOutcome::Expired => {
            return Err(AxiamError::AuthorizationDenied {
                reason: "grace window expired — cannot cancel".into(),
                action: None,
                resource_id: None,
            }
            .into());
        }
        CancelOutcome::Erasing => {
            return Err(AxiamError::Conflict {
                reason: "the account's erasure has already started; the deletion can no longer \
                         be cancelled"
                    .into(),
            }
            .into());
        }
    }

    Ok(HttpResponse::Ok().json(CancelledResponse { cancelled: true }))
}

// ---------------------------------------------------------------------------
// GDPR Art. 7 — OIDC scope-release consent (X7 G8 / W7)
// ---------------------------------------------------------------------------
//
// The plan's §4.8 says withdrawal is "an entry on the user's GDPR self-service
// page (the existing consent list)". There was no such list, and no consent
// endpoint of any kind: `consent` rows were written by registration and read
// only by the Art. 15 export. So the three endpoints below are new, and the
// first of them is the list the plan assumed.
//
// All three are strictly self-service. An administrator cannot consent on a
// subject's behalf — that is what Art. 4(11)'s "freely given, specific,
// informed and unambiguous indication of the data subject's wishes" rules
// out — and there is deliberately no `user_id` parameter to try it with,
// unlike the export and erasure endpoints above, where acting for a subject on
// their request is exactly the point.

/// One consent record, as the subject sees it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ConsentView {
    /// What was consented to, e.g. `terms_of_service` or
    /// `oidc_scope_release:<client_id>`.
    pub consent_type: String,
    /// The document version or, for a scope release, the consented scopes.
    pub version: String,
    pub accepted_at: chrono::DateTime<Utc>,
    /// Whether this record can be withdrawn here.
    ///
    /// `false` for `terms_of_service`: withdrawing it is not a consent
    /// operation but an erasure, and it has its own endpoint with its own
    /// grace period. Reported rather than silently absent so the self-service
    /// page can show the record and explain it.
    pub withdrawable: bool,
}

/// Body for recording an OIDC scope-release consent.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct GrantScopeConsent {
    /// The relying party the claims would be released to.
    pub client_id: String,
    /// The sensitive scopes being consented to. Order does not matter; the
    /// record is written in the canonical order so that the same consent has
    /// one name.
    pub scopes: Vec<String>,
    /// The RFC 8707 `resource` of the authorization request, if it names one.
    /// Recorded for a self-registered client only, whose consent covers that
    /// target and no other.
    #[serde(default)]
    pub resource: Option<String>,
}

/// The client a consent screen asks about.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ConsentClientQuery {
    /// The `client_id` of the authorization request.
    pub client_id: String,
    /// The request's `redirect_uri`, if it carries one. Only matched against
    /// the registration; never echoed.
    pub redirect_uri: Option<String>,
}

/// What a consent screen may show about a client.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ConsentClientInfo {
    pub client_id: String,
    /// The registered name, without control or direction characters and at
    /// most 100 characters. A self-registered client chose it itself.
    pub name: String,
    /// The origin of the registered redirect URI matching `redirect_uri`, or
    /// every registered origin when none matches or none was given.
    pub redirect_origins: Vec<String>,
    /// `true` only for a client an administrator registered.
    pub verified: bool,
}

/// How many characters of a client's name are returned.
const MAX_CLIENT_NAME: usize = 100;

/// A client's name as a person may be shown it. The client may have chosen it,
/// so nothing in it may reorder or hide the text around it.
fn display_client_name(name: &str) -> String {
    let visible: String = name
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c,
                    '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{feff}'
                    | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{fff9}'..='\u{fffb}'
                    | '\u{e0000}'..='\u{e007f}')
        })
        .collect();
    let visible = visible.trim();
    match visible.char_indices().nth(MAX_CLIENT_NAME) {
        Some((end, _)) => format!("{}…", &visible[..end]),
        None => visible.to_owned(),
    }
}

/// `GET /api/v1/account/consents/oidc-client` — what the consent screen shows.
///
/// The client is looked up in the caller's own tenant, so another tenant's
/// client is answered exactly like an unknown one. A [`ConsoleSignIn`], like the
/// grant the screen goes on to record.
#[utoipa::path(
    get,
    path = "/api/v1/account/consents/oidc-client",
    tag = "gdpr",
    params(ConsentClientQuery),
    responses(
        (status = 200, description = "The client's name, origins and standing",
         body = ConsentClientInfo),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "The token is not a console sign-in's: AXIAM minted it for an OAuth2 client"),
        (status = 404, description = "No such client in the caller's tenant"),
    ),
    security(("bearer" = []))
)]
pub async fn get_oidc_consent_client<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    query: web::Query<ConsentClientQuery>,
) -> Result<HttpResponse, AxiamApiError> {
    let query = query.into_inner();
    let client = axiam_core::repository::OAuth2ClientRepository::get_by_client_id(
        &state.oauth2_client_repo,
        user.principal_tenant_id,
        &query.client_id,
    )
    .await?;
    Ok(HttpResponse::Ok().json(ConsentClientInfo {
        name: display_client_name(&client.name),
        redirect_origins: axiam_oauth2::redirect_uri::registered_origins(
            &client.redirect_uris,
            query.redirect_uri.as_deref(),
        ),
        verified: !client.managed_by.is_external(),
        client_id: client.client_id,
    }))
}

/// `GET /api/v1/account/consents` — the caller's own consent records.
///
/// Art. 7(1) says a controller must be able to demonstrate that consent was
/// given; Art. 15(1)(a) says the subject may see what is held about them. This
/// endpoint is the second, and it is also the page the withdrawal control
/// lives on.
#[utoipa::path(
    get,
    path = "/api/v1/account/consents",
    tag = "gdpr",
    responses(
        (status = 200, description = "The caller's consent records",
         body = Vec<ConsentView>),
        (status = 401, description = "Not authenticated"),
    ),
    security(("bearer" = []))
)]
pub async fn list_own_consents<C: Connection + Clone>(
    user: AuthenticatedUser,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    let records = axiam_core::repository::ConsentRepository::list_by_user(
        &state.gdpr.consent_repo,
        user.principal_tenant_id,
        user.user_id,
    )
    .await?;

    let view: Vec<ConsentView> = records
        .into_iter()
        .map(|c| ConsentView {
            withdrawable: c
                .consent_type
                .starts_with(axiam_core::repository::OIDC_SCOPE_RELEASE_CONSENT_PREFIX),
            consent_type: c.consent_type,
            version: c.version,
            accepted_at: c.accepted_at,
        })
        .collect();
    Ok(HttpResponse::Ok().json(view))
}

/// `POST /api/v1/account/consents/oidc-scopes` — record a scope-release consent.
///
/// What the SPA's consent screen calls when the end user says yes. Everything
/// it accepts is checked against the registration rather than taken on trust,
/// because a consent record is the thing UserInfo releases personal data on
/// the strength of:
///
/// * the scopes must be sensitive ones — nothing else belongs in this
///   namespace, and a record naming `openid` would be a record that never
///   matches and never expires;
/// * the client must exist in the caller's tenant;
/// * the client must have every named scope **registered**, so a consent
///   cannot be recorded for a release the client could never have been
///   authorised for;
/// * the tenant switch must be on, so consent collected while the capability
///   is off cannot sit waiting for somebody to turn it on.
///
/// Idempotent: the `(tenant, user, type, version)` index makes a repeated
/// grant the same grant, and a second call is answered `200` rather than a
/// conflict. A consent screen the user double-submits has consented once.
///
/// **The person's own act (T-447, SA-04 review S-3).** Takes a
/// [`ConsoleSignIn`]: a token AXIAM minted for an OAuth2 client is refused
/// `403`. `/oauth2/authorize` reads exactly these records to skip the consent
/// screen, and the CSRF middleware exempts bearer-only requests, so a relying
/// party holding one of its user's tokens could otherwise record consent for
/// another client in the user's name and have a code issued silently.
#[utoipa::path(
    post,
    path = "/api/v1/account/consents/oidc-scopes",
    tag = "gdpr",
    request_body = GrantScopeConsent,
    responses(
        (status = 200, description = "Consent recorded"),
        (status = 400, description = "Unknown client, unregistered scope, \
                                      non-sensitive scope, or the capability is off"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "The token is not a console sign-in's: AXIAM minted it for an OAuth2 client"),
    ),
    security(("bearer" = []))
)]
pub async fn grant_oidc_scope_consent<C: Connection + Clone>(
    http_req: actix_web::HttpRequest,
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    body: DeferredJson<GrantScopeConsent>,
) -> Result<HttpResponse, AxiamApiError> {
    let body = read_or_return!(body).into_inner();

    // The client must exist in the caller's tenant whichever gate this
    // consent is for. Read first, because it is what decides which gate it is.
    let client = axiam_core::repository::OAuth2ClientRepository::get_by_client_id(
        &state.oauth2_client_repo,
        user.principal_tenant_id,
        &body.client_id,
    )
    .await?;

    // T21.4 / D4 — the external-client lane.
    //
    // For a client an administrator did not create, the consent being recorded
    // is not "you may release my address", it is "this application may act as
    // me". It therefore covers the **whole** requested scope set rather than
    // the sensitive subset, and its version carries a prefix so the two kinds
    // of record can share one `consent_type` — which is what makes
    // `DELETE /account/consents/oidc-scopes/{client_id}` withdraw both with no
    // new control. See `axiam_oauth2::external_consent`.
    //
    // The two lanes never overlap: the settings layer refuses `address` and
    // `phone` in `dcr_allowed_scopes`, so a self-registered client cannot hold
    // a scope the W7 lane governs.
    let (consent_type, version) = if axiam_oauth2::external_consent::applies_to(client.managed_by) {
        // Every scope must be registered on the client, for the reason the
        // W7 lane checks the same thing: a consent recorded for a scope
        // the client could never be authorised for authorises nothing and
        // will never match at the authorization endpoint.
        if let Some(missing) = body
            .scopes
            .iter()
            .find(|s| !client.scopes.iter().any(|r| r == *s))
        {
            return Err(AxiamApiError::from(AxiamError::Validation {
                message: format!(
                    "this client has no {missing} scope registered, so consenting to it \
                         would authorise nothing"
                ),
            }));
        }
        // The gate `/oauth2/authorize` applies to the same value.
        let resource = axiam_oauth2::resource::resolve_requested(
            &client.allowed_resources,
            body.resource.as_deref(),
        )
        .map_err(|_| {
            AxiamApiError::from(AxiamError::Validation {
                message: "this client may not address that resource, so consenting to it \
                          would authorise nothing"
                    .into(),
            })
        })?;
        (
            axiam_oauth2::external_consent::consent_type(&body.client_id),
            axiam_oauth2::external_consent::version(&body.scopes, resource.as_deref()),
        )
    } else {
        // W7's lane, unchanged. Only the sensitive scopes, and in
        // canonical order: `requested` filters and orders in one step, so
        // a body naming `openid` yields an empty set and is refused here
        // rather than silently recorded.
        let wanted = axiam_oauth2::sensitive::requested(&body.scopes);
        if wanted.is_empty() || wanted.len() != body.scopes.len() {
            return Err(AxiamApiError::from(AxiamError::Validation {
                message: format!(
                    "consent may be recorded only for the scopes {}, and for nothing else",
                    axiam_oauth2::sensitive::SENSITIVE_SCOPES.join(", ")
                ),
            }));
        }
        if let Some(missing) = wanted
            .iter()
            .find(|s| !client.scopes.iter().any(|r| r == *s))
        {
            return Err(AxiamApiError::from(AxiamError::Validation {
                message: format!(
                    "this client has no {missing} scope registered, so consenting to \
                         release it would authorise nothing"
                ),
            }));
        }

        let tenant = state
            .tenant_repo
            .get_by_id(user.principal_tenant_id)
            .await?;
        let settings = axiam_core::repository::SettingsRepository::get_effective_settings(
            &state.settings_repo,
            tenant.organization_id,
            user.principal_tenant_id,
        )
        .await?;
        if !settings.oidc.sensitive_scopes_enabled {
            return Err(AxiamApiError::from(AxiamError::Validation {
                message: "the address and phone scopes are not enabled for this tenant".into(),
            }));
        }

        (
            axiam_oauth2::sensitive::consent_type(&body.client_id),
            axiam_oauth2::sensitive::consent_version(&wanted),
        )
    };

    // Idempotence, checked rather than relying on the unique index's error:
    // a second grant is the same grant, and answering it with a conflict
    // would make a double-submitted consent screen look broken.
    let already = axiam_core::repository::ConsentRepository::list_by_user(
        &state.gdpr.consent_repo,
        user.principal_tenant_id,
        user.user_id,
    )
    .await?
    .into_iter()
    .any(|c| c.consent_type == consent_type && c.version == version);

    if !already {
        axiam_core::repository::ConsentRepository::create(
            &state.gdpr.consent_repo,
            axiam_core::models::gdpr::CreateConsent {
                tenant_id: user.principal_tenant_id,
                user_id: user.user_id,
                consent_type: consent_type.clone(),
                version: version.clone(),
                ip_address: crate::extractors::client_info::client_ip(&http_req),
                user_agent: crate::extractors::client_info::user_agent(&http_req),
            },
        )
        .await?;

        // Art. 7(1) proof lives in two places on purpose: the record, which is
        // live state and can be withdrawn, and the audit log, which is
        // append-only and cannot. Scope *names*, never the values they would
        // release.
        audit_consent(
            &state,
            &http_req,
            &user,
            "gdpr.oidc_scope_consent_granted",
            &body.client_id,
            &version,
        )
        .await;
    }

    Ok(HttpResponse::Ok().json(serde_json::json!({
        "consent_type": consent_type,
        "version": version,
    })))
}

/// `DELETE /api/v1/account/consents/oidc-scopes/{client_id}` — withdraw.
///
/// Art. 7(3): as easy to withdraw as to give. One call, no grace period, no
/// confirmation step, and it takes effect on the **next UserInfo call with the
/// token the relying party already holds** — not on the next token. That is
/// the property T8.4 asserts, and it is why the release gate re-reads the
/// record on every call rather than trusting the one taken at authorization.
///
/// For a client that registered itself the consent is what lets it act for the
/// user at all, so its grants from this user end too (TA-19): refresh tokens,
/// and codes, device grants and CIBA requests not redeemed yet. An access token
/// already issued works until it expires. An administrator's client keeps its
/// grants, as its access never rested on the consent.
///
/// Withdraws every scope set consented to for this relying party, not one of
/// them: a subject saying "stop giving my address to this app" does not mean
/// "stop giving it under the two-scope record but carry on under the
/// one-scope one".
///
/// Answers `200` whether or not anything was there, and says how many records
/// went. A subject who withdraws twice is not told off, and an attacker who
/// guesses `client_id`s learns nothing from the status code — though they
/// would have to be the subject to ask at all. A `503` means that it did not
/// get through: repeating the call completes it, even if no record is left.
///
/// A [`ConsoleSignIn`], like the grant: withdrawing is the person's own act
/// too, and a relying party holding one of its user's tokens must not be able
/// to strip a consent the user gave another client (T-447, S-3).
#[utoipa::path(
    delete,
    path = "/api/v1/account/consents/oidc-scopes/{client_id}",
    tag = "gdpr",
    params(("client_id" = String, Path, description = "The relying party to stop releasing to")),
    responses(
        (status = 200, description = "Consent withdrawn (or there was none)"),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "The token is not a console sign-in's: AXIAM minted it for an OAuth2 client"),
        (status = 503, description = "The withdrawal could not be completed; repeat the request"),
    ),
    security(("bearer" = []))
)]
pub async fn withdraw_oidc_scope_consent<C: Connection + Clone>(
    http_req: actix_web::HttpRequest,
    ConsoleSignIn(user): ConsoleSignIn,
    state: web::Data<AppState<C>>,
    path: web::Path<String>,
) -> Result<HttpResponse, AxiamApiError> {
    let client_id = path.into_inner();
    let consent_type = axiam_oauth2::sensitive::consent_type(&client_id);
    // Repeating the call completes it, whatever step failed.
    let retryable = |e: AxiamError| {
        tracing::error!(
            error = %e,
            user_id = %user.user_id,
            %client_id,
            "a consent withdrawal could not be completed"
        );
        AxiamError::ServiceUnavailable("the withdrawal could not be completed; try again".into())
    };

    let removed = axiam_core::repository::ConsentRepository::withdraw(
        &state.gdpr.consent_repo,
        user.principal_tenant_id,
        user.user_id,
        &consent_type,
    )
    .await
    .map_err(retryable)?;

    if removed > 0 {
        audit_consent(
            &state,
            &http_req,
            &user,
            "gdpr.oidc_scope_consent_withdrawn",
            &client_id,
            "",
        )
        .await;
    }

    // Whether or not a record was left: an earlier attempt may have failed here.
    end_external_client_grants(&state, &user, &client_id)
        .await
        .map_err(retryable)?;

    Ok(HttpResponse::Ok().json(serde_json::json!({ "withdrawn": removed })))
}

/// TA-19 — end what the user granted to a client that no administrator created.
/// A client that is gone is treated as one: its grants ended with it, and there
/// is nothing of an administrator's to spare.
async fn end_external_client_grants<C: Connection + Clone>(
    state: &AppState<C>,
    user: &AuthenticatedUser,
    client_id: &str,
) -> Result<(), AxiamError> {
    let client = axiam_core::repository::OAuth2ClientRepository::get_by_client_id(
        &state.oauth2_client_repo,
        user.principal_tenant_id,
        client_id,
    )
    .await;
    match client {
        Ok(c) if !axiam_oauth2::external_consent::applies_to(c.managed_by) => return Ok(()),
        Ok(_) | Err(AxiamError::NotFound { .. }) => {}
        Err(e) => return Err(e),
    }
    state
        .refresh_token_repo
        .revoke_all_for_user_and_client(user.principal_tenant_id, user.user_id, client_id)
        .await?;
    Ok(())
}

/// Record a consent grant or withdrawal in the append-only log.
///
/// Carries the relying party and the scope *names*, and no claim values —
/// there are none to carry at this point, and there will not be any at this
/// point in a future version either. Failure is logged and swallowed: refusing
/// a withdrawal because the audit store is unavailable would make Art. 7(3)
/// conditional on infrastructure.
async fn audit_consent<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &actix_web::HttpRequest,
    user: &AuthenticatedUser,
    action: &str,
    client_id: &str,
    scopes: &str,
) {
    if let Err(e) = state
        .audit_repo
        .append(CreateAuditLogEntry {
            tenant_id: user.principal_tenant_id,
            actor_id: user.user_id,
            actor_type: ActorType::User,
            action: action.to_string(),
            resource_id: None,
            outcome: AuditOutcome::Success,
            ip_address: crate::extractors::client_info::client_ip(http_req),
            metadata: Some(serde_json::json!({
                "client_id": client_id,
                "scopes": scopes,
            })),
            organization_id: None,
        })
        .await
    {
        tracing::error!(
            error = %e,
            user_id = %user.user_id,
            %action,
            "could not record a consent change; the change itself stands"
        );
    }
}

/// This file and the registry agree (CA-05).
#[cfg(test)]
mod crypto_policy_tests {
    use super::*;
    use axiam_core::crypto_policy::{Alg, find};

    /// The digest the registry names for `id`.
    fn digest(id: &str, input: &[u8]) -> Vec<u8> {
        match find(id).unwrap().current {
            Alg::Sha256 => Sha256::digest(input).to_vec(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_registry_names_the_stored_digest() {
        assert_eq!(
            sha256_hex("value"),
            hex::encode(digest("stored-token-digest", b"value"))
        );
    }
}
