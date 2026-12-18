//! Email-change notices and account-lock reports (O-7; SB-08 review L2,
//! audit lead N1).
//!
//! When an account's email address changes — by its owner (step-up, SB-08) or
//! by an administrator through `PUT /api/v1/users/{id}` — the address it had
//! BEFORE the change is told, if that address was verified. The notice carries
//! a single-use "this wasn't me" link, valid for seven days and bound to the
//! change (tenant, account, both addresses, change id).
//!
//! The link opens a confirmation page in the console; nothing happens until the
//! page POSTs to [`report_email_change`], so a mail scanner that pre-fetches
//! the link changes nothing. The POST, when the link is live:
//!
//! 1. spends the link and files an [`AccountLockReport`] in one transaction;
//! 2. locks the account (`UserStatus::Locked`), puts the old address back and
//!    marks it verified — it just proved control, and the unlock's reset mail
//!    must not go to whoever changed it;
//! 3. ends every session, session refresh token and OAuth2 refresh token
//!    (`AuthService::revoke_all_sessions`, the routine password reset and
//!    account deletion use) and drops the subject's cached authorization;
//! 4. writes the audit trail.
//!
//! Whatever happened, the POST answers the same `200 {"received": true}`.
//!
//! A reviewer holding `users:review_lock_reports` lists and reads the reports
//! and unlocks the account ([`unlock`]): the report is resolved, the password
//! is replaced by an unusable one (whoever changed the address may know the
//! old one), the account is made `Active`, and a password-reset mail goes to
//! the restored address. Whether the request is legitimate is the reviewer's
//! call; AXIAM gives them the record and the audit trail.
//!
//! A locked account cannot unlock itself: sign-in refuses `Locked`, and a
//! password reset writes the password without touching the status.

use actix_web::{HttpRequest, HttpResponse, web};
use axiam_core::error::AxiamError;
use axiam_core::models::account_lock_report::{
    AccountLockReport, AccountLockReportStatus, CreateEmailChangeNotice,
    EMAIL_CHANGE_NOTICE_VALIDITY_DAYS, EmailChangeNotice, NoticeRedemption,
};
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::mail::{MailType, OutboundMailMessage};
use axiam_core::models::user::{UpdateUser, User, UserStatus};
use axiam_core::repository::{
    AccountLockReportRepository, AuditLogRepository, PaginatedResult, Pagination, TenantRepository,
    UserRepository,
};
use chrono::Utc;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use surrealdb::Connection;
use uuid::Uuid;

use crate::authz::{AuthzData, RequirePermission};
use crate::error::AxiamApiError;
use crate::extractors::auth::AuthenticatedUser;
use crate::extractors::client_info::client_ip;
use crate::state::AppState;

/// The permission that reads and resolves account-lock reports.
pub const REVIEW_PERMISSION: &str = "users:review_lock_reports";

/// Audit action: an email-change notice was sent to the previous address.
pub const AUDIT_NOTICE_SENT: &str = "account.email_change_notice_sent";
/// Audit action: the notice's link was used and a report filed.
pub const AUDIT_CHANGE_REPORTED: &str = "account.email_change_reported";
/// Audit action: the account was locked by a report.
pub const AUDIT_ACCOUNT_LOCKED: &str = "account.locked";
/// Audit action: a reviewer resolved a report.
pub const AUDIT_REPORT_RESOLVED: &str = "account.lock_report_resolved";
/// Audit action: a reviewer unlocked the account.
pub const AUDIT_ACCOUNT_UNLOCKED: &str = "account.unlocked";

/// The longest resolution note a reviewer may write (the column's ASSERT).
const MAX_NOTE_LEN: usize = 2000;

// ---------------------------------------------------------------------------
// Request / response types
// ---------------------------------------------------------------------------

/// Body of `POST /api/v1/auth/email-change/report`: the three values the
/// notice's link carries.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct ReportEmailChangeRequest {
    /// The tenant of the account.
    pub tenant_id: Uuid,
    /// The change the notice was sent for.
    pub change_id: Uuid,
    /// The link's secret.
    pub token: String,
}

impl std::fmt::Debug for ReportEmailChangeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReportEmailChangeRequest")
            .field("tenant_id", &self.tenant_id)
            .field("change_id", &self.change_id)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// The one answer of `POST /api/v1/auth/email-change/report`.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ReportEmailChangeResponse {
    /// Always `true`: the answer says nothing about the link or the account.
    pub received: bool,
}

/// Query of `GET /api/v1/account-lock-reports`.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ListReportsQuery {
    /// Only reports in this status (`open` or `resolved`); all when absent.
    pub status: Option<AccountLockReportStatus>,
    /// Rows to skip.
    #[serde(default)]
    pub offset: Option<u64>,
    /// Rows to return (at most 100; 50 when absent).
    #[serde(default)]
    pub limit: Option<u64>,
}

/// Body of `POST /api/v1/account-lock-reports/{report_id}/unlock`.
#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
pub struct UnlockRequest {
    /// The reviewer's note: how the request was checked. Recorded on the
    /// report; at most 2000 characters.
    #[serde(default)]
    pub resolution_note: Option<String>,
}

/// What the unlock did.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct UnlockResponse {
    /// The resolved report.
    pub report: AccountLockReport,
    /// The account's status after the unlock (`Active` unless it was in a
    /// state other than `Locked`, which the unlock leaves alone).
    pub account_status: UserStatus,
    /// Whether a password-reset mail was enqueued to the account's address.
    /// `false` for an account whose password is not AXIAM's (directory or
    /// federated) and when the daily reset limit refused it.
    pub password_reset_sent: bool,
}

// ---------------------------------------------------------------------------
// The notice (called by `users::update`)
// ---------------------------------------------------------------------------

/// Tell `before.email` that the account's address is now `after.email`, with
/// the "this wasn't me" link.
///
/// Sent only when the previous address was verified: an address that never
/// proved its control must not be handed a link that puts the account back on
/// it (a chain A → B (unverified) → C would otherwise let B's holder revert
/// the account to B). Best-effort, like every mail AXIAM sends from a request
/// that already committed its write: a failure is logged, never returned.
pub(crate) async fn notify_previous_address<C: Connection + Clone>(
    state: &AppState<C>,
    before: &User,
    after: &User,
    actor_id: Uuid,
    http_req: &HttpRequest,
) {
    if before.email == after.email || before.email_verified_at.is_none() {
        return;
    }
    if matches!(before.status, UserStatus::Deleted | UserStatus::Anonymized) {
        return;
    }

    let raw_token = generate_token();
    let expires_at = Utc::now() + chrono::Duration::days(EMAIL_CHANGE_NOTICE_VALIDITY_DAYS);
    let notice = match state
        .mail
        .account_lock_report_repo
        .create_notice(CreateEmailChangeNotice {
            tenant_id: after.tenant_id,
            user_id: after.id,
            old_email: before.email.clone(),
            new_email: after.email.clone(),
            token_hash: crate::handlers::gdpr::sha256_hex(&raw_token),
            expires_at,
        })
        .await
    {
        Ok(notice) => notice,
        Err(error) => {
            tracing::error!(
                tenant_id = %after.tenant_id,
                user_id = %after.id,
                %error,
                "O-7: could not record the email-change notice; the previous address is not told"
            );
            return;
        }
    };

    let org_id = state
        .tenant_repo
        .get_by_id(after.tenant_id)
        .await
        .map(|t| t.organization_id)
        .unwrap_or_else(|_| Uuid::nil());
    let report_url = state.auth_config.public_link(&format!(
        "/auth/email-change-report?tenant_id={}&change_id={}&token={raw_token}",
        after.tenant_id, notice.id
    ));
    let msg = OutboundMailMessage {
        mail_type: MailType::EmailChangeNotice,
        tenant_id: after.tenant_id,
        org_id,
        user_id: after.id,
        // The previous address, read from the user row before the write. The
        // mail consumer sends this one type to the message's address (its
        // SEC-055 exception); every other type goes to the record's address.
        to_address: notice.old_email.clone(),
        template_context: serde_json::json!({
            "change_id": notice.id.to_string(),
            "new_email": notice.new_email,
            "changed_at": notice.created_at.to_rfc3339(),
            "action_url": report_url,
            "expiry_time": notice.expires_at.to_rfc3339(),
        }),
        attempt_count: 0,
        enqueued_at: Utc::now(),
    };
    if let Err(error) = state.mail.mail_outbound_publisher.publish(msg).await {
        tracing::warn!(%error, "O-7: failed to enqueue the email-change notice; continuing");
        return;
    }

    append_audit(
        state,
        after.tenant_id,
        actor_id,
        ActorType::User,
        AUDIT_NOTICE_SENT,
        after.id,
        client_ip(http_req),
        serde_json::json!({ "user_id": after.id, "change_id": notice.id }),
    )
    .await;
}

// ---------------------------------------------------------------------------
// The link (public)
// ---------------------------------------------------------------------------

/// `POST /api/v1/auth/email-change/report`
///
/// **Public** (the link's secret is the credential). Locks the account an
/// email-change notice was sent for, puts its previous address back, ends its
/// sessions and files a report for the tenant's reviewers. Answers
/// `200 {"received": true}` whatever the link was — live, used, expired, wrong,
/// another tenant's — so the answer reveals neither the link's state nor
/// whether the account exists.
#[utoipa::path(
    post,
    path = "/api/v1/auth/email-change/report",
    tag = "auth",
    request_body = ReportEmailChangeRequest,
    responses(
        (status = 200, description = "Always `{\"received\": true}`. When the link was live, the account is locked, its previous address restored, its sessions and refresh tokens revoked, and a report filed", body = ReportEmailChangeResponse),
        (status = 429, description = "Rate limited"),
    )
)]
pub async fn report_email_change<C: Connection + Clone>(
    http_req: HttpRequest,
    state: web::Data<AppState<C>>,
    authz: AuthzData,
    body: web::Json<ReportEmailChangeRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let req = body.into_inner();
    if let Err(error) = redeem_and_lock(&state, &authz, &http_req, &req).await {
        // Logged, not returned: the answer is the same for every outcome.
        tracing::error!(
            tenant_id = %req.tenant_id,
            change_id = %req.change_id,
            %error,
            "O-7: an email-change report could not be completed"
        );
    }
    Ok(HttpResponse::Ok().json(ReportEmailChangeResponse { received: true }))
}

async fn redeem_and_lock<C: Connection + Clone>(
    state: &AppState<C>,
    authz: &AuthzData,
    http_req: &HttpRequest,
    req: &ReportEmailChangeRequest,
) -> Result<(), AxiamError> {
    let token_hash = crate::handlers::gdpr::sha256_hex(&req.token);
    let repo = &state.mail.account_lock_report_repo;

    // Read by (tenant, change id), compare the hash in constant time. The
    // redemption below checks it again inside its write, together with
    // "unused" and "unexpired" at the datastore's clock.
    let Some(notice) = repo.get_notice(req.tenant_id, req.change_id).await? else {
        return Ok(());
    };
    let matches: bool = notice
        .token_hash
        .as_bytes()
        .ct_eq(token_hash.as_bytes())
        .into();
    if !matches || notice.used_at.is_some() || notice.expires_at <= Utc::now() {
        return Ok(());
    }

    let (notice, report) = match repo
        .redeem_notice(req.tenant_id, req.change_id, &token_hash)
        .await?
    {
        NoticeRedemption::Filed { notice, report } => (notice, report),
        NoticeRedemption::NotRedeemed => return Ok(()),
    };
    let ip = client_ip(http_req);
    append_audit(
        state,
        notice.tenant_id,
        notice.user_id,
        ActorType::User,
        AUDIT_CHANGE_REPORTED,
        notice.user_id,
        ip.clone(),
        serde_json::json!({
            "user_id": notice.user_id,
            "change_id": notice.id,
            "report_id": report.id,
        }),
    )
    .await;

    lock_account(state, authz, &notice, &report, ip).await
}

/// Lock the account a report was filed for, restore its previous address and
/// end every bearer credential it holds.
async fn lock_account<C: Connection + Clone>(
    state: &AppState<C>,
    authz: &AuthzData,
    notice: &EmailChangeNotice,
    report: &AccountLockReport,
    ip: Option<String>,
) -> Result<(), AxiamError> {
    let (tenant_id, user_id) = (notice.tenant_id, notice.user_id);
    let current = state.user_repo.get_by_id(tenant_id, user_id).await?;
    if matches!(current.status, UserStatus::Deleted | UserStatus::Anonymized) {
        return Ok(());
    }

    // The previous address comes back, verified: following the link proved
    // control of it, and the unlock's reset mail goes to it. A write of the
    // address also deletes the account's unconsumed verification and reset
    // tokens (the repository's item A), so a pending link to the new address
    // dies with the change.
    let restore = UpdateUser {
        status: Some(UserStatus::Locked),
        email: (current.email != notice.old_email).then(|| notice.old_email.clone()),
        email_verified_at: Some(Some(Utc::now())),
        ..Default::default()
    };
    let (locked, restored) = match state.user_repo.update(tenant_id, user_id, restore).await {
        Ok(user) => (user, true),
        // The previous address now belongs to another account of the tenant
        // (the unique index): lock without restoring, so the account is still
        // stopped; the reviewer sees both addresses on the report.
        Err(AxiamError::AlreadyExists { .. }) | Err(AxiamError::Conflict { .. }) => {
            let user = state
                .user_repo
                .update(
                    tenant_id,
                    user_id,
                    UpdateUser {
                        status: Some(UserStatus::Locked),
                        ..Default::default()
                    },
                )
                .await?;
            (user, false)
        }
        Err(other) => return Err(other),
    };

    // Every session, session refresh token and OAuth2 refresh token; the
    // access tokens are session-bound and die with their session.
    let revocation = state
        .auth_service
        .revoke_all_sessions(tenant_id, user_id)
        .await;
    if let Err(error) = authz.get_ref().invalidate_subject(tenant_id, user_id).await {
        tracing::error!(%tenant_id, %user_id, %error, "O-7: authz cache not invalidated");
    }
    state.ssf.emitter.account_disabled(tenant_id, &locked).await;

    append_audit(
        state,
        tenant_id,
        user_id,
        ActorType::User,
        AUDIT_ACCOUNT_LOCKED,
        user_id,
        ip,
        serde_json::json!({
            "user_id": user_id,
            "report_id": report.id,
            "change_id": notice.id,
            "previous_address_restored": restored,
            "sessions_revoked": revocation.is_ok(),
        }),
    )
    .await;
    revocation
}

// ---------------------------------------------------------------------------
// The reviewers' endpoints
// ---------------------------------------------------------------------------

/// `GET /api/v1/account-lock-reports`
#[utoipa::path(
    get,
    path = "/api/v1/account-lock-reports",
    tag = "users",
    params(ListReportsQuery),
    responses(
        (status = 200, description = "The tenant's account-lock reports, newest first", body = inline(PaginatedResult<AccountLockReport>)),
        (status = 403, description = "Missing `users:review_lock_reports`"),
    ),
    security(("bearer" = []))
)]
pub async fn list<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    query: web::Query<ListReportsQuery>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new(REVIEW_PERMISSION, Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let q = query.into_inner();
    let page = Pagination {
        offset: q.offset.unwrap_or(0),
        limit: q.limit.unwrap_or(50).clamp(1, 100),
        search: None,
    };
    let result = state
        .mail
        .account_lock_report_repo
        .list_reports(user.tenant_id, q.status, page)
        .await?;
    Ok(HttpResponse::Ok().json(result))
}

/// `GET /api/v1/account-lock-reports/{report_id}`
#[utoipa::path(
    get,
    path = "/api/v1/account-lock-reports/{report_id}",
    tag = "users",
    params(("report_id" = Uuid, Path, description = "Report ID")),
    responses(
        (status = 200, description = "The report", body = AccountLockReport),
        (status = 403, description = "Missing `users:review_lock_reports`"),
        (status = 404, description = "No such report in the tenant"),
    ),
    security(("bearer" = []))
)]
pub async fn get<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new(REVIEW_PERMISSION, Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let report = state
        .mail
        .account_lock_report_repo
        .get_report(user.tenant_id, path.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(report))
}

/// `POST /api/v1/account-lock-reports/{report_id}/unlock`
///
/// Resolves an open report and unlocks its account by resetting the password:
/// the stored password is replaced by an unusable one (whoever changed the
/// address may know the old one), every session and refresh token is revoked,
/// a `Locked` account becomes `Active`, and a password-reset mail goes to the
/// account's address — the previous address the report restored.
#[utoipa::path(
    post,
    path = "/api/v1/account-lock-reports/{report_id}/unlock",
    tag = "users",
    params(("report_id" = Uuid, Path, description = "Report ID")),
    request_body = UnlockRequest,
    responses(
        (status = 200, description = "Report resolved, account unlocked, reset mail enqueued", body = UnlockResponse),
        (status = 400, description = "`validation_error`: the note is longer than 2000 characters"),
        (status = 403, description = "Missing `users:review_lock_reports`, a token minted for an OAuth2 client, or the report is about the caller's own account"),
        (status = 404, description = "No such report in the tenant"),
        (status = 409, description = "The report is already resolved"),
    ),
    security(("bearer" = []))
)]
pub async fn unlock<C: Connection + Clone>(
    http_req: HttpRequest,
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: Option<web::Json<UnlockRequest>>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new(REVIEW_PERMISSION, Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    user.require_console_sign_in()?;
    let report_id = path.into_inner();
    let note = body
        .map(|b| b.into_inner())
        .unwrap_or_default()
        .resolution_note
        .map(|n| n.trim().to_owned())
        .filter(|n| !n.is_empty());
    if note
        .as_ref()
        .is_some_and(|n| n.chars().count() > MAX_NOTE_LEN)
    {
        return Err(AxiamError::Validation {
            message: format!("resolution_note is longer than {MAX_NOTE_LEN} characters"),
        }
        .into());
    }

    let tenant_id = user.tenant_id;
    let repo = &state.mail.account_lock_report_repo;
    let report = repo.get_report(tenant_id, report_id).await?;
    if report.user_id == user.user_id {
        return Err(AxiamError::AuthorizationDenied {
            reason: "a report about your own account is resolved by another reviewer".into(),
            action: Some(REVIEW_PERMISSION.into()),
            resource_id: Some(report_id.to_string()),
        }
        .into());
    }
    let Some(report) = repo
        .resolve_report(tenant_id, report_id, user.user_id, note)
        .await?
    else {
        return Err(AxiamError::Conflict {
            reason: "the report is already resolved".into(),
        }
        .into());
    };
    let ip = client_ip(&http_req);
    append_audit(
        &state,
        tenant_id,
        user.user_id,
        ActorType::User,
        AUDIT_REPORT_RESOLVED,
        report.user_id,
        ip.clone(),
        serde_json::json!({ "user_id": report.user_id, "report_id": report.id }),
    )
    .await;

    let account = state.user_repo.get_by_id(tenant_id, report.user_id).await?;
    let pepper = state.auth_config.pepper.as_ref().map(|p| p.expose_secret());

    // The password goes first: an account must never be Active with a password
    // the person who changed its address may know. A directory account's
    // password is its directory's, and the repository refuses a local one.
    let mut update = UpdateUser::default();
    if !account.is_directory_account() {
        let unusable = generate_token();
        update.password_hash = Some(
            axiam_auth::password::hash_password(&unusable, pepper)
                .map_err(|e| AxiamError::Crypto(e.to_string()))?,
        );
    }
    if account.status == UserStatus::Locked {
        update.status = Some(UserStatus::Active);
        update.failed_login_attempts = Some(0);
        update.locked_until = Some(None);
        update.last_failed_login_at = Some(None);
    }
    let unlocked = state
        .user_repo
        .update(tenant_id, report.user_id, update)
        .await?;
    state
        .auth_service
        .revoke_all_sessions(tenant_id, report.user_id)
        .await?;
    authz
        .get_ref()
        .invalidate_subject(tenant_id, report.user_id)
        .await?;
    if account.status == UserStatus::Locked && unlocked.status == UserStatus::Active {
        state
            .ssf
            .emitter
            .account_enabled(tenant_id, &unlocked)
            .await;
    }

    // The reset mail: the same token and mail a "forgot password" request
    // produces, to the account's (restored, verified) address.
    let password_reset_sent = match state
        .mail
        .password_reset_service
        .initiate_reset(
            tenant_id,
            &unlocked.email,
            state.auth_config.password_reset_token_expiry_hours,
            pepper,
        )
        .await
    {
        Ok(Some((raw_token, user_id, expires_at))) => {
            crate::handlers::password_reset::send_reset_mail(
                &state,
                tenant_id,
                user_id,
                &unlocked.email,
                &raw_token,
                expires_at,
            )
            .await
        }
        Ok(None) | Err(AxiamError::RateLimited) => false,
        Err(other) => return Err(other.into()),
    };

    append_audit(
        &state,
        tenant_id,
        user.user_id,
        ActorType::User,
        AUDIT_ACCOUNT_UNLOCKED,
        report.user_id,
        ip,
        serde_json::json!({
            "user_id": report.user_id,
            "report_id": report.id,
            "status": format!("{:?}", unlocked.status),
            "password_reset_sent": password_reset_sent,
        }),
    )
    .await;

    Ok(HttpResponse::Ok().json(UnlockResponse {
        report,
        account_status: unlocked.status,
        password_reset_sent,
    }))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// 256 random bits, hex-encoded.
fn generate_token() -> String {
    use rand::RngExt;
    let bytes: [u8; 32] = rand::rng().random();
    hex::encode(bytes)
}

/// Append one audit row; a failed append is logged, never returned (the act
/// it records has already happened). Metadata carries ids only, never an
/// address (D-16).
#[allow(clippy::too_many_arguments)]
async fn append_audit<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    actor_id: Uuid,
    actor_type: ActorType,
    action: &str,
    resource_id: Uuid,
    ip_address: Option<String>,
    metadata: serde_json::Value,
) {
    if let Err(error) = state
        .audit_repo
        .append(CreateAuditLogEntry {
            tenant_id,
            actor_id,
            actor_type,
            action: action.to_owned(),
            resource_id: Some(resource_id),
            outcome: AuditOutcome::Success,
            ip_address,
            metadata: Some(metadata),
            organization_id: None,
        })
        .await
    {
        tracing::error!(%tenant_id, %action, %error, "O-7: audit row not written");
    }
}
