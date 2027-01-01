//! Email-change notices and account-lock reports (O-7; SB-08 review L2,
//! audit lead N1).
//!
//! When an account's email address changes — by its owner (step-up, SB-08), by
//! an administrator through `PUT /api/v1/users/{id}`, or by SCIM
//! (SCIM-NOTICE) — the address it had
//! BEFORE the change is told, if that address was verified. The notice carries
//! a single-use "this wasn't me" link, valid for seven days and bound to the
//! change (tenant, account, both addresses, change id).
//!
//! The link opens a confirmation page in the console; nothing happens until the
//! page POSTs to [`report_email_change`], so a mail scanner that pre-fetches
//! the link changes nothing. The link's secret travels in the URL fragment
//! (`#token=`), which no server or proxy log sees (O-7b). The POST, when the
//! link is live and its tenant is not deleted:
//!
//! 1. in ONE transaction (O-7b, L2; the repository's `redeem_notice`): spends
//!    the link, voids every other unused notice of the account (H2a), locks
//!    the account (`UserStatus::Locked`), puts the old address back marked
//!    verified unless another account holds it — then the current address is
//!    unverified instead (H2b) — deletes the account's pending reset and
//!    verification links, and files an [`AccountLockReport`] marked
//!    `lock_incomplete`. No link is redeemed while the account already has
//!    an open report;
//! 2. wipes the credentials (D-a) through the paths the rest of AXIAM uses: the
//!    password is replaced through the user repository (which drops the OPAQUE
//!    record and moves the credential epoch), and every TOTP secret and
//!    WebAuthn credential goes through `MfaMethodService::reset_mfa`, the code
//!    behind `POST /users/{id}/reset-mfa`;
//! 3. ends every session, session refresh token and OAuth2 refresh token
//!    (`AuthService::revoke_all_sessions`) and drops the subject's cached
//!    authorization;
//! 4. clears `lock_incomplete` only when 2 and 3 all succeeded; otherwise the
//!    failure is logged and audited (`account.lock_incomplete`) and the flag
//!    stays, so the unlock completes the wipe first (fail closed);
//! 5. writes the audit trail, and raises `mfa_enrollment_changed` for the
//!    notification rules if the account had a factor to lose (TA-72).
//!
//! Whatever happened, the POST answers the same `200 {"received": true}`.
//!
//! A reviewer holding `users:review_lock_reports` lists and reads the reports
//! and unlocks the account ([`unlock`]), choosing where the reset mail goes
//! (D-b): back to the report's old address (`restore_previous`, refused 409
//! while another account holds it) or to its new one (`reject_report`). The
//! unlock completes the wipe first, while the account is still locked. Then one
//! transaction puts the account on the chosen address, marked verified,
//! replaces the password, returns the account to the status it had before the
//! report ([`status_after_unlock`]) and resolves the report, which must still
//! be open: a step that fails before it leaves the account locked and the
//! report open for a retry (L3), and of two reviewers only one changes
//! anything. Then it mails the reset to that address and no other. Whether the request is
//! legitimate is the reviewer's call, checked out of band; AXIAM gives them
//! the record and the audit trail.
//!
//! A locked account cannot unlock itself: sign-in refuses `Locked`, and a
//! password reset writes the password without touching the status. While a
//! report is open, the legacy `POST /users/{id}/unlock` and a
//! `PUT /users/{id}` that sets `Active` answer 409 ([`refuse_if_open_report`]).

use actix_web::{HttpRequest, HttpResponse, web};
use axiam_core::error::AxiamError;
use axiam_core::models::account_lock_report::{
    AccountLockReport, AccountLockReportStatus, CreateEmailChangeNotice,
    EMAIL_CHANGE_NOTICE_VALIDITY_DAYS, EmailChangeNotice, NoticeRedemption, UnlockOutcome,
};
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::mail::{MailType, OutboundMailMessage};
use axiam_core::models::notification_rule::NotificationEventType;
use axiam_core::models::user::{
    LockReportResolution, ReplacedAddress, UpdateUser, User, UserStatus,
};
use axiam_core::repository::{
    AccountLockReportRepository, AuditLogRepository, PaginatedResult, Pagination, TenantRepository,
    UserRepository, WebauthnCredentialRepository,
};
use axiam_oauth2::ssf::InitiatingEntity;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use surrealdb::Connection;
use uuid::Uuid;

use crate::authz::{AuthzData, RequirePermission};
use crate::error::AxiamApiError;
use crate::extractors::auth::AuthenticatedUser;
use crate::extractors::body::DeferredJson;
use crate::extractors::client_info::client_ip;
use crate::handlers::password_notice::{PasswordChangedBy, mail_password_changed};
use crate::read_optional_or_return;
use crate::ssf_emitter::with_cause;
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
/// Audit action: a step of the lock (password, factors, sessions) failed; the
/// report stays `lock_incomplete` and the unlock completes it (O-7b, L2).
pub const AUDIT_LOCK_INCOMPLETE: &str = "account.lock_incomplete";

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
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct UnlockRequest {
    /// Where the password-reset mail goes, and so which address the account
    /// is put on, verified: `restore_previous` (the report's `old_email`; the
    /// report is genuine) or `reject_report` (the report's `new_email`; the
    /// change was genuine). Required. Verify the person out of band, never
    /// through either mailbox.
    pub outcome: UnlockOutcome,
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
    /// The account's status after the unlock: `Active`, unless the account was
    /// `Inactive` or `Locked` before the report, or has been given a status
    /// other than `Locked` since, which the unlock leaves alone. `Inactive`
    /// while an erasure of the account is pending.
    pub account_status: UserStatus,
    /// Whether a password-reset mail was enqueued to the address `outcome`
    /// chose. `false` for an account whose password is not AXIAM's (directory
    /// or federated), for one the unlock leaves disabled (`account_status` is
    /// `Inactive`), and when the daily reset limit refused it.
    pub password_reset_sent: bool,
}

// ---------------------------------------------------------------------------
// The guard of the other reactivation paths (D-a)
// ---------------------------------------------------------------------------

/// `409` while `user_id` has an open account-lock report (O-7b, D-a).
///
/// Called by the legacy `POST /api/v1/users/{id}/unlock` and by
/// `PUT /api/v1/users/{id}` when it would set the account `Active` or
/// `PendingVerification`: while a
/// report is open, only the report's own unlock (which completes the
/// credential wipe and lets the reviewer choose the reset target) reactivates
/// the account. The legacy paths would re-enable whatever credential the
/// person who changed the address knows or planted.
pub(crate) async fn refuse_if_open_report<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    user_id: Uuid,
) -> Result<(), AxiamError> {
    if state
        .mail
        .account_lock_report_repo
        .has_open_report(tenant_id, user_id)
        .await?
    {
        return Err(AxiamError::Conflict {
            reason: "the account is locked by an open account-lock report; resolve it with \
                     POST /api/v1/account-lock-reports/{id}/unlock"
                .into(),
        });
    }
    Ok(())
}

/// Tell receivers `account-enabled` after a write that activates an account
/// (#1111). Every writer of `Active` that may follow a lock calls it, after the
/// write.
///
/// `due`: the change itself is one that is announced. Besides it, an account
/// that was `Locked` before an account-lock report is owed one for the report's
/// `account-disabled`, whatever the status it came from; the report's stamp
/// hands that out once. A claim that fails is logged and left for the next
/// activating write. One event however both hold.
pub async fn announce_enabled<C: Connection + Clone>(state: &AppState<C>, after: &User, due: bool) {
    if after.status != UserStatus::Active {
        return;
    }
    let owed = state
        .mail
        .account_lock_report_repo
        .claim_enabled_signal(after.tenant_id, after.id)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(
                tenant_id = %after.tenant_id,
                user_id = %after.id,
                %error,
                "account-enabled owed by a lock report could not be read; continuing"
            );
            false
        });
    if due || owed {
        state
            .ssf
            .emitter
            .account_enabled(after.tenant_id, after)
            .await;
    }
}

// ---------------------------------------------------------------------------
// The notice (called by every writer that changes an account's address)
// ---------------------------------------------------------------------------

/// How long the notice may hold up its caller, whose write is already
/// committed.
const NOTICE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// What the notice adds, after its first paragraph, when the write that changed
/// the address also set the password.
const PASSWORD_NOTE: &str = " The password of the account was changed in the same step.";

/// Who changed an address, for the notice's audit row.
pub struct AddressChangedBy {
    /// The account that made the request; nil for the system.
    pub actor_id: Uuid,
    /// What `actor_id` is.
    pub actor_type: ActorType,
    /// Where the request came from, if there was one.
    pub ip_address: Option<String>,
    /// What wrote the address, as further metadata of the row: ids and fixed
    /// words, never an address. `Null` for the user routes.
    pub source: serde_json::Value,
}

/// Tell the address a write replaced that the account's address is now
/// `after.email`, with the "this wasn't me" link. Call it once per write, after
/// it, with what `UserRepository::update_with_replaced_address` returned.
/// `password_changed`: the same write set the password, and the notice says so.
///
/// Sent only when the previous address was verified: an address that never
/// proved its control must not be handed a link that puts the account back on
/// it (a chain A → B (unverified) → C would otherwise let B's holder revert
/// the account to B). Best-effort, like every mail AXIAM sends from a request
/// that already committed its write: a failure is logged, never returned, and
/// the caller waits at most [`NOTICE_TIMEOUT`].
pub async fn notify_previous_address<C: Connection + Clone>(
    state: &AppState<C>,
    replaced: Option<&ReplacedAddress>,
    after: &User,
    password_changed: bool,
    by: AddressChangedBy,
) {
    let Some(previous) = replaced.filter(|r| r.verified) else {
        return;
    };
    let sending = send_notice(state, &previous.email, after, password_changed, by);
    if tokio::time::timeout(NOTICE_TIMEOUT, sending).await.is_err() {
        tracing::warn!(
            tenant_id = %after.tenant_id,
            user_id = %after.id,
            "O-7: the email-change notice was not enqueued in time; continuing"
        );
    }
}

async fn send_notice<C: Connection + Clone>(
    state: &AppState<C>,
    previous_email: &str,
    after: &User,
    password_changed: bool,
    by: AddressChangedBy,
) {
    let raw_token = generate_token();
    let expires_at = Utc::now() + chrono::Duration::days(EMAIL_CHANGE_NOTICE_VALIDITY_DAYS);
    let notice = match state
        .mail
        .account_lock_report_repo
        .create_notice(CreateEmailChangeNotice {
            tenant_id: after.tenant_id,
            user_id: after.id,
            old_email: previous_email.to_owned(),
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
    // O-7b: the secret goes in the fragment, which the browser keeps to
    // itself: no access log, proxy or `Referer` carries it. The landing page
    // reads `#token=` (and still `?token=` from links mailed before).
    let report_url = state.auth_config.public_link(&format!(
        "/auth/email-change-report?tenant_id={}&change_id={}#token={raw_token}",
        after.tenant_id, notice.id
    ));
    let msg = OutboundMailMessage {
        mail_type: MailType::EmailChangeNotice,
        tenant_id: after.tenant_id,
        org_id,
        user_id: after.id,
        // The previous address, read from the user row by the write. The
        // mail consumer sends this one type to the message's address (its
        // SEC-055 exception); every other type goes to the record's address.
        to_address: notice.old_email.clone(),
        template_context: serde_json::json!({
            "change_id": notice.id.to_string(),
            "new_email": notice.new_email,
            "changed_at": notice.created_at.to_rfc3339(),
            "password_note": if password_changed { PASSWORD_NOTE } else { "" },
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

    let mut metadata = serde_json::json!({ "user_id": after.id, "change_id": notice.id });
    if let serde_json::Value::Object(source) = by.source {
        metadata
            .as_object_mut()
            .expect("an object literal")
            .extend(source);
    }
    append_audit(
        state,
        after.tenant_id,
        by.actor_id,
        by.actor_type,
        AUDIT_NOTICE_SENT,
        after.id,
        by.ip_address,
        metadata,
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
    // L5: a deleted (tombstoned) tenant's notices are dead at once. SB-03's
    // admission reads a tombstone as "no such tenant". A suspended tenant is
    // still served: locking an account is protective, and a suspension is
    // lifted with the accounts as they were.
    match axiam_core::models::tenant::TenantAdmission::admit(&state.tenant_repo, req.tenant_id)
        .await
    {
        Ok(()) | Err(AxiamError::TenantSuspended) => {}
        Err(_) => return Ok(()),
    }

    let token_hash = crate::handlers::gdpr::sha256_hex(&req.token);
    let repo = &state.mail.account_lock_report_repo;

    // Read by (tenant, change id), compare the hash in constant time. The
    // redemption below checks it again inside its write, together with
    // "unused", "unexpired" (at the datastore's clock) and "no open report".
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

    // R-01: the password the lock puts in place is hashed under the hash gate,
    // and before the link is spent. The answer says nothing, so a busy gate
    // must not drop the lock: this one waits its turn.
    let gate = axiam_auth::crypto_gate::HashGate {
        wait: std::time::Duration::MAX,
        ..state.hash_gate()
    };
    let scramble = gate
        .hash(state.auth_config.peppers(), &generate_token())
        .await?;

    // One transaction: spent, siblings voided, account locked and its address
    // restored (or unverified), its pending links deleted, the report filed
    // `lock_incomplete`.
    let (notice, report) = match repo
        .redeem_notice(req.tenant_id, req.change_id, &token_hash)
        .await?
    {
        NoticeRedemption::Filed { notice, report } => (notice, report),
        NoticeRedemption::NotRedeemed => return Ok(()),
    };
    // The link proved the tenant: its rules are to see the request's row.
    crate::handlers::auth::attribute_sign_in_tenant(state, http_req, notice.tenant_id).await;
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

    complete_lock(state, authz, http_req, &notice, &report, scramble).await
}

/// The rest of the lock, after the redemption's transaction locked the account
/// (O-7b, D-a and L2): wipe the credentials, end every bearer credential, and
/// record whether all of it happened.
async fn complete_lock<C: Connection + Clone>(
    state: &AppState<C>,
    authz: &AuthzData,
    http_req: &HttpRequest,
    notice: &EmailChangeNotice,
    report: &AccountLockReport,
    scramble: String,
) -> Result<(), AxiamError> {
    let ip = client_ip(http_req);
    let (tenant_id, user_id) = (notice.tenant_id, notice.user_id);
    let repo = &state.mail.account_lock_report_repo;
    let account = match state.user_repo.get_by_id(tenant_id, user_id).await {
        Ok(account) => account,
        // Gone or erased: nothing is left to wipe.
        Err(AxiamError::NotFound { .. }) => {
            let _ = repo.set_lock_incomplete(tenant_id, report.id, false).await;
            return Ok(());
        }
        Err(other) => {
            record_lock_incomplete(state, report, &["read_account"], ip).await;
            return Err(other);
        }
    };
    if matches!(account.status, UserStatus::Deleted | UserStatus::Anonymized) {
        let _ = repo.set_lock_incomplete(tenant_id, report.id, false).await;
        return Ok(());
    }

    let failed = wipe_credentials(state, authz, http_req, tenant_id, user_id, Some(scramble)).await;
    if !failed.contains(&"password") {
        mail_password_changed(state, tenant_id, user_id, PasswordChangedBy::MailedLink).await;
    }
    state
        .ssf
        .emitter
        .account_disabled(tenant_id, &account)
        .await;

    let mut failed: Vec<&'static str> = failed;
    if failed.is_empty()
        && let Err(error) = repo.set_lock_incomplete(tenant_id, report.id, false).await
    {
        tracing::error!(
            %tenant_id, %user_id, report_id = %report.id, %error,
            "O-7b: the lock completed but the report still reads lock_incomplete"
        );
        failed.push("report_flag");
    }
    if !failed.is_empty() && failed != ["report_flag"] {
        record_lock_incomplete(state, report, &failed, ip.clone()).await;
    }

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
            "previous_address_restored": report.previous_address_restored,
            "lock_complete": failed.is_empty(),
        }),
    )
    .await;
    Ok(())
}

/// The lock could not finish: the report keeps `lock_incomplete` (the
/// redemption set it), and the failure is logged and audited (O-7b, L2).
async fn record_lock_incomplete<C: Connection + Clone>(
    state: &AppState<C>,
    report: &AccountLockReport,
    failed: &[&'static str],
    ip: Option<String>,
) {
    tracing::error!(
        tenant_id = %report.tenant_id,
        user_id = %report.user_id,
        report_id = %report.id,
        failed_steps = ?failed,
        "O-7b: the account is locked but the lock is incomplete; the unlock completes it"
    );
    if let Err(error) = state
        .audit_repo
        .append(CreateAuditLogEntry {
            tenant_id: report.tenant_id,
            actor_id: report.user_id,
            actor_type: ActorType::System,
            action: AUDIT_LOCK_INCOMPLETE.to_owned(),
            resource_id: Some(report.user_id),
            outcome: AuditOutcome::Failure,
            ip_address: ip,
            metadata: Some(serde_json::json!({
                "user_id": report.user_id,
                "report_id": report.id,
                "failed_steps": failed,
            })),
            organization_id: None,
        })
        .await
    {
        tracing::error!(%error, "O-7b: audit row not written");
    }
}

/// Remove every credential the account holds and end every bearer credential
/// (O-7b, D-a). Every step runs whatever the others did; the names of the
/// steps that failed are returned.
///
/// * The password (the hash `scramble`, of a value nobody holds), through the user repository's write
///   of the hash: the same path the unlock takes, which deletes the OPAQUE
///   record and moves the credential epoch in its transaction. A directory
///   account has no local password (the repository refuses one); its
///   directory password is a documented residual.
/// * Every TOTP secret (confirmed or pending) and every WebAuthn credential,
///   through `MfaMethodService::reset_mfa`, the code behind
///   `POST /users/{id}/reset-mfa`. A tenant that enforces MFA makes the owner
///   enrol again at the next sign-in. If the account had a factor and has
///   none now, the request raises `mfa_enrollment_changed`: an unlock after a
///   complete lock finds none and raises nothing.
/// * Every session, session refresh token and OAuth2 refresh token, and the
///   subject's cached authorization decisions.
async fn wipe_credentials<C: Connection + Clone>(
    state: &AppState<C>,
    authz: &AuthzData,
    http_req: &HttpRequest,
    tenant_id: Uuid,
    user_id: Uuid,
    scramble: Option<String>,
) -> Vec<&'static str> {
    let mut failed = Vec::new();
    if let Some(hash) = scramble {
        match state.user_repo.get_by_id(tenant_id, user_id).await {
            Ok(account) if account.is_directory_account() => {}
            Ok(_) => {
                let written = state
                    .user_repo
                    .update(
                        tenant_id,
                        user_id,
                        UpdateUser {
                            password_hash: Some(hash),
                            password_unusable: true,
                            ..Default::default()
                        },
                    )
                    .await;
                if let Err(error) = written {
                    tracing::error!(%tenant_id, %user_id, %error, "O-7b: password not scrambled");
                    failed.push("password");
                }
            }
            Err(error) => {
                tracing::error!(%tenant_id, %user_id, %error, "O-7b: account not read");
                failed.push("password");
            }
        }
    }
    let had_factor = has_factor(state, tenant_id, user_id).await;
    let reset = state.mfa_method_service.reset_mfa(tenant_id, user_id).await;
    // A reset that failed may have removed the factors before it did.
    if had_factor && (reset.is_ok() || !has_factor(state, tenant_id, user_id).await) {
        axiam_audit::raise_notification(http_req, NotificationEventType::MfaEnrollmentChanged);
    }
    if let Err(error) = reset {
        tracing::error!(%tenant_id, %user_id, %error, "O-7b: MFA factors not removed");
        failed.push("mfa_factors");
    }
    if let Err(error) = state
        .auth_service
        .revoke_all_sessions(tenant_id, user_id)
        .await
    {
        tracing::error!(%tenant_id, %user_id, %error, "O-7b: sessions not revoked");
        failed.push("sessions");
    }
    if let Err(error) = authz.get_ref().invalidate_subject(tenant_id, user_id).await {
        tracing::error!(%tenant_id, %user_id, %error, "O-7b: authz cache not invalidated");
        failed.push("authz_cache");
    }
    failed
}

/// Whether the account has a confirmed factor. One that cannot be read counts
/// as one that has: a notice too many rather than a removal nobody hears of.
async fn has_factor<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    user_id: Uuid,
) -> bool {
    let totp = state.user_repo.get_by_id(tenant_id, user_id).await;
    if !matches!(totp, Ok(ref account) if !account.mfa_enabled) {
        return true;
    }
    let keys = &state.webauthn.webauthn_credential_repo;
    !matches!(keys.count_by_user(tenant_id, user_id).await, Ok(0))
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

/// The status an unlock writes, or `None` to leave the account `Locked` (F2):
/// an account that was deactivated or locked before the report is not opened by
/// resolving it. `PendingVerification` does not come back, because the reviewer
/// confirmed the address.
fn status_after_unlock(before: Option<&UserStatus>) -> Option<UserStatus> {
    match before {
        Some(UserStatus::Inactive) => Some(UserStatus::Inactive),
        Some(UserStatus::Locked) => None,
        _ => Some(UserStatus::Active),
    }
}

/// `POST /api/v1/account-lock-reports/{report_id}/unlock`
///
/// Unlocks the account of an open report, sending the password reset to the
/// address the reviewer chose (`outcome`, O-7b D-b): the report's `old_email`
/// (`restore_previous`) or its `new_email` (`reject_report`), and no other.
/// In order: the lock's credential wipe is completed (every TOTP secret and
/// WebAuthn credential, every session and refresh token); then, in one
/// transaction that requires the report to be open, the account is put
/// on the chosen address, marked verified, its password replaced by an
/// unusable one, and a `Locked` account returned to the status it had before
/// the report: `Inactive` or `Locked` stay so, any other status and one that
/// was not recorded become `Active`. An account whose erasure is pending stays
/// `Inactive`, and cancelling the erasure restores that status. An account that
/// had no password of its own still has none, and the report is resolved. An
/// unlock that fails before that transaction committed leaves the report open
/// and can simply be retried; one that loses to another reviewer changes
/// nothing and answers `409`. Then the reset mail is sent.
#[utoipa::path(
    post,
    path = "/api/v1/account-lock-reports/{report_id}/unlock",
    tag = "users",
    params(("report_id" = Uuid, Path, description = "Report ID")),
    request_body = UnlockRequest,
    responses(
        (status = 200, description = "Account unlocked on the chosen address, report resolved, reset mail enqueued to that address if the account is `Active` again", body = UnlockResponse),
        (status = 400, description = "`validation_error`: `outcome` is missing or not `restore_previous`/`reject_report`, or the note is longer than 2000 characters"),
        (status = 403, description = "Missing `users:review_lock_reports`, a token minted for an OAuth2 client, or the report is about the caller's own account"),
        (status = 404, description = "No such report in the tenant, or its account no longer exists"),
        (status = 409, description = "`conflict`: the report is already resolved, or the address `outcome` chose belongs to another account of the tenant (use the other outcome or resolve the conflict first); the report stays open"),
        (status = 503, description = "`service_unavailable`: the password-hash gate gave no permit within the bounded wait. Retry later"),
    ),
    security(("bearer" = []))
)]
pub async fn unlock<C: Connection + Clone>(
    http_req: HttpRequest,
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: DeferredJson<serde_json::Value>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new(REVIEW_PERMISSION, Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    user.require_console_sign_in()?;
    let report_id = path.into_inner();
    let body: UnlockRequest = read_optional_or_return!(body)
        .map(|b| b.into_inner())
        .and_then(|v| serde_json::from_value(v).ok())
        .ok_or_else(|| AxiamError::Validation {
            message: "outcome is required: restore_previous or reject_report".into(),
        })?;
    let outcome = body.outcome;
    let note = body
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
    if report.status != AccountLockReportStatus::Open {
        return Err(already_resolved().into());
    }

    let account = state.user_repo.get_by_id(tenant_id, report.user_id).await?;
    // The reset goes to one of the two addresses of the report, never a third.
    let target = match outcome {
        UnlockOutcome::RestorePrevious => report.old_email.clone(),
        UnlockOutcome::RejectReport => report.new_email.clone(),
    };
    if account.email != target {
        match state.user_repo.get_by_email(tenant_id, &target).await {
            Ok(holder) if holder.id != account.id => {
                return Err(address_taken(outcome).into());
            }
            Ok(_) | Err(AxiamError::NotFound { .. }) => {}
            Err(other) => return Err(other.into()),
        }
    }

    // Complete the lock's wipe (a no-op after a complete lock): every factor,
    // every session and refresh token. A failure stops here, report open.
    let peppers = state.auth_config.peppers();
    // R-01: before the wipe, so that a busy hash gate (503) changes nothing.
    let new_password_hash = if account.is_directory_account() {
        None
    } else {
        Some(
            state
                .hash_gate()
                .hash(peppers.clone(), &generate_token())
                .await?,
        )
    };

    let failed = wipe_credentials(&state, &authz, &http_req, tenant_id, report.user_id, None).await;
    if !failed.is_empty() {
        return Err(AxiamError::Internal(format!(
            "the unlock could not complete the lock ({}); the report stays open, retry",
            failed.join(", ")
        ))
        .into());
    }

    // The password goes in the same write: an account must never be Active
    // with a password the person who changed its address may know. A
    // directory account's password is its directory's, and the repository
    // refuses a local one (a documented residual).
    let mut update = UpdateUser {
        email: (account.email != target).then(|| target.clone()),
        // Verified explicitly: the reviewer confirmed the person out of band,
        // and the address was the account's own before the dispute.
        email_verified_at: Some(Some(Utc::now())),
        // The one write that may set `Active` while the report is open, and it
        // resolves the report in the same transaction (O-7c, N-029, N-030).
        resolves_lock_report: Some(LockReportResolution {
            report_id,
            resolved_by: user.user_id,
            note,
            outcome,
        }),
        ..Default::default()
    };
    if let Some(hash) = new_password_hash {
        update.password_unusable = true;
        update.password_hash = Some(hash);
    }
    if account.status == UserStatus::Locked {
        update.status = status_after_unlock(report.previous_status.as_ref());
        update.failed_login_attempts = Some(0);
        update.locked_until = Some(None);
        update.last_failed_login_at = Some(None);
    }
    let unlocked = match state
        .user_repo
        .update(tenant_id, report.user_id, update)
        .await
    {
        Ok(user) => user,
        // The address was taken between the check and the write.
        Err(AxiamError::AlreadyExists { .. }) => {
            return Err(address_taken(outcome).into());
        }
        // Among them: another reviewer resolved the report first.
        Err(other) => return Err(other.into()),
    };
    // Committed: the account is unlocked and the report resolved. The sweep
    // below catches a session that slipped in after the wipe above; a failure
    // cannot undo the unlock, so it is logged and the rest goes on.
    if let Err(error) = state
        .auth_service
        .revoke_all_sessions(tenant_id, report.user_id)
        .await
    {
        tracing::error!(%tenant_id, user_id = %report.user_id, %error, "O-7b: sessions not revoked after the unlock");
    }
    if let Err(error) = authz
        .get_ref()
        .invalidate_subject(tenant_id, report.user_id)
        .await
    {
        tracing::error!(%tenant_id, user_id = %report.user_id, %error, "O-7b: authz cache not invalidated after the unlock");
    }
    mail_password_changed(
        &state,
        tenant_id,
        report.user_id,
        PasswordChangedBy::AdministratorOrSystem,
    )
    .await;
    if account.status == UserStatus::Locked {
        with_cause(Some(InitiatingEntity::Admin), async {
            announce_enabled(&state, &unlocked, true).await;
        })
        .await;
    }
    // Resolved by now: a failed read must not lose the audit rows below.
    let report = repo
        .get_report(tenant_id, report_id)
        .await
        .unwrap_or(report);
    let ip = client_ip(&http_req);
    append_audit(
        &state,
        tenant_id,
        user.user_id,
        ActorType::User,
        AUDIT_REPORT_RESOLVED,
        report.user_id,
        ip.clone(),
        serde_json::json!({
            "user_id": report.user_id,
            "report_id": report.id,
            "outcome": outcome.as_str(),
        }),
    )
    .await;

    // The reset mail: the same token and mail a "forgot password" request
    // produces, to the chosen address — and only if that address is still the
    // account's (the lookup is by address, and must land on this account).
    let password_reset_sent = match state
        .mail
        .password_reset_service
        .initiate_reset(
            tenant_id,
            &target,
            state.auth_config.password_reset_token_expiry_hours,
            &peppers,
        )
        .await
    {
        Ok(Some((raw_token, user_id, expires_at))) if user_id == report.user_id => {
            crate::handlers::password_reset::send_reset_mail(
                &state, tenant_id, user_id, &target, &raw_token, expires_at,
            )
            .await
        }
        Ok(_) | Err(AxiamError::RateLimited) => false,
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
            "outcome": outcome.as_str(),
            "status": format!("{:?}", unlocked.status),
            "password_reset_sent": password_reset_sent,
        }),
    )
    .await;

    let report = repo
        .get_report(tenant_id, report.id)
        .await
        .unwrap_or(report);
    Ok(HttpResponse::Ok().json(UnlockResponse {
        report,
        account_status: unlocked.status,
        password_reset_sent,
    }))
}

fn already_resolved() -> AxiamError {
    AxiamError::Conflict {
        reason: "the report is already resolved".into(),
    }
}

fn address_taken(outcome: UnlockOutcome) -> AxiamError {
    AxiamError::Conflict {
        reason: format!(
            "{}: the address it would put the account on belongs to another account of \
             the tenant; choose the other outcome or resolve that conflict first",
            outcome.as_str()
        ),
    }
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
