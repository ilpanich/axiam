//! Email-change notices and the account-lock reports they can file (O-7).
//!
//! When an account's email address changes, the address it had before is sent
//! a notice ([`EmailChangeNotice`]) with a single-use link. Following that link
//! and confirming locks the account, puts the old address back, ends every
//! session and refresh token, and files an [`AccountLockReport`] that the
//! tenant's reviewers (permission `users:review_lock_reports`) can resolve by
//! unlocking the account and sending a password reset to the restored address.
//!
//! Both records are tenant-scoped. The link's secret is never stored: only its
//! SHA-256 hash, as every other emailed single-use token in AXIAM.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::user::UserStatus;

/// How long the "this wasn't me" link of an email-change notice stays valid.
pub const EMAIL_CHANGE_NOTICE_VALIDITY_DAYS: i64 = 7;

/// One email change, as told to the address the account had before it.
///
/// `id` is the change id the link carries; the link is valid for this change
/// only, until `expires_at`, and once (`used_at`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailChangeNotice {
    /// The change id.
    pub id: Uuid,
    /// The tenant of the account.
    pub tenant_id: Uuid,
    /// The account whose address changed.
    pub user_id: Uuid,
    /// The address the account had before the change: the notice's recipient.
    pub old_email: String,
    /// The address the change wrote.
    pub new_email: String,
    /// SHA-256 (hex) of the link's secret.
    pub token_hash: String,
    /// When the change was made.
    pub created_at: DateTime<Utc>,
    /// When the link stops working.
    pub expires_at: DateTime<Utc>,
    /// When the link was used, if it was.
    pub used_at: Option<DateTime<Utc>>,
}

/// Input for recording an email-change notice.
#[derive(Debug, Clone)]
pub struct CreateEmailChangeNotice {
    /// The tenant of the account.
    pub tenant_id: Uuid,
    /// The account whose address changed.
    pub user_id: Uuid,
    /// The address before the change.
    pub old_email: String,
    /// The address after the change.
    pub new_email: String,
    /// SHA-256 (hex) of the link's secret.
    pub token_hash: String,
    /// When the link stops working.
    pub expires_at: DateTime<Utc>,
}

/// Whether a report still waits for a reviewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccountLockReportStatus {
    /// Filed; the account is locked and nobody has acted on it yet.
    Open,
    /// A reviewer resolved it.
    Resolved,
}

impl AccountLockReportStatus {
    /// The stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Resolved => "resolved",
        }
    }
}

impl std::str::FromStr for AccountLockReportStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "open" => Ok(Self::Open),
            "resolved" => Ok(Self::Resolved),
            other => Err(format!("invalid account lock report status: {other}")),
        }
    }
}

/// How long a spent or expired notice is kept before the cleanup task deletes
/// it (O-7b, L5).
///
/// A notice is useless once used or expired: redemption refuses both inside its
/// own write. It is kept a while for the reviewer and the mail consumer: the
/// consumer drops a notice message whose record is gone (L4), and a mail held
/// in a retry backoff or a dead-letter replay can be days late; 30 days also
/// covers a month of incident review, when a reviewer may want to see which
/// links of an account were still outstanding. The report itself, not the
/// notice, is the lasting record, and it leaves only with the account or the
/// tenant.
pub const EMAIL_CHANGE_NOTICE_RETENTION_DAYS: i64 = 30;

/// How far back a report's address history reaches from the moment it is filed
/// (#1102): the life of a notice's link, so every change whose link could
/// still have been followed is listed.
pub const ADDRESS_HISTORY_DAYS: i64 = EMAIL_CHANGE_NOTICE_VALIDITY_DAYS;

/// The most changes a report keeps (#1102). The oldest are kept: they hold the
/// address the account had before the trouble began.
pub const ADDRESS_HISTORY_MAX: usize = 50;

/// One address change, as copied onto a report when it was filed (#1102).
///
/// Taken from the email-change notices, which are recorded only for a change
/// away from a **verified** address: every `old_email` here was verified, and a
/// change away from an unverified address is not listed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AddressChange {
    /// When the change was made.
    pub changed_at: DateTime<Utc>,
    /// The verified address the account had before the change.
    pub old_email: String,
    /// The address the change wrote.
    pub new_email: String,
}

impl std::fmt::Debug for AddressChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Addresses are personal data and do not belong in a log line.
        f.debug_struct("AddressChange")
            .field("changed_at", &self.changed_at)
            .finish_non_exhaustive()
    }
}

/// Where the unlock's password-reset mail goes: the reviewer's decision
/// (O-7b, maintainer decision D-b), recorded on the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnlockOutcome {
    /// The report is genuine: the account goes (or stays) on the report's
    /// `old_email`, marked verified, and the reset mail goes there. Refused
    /// while that address belongs to another account of the tenant.
    RestorePrevious,
    /// The change was genuine: the account goes back on the report's
    /// `new_email`, marked verified (it was the account's address before the
    /// lock), and the reset mail goes there.
    RejectReport,
}

impl UnlockOutcome {
    /// The stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RestorePrevious => "restore_previous",
            Self::RejectReport => "reject_report",
        }
    }
}

impl std::str::FromStr for UnlockOutcome {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "restore_previous" => Ok(Self::RestorePrevious),
            "reject_report" => Ok(Self::RejectReport),
            other => Err(format!("invalid unlock outcome: {other}")),
        }
    }
}

/// A report filed by the owner of an old address through an email-change
/// notice: "this change was not me, lock the account".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AccountLockReport {
    /// The report id.
    pub id: Uuid,
    /// The tenant of the account.
    pub tenant_id: Uuid,
    /// The locked account.
    pub user_id: Uuid,
    /// The email change the report is about.
    pub change_id: Uuid,
    /// The address before the change; the account was put back on it.
    pub old_email: String,
    /// The address the change wrote.
    pub new_email: String,
    /// When the email change was made.
    pub changed_at: DateTime<Utc>,
    /// When the report was filed (the link was used).
    pub reported_at: DateTime<Utc>,
    /// `open` until a reviewer resolves it.
    pub status: AccountLockReportStatus,
    /// When a reviewer resolved it.
    pub resolved_at: Option<DateTime<Utc>>,
    /// The reviewer who resolved it.
    pub resolved_by: Option<Uuid>,
    /// The reviewer's note.
    pub resolution_note: Option<String>,
    /// Whether the lock put the account back on `old_email` (O-7b, H2b).
    /// `false` when that address belonged to another account of the tenant:
    /// the account then kept `current_email`, which the lock marked unverified.
    pub previous_address_restored: bool,
    /// The account's address once the lock was done: `old_email` when it was
    /// restored, the address the account had otherwise.
    pub current_email: Option<String>,
    /// `true` until every step of the lock finished: the password scramble,
    /// the removal of every TOTP secret and WebAuthn credential, and the
    /// revocation of every session and refresh token (O-7b, L2). The
    /// redemption files the report with it set; the handler clears it only
    /// once all of those succeeded, so a crash or a failure part-way leaves it
    /// set, and the unlock completes the wipe before anything else.
    pub lock_incomplete: bool,
    /// The reviewer's choice of where the reset mail went, once resolved.
    pub outcome: Option<UnlockOutcome>,
    /// The status the account had when the report locked it, to which the
    /// unlock returns it: `Inactive` and `Locked` stay, the others become
    /// `Active`. `null` for a report filed by a release that did not record it
    /// (schema v144), whose unlock makes the account `Active`.
    #[serde(default)]
    pub previous_status: Option<UserStatus>,
    /// The address changes of the seven days before the report, oldest first
    /// (#1102), at most 50. For the reviewer to read; the unlock takes no
    /// address from it. Empty for a report filed before schema v148.
    #[serde(default)]
    pub address_history: Vec<AddressChange>,
}

/// What redeeming a link did.
#[derive(Debug, Clone)]
pub enum NoticeRedemption {
    /// The link was live and is now spent; in the same transaction every
    /// other unused notice of the account was voided, the account was locked
    /// (its previous address restored when no other account holds it, its
    /// pending reset and verification links deleted) and the report filed,
    /// with `lock_incomplete` set.
    Filed {
        /// The notice, as it was before redemption.
        notice: Box<EmailChangeNotice>,
        /// The report filed for it.
        report: Box<AccountLockReport>,
    },
    /// No live link matched: unknown, expired, already used, another
    /// tenant's, or the account already has an open report. Nothing was
    /// written. The caller answers this exactly as it answers `Filed`.
    NotRedeemed,
}
