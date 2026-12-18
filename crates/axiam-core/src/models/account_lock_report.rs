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
}

/// What redeeming a link did.
#[derive(Debug, Clone)]
pub enum NoticeRedemption {
    /// The link was live and is now spent; the report was filed in the same
    /// transaction.
    Filed {
        /// The notice, as it was before redemption.
        notice: Box<EmailChangeNotice>,
        /// The report filed for it.
        report: Box<AccountLockReport>,
    },
    /// No live link matched: unknown, expired, already used, or another
    /// tenant's. The caller answers this exactly as it answers `Filed`.
    NotRedeemed,
}
