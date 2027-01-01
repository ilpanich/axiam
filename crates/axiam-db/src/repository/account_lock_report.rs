//! SurrealDB implementation of [`AccountLockReportRepository`] (O-7, schema
//! v124): the email-change notices mailed to an account's previous address and
//! the account-lock reports their "this wasn't me" link files.

use axiam_core::error::AxiamResult;
use axiam_core::id::new_id;
use axiam_core::models::account_lock_report::{
    ADDRESS_HISTORY_DAYS, ADDRESS_HISTORY_MAX, AccountLockReport, AccountLockReportStatus,
    AddressChange, CreateEmailChangeNotice, EmailChangeNotice, NoticeRedemption, UnlockOutcome,
};
use axiam_core::provisioning::ProvisioningSink;
use axiam_core::repository::{AccountLockReportRepository, PaginatedResult, Pagination};
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{CountRow, classify_write_error, parse_uuid, retry_on_write_conflict};
use crate::record_cache::RecordCaches;

#[derive(SurrealValue)]
struct NoticeRow {
    record_id: String,
    tenant_id: String,
    user_id: String,
    old_email: String,
    new_email: String,
    token_hash: String,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    used_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for NoticeRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Addresses are personal data and the hash is link material: neither
        // belongs in a log line.
        f.debug_struct("NoticeRow")
            .field("record_id", &self.record_id)
            .field("tenant_id", &self.tenant_id)
            .field("user_id", &self.user_id)
            .field("expires_at", &self.expires_at)
            .field("used_at", &self.used_at)
            .finish_non_exhaustive()
    }
}

impl NoticeRow {
    fn into_domain(self) -> Result<EmailChangeNotice, DbError> {
        Ok(EmailChangeNotice {
            id: parse_uuid(&self.record_id, "record_id")?,
            tenant_id: parse_uuid(&self.tenant_id, "tenant_id")?,
            user_id: parse_uuid(&self.user_id, "user_id")?,
            old_email: self.old_email,
            new_email: self.new_email,
            token_hash: self.token_hash,
            created_at: self.created_at,
            expires_at: self.expires_at,
            used_at: self.used_at,
        })
    }
}

#[derive(SurrealValue)]
struct AddressChangeRow {
    changed_at: DateTime<Utc>,
    old_email: String,
    new_email: String,
}

#[derive(SurrealValue)]
struct ReportRow {
    record_id: String,
    tenant_id: String,
    user_id: String,
    change_id: String,
    old_email: String,
    new_email: String,
    changed_at: DateTime<Utc>,
    reported_at: DateTime<Utc>,
    status: String,
    resolved_at: Option<DateTime<Utc>>,
    resolved_by: Option<String>,
    resolution_note: Option<String>,
    previous_address_restored: Option<bool>,
    current_email: Option<String>,
    lock_incomplete: Option<bool>,
    outcome: Option<String>,
    #[surreal(default)]
    previous_status: Option<String>,
    #[surreal(default)]
    address_history: Option<Vec<AddressChangeRow>>,
}

impl std::fmt::Debug for ReportRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReportRow")
            .field("record_id", &self.record_id)
            .field("tenant_id", &self.tenant_id)
            .field("user_id", &self.user_id)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl ReportRow {
    fn into_domain(self) -> Result<AccountLockReport, DbError> {
        Ok(AccountLockReport {
            id: parse_uuid(&self.record_id, "record_id")?,
            tenant_id: parse_uuid(&self.tenant_id, "tenant_id")?,
            user_id: parse_uuid(&self.user_id, "user_id")?,
            change_id: parse_uuid(&self.change_id, "change_id")?,
            old_email: self.old_email,
            new_email: self.new_email,
            changed_at: self.changed_at,
            reported_at: self.reported_at,
            status: self
                .status
                .parse::<AccountLockReportStatus>()
                .map_err(DbError::Serialization)?,
            resolved_at: self.resolved_at,
            resolved_by: self
                .resolved_by
                .as_deref()
                .map(|id| parse_uuid(id, "resolved_by"))
                .transpose()?,
            resolution_note: self.resolution_note,
            // Rows filed before schema v125 carry none of the O-7b fields.
            // Read conservatively: such a lock never wiped the credentials, so
            // it is incomplete, and whether it restored the previous address
            // is not known, so it is not claimed.
            previous_address_restored: self.previous_address_restored.unwrap_or(false),
            current_email: self.current_email,
            lock_incomplete: self.lock_incomplete.unwrap_or(true),
            outcome: self
                .outcome
                .as_deref()
                .map(str::parse::<UnlockOutcome>)
                .transpose()
                .map_err(DbError::Serialization)?,
            previous_status: self
                .previous_status
                .as_deref()
                .map(super::user::parse_status)
                .transpose()?,
            address_history: self
                .address_history
                .unwrap_or_default()
                .into_iter()
                .map(|c| AddressChange {
                    changed_at: c.changed_at,
                    old_email: c.old_email,
                    new_email: c.new_email,
                })
                .collect(),
        })
    }
}

#[derive(Debug, SurrealValue)]
struct RedeemRow {
    found: bool,
    user_id: Option<String>,
}

const NOTICE_COLUMNS: &str = "meta::id(id) AS record_id, tenant_id, user_id, old_email, \
     new_email, token_hash, created_at, expires_at, used_at";
const REPORT_COLUMNS: &str = "meta::id(id) AS record_id, tenant_id, user_id, change_id, \
     old_email, new_email, changed_at, reported_at, status, resolved_at, resolved_by, \
     resolution_note, previous_address_restored, current_email, lock_incomplete, outcome, \
     previous_status, address_history";

/// SurrealDB-backed [`AccountLockReportRepository`].
pub struct SurrealAccountLockReportRepository<C: Connection> {
    db: DbHandle<C>,
    /// The process's record caches, when enabled: the redemption writes the
    /// user row directly, so it forgets the cached copy itself (O-7b, L2).
    record_caches: Option<std::sync::Arc<RecordCaches>>,
    /// The redemption locks the account with its own statement, so it reports
    /// the change itself, as the user repository does for its writes.
    provisioning_sink: Option<std::sync::Arc<dyn ProvisioningSink>>,
}

impl<C: Connection> Clone for SurrealAccountLockReportRepository<C> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
            record_caches: self.record_caches.clone(),
            provisioning_sink: self.provisioning_sink.clone(),
        }
    }
}

impl<C: Connection> SurrealAccountLockReportRepository<C> {
    /// A repository over `db`.
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        Self {
            db: db.into(),
            record_caches: None,
            provisioning_sink: None,
        }
    }

    /// Forget the locked account's cached record after a redemption, as every
    /// writer of the user row does. Give it the caches the user repository
    /// holds.
    #[must_use]
    pub fn with_record_caches(mut self, caches: std::sync::Arc<RecordCaches>) -> Self {
        self.record_caches = Some(caches);
        self
    }

    /// Report the account a redemption locked to `sink`, after the commit
    /// (outbound SCIM). Give it the sink the user repository holds.
    #[must_use]
    pub fn with_provisioning_sink(mut self, sink: std::sync::Arc<dyn ProvisioningSink>) -> Self {
        self.provisioning_sink = Some(sink);
        self
    }

    async fn report_by_change(
        &self,
        tenant_id: Uuid,
        change_id: Uuid,
    ) -> AxiamResult<Option<AccountLockReport>> {
        let mut result = self
            .db
            .current()
            .query(format!(
                "SELECT {REPORT_COLUMNS} FROM account_lock_report \
                 WHERE tenant_id = $tenant_id AND change_id = $change_id"
            ))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("change_id", change_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<ReportRow> = result.take(0).map_err(DbError::from)?;
        Ok(rows
            .into_iter()
            .next()
            .map(ReportRow::into_domain)
            .transpose()?)
    }
}

impl<C: Connection> AccountLockReportRepository for SurrealAccountLockReportRepository<C> {
    async fn create_notice(
        &self,
        input: CreateEmailChangeNotice,
    ) -> AxiamResult<EmailChangeNotice> {
        let id = new_id();
        let mut result = self
            .db
            .current()
            .query(format!(
                "CREATE type::record('email_change_notice', $id) SET \
                 tenant_id = $tenant_id, user_id = $user_id, \
                 old_email = $old_email, new_email = $new_email, \
                 token_hash = $token_hash, created_at = time::now(), \
                 expires_at = $expires_at, used_at = NONE; \
                 SELECT {NOTICE_COLUMNS} FROM type::record('email_change_notice', $id);"
            ))
            .bind(("id", id.to_string()))
            .bind(("tenant_id", input.tenant_id.to_string()))
            .bind(("user_id", input.user_id.to_string()))
            .bind(("old_email", input.old_email))
            .bind(("new_email", input.new_email))
            .bind(("token_hash", input.token_hash))
            .bind(("expires_at", input.expires_at))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| classify_write_error(e, "email_change_notice"))?;
        let rows: Vec<NoticeRow> = result.take(1).map_err(DbError::from)?;
        let row = rows.into_iter().next().ok_or_else(|| DbError::NotFound {
            entity: "email_change_notice".into(),
            id: id.to_string(),
        })?;
        Ok(row.into_domain()?)
    }

    async fn get_notice(
        &self,
        tenant_id: Uuid,
        change_id: Uuid,
    ) -> AxiamResult<Option<EmailChangeNotice>> {
        let mut result = self
            .db
            .current()
            .query(format!(
                "SELECT {NOTICE_COLUMNS} FROM type::record('email_change_notice', $id) \
                 WHERE tenant_id = $tenant_id"
            ))
            .bind(("id", change_id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<NoticeRow> = result.take(0).map_err(DbError::from)?;
        Ok(rows
            .into_iter()
            .next()
            .map(NoticeRow::into_domain)
            .transpose()?)
    }

    async fn redeem_notice(
        &self,
        tenant_id: Uuid,
        change_id: Uuid,
        token_hash: &str,
    ) -> AxiamResult<NoticeRedemption> {
        // One transaction (O-7b, L2): the link is spent, the account locked and
        // the report filed together, so a link can never be spent without a
        // locked account and a report a reviewer will see, nor file two
        // (`change_id` is UNIQUE on the report as well). Every condition is
        // checked inside the write, at the datastore's clock.
        //
        // * No redemption while the account has an OPEN report (H2a): a link
        //   of an earlier or later change must not move the account again
        //   while a reviewer has it.
        // * Every other unused notice of the account is voided (H2a): a chain
        //   A -> B -> C reported from A leaves B no link to take it back.
        // * The previous address is restored only when no OTHER account of the
        //   tenant holds it, in any letter case. Otherwise the
        //   account keeps its address, which is no longer trusted: its
        //   verification is cleared (H2b) and nobody vouches for it (M-1).
        // * Either way every unconsumed reset and verification token of the
        //   account is deleted: they were mailed to an address of the dispute,
        //   and the unlock mails a fresh reset to the address the reviewer
        //   chooses.
        // * A pending erasure request records `Locked` as its prior status, as
        //   every status write does (SR3-1), so cancelling it cannot reopen
        //   the account.
        // * The status before the lock is recorded for the unlock (F2). An account
        //   with a pending erasure request is parked `Inactive`; its status is
        //   then the one the request recorded.
        // * The report is filed with `lock_incomplete = true`: the credential
        //   wipe and the session revocation run after this transaction, and the
        //   caller clears the flag only when they all succeeded (fail closed).
        // * The account's address changes of the last days are copied onto the
        //   report (#1102): the notices they are read from are swept later.
        const REDEEM: &str = "BEGIN TRANSACTION; \
             LET $candidate = (SELECT user_id FROM type::record('email_change_notice', $change_id) \
                 WHERE tenant_id = $tenant_id)[0]; \
             LET $open = IF $candidate == NONE { [] } ELSE { \
                 (SELECT VALUE id FROM account_lock_report WHERE tenant_id = $tenant_id \
                     AND user_id = $candidate.user_id AND status = 'open') }; \
             LET $spent = IF array::len($open) > 0 { [] } ELSE { \
                 (UPDATE type::record('email_change_notice', $change_id) \
                     SET used_at = time::now() \
                     WHERE tenant_id = $tenant_id AND token_hash = $token_hash \
                       AND used_at IS NONE AND expires_at > time::now() \
                     RETURN BEFORE) }; \
             LET $notice = $spent[0]; \
             IF $notice != NONE { \
                 LET $uid = $notice.user_id; \
                 LET $parked = (SELECT VALUE prior_status FROM account_deletion \
                     WHERE tenant_id = $tenant_id AND user_id = $uid \
                       AND status = 'pending')[0]; \
                 LET $account = (SELECT email, status FROM type::record('user', $uid) \
                     WHERE tenant_id = $tenant_id)[0]; \
                 LET $lockable = $account != NONE \
                     AND $account.status NOT IN ['Deleted', 'Anonymized']; \
                 LET $holders = (SELECT VALUE id FROM user WHERE tenant_id = $tenant_id \
                     AND email_folded = string::lowercase(string::trim($notice.old_email)) \
                     AND id != type::record('user', $uid)); \
                 LET $restore = $lockable AND array::len($holders) == 0; \
                 UPDATE email_change_notice SET used_at = time::now() \
                     WHERE tenant_id = $tenant_id AND user_id = $uid AND used_at IS NONE; \
                 IF $restore { \
                     UPDATE type::record('user', $uid) SET status = 'Locked', \
                         email = $notice.old_email, email_verified_at = time::now(), \
                         email_provenance = { source: 'verification', at: time::now(), \
                             address: $notice.old_email }, \
                         updated_at = time::now() \
                     WHERE tenant_id = $tenant_id; \
                 } ELSE IF $lockable { \
                     UPDATE type::record('user', $uid) SET status = 'Locked', \
                         email_verified_at = NONE, \
                         email_provenance = { source: 'owner', at: time::now(), \
                             address: email }, \
                         updated_at = time::now() \
                     WHERE tenant_id = $tenant_id; \
                 }; \
                 IF $lockable { \
                     DELETE email_verification_token WHERE tenant_id = $tenant_id \
                         AND user_id = $uid AND consumed_at IS NONE; \
                     DELETE password_reset_token WHERE tenant_id = $tenant_id \
                         AND user_id = $uid AND consumed_at IS NONE; \
                     UPDATE account_deletion SET prior_status = 'Locked' \
                         WHERE tenant_id = $tenant_id AND user_id = $uid AND status = 'pending'; \
                 }; \
                 LET $current = (SELECT VALUE email FROM type::record('user', $uid) \
                     WHERE tenant_id = $tenant_id)[0]; \
                 CREATE type::record('account_lock_report', $report_id) SET \
                     tenant_id = $tenant_id, user_id = $uid, \
                     change_id = $change_id, old_email = $notice.old_email, \
                     new_email = $notice.new_email, changed_at = $notice.created_at, \
                     reported_at = time::now(), status = 'open', resolved_at = NONE, \
                     resolved_by = NONE, resolution_note = NONE, \
                     previous_address_restored = $restore, current_email = $current, \
                     lock_incomplete = true, outcome = NONE, \
                     previous_status = $parked ?? $account.status, \
                     address_history = (SELECT created_at AS changed_at, old_email, new_email \
                         FROM email_change_notice WHERE tenant_id = $tenant_id \
                           AND user_id = $uid AND created_at > $history_since \
                         ORDER BY changed_at ASC LIMIT $history_max); \
             }; \
             RETURN { found: $notice != NONE, user_id: $notice.user_id }; \
             COMMIT TRANSACTION";
        // Result slots: BEGIN (0), the four LETs (1-4), the IF (5), the RETURN (6).
        const OUTCOME_SLOT: usize = 6;

        let report_id = new_id();
        let history_since = Utc::now() - chrono::Duration::days(ADDRESS_HISTORY_DAYS);
        let redeemed = retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(REDEEM)
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("change_id", change_id.to_string()))
                .bind(("token_hash", token_hash.to_owned()))
                .bind(("report_id", report_id.to_string()))
                .bind(("history_since", history_since))
                .bind(("history_max", ADDRESS_HISTORY_MAX))
                .await
                .map_err(DbError::from)?;
            let errors = result.take_errors();
            if !errors.is_empty() {
                let text: Vec<String> = errors.into_values().map(|e| e.to_string()).collect();
                return Err(classify_write_error(text.join("; "), "account_lock_report"));
            }
            let row: Option<RedeemRow> = result.take(OUTCOME_SLOT).map_err(DbError::from)?;
            Ok::<_, DbError>(row.filter(|r| r.found))
        })
        .await?;
        let Some(redeemed) = redeemed else {
            return Ok(NoticeRedemption::NotRedeemed);
        };
        if let Some(user_id) = redeemed
            .user_id
            .as_deref()
            .and_then(|id| Uuid::parse_str(id).ok())
        {
            if let Some(caches) = self.record_caches.as_deref() {
                caches.forget_user(tenant_id, user_id);
            }
            // Committed, so reported before the reads below, which can fail.
            // The deliverer reads the row again, so a deleted account the lock
            // left alone does no harm.
            if let Some(sink) = &self.provisioning_sink {
                sink.user_changed(tenant_id, user_id).await;
            }
        }

        let notice = self
            .get_notice(tenant_id, change_id)
            .await?
            .ok_or_else(|| DbError::NotFound {
                entity: "email_change_notice".into(),
                id: change_id.to_string(),
            })?;
        let report = self
            .report_by_change(tenant_id, change_id)
            .await?
            .ok_or_else(|| DbError::NotFound {
                entity: "account_lock_report".into(),
                id: change_id.to_string(),
            })?;
        Ok(NoticeRedemption::Filed {
            notice: Box::new(notice),
            report: Box::new(report),
        })
    }

    async fn list_reports(
        &self,
        tenant_id: Uuid,
        status: Option<AccountLockReportStatus>,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<AccountLockReport>> {
        let filter = if status.is_some() {
            " AND status = $status"
        } else {
            ""
        };
        let status = status.map(|s| s.as_str().to_owned());
        let mut result = self
            .db
            .current()
            .query(format!(
                "SELECT count() AS total FROM account_lock_report \
                 WHERE tenant_id = $tenant_id{filter} GROUP ALL; \
                 SELECT {REPORT_COLUMNS} FROM account_lock_report \
                 WHERE tenant_id = $tenant_id{filter} \
                 ORDER BY reported_at DESC LIMIT $limit START $offset;"
            ))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("status", status))
            .bind(("limit", pagination.limit))
            .bind(("offset", pagination.offset))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let counts: Vec<CountRow> = result.take(0).map_err(DbError::from)?;
        let rows: Vec<ReportRow> = result.take(1).map_err(DbError::from)?;
        let items = rows
            .into_iter()
            .map(ReportRow::into_domain)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(PaginatedResult {
            items,
            total: counts.into_iter().next().map_or(0, |c| c.total),
            offset: pagination.offset,
            limit: pagination.limit,
        })
    }

    async fn get_report(&self, tenant_id: Uuid, report_id: Uuid) -> AxiamResult<AccountLockReport> {
        let mut result = self
            .db
            .current()
            .query(format!(
                "SELECT {REPORT_COLUMNS} FROM type::record('account_lock_report', $id) \
                 WHERE tenant_id = $tenant_id"
            ))
            .bind(("id", report_id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<ReportRow> = result.take(0).map_err(DbError::from)?;
        let row = rows.into_iter().next().ok_or_else(|| DbError::NotFound {
            entity: "account_lock_report".into(),
            id: report_id.to_string(),
        })?;
        Ok(row.into_domain()?)
    }

    async fn resolve_report(
        &self,
        tenant_id: Uuid,
        report_id: Uuid,
        resolved_by: Uuid,
        resolution_note: Option<String>,
        outcome: UnlockOutcome,
    ) -> AxiamResult<Option<AccountLockReport>> {
        // Exists in the tenant at all? `NotFound` otherwise, so another tenant's
        // report id answers exactly as an unknown one.
        self.get_report(tenant_id, report_id).await?;
        let mut result = self
            .db
            .current()
            .query(
                "UPDATE type::record('account_lock_report', $id) SET \
                     status = 'resolved', resolved_at = time::now(), \
                     resolved_by = $resolved_by, resolution_note = $note, \
                     outcome = $outcome \
                 WHERE tenant_id = $tenant_id AND status = 'open' \
                 RETURN VALUE status;",
            )
            .bind(("id", report_id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("resolved_by", resolved_by.to_string()))
            .bind(("note", resolution_note))
            .bind(("outcome", outcome.as_str().to_owned()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let moved: Vec<String> = result.take(0).map_err(DbError::from)?;
        if moved.is_empty() {
            return Ok(None);
        }
        Ok(Some(self.get_report(tenant_id, report_id).await?))
    }

    async fn has_open_report(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<bool> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT VALUE meta::id(id) FROM account_lock_report \
                 WHERE tenant_id = $tenant_id AND user_id = $user_id AND status = 'open' \
                 LIMIT 1",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("user_id", user_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let ids: Vec<String> = result.take(0).map_err(DbError::from)?;
        Ok(!ids.is_empty())
    }

    async fn claim_enabled_signal(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<bool> {
        let stamped = retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(
                    "UPDATE account_lock_report SET enabled_signalled_at = time::now() \
                     WHERE tenant_id = $tenant_id AND user_id = $user_id \
                       AND previous_status = 'Locked' AND enabled_signalled_at = NONE \
                     RETURN VALUE meta::id(id);",
                )
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("user_id", user_id.to_string()))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(|e| classify_write_error(e, "account_lock_report"))?;
            let ids: Vec<String> = result.take(0).map_err(DbError::from)?;
            Ok::<_, DbError>(!ids.is_empty())
        })
        .await?;
        Ok(stamped)
    }

    async fn set_lock_incomplete(
        &self,
        tenant_id: Uuid,
        report_id: Uuid,
        incomplete: bool,
    ) -> AxiamResult<()> {
        let mut result = self
            .db
            .current()
            .query(
                "UPDATE type::record('account_lock_report', $id) \
                 SET lock_incomplete = $incomplete WHERE tenant_id = $tenant_id \
                 RETURN VALUE meta::id(id);",
            )
            .bind(("id", report_id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("incomplete", incomplete))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| classify_write_error(e, "account_lock_report"))?;
        let ids: Vec<String> = result.take(0).map_err(DbError::from)?;
        if ids.is_empty() {
            return Err(DbError::NotFound {
                entity: "account_lock_report".into(),
                id: report_id.to_string(),
            }
            .into());
        }
        Ok(())
    }

    async fn sweep_notices(&self, dead_before: DateTime<Utc>) -> AxiamResult<u64> {
        // Notices no redemption will ever accept (used, or past their expiry)
        // and dead for longer than the retention. A live notice is never
        // touched, whatever its age.
        let mut result = self
            .db
            .current()
            .query(
                "LET $removed = (DELETE email_change_notice \
                     WHERE (used_at != NONE AND used_at < $cutoff) OR expires_at < $cutoff \
                     RETURN BEFORE); \
                 SELECT VALUE meta::id(id) FROM $removed",
            )
            .bind(("cutoff", dead_before))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| classify_write_error(e, "email_change_notice"))?;
        let removed: Vec<String> = result.take(1).map_err(DbError::from)?;
        Ok(removed.len() as u64)
    }
}
