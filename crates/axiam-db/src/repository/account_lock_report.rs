//! SurrealDB implementation of [`AccountLockReportRepository`] (O-7, schema
//! v124): the email-change notices mailed to an account's previous address and
//! the account-lock reports their "this wasn't me" link files.

use axiam_core::error::AxiamResult;
use axiam_core::id::new_id;
use axiam_core::models::account_lock_report::{
    AccountLockReport, AccountLockReportStatus, CreateEmailChangeNotice, EmailChangeNotice,
    NoticeRedemption,
};
use axiam_core::repository::{AccountLockReportRepository, PaginatedResult, Pagination};
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{CountRow, classify_write_error, parse_uuid, retry_on_write_conflict};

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
        })
    }
}

#[derive(Debug, SurrealValue)]
struct RedeemRow {
    found: bool,
}

const NOTICE_COLUMNS: &str = "meta::id(id) AS record_id, tenant_id, user_id, old_email, \
     new_email, token_hash, created_at, expires_at, used_at";
const REPORT_COLUMNS: &str = "meta::id(id) AS record_id, tenant_id, user_id, change_id, \
     old_email, new_email, changed_at, reported_at, status, resolved_at, resolved_by, \
     resolution_note";

/// SurrealDB-backed [`AccountLockReportRepository`].
pub struct SurrealAccountLockReportRepository<C: Connection> {
    db: DbHandle<C>,
}

impl<C: Connection> Clone for SurrealAccountLockReportRepository<C> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
        }
    }
}

impl<C: Connection> SurrealAccountLockReportRepository<C> {
    /// A repository over `db`.
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        Self { db: db.into() }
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
        // One transaction: the link is spent and its report filed together, so
        // a link can never be spent without a report a reviewer will see, nor
        // file two (`change_id` is UNIQUE on the report as well). Every
        // condition is checked inside the write, at the datastore's clock.
        const REDEEM: &str = "BEGIN TRANSACTION; \
             LET $spent = (UPDATE type::record('email_change_notice', $change_id) \
                 SET used_at = time::now() \
                 WHERE tenant_id = $tenant_id AND token_hash = $token_hash \
                   AND used_at IS NONE AND expires_at > time::now() \
                 RETURN BEFORE); \
             LET $notice = $spent[0]; \
             IF $notice != NONE { \
                 CREATE type::record('account_lock_report', $report_id) SET \
                     tenant_id = $tenant_id, user_id = $notice.user_id, \
                     change_id = $change_id, old_email = $notice.old_email, \
                     new_email = $notice.new_email, changed_at = $notice.created_at, \
                     reported_at = time::now(), status = 'open', resolved_at = NONE, \
                     resolved_by = NONE, resolution_note = NONE \
             }; \
             RETURN { found: $notice != NONE }; \
             COMMIT TRANSACTION";
        // Result slots: BEGIN (0), the two LETs (1-2), the IF (3), the RETURN (4).
        const OUTCOME_SLOT: usize = 4;

        let report_id = new_id();
        let found = retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(REDEEM)
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("change_id", change_id.to_string()))
                .bind(("token_hash", token_hash.to_owned()))
                .bind(("report_id", report_id.to_string()))
                .await
                .map_err(DbError::from)?;
            let errors = result.take_errors();
            if !errors.is_empty() {
                let text: Vec<String> = errors.into_values().map(|e| e.to_string()).collect();
                return Err(classify_write_error(text.join("; "), "account_lock_report"));
            }
            let row: Option<RedeemRow> = result.take(OUTCOME_SLOT).map_err(DbError::from)?;
            Ok::<_, DbError>(row.is_some_and(|r| r.found))
        })
        .await?;
        if !found {
            return Ok(NoticeRedemption::NotRedeemed);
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
                     resolved_by = $resolved_by, resolution_note = $note \
                 WHERE tenant_id = $tenant_id AND status = 'open' \
                 RETURN VALUE status;",
            )
            .bind(("id", report_id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("resolved_by", resolved_by.to_string()))
            .bind(("note", resolution_note))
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
}
