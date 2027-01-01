//! SurrealDB implementation of [`ConsentRepository`].

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::id::new_id;
use axiam_core::models::gdpr::{Consent, CreateConsent};
use axiam_core::repository::{ConsentRepository, OIDC_SCOPE_RELEASE_CONSENT_PREFIX};
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::repository::user::TOMBSTONE_STATUSES;

// ---------------------------------------------------------------------------
// Row structs
// ---------------------------------------------------------------------------

#[derive(Debug, SurrealValue)]
struct ConsentRow {
    tenant_id: String,
    user_id: String,
    consent_type: String,
    version: String,
    accepted_at: DateTime<Utc>,
    ip_address: Option<String>,
    user_agent: Option<String>,
}

#[derive(Debug, SurrealValue)]
struct ConsentRowWithId {
    record_id: String,
    tenant_id: String,
    user_id: String,
    consent_type: String,
    version: String,
    accepted_at: DateTime<Utc>,
    ip_address: Option<String>,
    user_agent: Option<String>,
}

impl ConsentRowWithId {
    fn try_into_domain(self) -> Result<Consent, DbError> {
        let id = Uuid::parse_str(&self.record_id)
            .map_err(|e| DbError::Migration(format!("invalid UUID: {e}")))?;
        let tenant_id = Uuid::parse_str(&self.tenant_id)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;
        let user_id = Uuid::parse_str(&self.user_id)
            .map_err(|e| DbError::Migration(format!("invalid user UUID: {e}")))?;
        Ok(Consent {
            id,
            tenant_id,
            user_id,
            consent_type: self.consent_type,
            version: self.version,
            accepted_at: self.accepted_at,
            ip_address: self.ip_address,
            user_agent: self.user_agent,
        })
    }
}

// ---------------------------------------------------------------------------
// Repository
// ---------------------------------------------------------------------------

pub struct SurrealConsentRepository<C: Connection> {
    db: DbHandle<C>,
}

impl<C: Connection> Clone for SurrealConsentRepository<C> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
        }
    }
}

impl<C: Connection> SurrealConsentRepository<C> {
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        let db = db.into();
        Self { db }
    }

    /// CONSENT-IP: read the `limit` consent rows after `after` (nil for the
    /// start) and remove the IP address and user agent from those whose account
    /// is a tombstone or no longer exists. Erasure and deletion clear them
    /// themselves; this is for the accounts removed before they did.
    ///
    /// A read of a key range, so a page costs the same wherever it lies, plus
    /// one read by id of the account for each row that still has either value.
    /// An account counts only in the row's own tenant.
    pub async fn clear_removed_accounts_client_data(
        &self,
        after: Uuid,
        limit: u32,
    ) -> AxiamResult<ConsentSweepPage> {
        let query = format!(
            "LET $page = (SELECT id, tenant_id, user_id, \
                 (ip_address != NONE OR user_agent != NONE) AS held \
                 FROM consent:⟨{after}⟩>.. LIMIT $limit); \
             LET $doomed = array::filter($page, |$row| {{ \
                 IF !$row.held {{ RETURN false }}; \
                 LET $user = (SELECT tenant_id, status \
                     FROM ONLY type::record('user', $row.user_id)); \
                 RETURN $user IS NONE OR $user.tenant_id != $row.tenant_id \
                     OR $user.status IN {TOMBSTONE_STATUSES}; \
             }}); \
             UPDATE $doomed.id SET ip_address = NONE, user_agent = NONE RETURN NONE; \
             RETURN {{ cleared: array::len($doomed), scanned: array::len($page), \
                       last: array::last($page.map(|$row| meta::id($row.id))) }}"
        );
        let page: Option<SweptPage> = crate::helpers::retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(&query)
                .bind(("limit", limit))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(DbError::from)?;
            result.take(3).map_err(DbError::from)
        })
        .await?;
        let page =
            page.ok_or_else(|| DbError::Migration("consent sweep returned nothing".into()))?;
        let next = page
            .last
            .filter(|_| page.scanned >= u64::from(limit))
            .map(|key| Uuid::parse_str(&key))
            .transpose()
            .map_err(|e| DbError::Migration(format!("invalid UUID: {e}")))?;
        Ok(ConsentSweepPage {
            cleared: page.cleared,
            next,
        })
    }
}

/// What one page of [`SurrealConsentRepository::clear_removed_accounts_client_data`]
/// did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentSweepPage {
    /// Rows cleared.
    pub cleared: u64,
    /// The last row read, where the next page starts; `None` at the end.
    pub next: Option<Uuid>,
}

#[derive(Debug, SurrealValue)]
struct SweptPage {
    cleared: u64,
    scanned: u64,
    #[surreal(default)]
    last: Option<String>,
}

impl<C: Connection> ConsentRepository for SurrealConsentRepository<C> {
    async fn create(&self, input: CreateConsent) -> AxiamResult<Consent> {
        let id = new_id();
        let result = self
            .db
            .current()
            .query(
                "CREATE type::record('consent', $id) SET \
                 tenant_id = $tenant_id, \
                 user_id = $user_id, \
                 consent_type = $consent_type, \
                 version = $version, \
                 accepted_at = time::now(), \
                 ip_address = $ip_address, \
                 user_agent = $user_agent",
            )
            .bind(("id", id.to_string()))
            .bind(("tenant_id", input.tenant_id.to_string()))
            .bind(("user_id", input.user_id.to_string()))
            .bind(("consent_type", input.consent_type))
            .bind(("version", input.version))
            .bind(("ip_address", input.ip_address))
            .bind(("user_agent", input.user_agent))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<ConsentRow> = result.take(0).map_err(DbError::from)?;
        let row = rows.into_iter().next().ok_or_else(|| DbError::NotFound {
            entity: "consent".into(),
            id: id.to_string(),
        })?;

        // Build domain object from row + known id.
        Ok(Consent {
            id,
            tenant_id: input.tenant_id,
            user_id: input.user_id,
            consent_type: row.consent_type,
            version: row.version,
            accepted_at: row.accepted_at,
            ip_address: row.ip_address,
            user_agent: row.user_agent,
        })
    }

    async fn withdraw(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        consent_type: &str,
    ) -> AxiamResult<usize> {
        // The namespace guard the trait's contract promises. Refused rather
        // than silently matching nothing, because a caller that reached here
        // with `terms_of_service` has a bug the caller needs to hear about —
        // and because "deleted nothing" and "was not allowed to try" must not
        // be the same answer.
        if !consent_type.starts_with(OIDC_SCOPE_RELEASE_CONSENT_PREFIX) {
            return Err(AxiamError::Validation {
                message: format!(
                    "consent withdrawal is limited to the \
                     {OIDC_SCOPE_RELEASE_CONSENT_PREFIX}… namespace; \
                     {consent_type:?} is outside it"
                ),
            });
        }

        let removed = crate::helpers::retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(
                    "DELETE consent \
                     WHERE tenant_id = $tenant_id AND user_id = $user_id \
                     AND consent_type = $consent_type RETURN BEFORE",
                )
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("user_id", user_id.to_string()))
                .bind(("consent_type", consent_type.to_owned()))
                .await?
                .check()?;
            let removed: Vec<ConsentRow> = result.take(0)?;
            Ok::<_, DbError>(removed.len())
        })
        .await?;
        Ok(removed)
    }

    async fn list_by_user(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<Vec<Consent>> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM consent \
                 WHERE tenant_id = $tenant_id AND user_id = $user_id \
                 ORDER BY accepted_at ASC",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("user_id", user_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        let rows: Vec<ConsentRowWithId> = result.take(0).map_err(DbError::from)?;
        rows.into_iter()
            .map(|r| r.try_into_domain().map_err(Into::into))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use surrealdb::Surreal;
    use surrealdb::engine::local::Mem;

    async fn setup_db() -> Surreal<surrealdb::engine::local::Db> {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        crate::schema::run_migrations(&db).await.unwrap();
        db
    }

    #[tokio::test]
    async fn consent_round_trip() {
        let db = setup_db().await;
        let repo = SurrealConsentRepository::new(db);
        let tenant_id = Uuid::new_v4();
        let user_id = Uuid::new_v4();

        let consent = repo
            .create(CreateConsent {
                tenant_id,
                user_id,
                consent_type: "terms_of_service".into(),
                version: "2026-01-01".into(),
                ip_address: Some("127.0.0.1".into()),
                user_agent: None,
            })
            .await
            .unwrap();

        assert_eq!(consent.consent_type, "terms_of_service");
        assert_eq!(consent.tenant_id, tenant_id);

        let list = repo.list_by_user(tenant_id, user_id).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].version, "2026-01-01");
    }
}
