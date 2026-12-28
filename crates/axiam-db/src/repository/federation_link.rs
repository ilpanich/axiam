//! SurrealDB implementation of [`FederationLinkRepository`].

use axiam_core::error::AxiamResult;
use axiam_core::id::new_id;
use axiam_core::models::federation::{CreateFederationLink, FederationLink, LinkProtocols};
use axiam_core::repository::FederationLinkRepository;
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{
    classify_conflict_write_error, classify_write_error, parse_uuid, retry_hot_row,
    take_first_or_not_found,
};
use crate::repository::user::NO_OWN_PASSWORD;

/// Whether the account of `$tenant_id` and `$user_id` is linked to a provider
/// that manages its accounts (LINK-MANAGED), enabled or not. The configuration
/// is read by its id alone, as in `link_protocols`: an inherited provider
/// belongs to another tenant than the link.
const IS_MANAGED: &str = "array::len((SELECT VALUE meta::id(id) FROM federation_link \
     WHERE tenant_id = $tenant_id AND user_id = $user_id \
     AND type::record('federation_config', federation_config_id).manages_accounts = true \
     LIMIT 1)) > 0";

/// What the conditional writes `THROW` for a managed account.
const MANAGED_ACCOUNT: &str = "axiam:managed_account";

// ---------------------------------------------------------------------------
// Row structs
// ---------------------------------------------------------------------------

#[derive(Debug, SurrealValue)]
struct FederationLinkRow {
    tenant_id: String,
    user_id: String,
    federation_config_id: String,
    external_subject: String,
    external_email: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, SurrealValue)]
struct FederationLinkRowWithId {
    record_id: String,
    tenant_id: String,
    user_id: String,
    federation_config_id: String,
    external_subject: String,
    external_email: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, SurrealValue)]
struct LinkProtocolRow {
    /// `None` when the link's configuration does not exist.
    protocol: Option<String>,
    /// The provider manages its accounts, and this one has no password of its
    /// own.
    managed_without_password: bool,
}

// ---------------------------------------------------------------------------
// Row -> Domain conversions
// ---------------------------------------------------------------------------

impl FederationLinkRow {
    fn try_into_entry(self, id: Uuid) -> Result<FederationLink, DbError> {
        Ok(FederationLink {
            id,
            tenant_id: parse_uuid(&self.tenant_id, "tenant_id")?,
            user_id: parse_uuid(&self.user_id, "user_id")?,
            federation_config_id: parse_uuid(&self.federation_config_id, "federation_config_id")?,
            external_subject: self.external_subject,
            external_email: self.external_email,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

impl FederationLinkRowWithId {
    fn try_into_entry(self) -> Result<FederationLink, DbError> {
        let id = parse_uuid(&self.record_id, "record_id")?;
        Ok(FederationLink {
            id,
            tenant_id: parse_uuid(&self.tenant_id, "tenant_id")?,
            user_id: parse_uuid(&self.user_id, "user_id")?,
            federation_config_id: parse_uuid(&self.federation_config_id, "federation_config_id")?,
            external_subject: self.external_subject,
            external_email: self.external_email,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

// ---------------------------------------------------------------------------
// Repository
// ---------------------------------------------------------------------------

pub struct SurrealFederationLinkRepository<C: Connection> {
    db: DbHandle<C>,
}

impl<C: Connection> Clone for SurrealFederationLinkRepository<C> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
        }
    }
}

impl<C: Connection> SurrealFederationLinkRepository<C> {
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        let db = db.into();
        Self { db }
    }
}

impl<C: Connection> FederationLinkRepository for SurrealFederationLinkRepository<C> {
    async fn create(&self, input: CreateFederationLink) -> AxiamResult<FederationLink> {
        let id = new_id();

        let result = self
            .db
            .current()
            .query(
                "CREATE type::record('federation_link', $id) SET \
                 tenant_id = $tenant_id, \
                 user_id = $user_id, \
                 federation_config_id = $federation_config_id, \
                 external_subject = $external_subject, \
                 external_email = $external_email, \
                 created_at = time::now(), \
                 updated_at = time::now()",
            )
            .bind(("id", id.to_string()))
            .bind(("tenant_id", input.tenant_id.to_string()))
            .bind(("user_id", input.user_id.to_string()))
            .bind((
                "federation_config_id",
                input.federation_config_id.to_string(),
            ))
            .bind(("external_subject", input.external_subject))
            .bind(("external_email", input.external_email))
            .await
            .map_err(DbError::from)?;

        // U-2b: a UNIQUE violation on `(tenant, provider, subject)` is "this
        // provider identity is already linked" — `AlreadyExists`, which the
        // linking completion answers as a 409, not a server error. Two
        // concurrent links of one identity meet here.
        let mut result = result
            .check()
            .map_err(|e| classify_conflict_write_error(e, "federation_link.external_subject"))?;
        let rows: Vec<FederationLinkRow> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "federation_link", &id.to_string())?;
        row.try_into_entry(id).map_err(Into::into)
    }

    async fn get_by_external_subject(
        &self,
        tenant_id: Uuid,
        federation_config_id: Uuid,
        external_subject: &str,
    ) -> AxiamResult<FederationLink> {
        let result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * \
                 FROM federation_link \
                 WHERE tenant_id = $tenant_id \
                 AND federation_config_id = $federation_config_id \
                 AND external_subject = $external_subject",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("federation_config_id", federation_config_id.to_string()))
            .bind(("external_subject", external_subject.to_string()))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<FederationLinkRowWithId> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(
            rows,
            "federation_link",
            &format!(
                "subject={external_subject} \
                         config={federation_config_id}"
            ),
        )?;
        row.try_into_entry().map_err(Into::into)
    }

    async fn get_by_user_id(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> AxiamResult<Vec<FederationLink>> {
        let result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * \
                 FROM federation_link \
                 WHERE tenant_id = $tenant_id \
                 AND user_id = $user_id",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("user_id", user_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<FederationLinkRowWithId> = result.take(0).map_err(DbError::from)?;

        rows.into_iter()
            .map(|r| r.try_into_entry().map_err(Into::into))
            .collect()
    }

    async fn link_protocols(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<LinkProtocols> {
        let result = self
            .db
            .current()
            .query(format!(
                "LET $no_own_password = array::len((SELECT VALUE meta::id(id) \
                         FROM type::record('user', $user_id) \
                         WHERE tenant_id = $tenant_id AND {NO_OWN_PASSWORD})) > 0; \
                     SELECT type::record('federation_config', federation_config_id).protocol \
                            AS protocol, \
                            ($no_own_password AND type::record('federation_config', \
                                federation_config_id).manages_accounts = true) \
                            AS managed_without_password \
                     FROM federation_link \
                     WHERE tenant_id = $tenant_id \
                     AND user_id = $user_id"
            ))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("user_id", user_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<LinkProtocolRow> = result.take(1).map_err(DbError::from)?;
        if rows.iter().any(|r| r.managed_without_password) {
            return Ok(LinkProtocols::Other);
        }
        Ok(LinkProtocols::of(
            rows.iter().map(|r| r.protocol.as_deref()),
        ))
    }

    async fn delete(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<()> {
        self.delete_returning(tenant_id, id).await.map(|_| ())
    }
}

impl<C: Connection> SurrealFederationLinkRepository<C> {
    /// Whether the account is linked to a provider that manages its accounts
    /// (LINK-MANAGED), enabled or not, the tenant's own or inherited.
    pub async fn is_managed(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<bool> {
        let mut result = self
            .db
            .current()
            .query(format!("RETURN {IS_MANAGED}"))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("user_id", user_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(DbError::from)?;
        let managed: Option<bool> = result.take(0).map_err(DbError::from)?;
        Ok(managed.unwrap_or(false))
    }

    /// [`FederationLinkRepository::create`] for a link the person makes, unless
    /// the account is managed, read in the transaction of the write. `None`: it
    /// is, and nothing was written. A setting or a managing link that another
    /// transaction commits at the same instant is not seen (snapshot isolation).
    pub async fn create_unless_managed(
        &self,
        input: CreateFederationLink,
    ) -> AxiamResult<Option<FederationLink>> {
        let id = new_id();
        let query = format!(
            "BEGIN TRANSACTION; \
             IF {IS_MANAGED} {{ THROW '{MANAGED_ACCOUNT}' }}; \
             CREATE type::record('federation_link', $id) SET \
                 tenant_id = $tenant_id, user_id = $user_id, \
                 federation_config_id = $federation_config_id, \
                 external_subject = $external_subject, \
                 external_email = $external_email, \
                 created_at = time::now(), updated_at = time::now(); \
             COMMIT TRANSACTION"
        );
        let rows = retry_hot_row(|| async {
            let mut result = self
                .db
                .current()
                .query(query.as_str())
                .bind(("id", id.to_string()))
                .bind(("tenant_id", input.tenant_id.to_string()))
                .bind(("user_id", input.user_id.to_string()))
                .bind((
                    "federation_config_id",
                    input.federation_config_id.to_string(),
                ))
                .bind(("external_subject", input.external_subject.clone()))
                .bind(("external_email", input.external_email.clone()))
                .await
                .map_err(DbError::from)?;
            if refused_as_managed(result.take_errors(), "federation_link.external_subject")? {
                return Ok(None);
            }
            let rows: Vec<FederationLinkRow> = result.take(2).map_err(DbError::from)?;
            Ok::<_, DbError>(Some(rows))
        })
        .await?;
        let Some(rows) = rows else { return Ok(None) };
        let row = take_first_or_not_found(rows, "federation_link", &id.to_string())?;
        Ok(Some(row.try_into_entry(id)?))
    }

    /// Remove a link the person removes, unless the account is managed at this
    /// moment, as [`Self::create_unless_managed`]. `false`: it is, and nothing
    /// was removed.
    pub async fn delete_unless_managed(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        id: Uuid,
    ) -> AxiamResult<bool> {
        let query = format!(
            "BEGIN TRANSACTION; \
             IF {IS_MANAGED} {{ THROW '{MANAGED_ACCOUNT}' }}; \
             DELETE type::record('federation_link', $id) \
                 WHERE tenant_id = $tenant_id AND user_id = $user_id RETURN BEFORE; \
             COMMIT TRANSACTION"
        );
        let rows = retry_hot_row(|| async {
            let mut result = self
                .db
                .current()
                .query(query.as_str())
                .bind(("id", id.to_string()))
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("user_id", user_id.to_string()))
                .await
                .map_err(DbError::from)?;
            if refused_as_managed(result.take_errors(), "federation_link")? {
                return Ok(None);
            }
            let rows: Vec<FederationLinkRow> = result.take(2).map_err(DbError::from)?;
            Ok::<_, DbError>(Some(rows))
        })
        .await?;
        let Some(rows) = rows else { return Ok(false) };
        take_first_or_not_found(rows, "federation_link", &id.to_string())?;
        Ok(true)
    }

    /// [`FederationLinkRepository::delete`], answering the link it removed —
    /// in the same statement, so an administrator's unlink can audit whose
    /// link it was without a read that could race the delete.
    pub async fn delete_returning(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<FederationLink> {
        let result = self
            .db
            .current()
            .query(
                "DELETE type::record('federation_link', $id) \
                 WHERE tenant_id = $tenant_id RETURN BEFORE",
            )
            .bind(("id", id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<FederationLinkRow> = result.take(0).map_err(DbError::from)?;
        let Some(row) = rows.into_iter().next() else {
            return Err(DbError::NotFound {
                entity: "federation_link".into(),
                id: id.to_string(),
            }
            .into());
        };
        Ok(row.try_into_entry(id)?)
    }
}

/// Read the errors of a conditional write: `Ok(true)` when it refused a managed
/// account, `Ok(false)` when it succeeded. The refusal is told apart first: the
/// other statements then report a failed transaction, which reads as a conflict.
fn refused_as_managed(
    errors: std::collections::HashMap<usize, surrealdb::Error>,
    entity: &str,
) -> Result<bool, DbError> {
    if errors.is_empty() {
        return Ok(false);
    }
    let combined = errors
        .into_values()
        .map(|e| e.to_string())
        .collect::<Vec<_>>()
        .join("; ");
    if combined.contains(MANAGED_ACCOUNT) {
        return Ok(true);
    }
    Err(classify_write_error(combined, entity))
}
