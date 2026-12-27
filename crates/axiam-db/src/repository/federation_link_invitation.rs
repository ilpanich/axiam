//! SurrealDB implementation of [`FederationLinkInvitationRepository`] (U-2b,
//! schema v127).
//!
//! An administrator's invitation to link a provider: only the SHA-256 of the
//! mailed secret is stored, and spending it is one `UPDATE … WHERE` that
//! names the user, the tenant, the provider, the hash, "unused" and
//! "unexpired" at the datastore's clock, so two concurrent spends cannot both
//! succeed and an expired or foreign invitation spends nothing.

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::id::new_id;
use axiam_core::models::federation::{CreateFederationLinkInvitation, FederationLinkInvitation};
use axiam_core::repository::FederationLinkInvitationRepository;
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{parse_uuid, retry_hot_row};
use crate::repository::mail_cap;

#[derive(Debug, SurrealValue)]
struct InvitationRow {
    record_id: String,
    tenant_id: String,
    user_id: String,
    federation_config_id: String,
    token_hash: String,
    invited_by: String,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    used_at: Option<DateTime<Utc>>,
}

impl InvitationRow {
    fn into_domain(self) -> Result<FederationLinkInvitation, DbError> {
        Ok(FederationLinkInvitation {
            id: parse_uuid(&self.record_id, "record_id")?,
            tenant_id: parse_uuid(&self.tenant_id, "tenant_id")?,
            user_id: parse_uuid(&self.user_id, "user_id")?,
            federation_config_id: parse_uuid(&self.federation_config_id, "federation_config_id")?,
            token_hash: self.token_hash,
            invited_by: parse_uuid(&self.invited_by, "invited_by")?,
            created_at: self.created_at,
            expires_at: self.expires_at,
            used_at: self.used_at,
        })
    }
}

/// SurrealDB-backed store of federation link invitations.
#[derive(Clone)]
pub struct SurrealFederationLinkInvitationRepository<C: Connection> {
    db: DbHandle<C>,
}

impl<C: Connection> SurrealFederationLinkInvitationRepository<C> {
    /// Wrap a database handle.
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        Self { db: db.into() }
    }
}

impl<C: Connection> SurrealFederationLinkInvitationRepository<C> {
    /// Whether an administrator's invitation waits for this user: unused, not
    /// replaced and not expired. Says nothing about who holds its secret.
    pub async fn has_open(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<bool> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT VALUE meta::id(id) FROM federation_link_invitation \
                 WHERE tenant_id = $tenant_id AND user_id = $user_id \
                 AND used_at = NONE AND revoked_at = NONE \
                 AND expires_at > time::now() LIMIT 1",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("user_id", user_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(DbError::from)?;
        let open: Vec<String> = result.take(0).map_err(DbError::from)?;
        Ok(!open.is_empty())
    }
}

const RETURN_FIELDS: &str = "meta::id(id) AS record_id, tenant_id, user_id, \
     federation_config_id, token_hash, invited_by, created_at, expires_at, used_at";

impl<C: Connection> FederationLinkInvitationRepository
    for SurrealFederationLinkInvitationRepository<C>
{
    async fn create_within_daily_cap(
        &self,
        input: CreateFederationLinkInvitation,
        daily_cap: u64,
    ) -> AxiamResult<Option<FederationLinkInvitation>> {
        // The capped mint of `mail_cap` (the reset and verification links'
        // pattern): count today's invitations to this user and refuse at the
        // cap, revoke the earlier unused ones for this provider, write the new
        // one — one transaction, retried on a write conflict on the user row.
        let id = new_id().to_string();
        let user_id_str = input.user_id.to_string();
        let query = format!(
            "BEGIN TRANSACTION; {claim}\
             UPDATE federation_link_invitation SET revoked_at = time::now() \
                 WHERE tenant_id = $tenant_id AND user_id = $user_id \
                 AND federation_config_id = $config_id \
                 AND used_at = NONE AND revoked_at = NONE; \
             CREATE type::record('federation_link_invitation', $id) SET \
                 tenant_id = $tenant_id, user_id = $user_id, \
                 federation_config_id = $config_id, token_hash = $token_hash, \
                 invited_by = $invited_by, created_at = time::now(), \
                 expires_at = $expires_at, used_at = NONE, revoked_at = NONE \
                 RETURN {RETURN_FIELDS}; \
             COMMIT TRANSACTION",
            claim = mail_cap::claim("federation_link_invitation"),
        );
        // Result slots: BEGIN, the claim's, the revoking UPDATE, the CREATE.
        let create_slot = 2 + mail_cap::CLAIM_SLOTS;
        let daily_cap = i64::try_from(daily_cap).unwrap_or(i64::MAX);
        let day_start = mail_cap::day_start();

        let rows = retry_hot_row(|| async {
            let mut result = self
                .db
                .current()
                .query(query.as_str())
                .bind(("id", id.clone()))
                .bind(("tenant_id", input.tenant_id.to_string()))
                .bind(("user_id", user_id_str.clone()))
                .bind(("config_id", input.federation_config_id.to_string()))
                .bind(("token_hash", input.token_hash.clone()))
                .bind(("invited_by", input.invited_by.to_string()))
                .bind(("expires_at", input.expires_at))
                .bind(("day_start", day_start))
                .bind(("daily_cap", daily_cap))
                .await
                .map_err(DbError::from)?;
            if mail_cap::outcome(
                result.take_errors(),
                "federation_link_invitation",
                &user_id_str,
            )? {
                return Ok(None);
            }
            let rows: Vec<InvitationRow> = result.take(create_slot).map_err(DbError::from)?;
            Ok(Some(rows))
        })
        .await?;
        let Some(rows) = rows else {
            return Ok(None);
        };
        let row = rows.into_iter().next().ok_or_else(|| {
            AxiamError::Database("federation_link_invitation create returned no row".into())
        })?;
        Ok(Some(row.into_domain()?))
    }

    async fn consume(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        federation_config_id: Uuid,
        token_hash: &str,
    ) -> AxiamResult<FederationLinkInvitation> {
        let mut result = self
            .db
            .current()
            .query(format!(
                "UPDATE federation_link_invitation SET used_at = time::now() \
                 WHERE tenant_id = $tenant_id AND user_id = $user_id \
                 AND federation_config_id = $config_id AND token_hash = $token_hash \
                 AND used_at = NONE AND revoked_at = NONE \
                 AND expires_at > time::now() \
                 RETURN {RETURN_FIELDS}"
            ))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("user_id", user_id.to_string()))
            .bind(("config_id", federation_config_id.to_string()))
            .bind(("token_hash", token_hash.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(DbError::from)?;
        let rows: Vec<InvitationRow> = result.take(0).map_err(DbError::from)?;
        match rows.into_iter().next() {
            Some(row) => Ok(row.into_domain()?),
            None => Err(AxiamError::NotFound {
                entity: "federation_link_invitation".into(),
                id: user_id.to_string(),
            }),
        }
    }
}
