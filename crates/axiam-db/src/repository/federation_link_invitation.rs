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
use crate::helpers::{classify_conflict_write_error, parse_uuid};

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

const RETURN_FIELDS: &str = "meta::id(id) AS record_id, tenant_id, user_id, \
     federation_config_id, token_hash, invited_by, created_at, expires_at, used_at";

impl<C: Connection> FederationLinkInvitationRepository
    for SurrealFederationLinkInvitationRepository<C>
{
    async fn create(
        &self,
        input: CreateFederationLinkInvitation,
    ) -> AxiamResult<FederationLinkInvitation> {
        let id = new_id().to_string();
        let mut result = self
            .db
            .current()
            .query(format!(
                "CREATE type::record('federation_link_invitation', $id) SET \
                 tenant_id = $tenant_id, user_id = $user_id, \
                 federation_config_id = $config_id, token_hash = $token_hash, \
                 invited_by = $invited_by, created_at = time::now(), \
                 expires_at = $expires_at, used_at = NONE \
                 RETURN {RETURN_FIELDS}"
            ))
            .bind(("id", id.clone()))
            .bind(("tenant_id", input.tenant_id.to_string()))
            .bind(("user_id", input.user_id.to_string()))
            .bind(("config_id", input.federation_config_id.to_string()))
            .bind(("token_hash", input.token_hash))
            .bind(("invited_by", input.invited_by.to_string()))
            .bind(("expires_at", input.expires_at))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| classify_conflict_write_error(e, "federation_link_invitation"))?;
        let rows: Vec<InvitationRow> = result.take(0).map_err(DbError::from)?;
        let row = rows.into_iter().next().ok_or_else(|| {
            AxiamError::Database("federation_link_invitation create returned no row".into())
        })?;
        Ok(row.into_domain()?)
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
                 AND used_at = NONE AND expires_at > time::now() \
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
