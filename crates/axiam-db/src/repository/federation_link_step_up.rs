//! SurrealDB implementation of [`FederationLinkStepUpRepository`] (H-134,
//! schema v138).
//!
//! Only hashes are stored, and spending a token is one `UPDATE … WHERE` that
//! names the account, the session's lineage, "unspent", "unexpired" at the
//! datastore's clock and "the link is still the account's".

use axiam_core::error::AxiamResult;
use axiam_core::id::new_id;
use axiam_core::repository::{CreateFederationLinkStepUp, FederationLinkStepUpRepository};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{cleanup_expired_rows, retry_on_write_conflict};

#[derive(Debug, SurrealValue)]
struct SpentRow {
    #[allow(dead_code)]
    federation_link_id: String,
}

/// SurrealDB-backed store of proven sign-ins at a linked provider.
#[derive(Clone)]
pub struct SurrealFederationLinkStepUpRepository<C: Connection> {
    db: DbHandle<C>,
}

impl<C: Connection> SurrealFederationLinkStepUpRepository<C> {
    /// Wrap a database handle.
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        Self { db: db.into() }
    }
}

impl<C: Connection> FederationLinkStepUpRepository for SurrealFederationLinkStepUpRepository<C> {
    async fn create(&self, input: CreateFederationLinkStepUp) -> AxiamResult<()> {
        self.db
            .current()
            .query(
                "CREATE type::record('federation_link_step_up', $id) SET \
                 tenant_id = $tenant_id, user_id = $user_id, lineage_id = $lineage_id, \
                 federation_link_id = $link_id, token_hash = $token_hash, \
                 expires_at = $expires_at RETURN NONE",
            )
            .bind(("id", new_id().to_string()))
            .bind(("tenant_id", input.tenant_id.to_string()))
            .bind(("user_id", input.user_id.to_string()))
            .bind(("lineage_id", input.lineage_id.to_string()))
            .bind(("link_id", input.federation_link_id.to_string()))
            .bind(("token_hash", input.token_hash))
            .bind(("expires_at", input.expires_at))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(DbError::from)?;
        Ok(())
    }

    async fn spend(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        lineage_id: Uuid,
        token_hash: &str,
    ) -> AxiamResult<bool> {
        // The loser of two concurrent spends is a write conflict; run again it
        // finds the token spent.
        let rows = retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(
                    "UPDATE federation_link_step_up SET spent_at = time::now() \
                     WHERE token_hash = $token_hash AND tenant_id = $tenant_id \
                     AND user_id = $user_id AND lineage_id = $lineage_id \
                     AND spent_at IS NONE AND expires_at > time::now() \
                     AND federation_link_id IN (SELECT VALUE meta::id(id) FROM federation_link \
                         WHERE tenant_id = $tenant_id AND user_id = $user_id) \
                     RETURN federation_link_id",
                )
                .bind(("token_hash", token_hash.to_owned()))
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("user_id", user_id.to_string()))
                .bind(("lineage_id", lineage_id.to_string()))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(DbError::from)?;
            result.take::<Vec<SpentRow>>(0).map_err(DbError::from)
        })
        .await?;
        Ok(!rows.is_empty())
    }

    async fn cleanup_expired(&self) -> AxiamResult<u64> {
        cleanup_expired_rows(&self.db, "federation_link_step_up").await
    }
}
