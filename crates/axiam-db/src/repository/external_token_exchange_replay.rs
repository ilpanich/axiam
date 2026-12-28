//! SurrealDB implementation of [`ExternalTokenReplayRepository`] (H-092).
//!
//! The partner tokens an external token exchange spent, on a provider whose
//! `token_exchange.single_use` is on. The mechanism of
//! [`federation_id_token_replay`](super::federation_id_token_replay): `CREATE`
//! against a `UNIQUE` index, whose violation **is** the "already spent" answer,
//! with no `SELECT` in the path. The key is `(tenant_id, issuer, token_key)`,
//! and the rows are purged with their tenant.

use axiam_core::error::AxiamResult;
use axiam_core::id::new_id;
use axiam_core::repository::ExternalTokenReplayRepository;
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use uuid::Uuid;

use crate::handle::DbHandle;
use crate::helpers::{classify_replay_write_error, cleanup_expired_rows, is_transaction_conflict};

/// SurrealDB implementation of the external subject-token replay repository.
pub struct SurrealExternalTokenReplayRepository<C: Connection> {
    db: DbHandle<C>,
}

// Manual Clone impl (not derive): avoids the spurious `C: Clone` bound, as
// the other replay repositories do.
impl<C: Connection> Clone for SurrealExternalTokenReplayRepository<C> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
        }
    }
}

impl<C: Connection> SurrealExternalTokenReplayRepository<C> {
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        Self { db: db.into() }
    }

    /// One `CREATE`; the error is the engine's, unclassified.
    async fn try_insert(
        &self,
        tenant_id: Uuid,
        issuer: &str,
        token_key: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), surrealdb::Error> {
        self.db
            .current()
            .query(
                "CREATE type::record('external_token_exchange_replay', $row_id) SET \
                 tenant_id = $tenant_id, \
                 issuer = $issuer, \
                 token_key = $token_key, \
                 expires_at = $expires_at",
            )
            .bind(("row_id", new_id().to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("issuer", issuer.to_owned()))
            .bind(("token_key", token_key.to_owned()))
            .bind(("expires_at", expires_at))
            .await?
            .check()
            .map(|_| ())
    }
}

impl<C: Connection> ExternalTokenReplayRepository for SurrealExternalTokenReplayRepository<C> {
    async fn insert_subject_token(
        &self,
        tenant_id: Uuid,
        issuer: &str,
        token_key: &str,
        expires_at: DateTime<Utc>,
    ) -> AxiamResult<()> {
        // As in `federation_id_token_replay`: concurrent `CREATE`s under one
        // UNIQUE index can abort with a retryable conflict instead of the
        // violation, and an aborted one wrote nothing. A conflict that outlasts
        // the bound is a `Database` error, which the caller refuses on.
        const ATTEMPTS: usize = 4;
        let mut attempt = 1;
        loop {
            match self
                .try_insert(tenant_id, issuer, token_key, expires_at)
                .await
            {
                Err(e) if attempt < ATTEMPTS && is_transaction_conflict(&e) => attempt += 1,
                // The UNIQUE violation is the answer, classified by the one
                // shared definition every replay guard uses (D-09).
                other => return other.map_err(classify_replay_write_error),
            }
        }
    }

    async fn cleanup_expired(&self) -> AxiamResult<u64> {
        cleanup_expired_rows(&self.db, "external_token_exchange_replay").await
    }
}
