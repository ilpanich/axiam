//! SurrealDB implementation of [`LoginHopRepository`] (H-009, schema v133).
//!
//! The first leg of an authorization request that demands an interaction; see
//! [`axiam_core::models::login_hop`]. The table, the guarded consumption and
//! the reasons for both are `saml_authn_request`'s: see that repository's
//! module docs for the X6 two-layer arbiter.

use axiam_core::error::AxiamResult;
use axiam_core::id::new_id;
use axiam_core::models::login_hop::{LoginHop, NewLoginHop};
use axiam_core::repository::LoginHopRepository;
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{classify_replay_write_error, cleanup_expired_rows, is_transaction_conflict};

#[derive(Debug, SurrealValue)]
struct LoginHopRow {
    client_id: String,
    request_digest: String,
    reauthenticate: bool,
    binding_hash: String,
    created_at: DateTime<Utc>,
}

impl From<LoginHopRow> for LoginHop {
    fn from(row: LoginHopRow) -> Self {
        Self {
            client_id: row.client_id,
            request_digest: row.request_digest,
            reauthenticate: row.reauthenticate,
            binding_hash: row.binding_hash,
            created_at: row.created_at,
        }
    }
}

/// SurrealDB implementation of the login-hop record repository.
pub struct SurrealLoginHopRepository<C: Connection> {
    db: DbHandle<C>,
}

// Manual Clone: no spurious `C: Clone` bound (the `saml_replay` pattern).
impl<C: Connection> Clone for SurrealLoginHopRepository<C> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
        }
    }
}

impl<C: Connection> SurrealLoginHopRepository<C> {
    /// Construct a repository over a database handle.
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        Self { db: db.into() }
    }
}

impl<C: Connection> LoginHopRepository for SurrealLoginHopRepository<C> {
    async fn create(&self, input: NewLoginHop) -> AxiamResult<()> {
        let result = self
            .db
            .current()
            .query(
                "CREATE type::record('oauth2_login_hop', $id) SET \
                 tenant_id = $tenant_id, \
                 client_id = $client_id, \
                 request_digest = $request_digest, \
                 reauthenticate = $reauthenticate, \
                 handle_hash = $handle_hash, \
                 binding_hash = $binding_hash, \
                 status = 'pending', \
                 consumption_id = NONE, \
                 created_at = $created_at, \
                 expires_at = $expires_at",
            )
            .bind(("id", new_id().to_string()))
            .bind(("tenant_id", input.tenant_id.to_string()))
            .bind(("client_id", input.client_id))
            .bind(("request_digest", input.request_digest))
            .bind(("reauthenticate", input.reauthenticate))
            .bind(("handle_hash", input.handle_hash))
            .bind(("binding_hash", input.binding_hash))
            .bind(("created_at", input.created_at))
            .bind(("expires_at", input.expires_at))
            .await
            .map_err(DbError::from)?;
        result
            .check()
            .map_err(classify_replay_write_error)
            .map(|_| ())
    }

    async fn get_pending(
        &self,
        tenant_id: Uuid,
        handle_hash: &str,
    ) -> AxiamResult<Option<LoginHop>> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT client_id, request_digest, reauthenticate, binding_hash, created_at \
                 FROM oauth2_login_hop \
                 WHERE tenant_id = $tenant_id AND handle_hash = $hash \
                 AND status = 'pending' AND expires_at > time::now() LIMIT 1",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("hash", handle_hash.to_string()))
            .await
            .map_err(DbError::from)?;
        let rows: Vec<LoginHopRow> = result.take(0).map_err(DbError::from)?;
        Ok(rows.into_iter().next().map(Into::into))
    }

    async fn rebind(
        &self,
        tenant_id: Uuid,
        handle_hash: &str,
        from: &str,
        to: &str,
    ) -> AxiamResult<bool> {
        let mut result = self
            .db
            .current()
            .query(
                "UPDATE oauth2_login_hop SET request_digest = $to \
                 WHERE tenant_id = $tenant_id AND handle_hash = $hash \
                 AND request_digest = $from \
                 AND status = 'pending' AND expires_at > time::now() \
                 RETURN VALUE request_digest",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("hash", handle_hash.to_string()))
            .bind(("from", from.to_string()))
            .bind(("to", to.to_string()))
            .await
            .map_err(DbError::from)?;
        let rows: Vec<String> = result.take(0).map_err(DbError::from)?;
        Ok(!rows.is_empty())
    }

    async fn consume(&self, tenant_id: Uuid, handle_hash: &str) -> AxiamResult<bool> {
        // Layer 1: the guarded transition inside an explicit transaction.
        let nonce = new_id().to_string();
        let result = self
            .db
            .current()
            .query(
                "BEGIN TRANSACTION; \
                 LET $before = (UPDATE oauth2_login_hop \
                     SET status = 'consumed', consumption_id = $nonce \
                     WHERE tenant_id = $tenant_id AND handle_hash = $hash \
                     AND status = 'pending' AND expires_at > time::now() \
                     RETURN BEFORE); \
                 SELECT VALUE handle_hash FROM $before; \
                 COMMIT TRANSACTION",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("hash", handle_hash.to_string()))
            .bind(("nonce", nonce.clone()))
            .await;
        let mut result = match result {
            Ok(r) => r,
            Err(e) if is_transaction_conflict(&e) => return Ok(false),
            Err(e) => return Err(DbError::from(e).into()),
        };
        // BEGIN=0, LET=1, SELECT=2, COMMIT=3.
        match result.take::<Vec<String>>(2) {
            Ok(rows) if rows.is_empty() => return Ok(false),
            Ok(_) => {}
            Err(e) if is_transaction_conflict(&e) => return Ok(false),
            Err(e) => return Err(DbError::from(e).into()),
        }

        // Layer 2: outside, and after, the transaction above.
        let stored = self
            .db
            .current()
            .query(
                "SELECT VALUE consumption_id FROM oauth2_login_hop \
                 WHERE tenant_id = $tenant_id AND handle_hash = $hash LIMIT 1",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("hash", handle_hash.to_string()))
            .await;
        let mut stored = match stored {
            Ok(r) => r,
            Err(e) if is_transaction_conflict(&e) => return Ok(false),
            Err(e) => return Err(DbError::from(e).into()),
        };
        match stored.take::<Vec<Option<String>>>(0) {
            Ok(v) => Ok(v.into_iter().flatten().next().as_deref() == Some(nonce.as_str())),
            Err(e) if is_transaction_conflict(&e) => Ok(false),
            Err(e) => Err(DbError::from(e).into()),
        }
    }

    async fn cleanup_expired(&self) -> AxiamResult<u64> {
        cleanup_expired_rows(&self.db, "oauth2_login_hop").await
    }
}
