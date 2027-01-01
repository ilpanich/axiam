//! SurrealDB implementation of [`OAuth2RegistrationTokenRepository`] (T21.4).

use axiam_core::error::AxiamResult;
use axiam_core::id::new_id;
use axiam_core::models::oauth2_registration_token::{
    CreateOAuth2RegistrationToken, OAuth2RegistrationToken, RegistrationTokenRevocation,
};
use axiam_core::repository::OAuth2RegistrationTokenRepository;
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{classify_write_error, retry_on_write_conflict, take_first_or_not_found};
use crate::repository::user::tx_error_text;

#[derive(Debug, SurrealValue)]
struct TokenRowWithId {
    record_id: String,
    tenant_id: String,
    name: String,
    token_hash: String,
    created_by: String,
    expires_at: DateTime<Utc>,
    used_at: Option<DateTime<Utc>>,
    used_by_client_id: Option<String>,
    revoked_at: Option<DateTime<Utc>>,
    revoked_by: Option<String>,
    created_at: DateTime<Utc>,
}

impl TokenRowWithId {
    fn try_into_token(self) -> Result<OAuth2RegistrationToken, DbError> {
        let parse = |raw: &str, what: &str| {
            Uuid::parse_str(raw)
                .map_err(|e| DbError::Migration(format!("invalid {what} UUID: {e}")))
        };
        Ok(OAuth2RegistrationToken {
            id: parse(&self.record_id, "oauth2_registration_token")?,
            tenant_id: parse(&self.tenant_id, "tenant")?,
            name: self.name,
            token_hash: self.token_hash,
            created_by: parse(&self.created_by, "created_by")?,
            expires_at: self.expires_at,
            used_at: self.used_at,
            used_by_client_id: self.used_by_client_id,
            revoked_at: self.revoked_at,
            revoked_by: self
                .revoked_by
                .map(|id| parse(&id, "revoked_by"))
                .transpose()?,
            created_at: self.created_at,
        })
    }
}

/// SurrealDB implementation of the RFC 7591 initial-access-token repository.
pub struct SurrealOAuth2RegistrationTokenRepository<C: Connection> {
    db: DbHandle<C>,
}

impl<C: Connection> Clone for SurrealOAuth2RegistrationTokenRepository<C> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
        }
    }
}

impl<C: Connection> SurrealOAuth2RegistrationTokenRepository<C> {
    /// Bind a repository to a connection handle.
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        Self { db: db.into() }
    }
}

impl<C: Connection> OAuth2RegistrationTokenRepository
    for SurrealOAuth2RegistrationTokenRepository<C>
{
    async fn create(
        &self,
        input: CreateOAuth2RegistrationToken,
    ) -> AxiamResult<OAuth2RegistrationToken> {
        let id = new_id();
        let id_str = id.to_string();

        let result = self
            .db
            .current()
            .query(
                "CREATE type::record('oauth2_registration_token', $id) SET \
                 tenant_id = $tenant_id, \
                 name = $name, \
                 token_hash = $token_hash, \
                 created_by = $created_by, \
                 expires_at = $expires_at, \
                 used_at = NONE, \
                 used_by_client_id = NONE, \
                 created_at = time::now(); \
                 SELECT meta::id(id) AS record_id, * FROM \
                 type::record('oauth2_registration_token', $id);",
            )
            .bind(("id", id_str.clone()))
            .bind(("tenant_id", input.tenant_id.to_string()))
            .bind(("name", input.name))
            .bind(("token_hash", input.token_hash))
            .bind(("created_by", input.created_by.to_string()))
            .bind(("expires_at", input.expires_at))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        let rows: Vec<TokenRowWithId> = result.take(1).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "oauth2_registration_token", &id_str)?;
        Ok(row.try_into_token()?)
    }

    /// The single-use claim, in the two layers of the other single-use rows
    /// (`permission_ticket` explains them; TA-27, H-062).
    ///
    /// The guarded `UPDATE` in a transaction is the compare-and-swap: two
    /// registrations presenting one handle write the same row, so the engine
    /// aborts one, which runs again and finds the token used. After the commit
    /// the per-attempt nonce is read back in a query of its own, and only the
    /// caller whose nonce is there has spent the token.
    ///
    /// `tenant_id` and `expires_at` are conditions rather than post-checks: a
    /// handle minted for one tenant must not register a client in another even
    /// for the instant between two statements, and a token that expires
    /// mid-request must not be spendable by whichever half of a race read it
    /// first.
    async fn consume_by_token_hash(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> AxiamResult<Option<OAuth2RegistrationToken>> {
        let nonce = new_id().to_string();
        let rows = retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(
                    "BEGIN TRANSACTION; \
                     LET $spent = (UPDATE oauth2_registration_token \
                         SET used_at = $now, redemption_id = $nonce \
                         WHERE token_hash = $token_hash \
                           AND tenant_id = $tenant_id \
                           AND used_at IS NONE \
                           AND revoked_at IS NONE \
                           AND expires_at > $now); \
                     SELECT meta::id(id) AS record_id, * FROM $spent; \
                     COMMIT TRANSACTION",
                )
                .bind(("token_hash", token_hash.to_string()))
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("now", now))
                .bind(("nonce", nonce.clone()))
                .await
                .map_err(DbError::from)?;
            if let Some(text) = tx_error_text(result.take_errors()) {
                return Err(classify_write_error(text, "oauth2_registration_token"));
            }
            // BEGIN=0, LET=1, SELECT=2, COMMIT=3.
            result.take::<Vec<TokenRowWithId>>(2).map_err(DbError::from)
        })
        .await?;
        let Some(row) = rows.into_iter().next() else {
            return Ok(None);
        };

        // Outside the transaction: inside it every racer sees its own nonce.
        let mut stored = self
            .db
            .current()
            .query(
                "SELECT VALUE redemption_id FROM \
                 type::record('oauth2_registration_token', $id)",
            )
            .bind(("id", row.record_id.clone()))
            .await
            .map_err(DbError::from)?;
        let stored: Vec<Option<String>> = stored.take(0).map_err(DbError::from)?;
        if stored.into_iter().flatten().next() != Some(nonce) {
            return Ok(None);
        }
        Ok(Some(row.try_into_token()?))
    }

    /// The conditions of [`Self::consume_by_token_hash`], on the row's id. The
    /// row is read only when nothing matched, to say why.
    async fn revoke(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        revoked_by: Uuid,
        now: DateTime<Utc>,
    ) -> AxiamResult<RegistrationTokenRevocation> {
        let rows = retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(
                    "UPDATE type::record('oauth2_registration_token', $id) SET \
                         revoked_at = $now, revoked_by = $revoked_by, expires_at = $now \
                     WHERE tenant_id = $tenant_id \
                       AND used_at IS NONE \
                       AND revoked_at IS NONE \
                       AND expires_at > $now \
                     RETURN meta::id(id) AS record_id, *",
                )
                .bind(("id", id.to_string()))
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("revoked_by", revoked_by.to_string()))
                .bind(("now", now))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(|e| classify_write_error(e, "oauth2_registration_token"))?;
            result.take::<Vec<TokenRowWithId>>(0).map_err(DbError::from)
        })
        .await?;
        if let Some(row) = rows.into_iter().next() {
            return Ok(RegistrationTokenRevocation::Revoked(row.try_into_token()?));
        }

        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM \
                 type::record('oauth2_registration_token', $id) \
                 WHERE tenant_id = $tenant_id",
            )
            .bind(("id", id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<TokenRowWithId> = result.take(0).map_err(DbError::from)?;
        Ok(match rows.into_iter().next() {
            None => RegistrationTokenRevocation::NotFound,
            Some(row) if row.used_at.is_some() => RegistrationTokenRevocation::Used,
            Some(_) => RegistrationTokenRevocation::AlreadyEnded,
        })
    }

    async fn list_for_tenant(&self, tenant_id: Uuid) -> AxiamResult<Vec<OAuth2RegistrationToken>> {
        let result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM oauth2_registration_token \
                 WHERE tenant_id = $tenant_id ORDER BY created_at DESC",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        let rows: Vec<TokenRowWithId> = result.take(0).map_err(DbError::from)?;
        rows.into_iter()
            .map(|r| r.try_into_token().map_err(Into::into))
            .collect()
    }

    async fn prune_expired(&self, before: DateTime<Utc>) -> AxiamResult<u64> {
        let result = self
            .db
            .current()
            .query(
                "DELETE oauth2_registration_token WHERE expires_at < $before \
                 RETURN BEFORE",
            )
            .bind(("before", before))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        let rows: Vec<TokenRowWithId> = result.take(0).map_err(DbError::from)?;
        Ok(rows.len() as u64)
    }
}
