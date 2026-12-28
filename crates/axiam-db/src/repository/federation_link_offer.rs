//! SurrealDB implementation of [`FederationLinkOfferRepository`]
//! (LINK-AT-SIGN-IN, schema v139).
//!
//! Only the token's hash is stored, and spending an offer is one
//! `DELETE … WHERE` that names the token, the tenant, the account and
//! "unexpired" at the datastore's clock.

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::repository::{FederationLinkOffer, FederationLinkOfferRepository};
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{cleanup_expired_rows, retry_on_write_conflict};

#[derive(SurrealValue)]
struct OfferRow {
    record_id: String,
    token_hash: String,
    tenant_id: String,
    target_user_id: String,
    federation_config_id: String,
    external_subject: String,
    external_email: String,
    external_name: Option<String>,
    browser_binding_hash: String,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

impl OfferRow {
    fn try_into_domain(self) -> AxiamResult<FederationLinkOffer> {
        let id = |value: &str| {
            Uuid::parse_str(value)
                .map_err(|e| AxiamError::Database(format!("federation_link_offer: {e}")))
        };
        Ok(FederationLinkOffer {
            id: id(&self.record_id)?,
            tenant_id: id(&self.tenant_id)?,
            target_user_id: id(&self.target_user_id)?,
            federation_config_id: id(&self.federation_config_id)?,
            token_hash: self.token_hash,
            external_subject: self.external_subject,
            external_email: self.external_email,
            external_name: self.external_name,
            browser_binding_hash: self.browser_binding_hash,
            created_at: self.created_at,
            expires_at: self.expires_at,
        })
    }
}

#[derive(SurrealValue)]
struct TakenRow {
    #[allow(dead_code)]
    token_hash: String,
}

/// SurrealDB-backed store of the offers to link a provider at sign-in.
#[derive(Clone)]
pub struct SurrealFederationLinkOfferRepository<C: Connection> {
    db: DbHandle<C>,
}

impl<C: Connection> SurrealFederationLinkOfferRepository<C> {
    /// Wrap a database handle.
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        Self { db: db.into() }
    }
}

impl<C: Connection> FederationLinkOfferRepository for SurrealFederationLinkOfferRepository<C> {
    async fn replace(&self, offer: FederationLinkOffer) -> AxiamResult<()> {
        retry_on_write_conflict(|| async {
            self.db
                .current()
                .query(
                    "DELETE federation_link_offer WHERE tenant_id = $tenant_id \
                         AND target_user_id = $target_user_id \
                         AND federation_config_id = $config_id \
                         AND external_subject = $external_subject \
                         AND browser_binding_hash = $browser_binding_hash; \
                     CREATE type::record('federation_link_offer', $id) SET \
                         token_hash = $token_hash, tenant_id = $tenant_id, \
                         target_user_id = $target_user_id, \
                         federation_config_id = $config_id, \
                         external_subject = $external_subject, \
                         external_email = $external_email, external_name = $external_name, \
                         browser_binding_hash = $browser_binding_hash, \
                         created_at = $created_at, expires_at = $expires_at RETURN NONE;",
                )
                .bind(("id", offer.id.to_string()))
                .bind(("token_hash", offer.token_hash.clone()))
                .bind(("tenant_id", offer.tenant_id.to_string()))
                .bind(("target_user_id", offer.target_user_id.to_string()))
                .bind(("config_id", offer.federation_config_id.to_string()))
                .bind(("external_subject", offer.external_subject.clone()))
                .bind(("external_email", offer.external_email.clone()))
                .bind(("external_name", offer.external_name.clone()))
                .bind(("browser_binding_hash", offer.browser_binding_hash.clone()))
                .bind(("created_at", offer.created_at))
                .bind(("expires_at", offer.expires_at))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(DbError::from)?;
            Ok::<_, DbError>(())
        })
        .await?;
        Ok(())
    }

    async fn find(&self, token_hash: &str) -> AxiamResult<Option<FederationLinkOffer>> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM federation_link_offer \
                 WHERE token_hash = $token_hash",
            )
            .bind(("token_hash", token_hash.to_owned()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(DbError::from)?;
        let rows: Vec<OfferRow> = result.take(0).map_err(DbError::from)?;
        rows.into_iter()
            .next()
            .map(OfferRow::try_into_domain)
            .transpose()
    }

    async fn spend(
        &self,
        tenant_id: Uuid,
        target_user_id: Uuid,
        token_hash: &str,
    ) -> AxiamResult<bool> {
        // The loser of two concurrent spends is a write conflict; run again it
        // finds no offer.
        let rows = retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(
                    "DELETE federation_link_offer WHERE token_hash = $token_hash \
                     AND tenant_id = $tenant_id AND target_user_id = $target_user_id \
                     AND expires_at > time::now() RETURN BEFORE",
                )
                .bind(("token_hash", token_hash.to_owned()))
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("target_user_id", target_user_id.to_string()))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(DbError::from)?;
            result.take::<Vec<TakenRow>>(0).map_err(DbError::from)
        })
        .await?;
        Ok(!rows.is_empty())
    }

    async fn cleanup_expired(&self) -> AxiamResult<u64> {
        cleanup_expired_rows(&self.db, "federation_link_offer").await
    }
}
