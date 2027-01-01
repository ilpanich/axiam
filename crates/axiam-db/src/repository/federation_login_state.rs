//! SurrealDB implementation of [`FederationLoginStateRepository`].
//!
//! Provides atomic insert + consume semantics for the first-time SSO state
//! table (D-24). Each row is single-use: `consume_by_state` deletes the row
//! and returns its data in one transaction. Expired rows are rejected by the
//! caller check and can be swept by `cleanup_expired`.

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::id::new_id;
use axiam_core::repository::{FederationLoginState, FederationLoginStateRepository};
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{CountRow, classify_conflict_write_error};

// ---------------------------------------------------------------------------
// Row structs
// ---------------------------------------------------------------------------

/// The columns of [`FederationLoginStateRow`].
const STATE_COLUMNS: &str = "state, nonce, tenant_id, federation_config_id, redirect_uri, \
    expires_at, request_id, code_verifier, idp_redirect_uri, browser_binding_hash, \
    reauthenticate_after, link_user_id, purpose, step_up_link_id, lineage_id, purpose_user_id";

#[derive(Debug, SurrealValue)]
struct FederationLoginStateRow {
    state: String,
    nonce: String,
    tenant_id: String,
    federation_config_id: String,
    redirect_uri: String,
    expires_at: DateTime<Utc>,
    /// SAML AuthnRequest ID for InResponseTo verification (SEC-005/REQ-14 AC-5).
    /// Empty string for OIDC flows where no request ID is tracked.
    request_id: Option<String>,
    /// PKCE code verifier (schema v52). `None` on every pre-v52 row, which is
    /// what "no PKCE was sent" has always meant.
    code_verifier: Option<String>,
    /// The `redirect_uri` actually sent to the IdP, when it differs from the
    /// SPA destination (schema v52; `response_mode=form_post` providers).
    idp_redirect_uri: Option<String>,
    /// #837 — digest of the browser-binding cookie (schema v114). `None` on
    /// every pre-v114 row and on the account-linking path's rows.
    #[surreal(default)]
    browser_binding_hash: Option<String>,
    /// #838 — earliest acceptable upstream authentication instant (schema
    /// v114). `None` for an ordinary sign-in.
    #[surreal(default)]
    reauthenticate_after: Option<DateTime<Utc>>,
    /// U-2b — the user an account-linking row links to (schema v127). `None`
    /// on every sign-in row and every pre-v127 row, the nil UUID on a row with a
    /// purpose, whose account is in `purpose_user_id`.
    #[surreal(default)]
    link_user_id: Option<String>,
    /// H-134 — the row's purpose, the link it steps up at and the session that
    /// started it (schema v138). `None` on a sign-in, a browser link and every
    /// pre-v138 row.
    #[surreal(default)]
    purpose: Option<String>,
    #[surreal(default)]
    step_up_link_id: Option<String>,
    #[surreal(default)]
    lineage_id: Option<String>,
    /// F1 — the account of a row with a purpose (schema v143).
    #[surreal(default)]
    purpose_user_id: Option<String>,
}

impl FederationLoginStateRow {
    /// The account the row belongs to, never the nil UUID: a row that names no
    /// account belongs to nobody.
    ///
    /// Release 1.7.1 knows no purpose. It takes a row for a browser link when
    /// `link_user_id` is the caller and for a sign-in when it is absent, so a
    /// row with a purpose stores the nil UUID there and its account apart, and
    /// a replica still on that release refuses it as both.
    fn account(&self) -> AxiamResult<Option<Uuid>> {
        let account = if self.purpose.is_some() {
            optional_id(self.purpose_user_id.as_deref(), "purpose_user_id")?
        } else {
            optional_id(self.link_user_id.as_deref(), "link_user_id")?
        };
        Ok(account.filter(|id| !id.is_nil()))
    }

    fn into_state(self) -> AxiamResult<FederationLoginState> {
        let tenant_id = Uuid::parse_str(&self.tenant_id)
            .map_err(|_| AxiamError::Database("invalid tenant_id in state row".into()))?;
        let federation_config_id = Uuid::parse_str(&self.federation_config_id)
            .map_err(|_| AxiamError::Database("invalid config_id in state row".into()))?;

        let link_user_id = self.account()?;
        let step_up_link_id = optional_id(self.step_up_link_id.as_deref(), "step_up_link_id")?;
        let lineage_id = optional_id(self.lineage_id.as_deref(), "lineage_id")?;
        Ok(FederationLoginState {
            state: self.state,
            nonce: self.nonce,
            tenant_id,
            federation_config_id,
            redirect_uri: self.redirect_uri,
            expires_at: self.expires_at,
            request_id: self.request_id.unwrap_or_default(),
            code_verifier: self.code_verifier,
            idp_redirect_uri: self.idp_redirect_uri,
            browser_binding_hash: self.browser_binding_hash,
            reauthenticate_after: self.reauthenticate_after,
            link_user_id,
            purpose: self.purpose,
            step_up_link_id,
            lineage_id,
        })
    }
}

/// An optional id column of a state row.
fn optional_id(value: Option<&str>, column: &str) -> AxiamResult<Option<Uuid>> {
    value
        .map(Uuid::parse_str)
        .transpose()
        .map_err(|_| AxiamError::Database(format!("invalid {column} in state row")))
}

// ---------------------------------------------------------------------------
// Repository
// ---------------------------------------------------------------------------

/// SurrealDB implementation of the federation login state repository.
#[derive(Clone)]
pub struct SurrealFederationLoginStateRepository<C: Connection> {
    db: DbHandle<C>,
}

impl<C: Connection> SurrealFederationLoginStateRepository<C> {
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        let db = db.into();
        Self { db }
    }
}

impl<C: Connection> FederationLoginStateRepository for SurrealFederationLoginStateRepository<C> {
    async fn insert(&self, row: &FederationLoginState) -> AxiamResult<()> {
        let row_id = new_id().to_string();
        // See `FederationLoginStateRow::account`.
        let (link_user_id, purpose_user_id) = if row.purpose.is_some() {
            (Some(Uuid::nil()), row.link_user_id)
        } else {
            (row.link_user_id, None)
        };

        let result = self
            .db
            .current()
            .query(
                "CREATE type::record('federation_login_state', $id) SET \
                 state = $state, \
                 nonce = $nonce, \
                 tenant_id = $tenant_id, \
                 federation_config_id = $config_id, \
                 redirect_uri = $redirect_uri, \
                 expires_at = $expires_at, \
                 request_id = $request_id, \
                 code_verifier = $code_verifier, \
                 idp_redirect_uri = $idp_redirect_uri, \
                 browser_binding_hash = $browser_binding_hash, \
                 reauthenticate_after = $reauthenticate_after, \
                 link_user_id = $link_user_id, \
                 purpose = $purpose, \
                 step_up_link_id = $step_up_link_id, \
                 lineage_id = $lineage_id, \
                 purpose_user_id = $purpose_user_id",
            )
            .bind(("id", row_id))
            .bind(("state", row.state.clone()))
            .bind(("nonce", row.nonce.clone()))
            .bind(("tenant_id", row.tenant_id.to_string()))
            .bind(("config_id", row.federation_config_id.to_string()))
            .bind(("redirect_uri", row.redirect_uri.clone()))
            .bind(("expires_at", row.expires_at))
            .bind(("request_id", row.request_id.clone()))
            .bind(("code_verifier", row.code_verifier.clone()))
            .bind(("idp_redirect_uri", row.idp_redirect_uri.clone()))
            .bind(("browser_binding_hash", row.browser_binding_hash.clone()))
            .bind(("reauthenticate_after", row.reauthenticate_after))
            .bind(("link_user_id", link_user_id.map(|u| u.to_string())))
            .bind(("purpose_user_id", purpose_user_id.map(|u| u.to_string())))
            .bind(("purpose", row.purpose.clone()))
            .bind((
                "step_up_link_id",
                row.step_up_link_id.map(|l| l.to_string()),
            ))
            .bind(("lineage_id", row.lineage_id.map(|l| l.to_string())))
            .await
            .map_err(DbError::from)?;

        result
            .check()
            // A UNIQUE violation here is a duplicate `state` value. What counts
            // as one is decided in exactly one place (D-09).
            .map_err(|e| classify_conflict_write_error(e, "federation_login_state.state"))
            .map(|_| ())
    }

    async fn consume_by_state(&self, state: &str) -> AxiamResult<Option<FederationLoginState>> {
        let state_owned = state.to_string();

        // Atomic SELECT + DELETE in a transaction. We fetch the row first,
        // delete it, then return the fetched data. If no row exists, both
        // SELECT and DELETE are no-ops and we return None.
        let mut result = self
            .db
            .current()
            .query(format!(
                "BEGIN TRANSACTION; \
                 LET $row = (SELECT {STATE_COLUMNS} FROM federation_login_state \
                             WHERE state = $state LIMIT 1); \
                 DELETE federation_login_state WHERE state = $state; \
                 RETURN $row; \
                 COMMIT TRANSACTION"
            ))
            .bind(("state", state_owned))
            .await
            .map_err(DbError::from)?;

        // The RETURN $row result is at index 3 (BEGIN=0, LET=1, DELETE=2, RETURN=3).
        let rows: Vec<FederationLoginStateRow> = result
            .take(3)
            .map_err(|e| AxiamError::Database(e.to_string()))?;

        match rows.into_iter().next() {
            None => Ok(None),
            // Check expiry in Rust — the row was deleted; returning None here
            // means the caller gets "state not found or expired" → 401.
            Some(row) => Ok(Some(row.into_state()?).filter(|r| r.expires_at > Utc::now())),
        }
    }

    async fn find_by_state(&self, state: &str) -> AxiamResult<Option<FederationLoginState>> {
        let mut result = self
            .db
            .current()
            .query(format!(
                "SELECT {STATE_COLUMNS} FROM federation_login_state \
                 WHERE state = $state LIMIT 1"
            ))
            .bind(("state", state.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(DbError::from)?;
        let rows: Vec<FederationLoginStateRow> = result.take(0).map_err(DbError::from)?;
        let row = rows
            .into_iter()
            .next()
            .map(|r| r.into_state())
            .transpose()?;
        Ok(row.filter(|r| r.expires_at > Utc::now()))
    }

    async fn cleanup_expired(&self) -> AxiamResult<u64> {
        // Count expired rows first, then delete.
        let mut count_result = self
            .db
            .current()
            .query(
                "SELECT count() AS total FROM federation_login_state \
                 WHERE expires_at < time::now() GROUP ALL",
            )
            .await
            .map_err(DbError::from)?;

        let count_rows: Vec<CountRow> = count_result.take(0).map_err(DbError::from)?;
        let total = count_rows.first().map(|r| r.total).unwrap_or(0);

        self.db
            .current()
            .query("DELETE federation_login_state WHERE expires_at < time::now()")
            .await
            .map_err(DbError::from)?;

        Ok(total)
    }
}
