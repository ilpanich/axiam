//! SurrealDB implementation of [`FederationConfigRepository`].

use axiam_core::error::AxiamResult;
use axiam_core::id::new_id;
use axiam_core::models::federation::{
    CallbackUrlMode, CreateFederationConfig, DEFAULT_MAX_TOKEN_AGE_SECS, FederationConfig,
    FederationProtocol, NativeLoginTrust, ProviderKind, SubjectMapping, TokenExchangeTrust,
    UpdateFederationConfig,
};
use axiam_core::repository::{FederationConfigRepository, PaginatedResult, Pagination};
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{CountRow, paginate, take_first_or_not_found};

// ---------------------------------------------------------------------------
// Row structs
// ---------------------------------------------------------------------------

#[derive(Debug, SurrealValue)]
struct FederationConfigRow {
    tenant_id: String,
    provider: String,
    protocol: String,
    metadata_url: Option<String>,
    client_id: String,
    client_secret: String,
    attribute_map: serde_json::Value,
    enabled: bool,
    // Phase 4 fields (D-10 / D-11) — DB schema defaults to [] / None for legacy rows
    allowed_algorithms: Vec<String>,
    idp_signing_cert_pem: Option<String>,
    client_secret_ciphertext: Option<String>,
    client_secret_nonce: Option<String>,
    client_secret_key_version: Option<i64>,
    // X4 token-exchange trust (schema v36) — every column is optional or
    // DEFAULT-ed, so a pre-X4 row hydrates to `TokenExchangeTrust::default()`.
    token_exchange_enabled: Option<bool>,
    token_exchange_accepted_audiences: Option<Vec<String>>,
    token_exchange_subject_mapping: Option<String>,
    token_exchange_scope_map_json: Option<String>,
    token_exchange_max_token_age_secs: Option<i64>,
    token_exchange_max_lifetime_secs: Option<i64>,
    // H-092 (schema v129): absent on an older row, which reads as "any client"
    // and "not single-use".
    token_exchange_allowed_client_ids: Option<Vec<String>>,
    token_exchange_single_use: Option<bool>,
    // Login-provider columns (schema v52) — every one is optional or
    // DEFAULT-ed, so a pre-v52 row hydrates to exactly today's behaviour.
    provider_kind: Option<String>,
    provider_slug: Option<String>,
    allow_tenant_inheritance: Option<bool>,
    scopes: Option<Vec<String>>,
    authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    userinfo_endpoint: Option<String>,
    allowed_issuer_tenants: Option<Vec<String>>,
    apple_team_id: Option<String>,
    apple_key_id: Option<String>,
    require_pkce: Option<bool>,
    button_icon: Option<String>,
    // #531 (schema v92) — absent on a pre-v92 row, which reads as `false`.
    allow_sha1_signatures: Option<bool>,
    // LINK-MANAGED (schema v142) — absent on an older row: manages nothing.
    manages_accounts: Option<bool>,
    // T-65 (schema v156) — absent on an older row: the shared callback URL.
    callback_url_mode: Option<String>,
    // #530 (schema v93) — absent on a pre-v93 row: no metadata signature check.
    idp_metadata_signing_cert_pem: Option<String>,
    // V-06 / V-05 (schema v160) — absent on an older row: no stored entity
    // ID, a wrong issuer only reported, no extra ACS URL.
    idp_entity_id: Option<String>,
    enforce_idp_issuer: Option<bool>,
    extra_acs_urls: Option<Vec<String>>,
    // G-A native sign-in trust (schema v111) — absent on a pre-v111 row,
    // which hydrates to `NativeLoginTrust::default()` (disabled).
    native_login_enabled: Option<bool>,
    native_login_client_ids: Option<Vec<String>>,
    native_login_max_token_age_secs: Option<i64>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, SurrealValue)]
struct FederationConfigRowWithId {
    record_id: String,
    tenant_id: String,
    provider: String,
    protocol: String,
    metadata_url: Option<String>,
    client_id: String,
    client_secret: String,
    attribute_map: serde_json::Value,
    enabled: bool,
    // Phase 4 fields (D-10 / D-11)
    allowed_algorithms: Vec<String>,
    idp_signing_cert_pem: Option<String>,
    client_secret_ciphertext: Option<String>,
    client_secret_nonce: Option<String>,
    client_secret_key_version: Option<i64>,
    // X4 token-exchange trust (schema v36) — every column is optional or
    // DEFAULT-ed, so a pre-X4 row hydrates to `TokenExchangeTrust::default()`.
    token_exchange_enabled: Option<bool>,
    token_exchange_accepted_audiences: Option<Vec<String>>,
    token_exchange_subject_mapping: Option<String>,
    token_exchange_scope_map_json: Option<String>,
    token_exchange_max_token_age_secs: Option<i64>,
    token_exchange_max_lifetime_secs: Option<i64>,
    // H-092 (schema v129): absent on an older row, which reads as "any client"
    // and "not single-use".
    token_exchange_allowed_client_ids: Option<Vec<String>>,
    token_exchange_single_use: Option<bool>,
    // Login-provider columns (schema v52) — every one is optional or
    // DEFAULT-ed, so a pre-v52 row hydrates to exactly today's behaviour.
    provider_kind: Option<String>,
    provider_slug: Option<String>,
    allow_tenant_inheritance: Option<bool>,
    scopes: Option<Vec<String>>,
    authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    userinfo_endpoint: Option<String>,
    allowed_issuer_tenants: Option<Vec<String>>,
    apple_team_id: Option<String>,
    apple_key_id: Option<String>,
    require_pkce: Option<bool>,
    button_icon: Option<String>,
    // #531 (schema v92) — absent on a pre-v92 row, which reads as `false`.
    allow_sha1_signatures: Option<bool>,
    // LINK-MANAGED (schema v142) — absent on an older row: manages nothing.
    manages_accounts: Option<bool>,
    // T-65 (schema v156) — absent on an older row: the shared callback URL.
    callback_url_mode: Option<String>,
    // #530 (schema v93) — absent on a pre-v93 row: no metadata signature check.
    idp_metadata_signing_cert_pem: Option<String>,
    // V-06 / V-05 (schema v160) — absent on an older row: no stored entity
    // ID, a wrong issuer only reported, no extra ACS URL.
    idp_entity_id: Option<String>,
    enforce_idp_issuer: Option<bool>,
    extra_acs_urls: Option<Vec<String>>,
    // G-A native sign-in trust (schema v111) — absent on a pre-v111 row,
    // which hydrates to `NativeLoginTrust::default()` (disabled).
    native_login_enabled: Option<bool>,
    native_login_client_ids: Option<Vec<String>>,
    native_login_max_token_age_secs: Option<i64>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

/// Row shape for `list()` — deliberately narrower than
/// [`FederationConfigRowWithId`]: omits `client_secret`,
/// `client_secret_ciphertext`, `client_secret_nonce`, and
/// `client_secret_key_version` so list views never hydrate the encrypted
/// secret columns (SECHRD-09 / D-06).
#[derive(Debug, SurrealValue)]
struct FederationConfigListRow {
    record_id: String,
    tenant_id: String,
    provider: String,
    protocol: String,
    metadata_url: Option<String>,
    client_id: String,
    attribute_map: serde_json::Value,
    enabled: bool,
    allowed_algorithms: Vec<String>,
    idp_signing_cert_pem: Option<String>,
    // X4 token-exchange trust (schema v36) — every column is optional or
    // DEFAULT-ed, so a pre-X4 row hydrates to `TokenExchangeTrust::default()`.
    token_exchange_enabled: Option<bool>,
    token_exchange_accepted_audiences: Option<Vec<String>>,
    token_exchange_subject_mapping: Option<String>,
    token_exchange_scope_map_json: Option<String>,
    token_exchange_max_token_age_secs: Option<i64>,
    token_exchange_max_lifetime_secs: Option<i64>,
    // H-092 (schema v129): absent on an older row, which reads as "any client"
    // and "not single-use".
    token_exchange_allowed_client_ids: Option<Vec<String>>,
    token_exchange_single_use: Option<bool>,
    // Login-provider columns (schema v52) — every one is optional or
    // DEFAULT-ed, so a pre-v52 row hydrates to exactly today's behaviour.
    provider_kind: Option<String>,
    provider_slug: Option<String>,
    allow_tenant_inheritance: Option<bool>,
    scopes: Option<Vec<String>>,
    authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    userinfo_endpoint: Option<String>,
    allowed_issuer_tenants: Option<Vec<String>>,
    apple_team_id: Option<String>,
    apple_key_id: Option<String>,
    require_pkce: Option<bool>,
    button_icon: Option<String>,
    // #531 (schema v92) — absent on a pre-v92 row, which reads as `false`.
    allow_sha1_signatures: Option<bool>,
    // LINK-MANAGED (schema v142) — absent on an older row: manages nothing.
    manages_accounts: Option<bool>,
    // T-65 (schema v156) — absent on an older row: the shared callback URL.
    callback_url_mode: Option<String>,
    // #530 (schema v93) — absent on a pre-v93 row: no metadata signature check.
    idp_metadata_signing_cert_pem: Option<String>,
    // V-06 / V-05 (schema v160) — absent on an older row: no stored entity
    // ID, a wrong issuer only reported, no extra ACS URL.
    idp_entity_id: Option<String>,
    enforce_idp_issuer: Option<bool>,
    extra_acs_urls: Option<Vec<String>>,
    // G-A native sign-in trust (schema v111) — absent on a pre-v111 row,
    // which hydrates to `NativeLoginTrust::default()` (disabled).
    native_login_enabled: Option<bool>,
    native_login_client_ids: Option<Vec<String>>,
    native_login_max_token_age_secs: Option<i64>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Row -> Domain conversions
// ---------------------------------------------------------------------------

fn parse_protocol(s: &str) -> Result<FederationProtocol, DbError> {
    FederationProtocol::from_wire(s)
        .ok_or_else(|| DbError::Migration(format!("Unknown federation protocol: {s}")))
}

fn protocol_to_string(p: &FederationProtocol) -> &'static str {
    p.as_str()
}

/// The eleven login-provider columns, as they were read back, in row order.
type LoginProviderColumns = (
    Option<String>,
    Option<String>,
    Option<bool>,
    Option<Vec<String>>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<Vec<String>>,
    Option<String>,
    Option<String>,
    Option<bool>,
    Option<String>,
);

/// What the login-provider columns hydrate to.
struct LoginProviderFields {
    provider_kind: ProviderKind,
    provider_slug: Option<String>,
    allow_tenant_inheritance: bool,
    scopes: Vec<String>,
    authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    userinfo_endpoint: Option<String>,
    allowed_issuer_tenants: Vec<String>,
    apple_team_id: Option<String>,
    apple_key_id: Option<String>,
    require_pkce: bool,
    button_icon: Option<String>,
}

/// Hydrate the schema-v52 columns from a row.
///
/// Every absent or unparseable value resolves **towards today's behaviour**,
/// which is also the more restrictive one: no inheritance, no PKCE beyond what
/// the protocol forces, no issuer templating, and the per-kind default scopes.
/// A `provider_kind` this build does not recognise reads as the generic kind of
/// the row's own protocol rather than as an error, so a downgrade cannot make a
/// tenant's federation configs unreadable — but it can never widen what a row
/// permits, because the generic kinds carry no extra permission.
fn login_provider_fields_from_columns(
    cols: LoginProviderColumns,
    protocol: FederationProtocol,
) -> LoginProviderFields {
    let (
        kind,
        slug,
        inherit,
        scopes,
        authorization_endpoint,
        token_endpoint,
        userinfo_endpoint,
        allowed_issuer_tenants,
        apple_team_id,
        apple_key_id,
        require_pkce,
        button_icon,
    ) = cols;
    LoginProviderFields {
        provider_kind: kind
            .as_deref()
            .and_then(ProviderKind::from_wire)
            .unwrap_or_else(|| ProviderKind::from_legacy_protocol(protocol)),
        provider_slug: slug,
        allow_tenant_inheritance: inherit.unwrap_or(false),
        scopes: scopes.unwrap_or_default(),
        authorization_endpoint,
        token_endpoint,
        userinfo_endpoint,
        allowed_issuer_tenants: allowed_issuer_tenants.unwrap_or_default(),
        apple_team_id,
        apple_key_id,
        require_pkce: require_pkce.unwrap_or(false),
        button_icon,
    }
}

/// The X4 columns, as they were read back, in row order.
type TrustColumns = (
    Option<bool>,
    Option<Vec<String>>,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<Vec<String>>,
    Option<bool>,
);

/// Hydrate the X4 trust block from its columns.
///
/// Every failure mode here resolves **towards the default**, which is
/// `enabled: false` — a row whose `scope_map_json` no longer parses, or whose
/// `subject_mapping` holds a value this build does not know, must not become a
/// row that trusts *more* than intended. The one thing that is never inferred
/// is `enabled`: it is read straight from its own column, so a corrupt
/// neighbouring column can never switch external exchange on.
fn trust_from_columns(cols: TrustColumns) -> TokenExchangeTrust {
    let (
        enabled,
        audiences,
        mapping,
        scope_map_json,
        max_age,
        max_lifetime,
        allowed_client_ids,
        single_use,
    ) = cols;
    let default = TokenExchangeTrust::default();
    TokenExchangeTrust {
        enabled: enabled.unwrap_or(false),
        accepted_audiences: audiences.unwrap_or_default(),
        subject_mapping: mapping
            .as_deref()
            .and_then(SubjectMapping::from_wire)
            .unwrap_or(default.subject_mapping),
        scope_map: scope_map_json
            .as_deref()
            .and_then(|raw| serde_json::from_str(raw).ok())
            .unwrap_or_default(),
        max_token_age_secs: max_age.unwrap_or(DEFAULT_MAX_TOKEN_AGE_SECS),
        max_lifetime_secs: max_lifetime,
        allowed_client_ids: allowed_client_ids.unwrap_or_default(),
        single_use: single_use.unwrap_or(false),
    }
}

/// Hydrate the G-A native sign-in block from its three columns.
///
/// As with `trust_from_columns`, `enabled` is read from its own column only
/// and an absent column means `false`, so neither a pre-v111 row nor a corrupt
/// neighbour can switch native sign-in on.
fn native_login_from_columns(
    enabled: Option<bool>,
    client_ids: Option<Vec<String>>,
    max_age: Option<i64>,
) -> NativeLoginTrust {
    NativeLoginTrust {
        enabled: enabled.unwrap_or(false),
        client_ids: client_ids.unwrap_or_default(),
        max_token_age_secs: max_age.unwrap_or(DEFAULT_MAX_TOKEN_AGE_SECS),
    }
}

/// Serialize the scope map for storage.
///
/// Infallible by construction — the map is `BTreeMap<String, Vec<String>>`,
/// which has no un-serializable inhabitant — so a failure here would be a bug
/// in serde_json rather than bad data, and `{}` (trust nothing) is the safe
/// answer to a bug.
fn scope_map_json(trust: &TokenExchangeTrust) -> String {
    serde_json::to_string(&trust.scope_map).unwrap_or_else(|_| "{}".to_string())
}

impl FederationConfigRow {
    fn try_into_entry(self, id: Uuid) -> Result<FederationConfig, DbError> {
        let protocol = parse_protocol(&self.protocol)?;
        let lp = login_provider_fields_from_columns(
            (
                self.provider_kind.clone(),
                self.provider_slug.clone(),
                self.allow_tenant_inheritance,
                self.scopes.clone(),
                self.authorization_endpoint.clone(),
                self.token_endpoint.clone(),
                self.userinfo_endpoint.clone(),
                self.allowed_issuer_tenants.clone(),
                self.apple_team_id.clone(),
                self.apple_key_id.clone(),
                self.require_pkce,
                self.button_icon.clone(),
            ),
            protocol,
        );
        Ok(FederationConfig {
            id,
            tenant_id: Uuid::parse_str(&self.tenant_id)
                .map_err(|e| DbError::Migration(e.to_string()))?,
            provider: self.provider,
            protocol,
            metadata_url: self.metadata_url,
            client_id: self.client_id,
            client_secret: self.client_secret,
            attribute_map: self.attribute_map,
            enabled: self.enabled,
            allowed_algorithms: self.allowed_algorithms,
            idp_signing_cert_pem: self.idp_signing_cert_pem,
            client_secret_ciphertext: self.client_secret_ciphertext,
            client_secret_nonce: self.client_secret_nonce,
            client_secret_key_version: self.client_secret_key_version,
            token_exchange: trust_from_columns((
                self.token_exchange_enabled,
                self.token_exchange_accepted_audiences,
                self.token_exchange_subject_mapping,
                self.token_exchange_scope_map_json,
                self.token_exchange_max_token_age_secs,
                self.token_exchange_max_lifetime_secs,
                self.token_exchange_allowed_client_ids,
                self.token_exchange_single_use,
            )),
            native_login: native_login_from_columns(
                self.native_login_enabled,
                self.native_login_client_ids,
                self.native_login_max_token_age_secs,
            ),
            provider_kind: lp.provider_kind,
            provider_slug: lp.provider_slug,
            allow_tenant_inheritance: lp.allow_tenant_inheritance,
            scopes: lp.scopes,
            authorization_endpoint: lp.authorization_endpoint,
            token_endpoint: lp.token_endpoint,
            userinfo_endpoint: lp.userinfo_endpoint,
            allowed_issuer_tenants: lp.allowed_issuer_tenants,
            apple_team_id: lp.apple_team_id,
            apple_key_id: lp.apple_key_id,
            require_pkce: lp.require_pkce,
            button_icon: lp.button_icon,
            allow_sha1_signatures: self.allow_sha1_signatures.unwrap_or(false),
            manages_accounts: self.manages_accounts.unwrap_or(false),
            callback_url_mode: CallbackUrlMode::from_stored(self.callback_url_mode.as_deref()),
            idp_metadata_signing_cert_pem: self.idp_metadata_signing_cert_pem,
            idp_entity_id: self.idp_entity_id,
            enforce_idp_issuer: self.enforce_idp_issuer.unwrap_or(false),
            extra_acs_urls: self.extra_acs_urls.unwrap_or_default(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

impl FederationConfigListRow {
    /// Converts a narrowed list-view row into a `FederationConfig`, filling
    /// the never-selected secret columns with empty/`None` placeholders
    /// (list views never need the encrypted material; `get_by_id` is the
    /// legitimate decrypt-at-use path).
    fn try_into_entry(self) -> Result<FederationConfig, DbError> {
        let id = Uuid::parse_str(&self.record_id).map_err(|e| DbError::Migration(e.to_string()))?;
        let protocol = parse_protocol(&self.protocol)?;
        let lp = login_provider_fields_from_columns(
            (
                self.provider_kind.clone(),
                self.provider_slug.clone(),
                self.allow_tenant_inheritance,
                self.scopes.clone(),
                self.authorization_endpoint.clone(),
                self.token_endpoint.clone(),
                self.userinfo_endpoint.clone(),
                self.allowed_issuer_tenants.clone(),
                self.apple_team_id.clone(),
                self.apple_key_id.clone(),
                self.require_pkce,
                self.button_icon.clone(),
            ),
            protocol,
        );
        Ok(FederationConfig {
            id,
            tenant_id: Uuid::parse_str(&self.tenant_id)
                .map_err(|e| DbError::Migration(e.to_string()))?,
            provider: self.provider,
            protocol,
            metadata_url: self.metadata_url,
            client_id: self.client_id,
            client_secret: String::new(),
            attribute_map: self.attribute_map,
            enabled: self.enabled,
            allowed_algorithms: self.allowed_algorithms,
            idp_signing_cert_pem: self.idp_signing_cert_pem,
            client_secret_ciphertext: None,
            client_secret_nonce: None,
            client_secret_key_version: None,
            token_exchange: trust_from_columns((
                self.token_exchange_enabled,
                self.token_exchange_accepted_audiences,
                self.token_exchange_subject_mapping,
                self.token_exchange_scope_map_json,
                self.token_exchange_max_token_age_secs,
                self.token_exchange_max_lifetime_secs,
                self.token_exchange_allowed_client_ids,
                self.token_exchange_single_use,
            )),
            native_login: native_login_from_columns(
                self.native_login_enabled,
                self.native_login_client_ids,
                self.native_login_max_token_age_secs,
            ),
            provider_kind: lp.provider_kind,
            provider_slug: lp.provider_slug,
            allow_tenant_inheritance: lp.allow_tenant_inheritance,
            scopes: lp.scopes,
            authorization_endpoint: lp.authorization_endpoint,
            token_endpoint: lp.token_endpoint,
            userinfo_endpoint: lp.userinfo_endpoint,
            allowed_issuer_tenants: lp.allowed_issuer_tenants,
            apple_team_id: lp.apple_team_id,
            apple_key_id: lp.apple_key_id,
            require_pkce: lp.require_pkce,
            button_icon: lp.button_icon,
            allow_sha1_signatures: self.allow_sha1_signatures.unwrap_or(false),
            manages_accounts: self.manages_accounts.unwrap_or(false),
            callback_url_mode: CallbackUrlMode::from_stored(self.callback_url_mode.as_deref()),
            idp_metadata_signing_cert_pem: self.idp_metadata_signing_cert_pem,
            idp_entity_id: self.idp_entity_id,
            enforce_idp_issuer: self.enforce_idp_issuer.unwrap_or(false),
            extra_acs_urls: self.extra_acs_urls.unwrap_or_default(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

impl FederationConfigRowWithId {
    fn try_into_entry(self) -> Result<FederationConfig, DbError> {
        let id = Uuid::parse_str(&self.record_id).map_err(|e| DbError::Migration(e.to_string()))?;
        let protocol = parse_protocol(&self.protocol)?;
        let lp = login_provider_fields_from_columns(
            (
                self.provider_kind.clone(),
                self.provider_slug.clone(),
                self.allow_tenant_inheritance,
                self.scopes.clone(),
                self.authorization_endpoint.clone(),
                self.token_endpoint.clone(),
                self.userinfo_endpoint.clone(),
                self.allowed_issuer_tenants.clone(),
                self.apple_team_id.clone(),
                self.apple_key_id.clone(),
                self.require_pkce,
                self.button_icon.clone(),
            ),
            protocol,
        );
        Ok(FederationConfig {
            id,
            tenant_id: Uuid::parse_str(&self.tenant_id)
                .map_err(|e| DbError::Migration(e.to_string()))?,
            provider: self.provider,
            protocol,
            metadata_url: self.metadata_url,
            client_id: self.client_id,
            client_secret: self.client_secret,
            attribute_map: self.attribute_map,
            enabled: self.enabled,
            allowed_algorithms: self.allowed_algorithms,
            idp_signing_cert_pem: self.idp_signing_cert_pem,
            client_secret_ciphertext: self.client_secret_ciphertext,
            client_secret_nonce: self.client_secret_nonce,
            client_secret_key_version: self.client_secret_key_version,
            token_exchange: trust_from_columns((
                self.token_exchange_enabled,
                self.token_exchange_accepted_audiences,
                self.token_exchange_subject_mapping,
                self.token_exchange_scope_map_json,
                self.token_exchange_max_token_age_secs,
                self.token_exchange_max_lifetime_secs,
                self.token_exchange_allowed_client_ids,
                self.token_exchange_single_use,
            )),
            native_login: native_login_from_columns(
                self.native_login_enabled,
                self.native_login_client_ids,
                self.native_login_max_token_age_secs,
            ),
            provider_kind: lp.provider_kind,
            provider_slug: lp.provider_slug,
            allow_tenant_inheritance: lp.allow_tenant_inheritance,
            scopes: lp.scopes,
            authorization_endpoint: lp.authorization_endpoint,
            token_endpoint: lp.token_endpoint,
            userinfo_endpoint: lp.userinfo_endpoint,
            allowed_issuer_tenants: lp.allowed_issuer_tenants,
            apple_team_id: lp.apple_team_id,
            apple_key_id: lp.apple_key_id,
            require_pkce: lp.require_pkce,
            button_icon: lp.button_icon,
            allow_sha1_signatures: self.allow_sha1_signatures.unwrap_or(false),
            manages_accounts: self.manages_accounts.unwrap_or(false),
            callback_url_mode: CallbackUrlMode::from_stored(self.callback_url_mode.as_deref()),
            idp_metadata_signing_cert_pem: self.idp_metadata_signing_cert_pem,
            idp_entity_id: self.idp_entity_id,
            enforce_idp_issuer: self.enforce_idp_issuer.unwrap_or(false),
            extra_acs_urls: self.extra_acs_urls.unwrap_or_default(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

// ---------------------------------------------------------------------------
// Repository
// ---------------------------------------------------------------------------

pub struct SurrealFederationConfigRepository<C: Connection> {
    db: DbHandle<C>,
}

impl<C: Connection> Clone for SurrealFederationConfigRepository<C> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
        }
    }
}

impl<C: Connection> SurrealFederationConfigRepository<C> {
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        let db = db.into();
        Self { db }
    }

    /// [`FederationConfigRepository::delete`], answering the configuration it
    /// removed, in the same statement: what the audit says of it cannot be older
    /// than the delete.
    pub async fn delete_returning(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> AxiamResult<FederationConfig> {
        let result = self
            .db
            .current()
            .query(
                "DELETE type::record('federation_config', $id) \
                 WHERE tenant_id = $tenant_id RETURN BEFORE",
            )
            .bind(("id", id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<FederationConfigRow> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "federation_config", &id.to_string())?;
        row.try_into_entry(id).map_err(Into::into)
    }

    /// Body of `list_all`.
    ///
    /// The projection is the narrowed, secret-free one (SECHRD-09) — the same
    /// one `list()` uses. A second copy of it is how one of them ends up
    /// hydrating the encrypted columns after a later edit.
    async fn list_all_inner(&self, tenant_id: Uuid) -> AxiamResult<Vec<FederationConfig>> {
        // `created_at ASC` is not cosmetic: it is the order the sign-in buttons
        // render in, and an unordered query would reshuffle a login page
        // between requests.
        let sql = "SELECT meta::id(id) AS record_id, tenant_id, provider, protocol, \
             metadata_url, client_id, attribute_map, enabled, allowed_algorithms, \
             idp_signing_cert_pem, token_exchange_enabled, \
             token_exchange_accepted_audiences, token_exchange_subject_mapping, \
             token_exchange_scope_map_json, token_exchange_max_token_age_secs, \
             token_exchange_max_lifetime_secs, token_exchange_allowed_client_ids, \
             token_exchange_single_use, provider_kind, provider_slug, \
             allow_tenant_inheritance, scopes, authorization_endpoint, \
             token_endpoint, userinfo_endpoint, allowed_issuer_tenants, \
             apple_team_id, apple_key_id, require_pkce, button_icon, \
             allow_sha1_signatures, manages_accounts, callback_url_mode, \
             idp_metadata_signing_cert_pem, idp_entity_id, enforce_idp_issuer, extra_acs_urls, \
             native_login_enabled, \
             native_login_client_ids, native_login_max_token_age_secs, created_at, updated_at \
             FROM federation_config \
             WHERE tenant_id = $tenant_id \
             ORDER BY created_at ASC";

        let result = self
            .db
            .current()
            .query(sql)
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<FederationConfigListRow> = result.take(0).map_err(DbError::from)?;
        rows.into_iter()
            .map(|r| r.try_into_entry().map_err(Into::into))
            .collect()
    }
}

impl<C: Connection> FederationConfigRepository for SurrealFederationConfigRepository<C> {
    async fn create(&self, input: CreateFederationConfig) -> AxiamResult<FederationConfig> {
        let id = input.id.unwrap_or_else(new_id);
        let protocol = protocol_to_string(&input.protocol);
        let attribute_map = input.attribute_map.unwrap_or_else(|| serde_json::json!({}));

        // The kind decides the algorithm default, because "RS256" is wrong for
        // Apple (ES256-signed client secret, RS256 ID tokens — but the field is
        // per-kind on purpose) and meaningless for the OAuth2 variant, which has
        // no signature at all. Omitted kind ⇒ derived from the protocol, which
        // reproduces the previous unconditional `["RS256"]` for OIDC.
        let provider_kind = input
            .provider_kind
            .unwrap_or_else(|| ProviderKind::from_legacy_protocol(input.protocol));
        let allowed_algorithms = input
            .allowed_algorithms
            .unwrap_or_else(|| provider_kind.default_allowed_algorithms());

        // X4: absent means "no external token exchange", which is also what
        // `TokenExchangeTrust::default()` means. The caller (the REST handler)
        // has already validated it; re-validating here would duplicate the
        // rule in a place that cannot report it usefully.
        let trust = input.token_exchange.unwrap_or_default();
        // G-A: likewise — absent is disabled, and the handler validated it
        // against the provider's protocol before this call.
        let native_login = input.native_login.unwrap_or_default();
        let (ciphertext, nonce, key_version) = match input.encrypted_client_secret {
            Some(s) => (Some(s.ciphertext), s.nonce, Some(s.key_version)),
            None => (None, None, None),
        };

        let result = self
            .db
            .current()
            .query(
                "CREATE type::record('federation_config', $id) SET \
                 tenant_id = $tenant_id, \
                 provider = $provider, \
                 protocol = $protocol, \
                 metadata_url = $metadata_url, \
                 client_id = $client_id, \
                 client_secret = $client_secret, \
                 client_secret_ciphertext = $secret_ciphertext, \
                 client_secret_nonce = $secret_nonce, \
                 client_secret_key_version = $secret_key_version, \
                 attribute_map = $attribute_map, \
                 idp_signing_cert_pem = $idp_signing_cert_pem, \
                 allowed_algorithms = $allowed_algorithms, \
                 token_exchange_enabled = $tx_enabled, \
                 token_exchange_accepted_audiences = $tx_audiences, \
                 token_exchange_subject_mapping = $tx_mapping, \
                 token_exchange_scope_map_json = $tx_scope_map, \
                 token_exchange_max_token_age_secs = $tx_max_age, \
                 token_exchange_max_lifetime_secs = $tx_max_lifetime, \
                 token_exchange_allowed_client_ids = $tx_clients, \
                 token_exchange_single_use = $tx_single_use, \
                 provider_kind = $provider_kind, \
                 provider_slug = $provider_slug, \
                 allow_tenant_inheritance = $allow_inherit, \
                 scopes = $scopes, \
                 authorization_endpoint = $authorization_endpoint, \
                 token_endpoint = $token_endpoint, \
                 userinfo_endpoint = $userinfo_endpoint, \
                 allowed_issuer_tenants = $allowed_issuer_tenants, \
                 apple_team_id = $apple_team_id, \
                 apple_key_id = $apple_key_id, \
                 require_pkce = $require_pkce, \
                 button_icon = $button_icon, \
                 allow_sha1_signatures = $allow_sha1_signatures, \
                 manages_accounts = $manages_accounts, \
                 callback_url_mode = $callback_url_mode, \
                 idp_metadata_signing_cert_pem = $idp_metadata_signing_cert_pem, \
                 idp_entity_id = $idp_entity_id, enforce_idp_issuer = $enforce_idp_issuer, \
                 extra_acs_urls = $extra_acs_urls, \
                 native_login_enabled = $nl_enabled, \
                 native_login_client_ids = $nl_client_ids, \
                 native_login_max_token_age_secs = $nl_max_age, \
                 enabled = true, \
                 created_at = time::now(), \
                 updated_at = time::now()",
            )
            .bind(("id", id.to_string()))
            .bind(("tenant_id", input.tenant_id.to_string()))
            .bind(("provider", input.provider))
            .bind(("protocol", protocol.to_string()))
            .bind(("metadata_url", input.metadata_url))
            .bind(("client_id", input.client_id))
            .bind(("client_secret", input.client_secret))
            .bind(("secret_ciphertext", ciphertext))
            .bind(("secret_nonce", nonce))
            .bind(("secret_key_version", key_version))
            .bind(("attribute_map", attribute_map))
            .bind(("idp_signing_cert_pem", input.idp_signing_cert_pem))
            .bind(("allowed_algorithms", allowed_algorithms))
            .bind(("tx_enabled", trust.enabled))
            .bind(("tx_audiences", trust.accepted_audiences.clone()))
            .bind(("tx_mapping", trust.subject_mapping.as_str().to_string()))
            .bind(("tx_scope_map", scope_map_json(&trust)))
            .bind(("tx_max_age", trust.max_token_age_secs))
            .bind(("tx_max_lifetime", trust.max_lifetime_secs))
            .bind(("tx_clients", trust.allowed_client_ids.clone()))
            .bind(("tx_single_use", trust.single_use))
            .bind(("provider_kind", provider_kind.as_str().to_string()))
            .bind(("provider_slug", input.provider_slug))
            .bind((
                "allow_inherit",
                input.allow_tenant_inheritance.unwrap_or(false),
            ))
            .bind(("scopes", input.scopes.unwrap_or_default()))
            .bind(("authorization_endpoint", input.authorization_endpoint))
            .bind(("token_endpoint", input.token_endpoint))
            .bind(("userinfo_endpoint", input.userinfo_endpoint))
            .bind((
                "allowed_issuer_tenants",
                input.allowed_issuer_tenants.unwrap_or_default(),
            ))
            .bind(("apple_team_id", input.apple_team_id))
            .bind(("apple_key_id", input.apple_key_id))
            .bind(("require_pkce", input.require_pkce.unwrap_or(false)))
            .bind(("button_icon", input.button_icon))
            .bind((
                "allow_sha1_signatures",
                input.allow_sha1_signatures.unwrap_or(false),
            ))
            .bind(("manages_accounts", input.manages_accounts.unwrap_or(false)))
            // No new provider uses the URL it would share with others.
            .bind(("callback_url_mode", CallbackUrlMode::Own.as_str()))
            .bind((
                "idp_metadata_signing_cert_pem",
                input.idp_metadata_signing_cert_pem,
            ))
            .bind(("idp_entity_id", input.idp_entity_id))
            // Every provider created since 1.10.0 refuses a wrong issuer.
            .bind(("enforce_idp_issuer", true))
            .bind(("extra_acs_urls", input.extra_acs_urls.unwrap_or_default()))
            .bind(("nl_enabled", native_login.enabled))
            .bind(("nl_client_ids", native_login.client_ids))
            .bind(("nl_max_age", native_login.max_token_age_secs))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<FederationConfigRow> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "federation_config", &id.to_string())?;
        row.try_into_entry(id).map_err(Into::into)
    }

    async fn get_by_id(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<FederationConfig> {
        let result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * \
                 FROM federation_config \
                 WHERE meta::id(id) = $id \
                 AND tenant_id = $tenant_id",
            )
            .bind(("id", id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<FederationConfigRowWithId> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "federation_config", &id.to_string())?;
        row.try_into_entry().map_err(Into::into)
    }

    async fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdateFederationConfig,
    ) -> AxiamResult<FederationConfig> {
        /// One nullable `option<string>` column of the patch: `Some(Some(v))`
        /// sets it, `Some(None)` clears it — written as `NONE`, the absent
        /// value a fresh row has, not as a bound JSON `null` (#530) — and
        /// `None` leaves it.
        fn set_nullable(
            set_clauses: &mut Vec<String>,
            binds: &mut Vec<(String, serde_json::Value)>,
            column: &'static str,
            patch: &Option<Option<String>>,
        ) {
            match patch {
                Some(Some(value)) => {
                    set_clauses.push(format!("{column} = ${column}"));
                    binds.push((column.into(), serde_json::json!(value)));
                }
                Some(None) => set_clauses.push(format!("{column} = NONE")),
                None => {}
            }
        }

        let mut set_clauses = vec!["updated_at = time::now()".to_string()];
        let mut binds: Vec<(String, serde_json::Value)> = Vec::new();

        if let Some(ref provider) = input.provider {
            set_clauses.push("provider = $provider".into());
            binds.push(("provider".into(), serde_json::json!(provider)));
        }
        set_nullable(
            &mut set_clauses,
            &mut binds,
            "metadata_url",
            &input.metadata_url,
        );
        if let Some(ref client_id) = input.client_id {
            set_clauses.push("client_id = $client_id".into());
            binds.push(("client_id".into(), serde_json::json!(client_id)));
        }
        if let Some(ref client_secret) = input.client_secret {
            // TODO(T19.8): encrypt client_secret before storage (see create()).
            set_clauses.push("client_secret = $client_secret".into());
            binds.push(("client_secret".into(), serde_json::json!(client_secret)));
        }
        if let Some(secret) = input.encrypted_client_secret {
            // Beside an envelope there is no nonce, and an old one must go.
            match secret.nonce {
                Some(nonce) => {
                    set_clauses.push("client_secret_nonce = $secret_nonce".into());
                    binds.push(("secret_nonce".into(), serde_json::json!(nonce)));
                }
                None => set_clauses.push("client_secret_nonce = NONE".into()),
            }
            set_clauses.push(
                "client_secret_ciphertext = $secret_ciphertext, \
                 client_secret_key_version = $secret_key_version, \
                 client_secret = ''"
                    .into(),
            );
            binds.push((
                "secret_ciphertext".into(),
                serde_json::json!(secret.ciphertext),
            ));
            binds.push((
                "secret_key_version".into(),
                serde_json::json!(secret.key_version),
            ));
        }
        if let Some(ref attribute_map) = input.attribute_map {
            set_clauses.push("attribute_map = $attribute_map".into());
            binds.push(("attribute_map".into(), serde_json::json!(attribute_map)));
        }
        if let Some(enabled) = input.enabled {
            set_clauses.push("enabled = $enabled".into());
            binds.push(("enabled".into(), serde_json::json!(enabled)));
        }
        set_nullable(
            &mut set_clauses,
            &mut binds,
            "idp_signing_cert_pem",
            &input.idp_signing_cert_pem,
        );
        if let Some(ref allowed_algorithms) = input.allowed_algorithms {
            set_clauses.push("allowed_algorithms = $allowed_algorithms".into());
            binds.push((
                "allowed_algorithms".into(),
                serde_json::json!(allowed_algorithms),
            ));
        }
        // Replaced wholesale, never merged field-by-field: a partial merge of
        // a trust configuration is how an operator ends up keeping an
        // `accepted_audiences` entry they believed they had removed.
        if let Some(ref trust) = input.token_exchange {
            set_clauses.push("token_exchange_enabled = $tx_enabled".into());
            binds.push(("tx_enabled".into(), serde_json::json!(trust.enabled)));
            set_clauses.push("token_exchange_accepted_audiences = $tx_audiences".into());
            binds.push((
                "tx_audiences".into(),
                serde_json::json!(trust.accepted_audiences),
            ));
            set_clauses.push("token_exchange_subject_mapping = $tx_mapping".into());
            binds.push((
                "tx_mapping".into(),
                serde_json::json!(trust.subject_mapping.as_str()),
            ));
            set_clauses.push("token_exchange_scope_map_json = $tx_scope_map".into());
            binds.push((
                "tx_scope_map".into(),
                serde_json::json!(scope_map_json(trust)),
            ));
            set_clauses.push("token_exchange_max_token_age_secs = $tx_max_age".into());
            binds.push((
                "tx_max_age".into(),
                serde_json::json!(trust.max_token_age_secs),
            ));
            // `option<int>`: an unset lifetime is written as `NONE`, never as a
            // bound JSON `null`, which the column refuses (U-4).
            match trust.max_lifetime_secs {
                Some(secs) => {
                    set_clauses.push("token_exchange_max_lifetime_secs = $tx_max_lifetime".into());
                    binds.push(("tx_max_lifetime".into(), serde_json::json!(secs)));
                }
                None => set_clauses.push("token_exchange_max_lifetime_secs = NONE".into()),
            }
            set_clauses.push("token_exchange_allowed_client_ids = $tx_clients".into());
            binds.push((
                "tx_clients".into(),
                serde_json::json!(trust.allowed_client_ids),
            ));
            set_clauses.push("token_exchange_single_use = $tx_single_use".into());
            binds.push(("tx_single_use".into(), serde_json::json!(trust.single_use)));
        }

        // G-A native sign-in block: wholesale too, for the same reason.
        if let Some(ref nl) = input.native_login {
            set_clauses.push("native_login_enabled = $nl_enabled".into());
            binds.push(("nl_enabled".into(), serde_json::json!(nl.enabled)));
            set_clauses.push("native_login_client_ids = $nl_client_ids".into());
            binds.push(("nl_client_ids".into(), serde_json::json!(nl.client_ids)));
            set_clauses.push("native_login_max_token_age_secs = $nl_max_age".into());
            binds.push((
                "nl_max_age".into(),
                serde_json::json!(nl.max_token_age_secs),
            ));
        }

        // Login-provider columns (schema v52). `provider_kind` is deliberately
        // absent: it selects the protocol and the override key, and changing it
        // on a live config would silently re-point which inherited provider a
        // tenant is shadowing.
        set_nullable(
            &mut set_clauses,
            &mut binds,
            "provider_slug",
            &input.provider_slug,
        );
        if let Some(allow) = input.allow_tenant_inheritance {
            set_clauses.push("allow_tenant_inheritance = $allow_inherit".into());
            binds.push(("allow_inherit".into(), serde_json::json!(allow)));
        }
        if let Some(ref scopes) = input.scopes {
            set_clauses.push("scopes = $scopes".into());
            binds.push(("scopes".into(), serde_json::json!(scopes)));
        }
        set_nullable(
            &mut set_clauses,
            &mut binds,
            "authorization_endpoint",
            &input.authorization_endpoint,
        );
        set_nullable(
            &mut set_clauses,
            &mut binds,
            "token_endpoint",
            &input.token_endpoint,
        );
        set_nullable(
            &mut set_clauses,
            &mut binds,
            "userinfo_endpoint",
            &input.userinfo_endpoint,
        );
        if let Some(ref v) = input.allowed_issuer_tenants {
            set_clauses.push("allowed_issuer_tenants = $allowed_issuer_tenants".into());
            binds.push(("allowed_issuer_tenants".into(), serde_json::json!(v)));
        }
        set_nullable(
            &mut set_clauses,
            &mut binds,
            "apple_team_id",
            &input.apple_team_id,
        );
        set_nullable(
            &mut set_clauses,
            &mut binds,
            "apple_key_id",
            &input.apple_key_id,
        );
        if let Some(v) = input.require_pkce {
            set_clauses.push("require_pkce = $require_pkce".into());
            binds.push(("require_pkce".into(), serde_json::json!(v)));
        }
        set_nullable(
            &mut set_clauses,
            &mut binds,
            "button_icon",
            &input.button_icon,
        );
        if let Some(v) = input.allow_sha1_signatures {
            set_clauses.push("allow_sha1_signatures = $allow_sha1_signatures".into());
            binds.push(("allow_sha1_signatures".into(), serde_json::json!(v)));
        }
        if let Some(v) = input.manages_accounts {
            set_clauses.push("manages_accounts = $manages_accounts".into());
            binds.push(("manages_accounts".into(), serde_json::json!(v)));
        }
        if let Some(mode) = input.callback_url_mode {
            set_clauses.push("callback_url_mode = $callback_url_mode".into());
            binds.push(("callback_url_mode".into(), mode.as_str().into()));
        }
        set_nullable(
            &mut set_clauses,
            &mut binds,
            "idp_metadata_signing_cert_pem",
            &input.idp_metadata_signing_cert_pem,
        );
        set_nullable(
            &mut set_clauses,
            &mut binds,
            "idp_entity_id",
            &input.idp_entity_id,
        );
        if let Some(v) = input.enforce_idp_issuer {
            set_clauses.push("enforce_idp_issuer = $enforce_idp_issuer".into());
            binds.push(("enforce_idp_issuer".into(), serde_json::json!(v)));
        }
        if let Some(ref urls) = input.extra_acs_urls {
            set_clauses.push("extra_acs_urls = $extra_acs_urls".into());
            binds.push(("extra_acs_urls".into(), serde_json::json!(urls)));
        }

        let sql = format!(
            "UPDATE type::record('federation_config', $id) SET {} \
             WHERE tenant_id = $tenant_id",
            set_clauses.join(", ")
        );

        let db = self.db.current();
        let mut query = db.query(&sql);
        query = query
            .bind(("id", id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()));

        for (key, val) in binds {
            query = query.bind((key, val));
        }

        let result = query.await.map_err(DbError::from)?;
        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<FederationConfigRow> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "federation_config", &id.to_string())?;
        row.try_into_entry(id).map_err(Into::into)
    }

    async fn set_idp_entity_id_if_unset(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        entity_id: &str,
    ) -> AxiamResult<()> {
        self.db
            .current()
            .query(
                "UPDATE type::record('federation_config', $id) \
                 SET idp_entity_id = $idp_entity_id \
                 WHERE tenant_id = $tenant_id AND idp_entity_id = NONE",
            )
            .bind(("id", id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("idp_entity_id", entity_id.to_owned()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        Ok(())
    }

    async fn delete(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<()> {
        self.delete_returning(tenant_id, id).await.map(|_| ())
    }

    async fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<FederationConfig>> {
        let tid = tenant_id.to_string();

        let count_result = self
            .db
            .current()
            .query(
                "SELECT count() AS total FROM federation_config \
                 WHERE tenant_id = $tenant_id GROUP ALL",
            )
            .bind(("tenant_id", tid.clone()))
            .await
            .map_err(DbError::from)?;
        let mut count_result = count_result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let count_rows: Vec<CountRow> = count_result.take(0).map_err(DbError::from)?;

        // Narrowed projection (SECHRD-09 / D-06): explicitly excludes
        // client_secret / client_secret_ciphertext / client_secret_nonce /
        // client_secret_key_version — list views never need the encrypted
        // material, so `list()` no longer hydrates those columns per row.
        let data_result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, tenant_id, provider, protocol, \
                 metadata_url, client_id, attribute_map, enabled, allowed_algorithms, \
                 idp_signing_cert_pem, token_exchange_enabled, \
                 token_exchange_accepted_audiences, token_exchange_subject_mapping, \
                 token_exchange_scope_map_json, token_exchange_max_token_age_secs, \
                 token_exchange_max_lifetime_secs, token_exchange_allowed_client_ids, \
                 token_exchange_single_use, provider_kind, provider_slug, \
                 allow_tenant_inheritance, scopes, authorization_endpoint, \
                 token_endpoint, userinfo_endpoint, allowed_issuer_tenants, \
                 apple_team_id, apple_key_id, require_pkce, button_icon, \
             allow_sha1_signatures, manages_accounts, callback_url_mode, \
             idp_metadata_signing_cert_pem, idp_entity_id, enforce_idp_issuer, extra_acs_urls, \
             native_login_enabled, \
             native_login_client_ids, native_login_max_token_age_secs, created_at, updated_at \
                 FROM federation_config \
                 WHERE tenant_id = $tenant_id \
                 ORDER BY created_at DESC \
                 LIMIT $limit START $offset",
            )
            .bind(("tenant_id", tid))
            .bind(("limit", pagination.limit))
            .bind(("offset", pagination.offset))
            .await
            .map_err(DbError::from)?;
        let mut data_result = data_result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<FederationConfigListRow> = data_result.take(0).map_err(DbError::from)?;

        let items: Vec<FederationConfig> = rows
            .into_iter()
            .map(|r| r.try_into_entry())
            .collect::<Result<_, _>>()?;

        Ok(paginate(items, count_rows, &pagination))
    }

    async fn list_token_exchange_enabled(
        &self,
        tenant_id: Uuid,
    ) -> AxiamResult<Vec<FederationConfig>> {
        // Both `enabled` flags are required, and they are different
        // statements: `enabled` is "this provider is live at all",
        // `token_exchange_enabled` is "…and its tokens may be exchanged".
        // Protocol is filtered too — a SAML row has no issuer to match and no
        // JWKS to verify against, so it can never be the answer here.
        let result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, tenant_id, provider, protocol, \
                 metadata_url, client_id, attribute_map, enabled, allowed_algorithms, \
                 idp_signing_cert_pem, token_exchange_enabled, \
                 token_exchange_accepted_audiences, token_exchange_subject_mapping, \
                 token_exchange_scope_map_json, token_exchange_max_token_age_secs, \
                 token_exchange_max_lifetime_secs, token_exchange_allowed_client_ids, \
                 token_exchange_single_use, provider_kind, provider_slug, \
                 allow_tenant_inheritance, scopes, authorization_endpoint, \
                 token_endpoint, userinfo_endpoint, allowed_issuer_tenants, \
                 apple_team_id, apple_key_id, require_pkce, button_icon, \
             allow_sha1_signatures, manages_accounts, callback_url_mode, \
             idp_metadata_signing_cert_pem, idp_entity_id, enforce_idp_issuer, extra_acs_urls, \
             native_login_enabled, \
             native_login_client_ids, native_login_max_token_age_secs, created_at, updated_at \
                 FROM federation_config \
                 WHERE tenant_id = $tenant_id \
                 AND token_exchange_enabled = true \
                 AND enabled = true \
                 AND protocol = 'OidcConnect' \
                 ORDER BY created_at ASC",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<FederationConfigListRow> = result.take(0).map_err(DbError::from)?;
        rows.into_iter()
            .map(|r| r.try_into_entry().map_err(Into::into))
            .collect()
    }

    async fn list_all(&self, tenant_id: Uuid) -> AxiamResult<Vec<FederationConfig>> {
        self.list_all_inner(tenant_id).await
    }

    async fn list_with_legacy_plaintext_secret(&self) -> AxiamResult<Vec<FederationConfig>> {
        // Return rows that have a non-empty plaintext secret but no ciphertext yet.
        // This is the predicate used by the boot backfill task (D-12).
        let result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * \
                 FROM federation_config \
                 WHERE client_secret_ciphertext IS NONE \
                 AND client_secret IS NOT NONE \
                 AND client_secret != \"\"",
            )
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let rows: Vec<FederationConfigRowWithId> = result.take(0).map_err(DbError::from)?;
        rows.into_iter()
            .map(|r| r.try_into_entry().map_err(Into::into))
            .collect()
    }

    async fn set_encrypted_secret(
        &self,
        tenant_id: Uuid,
        config_id: Uuid,
        nonce_b64: Option<String>,
        ciphertext_b64: String,
        key_version: i64,
    ) -> AxiamResult<()> {
        // Write the split encrypted columns and null out the legacy plaintext.
        // Per MEMORY.md: bind() requires owned Strings.
        let result = self
            .db
            .current()
            .query(
                "UPDATE type::record('federation_config', $config_id) \
                 SET client_secret_nonce = $nonce, \
                     client_secret_ciphertext = $ciphertext, \
                     client_secret_key_version = $kv, \
                     client_secret = '' \
                 WHERE tenant_id = $tenant_id",
            )
            .bind(("config_id", config_id.to_string()))
            .bind(("nonce", nonce_b64))
            .bind(("ciphertext", ciphertext_b64))
            .bind(("kv", key_version))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        Ok(())
    }
}
