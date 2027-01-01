//! SurrealDB implementation of [`OAuth2ClientRepository`].

use axiam_auth::client_secret;
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::id::new_id;
use axiam_core::models::ciba::{CibaClientMetadata, CibaDeliveryMode, CibaRequestSigningAlg};
use axiam_core::models::oauth2_client::{
    AuthnRequestParamsMode, ClientAuthMethod, ClientProfile, ConfidentialGrantCount,
    CreateOAuth2Client, DcrRegistrationReplacement, ManagedBy, OAuth2Client, TokenSigningAlg,
    UpdateOAuth2Client,
};
use axiam_core::repository::{ClientLookup, OAuth2ClientRepository, PaginatedResult, Pagination};
use chrono::{DateTime, Utc};
use rand::RngExt;
use std::sync::Arc;
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{
    CountRow, classify_write_error, is_transaction_conflict, paginate, retry_hot_row,
    retry_on_write_conflict, search_bind, search_filter, take_first_or_not_found,
};
use crate::record_cache::RecordCaches;
use crate::repository::tenant::{TenantRow, live_tenant_by_id_sql, live_tenant_from_rows};
use crate::repository::user::{UserRow, user_by_id_sql, user_in_tenant_from_rows};

/// An engine conflict that outlived the update's retries is contention (`503`),
/// not a database fault; anything else passes through.
fn contention_after_retries(e: AxiamError) -> AxiamError {
    if crate::helpers::is_write_conflict(&e.to_string()) {
        AxiamError::WriteContention
    } else {
        e
    }
}

/// What a conditional update answers when the row moved since the caller's
/// read ([`SurrealOAuth2ClientRepository::update_if_unchanged`]).
const CLIENT_CHANGED_SINCE_READ: &str =
    "the OAuth2 client changed since it was read; read it again and retry";

/// Generate a random client ID with the `oa_` prefix (32 hex chars).
fn generate_client_id() -> String {
    let mut rng = rand::rng();
    let bytes: [u8; 16] = rng.random();
    format!("oa_{}", hex::encode(bytes))
}

/// Collapse a blank string to `None` before it is stored.
///
/// An empty or whitespace-only `tls_client_auth_*` value must never reach the
/// matcher: `""` is not a DN anybody holds, but a matcher that compared it
/// literally would authenticate any certificate whose corresponding field is
/// also absent. Storing `None` makes the "registered nothing" case
/// unambiguous, and `mtls_client_auth` refuses to authenticate a client with
/// no registered expectation at all.
fn normalise_optional(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

/// Generate a random client secret (64 hex chars = 32 bytes of entropy).
fn generate_client_secret() -> String {
    let mut rng = rand::rng();
    let bytes: [u8; 32] = rng.random();
    hex::encode(bytes)
}

#[derive(Debug, SurrealValue)]
struct OAuth2ClientRow {
    tenant_id: String,
    client_id: String,
    client_secret_hash: String,
    name: String,
    redirect_uris: Vec<String>,
    grant_types: Vec<String>,
    scopes: Vec<String>,
    // B5. Rows written before schema v27 have none of these, so all three
    // must tolerate absence rather than fail the whole read.
    #[surreal(default)]
    post_logout_redirect_uris: Vec<String>,
    #[surreal(default)]
    backchannel_logout_uri: Option<String>,
    #[surreal(default)]
    require_par: bool,
    // X5.1. Rows written before schema v38 have none of these; every default
    // reproduces the pre-v38 behaviour exactly (see `SCHEMA_V38`).
    #[surreal(default)]
    profile: Option<String>,
    #[surreal(default)]
    token_endpoint_auth_method: Option<String>,
    #[surreal(default)]
    tls_client_auth_subject_dn: Option<String>,
    #[surreal(default)]
    tls_client_auth_san_dns: Option<String>,
    #[surreal(default)]
    tls_client_auth_san_uri: Option<String>,
    #[surreal(default)]
    self_signed_tls_client_auth_thumbprints: Vec<String>,
    #[surreal(default)]
    tls_client_certificate_bound_access_tokens: bool,
    // X5.1 second half. Rows written before schema v39 have none of these;
    // every default reproduces the pre-v39 behaviour exactly (see `SCHEMA_V39`).
    #[surreal(default)]
    jwks: Option<String>,
    #[surreal(default)]
    jwks_uri: Option<String>,
    #[surreal(default)]
    dpop_bound_access_tokens: bool,
    #[surreal(default)]
    dpop_require_nonce: bool,
    // X7.1. Rows written before schema v54 have neither; both defaults
    // reproduce the pre-v54 behaviour exactly (see `SCHEMA_V54`).
    #[surreal(default)]
    authn_request_params: Option<String>,
    #[surreal(default)]
    browser_sso: bool,
    // T21.3. Rows written before schema v63 have none; the empty list is what
    // such a client may name, which is nothing (see `SCHEMA_V63`).
    #[surreal(default)]
    allowed_resources: Vec<String>,
    // T21.4. Rows written before schema v64 have neither. An absent
    // `managed_by` is an administrator's client, which is what every such row
    // is, and an absent `last_authorized_at` is a client the sweeper has never
    // seen authorized — see `SCHEMA_V64`.
    #[surreal(default)]
    managed_by: Option<String>,
    #[surreal(default)]
    last_authorized_at: Option<DateTime<Utc>>,
    // SB-04 (C6), schema v123. Rows written before it read `false`: no initial
    // access token is on record for them.
    #[surreal(default)]
    registered_with_initial_access_token: bool,
    // G-7. Rows written before schema v80 have neither; absent is a client
    // without the CIBA grant, which is what every such row is.
    #[surreal(default)]
    backchannel_token_delivery_mode: Option<String>,
    #[surreal(default)]
    backchannel_client_notification_endpoint: Option<String>,
    // D-61 (schema v81). Absent on older rows: a client sending plain requests.
    #[surreal(default)]
    backchannel_authentication_request_signing_alg: Option<String>,
    // G-B (schema v113). Absent on older rows: a client with no default
    // provider, which is what every such row is.
    #[surreal(default)]
    default_idp: Option<String>,
    // #1109 (schema v163). Absent on older rows: the deployment's algorithm.
    #[surreal(default)]
    id_token_signed_response_alg: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, SurrealValue)]
struct OAuth2ClientRowWithId {
    record_id: String,
    tenant_id: String,
    client_id: String,
    client_secret_hash: String,
    name: String,
    redirect_uris: Vec<String>,
    grant_types: Vec<String>,
    scopes: Vec<String>,
    // B5. Rows written before schema v27 have none of these, so all three
    // must tolerate absence rather than fail the whole read.
    #[surreal(default)]
    post_logout_redirect_uris: Vec<String>,
    #[surreal(default)]
    backchannel_logout_uri: Option<String>,
    #[surreal(default)]
    require_par: bool,
    // X5.1 — see `OAuth2ClientRow`.
    #[surreal(default)]
    profile: Option<String>,
    #[surreal(default)]
    token_endpoint_auth_method: Option<String>,
    #[surreal(default)]
    tls_client_auth_subject_dn: Option<String>,
    #[surreal(default)]
    tls_client_auth_san_dns: Option<String>,
    #[surreal(default)]
    tls_client_auth_san_uri: Option<String>,
    #[surreal(default)]
    self_signed_tls_client_auth_thumbprints: Vec<String>,
    #[surreal(default)]
    tls_client_certificate_bound_access_tokens: bool,
    // X5.1 second half. Rows written before schema v39 have none of these;
    // every default reproduces the pre-v39 behaviour exactly (see `SCHEMA_V39`).
    #[surreal(default)]
    jwks: Option<String>,
    #[surreal(default)]
    jwks_uri: Option<String>,
    #[surreal(default)]
    dpop_bound_access_tokens: bool,
    #[surreal(default)]
    dpop_require_nonce: bool,
    // X7.1. Rows written before schema v54 have neither; both defaults
    // reproduce the pre-v54 behaviour exactly (see `SCHEMA_V54`).
    #[surreal(default)]
    authn_request_params: Option<String>,
    #[surreal(default)]
    browser_sso: bool,
    // T21.3. Rows written before schema v63 have none; the empty list is what
    // such a client may name, which is nothing (see `SCHEMA_V63`).
    #[surreal(default)]
    allowed_resources: Vec<String>,
    // T21.4. Rows written before schema v64 have neither. An absent
    // `managed_by` is an administrator's client, which is what every such row
    // is, and an absent `last_authorized_at` is a client the sweeper has never
    // seen authorized — see `SCHEMA_V64`.
    #[surreal(default)]
    managed_by: Option<String>,
    #[surreal(default)]
    last_authorized_at: Option<DateTime<Utc>>,
    // SB-04 (C6), schema v123. Rows written before it read `false`: no initial
    // access token is on record for them.
    #[surreal(default)]
    registered_with_initial_access_token: bool,
    // G-7. Rows written before schema v80 have neither; absent is a client
    // without the CIBA grant, which is what every such row is.
    #[surreal(default)]
    backchannel_token_delivery_mode: Option<String>,
    #[surreal(default)]
    backchannel_client_notification_endpoint: Option<String>,
    // D-61 (schema v81). Absent on older rows: a client sending plain requests.
    #[surreal(default)]
    backchannel_authentication_request_signing_alg: Option<String>,
    // G-B (schema v113). Absent on older rows: a client with no default
    // provider, which is what every such row is.
    #[surreal(default)]
    default_idp: Option<String>,
    // #1109 (schema v163). Absent on older rows: the deployment's algorithm.
    #[surreal(default)]
    id_token_signed_response_alg: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

/// Decode the stored `profile` string.
///
/// An **absent** value is a pre-v38 row and correctly reads as `Standard`. An
/// **unrecognised** value is not: it means this binary is older than the row
/// it is reading, and guessing `Standard` there would silently strip a client
/// of the constraint bundle it was registered under — a downgrade performed by
/// a rollback. That is refused, loudly, as a migration error.
fn decode_profile(raw: Option<&str>) -> Result<ClientProfile, DbError> {
    match raw {
        None => Ok(ClientProfile::default()),
        Some(s) => ClientProfile::from_wire(s).ok_or_else(|| {
            DbError::Migration(format!(
                "oauth2_client.profile holds an unrecognised value {s:?}; this binary cannot \
                 safely serve a client registered under a profile it does not implement"
            ))
        }),
    }
}

/// Decode the stored `token_endpoint_auth_method`. Fails closed for the same
/// reason [`decode_profile`] does — resolving an unknown method to
/// `client_secret_post` would let a certificate-authenticated client be
/// authenticated by a secret instead.
fn decode_auth_method(raw: Option<&str>) -> Result<ClientAuthMethod, DbError> {
    match raw {
        None => Ok(ClientAuthMethod::default()),
        Some(s) => ClientAuthMethod::from_wire(s).ok_or_else(|| {
            DbError::Migration(format!(
                "oauth2_client.token_endpoint_auth_method holds an unrecognised value {s:?}; \
                 this binary cannot authenticate a client by a method it does not implement"
            ))
        }),
    }
}

/// Decode the stored `authn_request_params` mode.
///
/// Fails closed on an unrecognised value for the same reason
/// [`decode_profile`] does, with the argument running the other way round: a
/// value this binary does not implement must not resolve to `Honour`, which
/// would act on authentication-request parameters the operator never opted
/// into, nor be quietly downgraded, which would hide a rollback. An **absent**
/// value is a pre-v54 row and correctly reads as `Ignore`.
fn decode_authn_request_params(raw: Option<&str>) -> Result<AuthnRequestParamsMode, DbError> {
    match raw {
        None => Ok(AuthnRequestParamsMode::default()),
        Some(s) => AuthnRequestParamsMode::from_wire(s).ok_or_else(|| {
            DbError::Migration(format!(
                "oauth2_client.authn_request_params holds an unrecognised value {s:?}; this \
                 binary cannot serve a client under a parameter policy it does not implement"
            ))
        }),
    }
}

/// Decode the stored `managed_by` discriminator (T21.4 / D5).
///
/// An **absent** value is a pre-v64 row and correctly reads as `Admin`: every
/// client that existed before this migration was created by an administrator
/// through `POST /oauth2-clients`, so that is the fact rather than a guess.
///
/// An **unrecognised** value fails closed, and this is the decoder where that
/// matters most. `Admin` is the permissive answer in three independent places
/// — it is the only provenance that may carry a FAPI profile (I5), the only
/// one exempt from the forced consent hop (D4), and the only one the sweeper
/// will not touch — so a rollback reading a `cimd` row it does not implement
/// must refuse it rather than promote it to an administrator's client.
fn decode_managed_by(raw: Option<&str>) -> Result<ManagedBy, DbError> {
    match raw {
        None => Ok(ManagedBy::default()),
        Some(s) => ManagedBy::from_wire(s).ok_or_else(|| {
            DbError::Migration(format!(
                "oauth2_client.managed_by holds an unrecognised value {s:?}; this binary \
                 cannot serve a client whose provenance it does not implement, because \
                 every gate that reads this field treats 'admin' as the trusted answer"
            ))
        }),
    }
}

/// Decode the stored CIBA metadata (G-7).
///
/// An absent mode is a client without the grant. An unrecognised one fails
/// closed, for the reason [`decode_profile`] gives: a binary older than the row
/// must not guess how a client it cannot serve wants to be told.
fn decode_ciba(
    mode: Option<&str>,
    endpoint: Option<String>,
    signing_alg: Option<&str>,
) -> Result<CibaClientMetadata, DbError> {
    let backchannel_token_delivery_mode = match mode {
        None => None,
        Some(raw) => Some(CibaDeliveryMode::from_wire(raw).ok_or_else(|| {
            DbError::Migration(format!(
                "oauth2_client.backchannel_token_delivery_mode holds an unrecognised value \
                 {raw:?}; this binary cannot serve a CIBA client in a mode it does not implement"
            ))
        })?),
    };
    // Fails closed for the same reason: a row naming an algorithm this binary
    // does not verify must not be served as if it named none, which would
    // quietly accept the unsigned requests the client registered against.
    let backchannel_authentication_request_signing_alg = match signing_alg {
        None => None,
        Some(raw) => Some(CibaRequestSigningAlg::from_wire(raw).ok_or_else(|| {
            DbError::Migration(format!(
                "oauth2_client.backchannel_authentication_request_signing_alg holds an \
                 unrecognised value {raw:?}; this binary cannot verify a CIBA request signed \
                 with an algorithm it does not implement"
            ))
        })?),
    };
    Ok(CibaClientMetadata {
        backchannel_token_delivery_mode,
        backchannel_client_notification_endpoint: normalise_optional(endpoint),
        backchannel_authentication_request_signing_alg,
    })
}

/// Decode the stored `default_idp` (G-B, schema v113).
///
/// Absent is a client with no default, which is every older row. A value that
/// is not a UUID was not written by this code (the column is only ever bound
/// from a typed id) and is refused rather than read as "no default", for the
/// reason [`decode_profile`] refuses an unknown profile: guessing would hide a
/// corrupted row.
fn decode_default_idp(raw: Option<&str>) -> Result<Option<Uuid>, DbError> {
    raw.map(|v| {
        Uuid::parse_str(v)
            .map_err(|e| DbError::Migration(format!("invalid oauth2_client.default_idp: {e}")))
    })
    .transpose()
}

/// Decode the stored `id_token_signed_response_alg` (#1109, schema v163).
///
/// An unknown name is refused rather than read as "the default": the client
/// would get tokens of an algorithm it did not register for.
fn decode_id_token_alg(raw: Option<&str>) -> Result<Option<TokenSigningAlg>, DbError> {
    raw.map(|name| {
        TokenSigningAlg::from_wire(name).ok_or_else(|| {
            DbError::Migration(format!(
                "oauth2_client.id_token_signed_response_alg holds an unrecognised value {name:?}"
            ))
        })
    })
    .transpose()
}

impl OAuth2ClientRow {
    fn try_into_client(self, id: Uuid) -> Result<OAuth2Client, DbError> {
        let tenant_id = Uuid::parse_str(&self.tenant_id)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;
        Ok(OAuth2Client {
            id,
            tenant_id,
            client_id: self.client_id,
            client_secret_hash: self.client_secret_hash,
            name: self.name,
            redirect_uris: self.redirect_uris,
            grant_types: self.grant_types,
            scopes: self.scopes,
            post_logout_redirect_uris: self.post_logout_redirect_uris,
            backchannel_logout_uri: self.backchannel_logout_uri,
            require_par: self.require_par,
            profile: decode_profile(self.profile.as_deref())?,
            token_endpoint_auth_method: decode_auth_method(
                self.token_endpoint_auth_method.as_deref(),
            )?,
            tls_client_auth_subject_dn: self.tls_client_auth_subject_dn,
            tls_client_auth_san_dns: self.tls_client_auth_san_dns,
            tls_client_auth_san_uri: self.tls_client_auth_san_uri,
            self_signed_tls_client_auth_thumbprints: self.self_signed_tls_client_auth_thumbprints,
            tls_client_certificate_bound_access_tokens: self
                .tls_client_certificate_bound_access_tokens,
            jwks: self.jwks,
            jwks_uri: self.jwks_uri,
            dpop_bound_access_tokens: self.dpop_bound_access_tokens,
            dpop_require_nonce: self.dpop_require_nonce,
            authn_request_params: decode_authn_request_params(
                self.authn_request_params.as_deref(),
            )?,
            browser_sso: self.browser_sso,
            allowed_resources: self.allowed_resources,
            managed_by: decode_managed_by(self.managed_by.as_deref())?,
            last_authorized_at: self.last_authorized_at,
            registered_with_initial_access_token: self.registered_with_initial_access_token,
            ciba: decode_ciba(
                self.backchannel_token_delivery_mode.as_deref(),
                self.backchannel_client_notification_endpoint,
                self.backchannel_authentication_request_signing_alg
                    .as_deref(),
            )?,
            created_at: self.created_at,
            updated_at: self.updated_at,
            default_idp: decode_default_idp(self.default_idp.as_deref())?,
            id_token_signed_response_alg: decode_id_token_alg(
                self.id_token_signed_response_alg.as_deref(),
            )?,
        })
    }
}

impl OAuth2ClientRowWithId {
    fn try_into_client(self) -> Result<OAuth2Client, DbError> {
        let id = Uuid::parse_str(&self.record_id)
            .map_err(|e| DbError::Migration(format!("invalid UUID: {e}")))?;
        let tenant_id = Uuid::parse_str(&self.tenant_id)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;
        Ok(OAuth2Client {
            id,
            tenant_id,
            client_id: self.client_id,
            client_secret_hash: self.client_secret_hash,
            name: self.name,
            redirect_uris: self.redirect_uris,
            grant_types: self.grant_types,
            scopes: self.scopes,
            post_logout_redirect_uris: self.post_logout_redirect_uris,
            backchannel_logout_uri: self.backchannel_logout_uri,
            require_par: self.require_par,
            profile: decode_profile(self.profile.as_deref())?,
            token_endpoint_auth_method: decode_auth_method(
                self.token_endpoint_auth_method.as_deref(),
            )?,
            tls_client_auth_subject_dn: self.tls_client_auth_subject_dn,
            tls_client_auth_san_dns: self.tls_client_auth_san_dns,
            tls_client_auth_san_uri: self.tls_client_auth_san_uri,
            self_signed_tls_client_auth_thumbprints: self.self_signed_tls_client_auth_thumbprints,
            tls_client_certificate_bound_access_tokens: self
                .tls_client_certificate_bound_access_tokens,
            jwks: self.jwks,
            jwks_uri: self.jwks_uri,
            dpop_bound_access_tokens: self.dpop_bound_access_tokens,
            dpop_require_nonce: self.dpop_require_nonce,
            authn_request_params: decode_authn_request_params(
                self.authn_request_params.as_deref(),
            )?,
            browser_sso: self.browser_sso,
            allowed_resources: self.allowed_resources,
            managed_by: decode_managed_by(self.managed_by.as_deref())?,
            last_authorized_at: self.last_authorized_at,
            registered_with_initial_access_token: self.registered_with_initial_access_token,
            ciba: decode_ciba(
                self.backchannel_token_delivery_mode.as_deref(),
                self.backchannel_client_notification_endpoint,
                self.backchannel_authentication_request_signing_alg
                    .as_deref(),
            )?,
            created_at: self.created_at,
            updated_at: self.updated_at,
            default_idp: decode_default_idp(self.default_idp.as_deref())?,
            id_token_signed_response_alg: decode_id_token_alg(
                self.id_token_signed_response_alg.as_deref(),
            )?,
        })
    }
}

/// SurrealDB implementation of the OAuth2Client repository.
#[derive(Clone)]
pub struct SurrealOAuth2ClientRepository<C: Connection> {
    db: DbHandle<C>,
    /// Serves `get_by_client_id_with_context` and `get_by_client_id_cached`;
    /// every client write here drops the affected entries, every tenant/user
    /// write in their repositories.
    record_caches: Option<Arc<RecordCaches>>,
}

impl<C: Connection> SurrealOAuth2ClientRepository<C> {
    /// Serve `get_by_client_id_with_context` from `caches` (see
    /// [`crate::record_cache`]).
    #[must_use]
    pub fn with_record_caches(mut self, caches: Arc<RecordCaches>) -> Self {
        self.record_caches = Some(caches);
        self
    }

    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        let db = db.into();
        Self {
            db,
            record_caches: None,
        }
    }
}

/// The `CREATE` of a client row, shared by [`OAuth2ClientRepository::create`]
/// and the quota-claimed creates.
const CREATE_CLIENT: &str = "CREATE type::record('oauth2_client', $id) SET \
                 tenant_id = $tenant_id, \
                 client_id = $client_id, \
                 client_secret_hash = $secret_hash, \
                 name = $name, \
                 redirect_uris = $redirect_uris, \
                 grant_types = $grant_types, \
                 scopes = $scopes, \
                 post_logout_redirect_uris = $post_logout_redirect_uris, \
                 backchannel_logout_uri = $backchannel_logout_uri, \
                 require_par = $require_par, \
                 profile = $profile, \
                 token_endpoint_auth_method = $token_endpoint_auth_method, \
                 tls_client_auth_subject_dn = $tls_client_auth_subject_dn, \
                 tls_client_auth_san_dns = $tls_client_auth_san_dns, \
                 tls_client_auth_san_uri = $tls_client_auth_san_uri, \
                 self_signed_tls_client_auth_thumbprints = $self_signed_thumbprints, \
                 tls_client_certificate_bound_access_tokens = $cert_bound_tokens, \
                 jwks = $jwks, \
                 jwks_uri = $jwks_uri, \
                 dpop_bound_access_tokens = $dpop_bound_tokens, \
                 dpop_require_nonce = $dpop_require_nonce, \
                 authn_request_params = $authn_request_params, \
                 browser_sso = $browser_sso, \
                 allowed_resources = $allowed_resources, \
                 managed_by = $managed_by, \
                 registered_with_initial_access_token = $registered_with_iat, \
                 registration_access_token_hash = $registration_access_token_hash, \
                 backchannel_token_delivery_mode = $ciba_mode, \
                 backchannel_client_notification_endpoint = $ciba_endpoint, \
                 backchannel_authentication_request_signing_alg = $ciba_signing_alg, \
                 default_idp = $default_idp, \
                 id_token_signed_response_alg = $id_token_alg, \
                 last_authorized_at = NONE";

/// `THROW`n by a quota-claimed create when the tenant already holds
/// `$max_clients` rows of the provenance being created (item 6 of the 1.1.0
/// atomicity audit).
const CLIENT_QUOTA_REACHED: &str = "axiam:client_quota_reached";

/// `THROW`n by a quota-claimed create whose tenant row does not exist: there
/// is no row to claim, so nothing is created.
const CLIENT_QUOTA_NO_TENANT: &str = "axiam:client_quota_no_tenant";

/// The statements that make a create of a `dcr` or `cimd` row one transaction
/// with its quota (item 6 of the 1.1.0 atomicity audit). They read
/// `$tenant_id`, `$managed_by` and `$max_clients`, and fill
/// [`CLIENT_QUOTA_CLAIM_SLOTS`] result slots.
///
/// The count is made **inside** the create's transaction, and refused at the
/// ceiling. That alone would not do: SurrealDB 3.3.4 is snapshot-isolated
/// with write-write conflict detection only, so N transactions that each
/// counted `max - 1` and each created a different row would all commit. So
/// every claimed create also writes one shared key, `tenant.client_quota_epoch`
/// (schema v103): two overlapping creates for one tenant conflict on it, the
/// loser is retried on a fresh snapshot ([`retry_hot_row`]: a burst of
/// registrations for one tenant is a hot row by design, one winner per
/// round), and its count then sees the winner's row. A refusal writes
/// nothing, so it conflicts with nothing. The epoch's next value is a `LET` of
/// its own and the `UPDATE` only assigns it, for the stack-depth reason
/// `role::bump_statement` gives.
fn client_quota_claim() -> String {
    format!(
        "LET $quota_epoch = (SELECT VALUE client_quota_epoch ?? 0 \
             FROM type::record('tenant', $tenant_id)); \
         IF array::len($quota_epoch) = 0 {{ THROW '{CLIENT_QUOTA_NO_TENANT}'; }}; \
         LET $held = (SELECT count() AS total FROM oauth2_client \
             WHERE tenant_id = $tenant_id AND managed_by = $managed_by GROUP ALL); \
         IF ($held[0].total ?? 0) >= $max_clients {{ THROW '{CLIENT_QUOTA_REACHED}'; }}; \
         LET $next_quota_epoch = $quota_epoch[0] + 1; \
         UPDATE type::record('tenant', $tenant_id) \
             SET client_quota_epoch = $next_quota_epoch; "
    )
}

/// How many result slots [`client_quota_claim`] fills.
const CLIENT_QUOTA_CLAIM_SLOTS: usize = 6;

/// A quota-claimed create's statement errors, read. `Ok(true)`: the tenant
/// was at its ceiling. `Ok(false)`: nothing failed. `Err`: what is left,
/// classified — an engine conflict is retried by the caller's
/// [`retry_hot_row`], a duplicate is `AlreadyExists`.
///
/// Every slot is read: a `THROW` fires on its own statement while the rest
/// report "not executed due to a failed transaction", which is also a
/// write-conflict marker — so the refusals are matched first.
fn client_quota_outcome(
    errors: std::collections::HashMap<usize, surrealdb::Error>,
    tenant_id: &str,
) -> Result<bool, DbError> {
    if errors.is_empty() {
        return Ok(false);
    }
    let combined = errors
        .into_values()
        .map(|e| e.to_string())
        .collect::<Vec<_>>()
        .join("; ");
    if combined.contains(CLIENT_QUOTA_REACHED) {
        return Ok(true);
    }
    if combined.contains(CLIENT_QUOTA_NO_TENANT) {
        return Err(DbError::NotFound {
            entity: "tenant".into(),
            id: tenant_id.to_owned(),
        });
    }
    Err(classify_write_error(combined, "oauth2_client"))
}

impl<C: Connection> SurrealOAuth2ClientRepository<C> {
    /// [`OAuth2ClientRepository::create`], optionally with the digest of an
    /// RFC 7592 management token written in the same statement (T23.4.1).
    ///
    /// One `CREATE` for both, so a `dcr` client never exists without the token
    /// its registrant was given. `None` writes `NONE`, which is what every
    /// client that is not self-registered carries.
    ///
    /// With `max_clients`, the create is one transaction with the tenant's
    /// quota for the input's `managed_by` ([`client_quota_claim`]) and answers
    /// `None` at the ceiling, having written nothing. Without, it is the bare
    /// `CREATE` and never answers `None`.
    async fn create_row(
        &self,
        input: CreateOAuth2Client,
        registration_access_token_hash: Option<&str>,
        max_clients: Option<u32>,
    ) -> AxiamResult<Option<(OAuth2Client, String)>> {
        let id = new_id();
        let id_str = id.to_string();

        let client_id = generate_client_id();
        // T21.2 — a public client is created with no secret at all.
        //
        // Not "a secret nobody tells the operator about": none. Minting one
        // unconditionally is what SEC-093 found had given every `tls_client_auth`
        // client a live password-equivalent credential its registration said it
        // did not use, and a public client is the sharper case — its whole
        // registration is the statement that it cannot keep one. An empty
        // `client_secret_hash` is therefore the truth about the row rather than
        // a placeholder, and the token endpoint never consults it: the public
        // arm of `authenticate_client_credential` returns before any hash is
        // read, so no comparison against the empty string can ever be reached.
        let (raw_secret, secret_hash) = if input.token_endpoint_auth_method.is_public() {
            (String::new(), String::new())
        } else {
            let raw = generate_client_secret();
            let hash = client_secret::global()?.hash(&raw);
            (raw, hash)
        };

        let Some(max_clients) = max_clients else {
            let mut result = self
                .send_create(
                    CREATE_CLIENT,
                    &input,
                    &id_str,
                    &client_id,
                    &secret_hash,
                    registration_access_token_hash,
                    0,
                )
                .await?
                .check()
                .map_err(|e| DbError::Migration(e.to_string()))?;
            let rows: Vec<OAuth2ClientRow> = result.take(0).map_err(DbError::from)?;
            let row = take_first_or_not_found(rows, "oauth2_client", &id_str)?;
            return Ok(Some((row.try_into_client(id)?, raw_secret)));
        };

        let query = format!(
            "BEGIN TRANSACTION; {claim}{CREATE_CLIENT}; COMMIT TRANSACTION",
            claim = client_quota_claim()
        );
        // Result slots: BEGIN, the claim's, then the CREATE.
        let create_slot = 1 + CLIENT_QUOTA_CLAIM_SLOTS;
        let tenant_id_str = input.tenant_id.to_string();
        let max_clients = i64::from(max_clients);
        let outcome = retry_hot_row(|| async {
            let mut result = self
                .send_create(
                    &query,
                    &input,
                    &id_str,
                    &client_id,
                    &secret_hash,
                    registration_access_token_hash,
                    max_clients,
                )
                .await?;
            if client_quota_outcome(result.take_errors(), &tenant_id_str)? {
                return Ok(None);
            }
            let rows: Vec<OAuth2ClientRow> = result.take(create_slot).map_err(DbError::from)?;
            Ok::<_, DbError>(Some(rows))
        })
        .await
        .map_err(AxiamError::from)?;
        let Some(rows) = outcome else {
            return Ok(None);
        };
        let row = take_first_or_not_found(rows, "oauth2_client", &id_str)?;
        Ok(Some((row.try_into_client(id)?, raw_secret)))
    }

    /// Send `query` — [`CREATE_CLIENT`], alone or inside a quota claim — with
    /// every parameter either reads.
    #[allow(clippy::too_many_arguments)]
    async fn send_create(
        &self,
        query: &str,
        input: &CreateOAuth2Client,
        id_str: &str,
        client_id: &str,
        secret_hash: &str,
        registration_access_token_hash: Option<&str>,
        max_clients: i64,
    ) -> Result<surrealdb::IndexedResults, DbError> {
        let input = input.clone();
        self.db
            .current()
            .query(query)
            .bind(("id", id_str.to_owned()))
            .bind(("tenant_id", input.tenant_id.to_string()))
            .bind(("client_id", client_id.to_owned()))
            .bind(("secret_hash", secret_hash.to_owned()))
            .bind(("name", input.name))
            .bind(("redirect_uris", input.redirect_uris))
            .bind(("grant_types", input.grant_types))
            .bind(("scopes", input.scopes))
            .bind(("post_logout_redirect_uris", input.post_logout_redirect_uris))
            .bind(("backchannel_logout_uri", input.backchannel_logout_uri))
            .bind(("require_par", input.require_par))
            .bind(("profile", input.profile.as_str()))
            .bind((
                "token_endpoint_auth_method",
                input.token_endpoint_auth_method.as_str(),
            ))
            .bind((
                "tls_client_auth_subject_dn",
                normalise_optional(input.tls_client_auth_subject_dn),
            ))
            .bind((
                "tls_client_auth_san_dns",
                normalise_optional(input.tls_client_auth_san_dns),
            ))
            .bind((
                "tls_client_auth_san_uri",
                normalise_optional(input.tls_client_auth_san_uri),
            ))
            .bind((
                "self_signed_thumbprints",
                input.self_signed_tls_client_auth_thumbprints,
            ))
            .bind((
                "cert_bound_tokens",
                input.tls_client_certificate_bound_access_tokens,
            ))
            .bind(("jwks", normalise_optional(input.jwks)))
            .bind(("jwks_uri", normalise_optional(input.jwks_uri)))
            .bind(("dpop_bound_tokens", input.dpop_bound_access_tokens))
            .bind(("dpop_require_nonce", input.dpop_require_nonce))
            .bind(("authn_request_params", input.authn_request_params.as_str()))
            .bind(("browser_sso", input.browser_sso))
            .bind(("allowed_resources", input.allowed_resources))
            // T21.4 / D5 — written from the create input, which the creating
            // code path sets and no request body can reach. A registration
            // arriving at `POST /oauth2/register` cannot claim `admin`,
            // because the handler builds this value rather than echoing one.
            .bind(("managed_by", input.managed_by.as_str().to_owned()))
            // SB-04 (C6) — recorded for a registration that spent an initial
            // access token; every other create path leaves it `false`.
            .bind((
                "registered_with_iat",
                input.registered_with_initial_access_token,
            ))
            .bind((
                "registration_access_token_hash",
                registration_access_token_hash.map(str::to_owned),
            ))
            .bind(("max_clients", max_clients))
            .bind((
                "ciba_mode",
                input
                    .ciba
                    .backchannel_token_delivery_mode
                    .map(|m| m.as_str().to_owned()),
            ))
            .bind((
                "ciba_signing_alg",
                input
                    .ciba
                    .backchannel_authentication_request_signing_alg
                    .map(|a| a.as_str().to_owned()),
            ))
            .bind((
                "ciba_endpoint",
                normalise_optional(input.ciba.backchannel_client_notification_endpoint),
            ))
            .bind(("default_idp", input.default_idp.map(|id| id.to_string())))
            .bind((
                "id_token_alg",
                input.id_token_signed_response_alg.map(TokenSigningAlg::as_str),
            ))
            .await
            .map_err(DbError::from)
    }
}

impl<C: Connection> SurrealOAuth2ClientRepository<C> {
    /// [`OAuth2ClientRepository::update`], written only if the row still
    /// carries `expected_updated_at` — the version the caller read and
    /// validated the patch against (item 9 of the 1.1.0 atomicity audit).
    ///
    /// `PUT /api/v1/oauth2-clients/{id}` validates a patch against the stored
    /// row: the public/confidential line, the redirect URIs an added
    /// `authorization_code` needs, the CIBA and FAPI rules on the merged row,
    /// the scope ceiling. Each check read the row again, and the write set only
    /// the patch's own fields, so two patches each validated against the row
    /// before the other could both land and leave a merged row neither had
    /// validated. Now the handler reads once, validates against that read, and
    /// writes here, conditionally on that read: the version guard is in the
    /// `WHERE`, so a row written since matches nothing and the answer is
    /// [`AxiamError::Conflict`] (`409`), the client's cue to read it again.
    /// Two overlapping patches also write the same key, so the engine aborts
    /// one; it is retried and its guard then fails. `NotFound` when the row is
    /// gone. The wire is unchanged: the version is the one the server read, not
    /// one the request carries.
    pub async fn update_if_unchanged(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdateOAuth2Client,
        expected_updated_at: DateTime<Utc>,
    ) -> AxiamResult<OAuth2Client> {
        let _forget = RecordCaches::client_write(self.record_caches.as_deref(), tenant_id, id);
        retry_on_write_conflict(|| {
            self.update_once(tenant_id, id, input.clone(), Some(expected_updated_at))
        })
        .await
        .map_err(contention_after_retries)
    }

    /// One attempt at an update. With `expected_updated_at`, the write is
    /// conditional on the row still carrying that version (see
    /// [`Self::update_if_unchanged`]).
    async fn update_once(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdateOAuth2Client,
        expected_updated_at: Option<DateTime<Utc>>,
    ) -> AxiamResult<OAuth2Client> {
        let id_str = id.to_string();
        let tenant_id_str = tenant_id.to_string();

        let mut sets = Vec::new();
        if input.name.is_some() {
            sets.push("name = $name");
        }
        if input.redirect_uris.is_some() {
            sets.push("redirect_uris = $redirect_uris");
        }
        if input.grant_types.is_some() {
            sets.push("grant_types = $grant_types");
        }
        if input.scopes.is_some() {
            sets.push("scopes = $scopes");
        }
        if input.post_logout_redirect_uris.is_some() {
            sets.push("post_logout_redirect_uris = $post_logout_redirect_uris");
        }
        if input.backchannel_logout_uri.is_some() {
            sets.push("backchannel_logout_uri = $backchannel_logout_uri");
        }
        if input.require_par.is_some() {
            sets.push("require_par = $require_par");
        }
        if input.profile.is_some() {
            sets.push("profile = $profile");
        }
        if let Some(method) = input.token_endpoint_auth_method {
            sets.push("token_endpoint_auth_method = $token_endpoint_auth_method");
            // #675 (D-4) — a public row holds no secret, as `create_row` writes
            // it. Cleared in the same statement that sets `none`, so no reader
            // ever sees a public method beside a live hash; on a row that is
            // already public the hash is already empty and this writes nothing
            // new.
            if method.is_public() {
                sets.push("client_secret_hash = ''");
            }
        }
        if input.tls_client_auth_subject_dn.is_some() {
            sets.push("tls_client_auth_subject_dn = $tls_client_auth_subject_dn");
        }
        if input.tls_client_auth_san_dns.is_some() {
            sets.push("tls_client_auth_san_dns = $tls_client_auth_san_dns");
        }
        if input.tls_client_auth_san_uri.is_some() {
            sets.push("tls_client_auth_san_uri = $tls_client_auth_san_uri");
        }
        if input.self_signed_tls_client_auth_thumbprints.is_some() {
            sets.push("self_signed_tls_client_auth_thumbprints = $self_signed_thumbprints");
        }
        if input.tls_client_certificate_bound_access_tokens.is_some() {
            sets.push("tls_client_certificate_bound_access_tokens = $cert_bound_tokens");
        }
        if input.jwks.is_some() {
            sets.push("jwks = $jwks");
        }
        if input.jwks_uri.is_some() {
            sets.push("jwks_uri = $jwks_uri");
        }
        if input.dpop_bound_access_tokens.is_some() {
            sets.push("dpop_bound_access_tokens = $dpop_bound_tokens");
        }
        if input.dpop_require_nonce.is_some() {
            sets.push("dpop_require_nonce = $dpop_require_nonce");
        }
        if input.authn_request_params.is_some() {
            sets.push("authn_request_params = $authn_request_params");
        }
        if input.allowed_resources.is_some() {
            sets.push("allowed_resources = $allowed_resources");
        }
        if input.browser_sso.is_some() {
            sets.push("browser_sso = $browser_sso");
        }
        if input.ciba.is_some() {
            sets.push("backchannel_token_delivery_mode = $ciba_mode");
            sets.push("backchannel_client_notification_endpoint = $ciba_endpoint");
            sets.push("backchannel_authentication_request_signing_alg = $ciba_signing_alg");
        }
        if input.default_idp.is_some() {
            sets.push("default_idp = $default_idp");
        }
        if input.id_token_signed_response_alg.is_some() {
            sets.push("id_token_signed_response_alg = $id_token_alg");
        }
        sets.push("updated_at = time::now()");

        // The tenant guard and, when given, the version guard are in the
        // `WHERE`: another tenant's row, or a row written since the caller's
        // read, matches nothing.
        let version_guard = if expected_updated_at.is_some() {
            " AND updated_at = $expected_updated_at"
        } else {
            ""
        };
        let query = format!(
            "UPDATE type::record('oauth2_client', $id) SET {} \
             WHERE tenant_id = $tenant_id{version_guard}",
            sets.join(", ")
        );

        let db = self.db.current();
        let mut builder = db
            .query(&query)
            .bind(("id", id_str.clone()))
            .bind(("tenant_id", tenant_id_str));
        if let Some(expected) = expected_updated_at {
            builder = builder.bind(("expected_updated_at", expected));
        }

        if let Some(name) = input.name {
            builder = builder.bind(("name", name));
        }
        if let Some(redirect_uris) = input.redirect_uris {
            builder = builder.bind(("redirect_uris", redirect_uris));
        }
        if let Some(grant_types) = input.grant_types {
            builder = builder.bind(("grant_types", grant_types));
        }
        if let Some(scopes) = input.scopes {
            builder = builder.bind(("scopes", scopes));
        }
        if let Some(uris) = input.post_logout_redirect_uris {
            builder = builder.bind(("post_logout_redirect_uris", uris));
        }
        if let Some(uri) = input.backchannel_logout_uri {
            // Empty string is the documented "clear it" sentinel
            // (`UpdateOAuth2Client::backchannel_logout_uri`); it is not a valid
            // URI, so it cannot collide with a real value.
            let stored = if uri.is_empty() { None } else { Some(uri) };
            builder = builder.bind(("backchannel_logout_uri", stored));
        }
        if let Some(require_par) = input.require_par {
            builder = builder.bind(("require_par", require_par));
        }
        if let Some(profile) = input.profile {
            builder = builder.bind(("profile", profile.as_str()));
        }
        if let Some(method) = input.token_endpoint_auth_method {
            builder = builder.bind(("token_endpoint_auth_method", method.as_str()));
        }
        // The three `tls_client_auth_*` parameters take the empty string as
        // their "clear it" sentinel, same as `backchannel_logout_uri` above:
        // neither a DN nor a SAN can legally be empty, so the sentinel cannot
        // collide with a real value, and a client migrated off `tls_client_auth`
        // must be able to shed the expectation rather than carry it forever.
        if let Some(dn) = input.tls_client_auth_subject_dn {
            builder = builder.bind(("tls_client_auth_subject_dn", normalise_optional(Some(dn))));
        }
        if let Some(dns) = input.tls_client_auth_san_dns {
            builder = builder.bind(("tls_client_auth_san_dns", normalise_optional(Some(dns))));
        }
        if let Some(uri) = input.tls_client_auth_san_uri {
            builder = builder.bind(("tls_client_auth_san_uri", normalise_optional(Some(uri))));
        }
        if let Some(thumbprints) = input.self_signed_tls_client_auth_thumbprints {
            builder = builder.bind(("self_signed_thumbprints", thumbprints));
        }
        // `jwks` and `jwks_uri` take the same empty-string "clear it" sentinel
        // for the same reason: RFC 7591 §2 permits at most one of them, so
        // migrating a client from an inline key set to a published one has to be
        // able to remove the first.
        if let Some(jwks) = input.jwks {
            builder = builder.bind(("jwks", normalise_optional(Some(jwks))));
        }
        if let Some(uri) = input.jwks_uri {
            builder = builder.bind(("jwks_uri", normalise_optional(Some(uri))));
        }
        if let Some(bound) = input.dpop_bound_access_tokens {
            builder = builder.bind(("dpop_bound_tokens", bound));
        }
        if let Some(required) = input.dpop_require_nonce {
            builder = builder.bind(("dpop_require_nonce", required));
        }
        if let Some(mode) = input.authn_request_params {
            builder = builder.bind(("authn_request_params", mode.as_str()));
        }
        if let Some(resources) = input.allowed_resources {
            builder = builder.bind(("allowed_resources", resources));
        }
        if let Some(enabled) = input.browser_sso {
            builder = builder.bind(("browser_sso", enabled));
        }
        if let Some(bound) = input.tls_client_certificate_bound_access_tokens {
            builder = builder.bind(("cert_bound_tokens", bound));
        }
        if let Some(ciba) = input.ciba {
            builder = builder
                .bind((
                    "ciba_mode",
                    ciba.backchannel_token_delivery_mode
                        .map(|m| m.as_str().to_owned()),
                ))
                .bind((
                    "ciba_signing_alg",
                    ciba.backchannel_authentication_request_signing_alg
                        .map(|a| a.as_str().to_owned()),
                ))
                .bind((
                    "ciba_endpoint",
                    normalise_optional(ciba.backchannel_client_notification_endpoint),
                ));
        }

        if let Some(default_idp) = input.default_idp {
            // `Some(None)` clears: the column is written `NONE`.
            builder = builder.bind(("default_idp", default_idp.map(|id| id.to_string())));
        }
        if let Some(alg) = input.id_token_signed_response_alg {
            builder = builder.bind(("id_token_alg", alg.map(TokenSigningAlg::as_str)));
        }

        let result = builder.await.map_err(DbError::from)?;
        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        let rows: Vec<OAuth2ClientRow> = result.take(0).map_err(DbError::from)?;
        if rows.is_empty() && expected_updated_at.is_some() {
            // Present when read, gone or overtaken now: told apart by a read.
            self.get_by_id(tenant_id, id).await?;
            return Err(AxiamError::Conflict {
                reason: CLIENT_CHANGED_SINCE_READ.into(),
            });
        }
        let row = take_first_or_not_found(rows, "oauth2_client", &id_str)?;

        Ok(row.try_into_client(id)?)
    }
}

/// `get_by_client_id`'s statement, shared with
/// `get_by_client_id_with_context`.
const CLIENT_BY_CLIENT_ID_SQL: &str = "SELECT meta::id(id) AS record_id, * FROM oauth2_client \
     WHERE tenant_id = $tenant_id AND client_id = $client_id";

impl<C: Connection> OAuth2ClientRepository for SurrealOAuth2ClientRepository<C> {
    async fn create(&self, input: CreateOAuth2Client) -> AxiamResult<(OAuth2Client, String)> {
        self.create_row(input, None, None)
            .await?
            .ok_or_else(|| AxiamError::Internal("an unclaimed create answered no row".into()))
    }

    /// T21.5 — create or refresh a CIMD shadow row. See the trait's
    /// documentation for the three guarantees; this is how each is kept.
    ///
    /// **A row with another provenance is never modified** because the
    /// `UPDATE` carries `AND managed_by = 'cimd'` in its `WHERE`, and because
    /// the `CREATE` that follows an update matching nothing is guarded by a
    /// re-read: a row that exists but did not match the update is an
    /// administrator's (or a DCR client's) and is returned as a conflict
    /// rather than written over. The unique index on
    /// `(tenant_id, client_id)` is the backstop for the race — two concurrent
    /// first authorizations for the same document — and the loser of that race
    /// re-reads rather than failing the request, because the row it wanted now
    /// exists and is the one it would have written.
    ///
    /// **No secret is minted**: `client_secret_hash` is written as the empty
    /// string on create and is not in the update's `SET` list at all, so a row
    /// that somehow held one keeps it invisible to the only arm that could
    /// read it (`authenticate_client_credential`'s public arm returns before
    /// any hash is consulted, and `private_key_jwt` never looks at one).
    ///
    /// **`created_at` survives** because the update does not set it; the
    /// table's `updated_at` moves on every write.
    async fn upsert_cimd_client(
        &self,
        client_id: &str,
        input: CreateOAuth2Client,
        max_clients: u32,
    ) -> AxiamResult<Option<OAuth2Client>> {
        let tenant_id = input.tenant_id;
        let _forget =
            RecordCaches::clients_of_tenant_write(self.record_caches.as_deref(), tenant_id);
        let tenant_id_str = tenant_id.to_string();
        let client_id_owned = client_id.to_string();

        let mut result = self
            .db
            .current()
            .query(
                "UPDATE oauth2_client SET \
                 name = $name, \
                 redirect_uris = $redirect_uris, \
                 grant_types = $grant_types, \
                 scopes = $scopes, \
                 token_endpoint_auth_method = $token_endpoint_auth_method, \
                 jwks = $jwks, \
                 jwks_uri = $jwks_uri, \
                 allowed_resources = $allowed_resources, \
                 id_token_signed_response_alg = $id_token_alg, \
                 updated_at = time::now() \
                 WHERE tenant_id = $tenant_id AND client_id = $client_id \
                 AND managed_by = 'cimd' \
                 RETURN meta::id(id) AS record_id, *",
            )
            .bind(("tenant_id", tenant_id_str.clone()))
            .bind(("client_id", client_id_owned.clone()))
            .bind(("name", input.name.clone()))
            .bind(("redirect_uris", input.redirect_uris.clone()))
            .bind(("grant_types", input.grant_types.clone()))
            .bind(("scopes", input.scopes.clone()))
            .bind((
                "token_endpoint_auth_method",
                input.token_endpoint_auth_method.as_str(),
            ))
            .bind(("jwks", normalise_optional(input.jwks.clone())))
            .bind(("jwks_uri", normalise_optional(input.jwks_uri.clone())))
            .bind(("allowed_resources", input.allowed_resources.clone()))
            .bind((
                "id_token_alg",
                input
                    .id_token_signed_response_alg
                    .map(TokenSigningAlg::as_str),
            ))
            .await
            .map_err(DbError::from)?;

        let refreshed: Vec<OAuth2ClientRowWithId> = result.take(0).map_err(DbError::from)?;
        if let Some(row) = refreshed.into_iter().next() {
            return row.try_into_client().map(Some).map_err(Into::into);
        }

        // Nothing was refreshed: either there is no row at all, or there is
        // one this mechanism does not own.
        match self.get_by_client_id(tenant_id, &client_id_owned).await {
            Ok(existing) => {
                return Err(AxiamError::Conflict {
                    reason: format!(
                        "client_id {client_id_owned} already names a {} client in this tenant; \
                         a client ID metadata document cannot replace a registration AXIAM's \
                         operator created",
                        existing.managed_by,
                    ),
                });
            }
            Err(AxiamError::NotFound { .. }) => {}
            Err(e) => return Err(e),
        }

        // A first appearance (T21.8 / MCP-04, and item 6 of the 1.1.0
        // atomicity audit): counted against `max_clients` inside the create's
        // own transaction, which claims the tenant row (`client_quota_claim`),
        // so first appearances sent together cannot each count `max - 1`.
        let id = new_id();
        let id_str = id.to_string();
        let query = format!(
            "BEGIN TRANSACTION; {claim}{create}; COMMIT TRANSACTION",
            claim = client_quota_claim(),
            create = "CREATE type::record('oauth2_client', $id) SET \
                 tenant_id = $tenant_id, \
                 client_id = $client_id, \
                 client_secret_hash = '', \
                 name = $name, \
                 redirect_uris = $redirect_uris, \
                 grant_types = $grant_types, \
                 scopes = $scopes, \
                 post_logout_redirect_uris = [], \
                 backchannel_logout_uri = NONE, \
                 require_par = false, \
                 profile = $profile, \
                 token_endpoint_auth_method = $token_endpoint_auth_method, \
                 tls_client_auth_subject_dn = NONE, \
                 tls_client_auth_san_dns = NONE, \
                 tls_client_auth_san_uri = NONE, \
                 self_signed_tls_client_auth_thumbprints = [], \
                 tls_client_certificate_bound_access_tokens = false, \
                 jwks = $jwks, \
                 jwks_uri = $jwks_uri, \
                 dpop_bound_access_tokens = false, \
                 dpop_require_nonce = false, \
                 authn_request_params = $authn_request_params, \
                 browser_sso = false, \
                 allowed_resources = $allowed_resources, \
                 managed_by = $managed_by, \
                 id_token_signed_response_alg = $id_token_alg, \
                 last_authorized_at = NONE",
        );
        // Result slots: BEGIN, the claim's, then the CREATE.
        let create_slot = 1 + CLIENT_QUOTA_CLAIM_SLOTS;
        let max_clients = i64::from(max_clients);
        let result = retry_hot_row(|| async {
            let mut result = self
                .db
                .current()
                .query(query.as_str())
                .bind(("id", id_str.clone()))
                .bind(("tenant_id", tenant_id_str.clone()))
                .bind(("client_id", client_id_owned.clone()))
                .bind(("name", input.name.clone()))
                .bind(("redirect_uris", input.redirect_uris.clone()))
                .bind(("grant_types", input.grant_types.clone()))
                .bind(("scopes", input.scopes.clone()))
                .bind(("profile", input.profile.as_str()))
                .bind((
                    "token_endpoint_auth_method",
                    input.token_endpoint_auth_method.as_str(),
                ))
                .bind(("jwks", normalise_optional(input.jwks.clone())))
                .bind(("jwks_uri", normalise_optional(input.jwks_uri.clone())))
                .bind(("authn_request_params", input.authn_request_params.as_str()))
                .bind(("allowed_resources", input.allowed_resources.clone()))
                .bind(("managed_by", input.managed_by.as_str().to_owned()))
                .bind((
                    "id_token_alg",
                    input
                        .id_token_signed_response_alg
                        .map(TokenSigningAlg::as_str),
                ))
                .bind(("max_clients", max_clients))
                .await
                .map_err(DbError::from)?;
            if client_quota_outcome(result.take_errors(), &tenant_id_str)? {
                return Ok(None);
            }
            let rows: Vec<OAuth2ClientRow> = result.take(create_slot).map_err(DbError::from)?;
            Ok::<_, DbError>(Some(rows))
        })
        .await;

        match result {
            Ok(Some(rows)) => {
                let row = take_first_or_not_found(rows, "oauth2_client", &id_str)?;
                Ok(Some(row.try_into_client(id)?))
            }
            // At the ceiling — or the unique index refused the write: a
            // concurrent first authorization for the same document won. In
            // both cases a row the winner created is the row this call was
            // about to create, so it is read back rather than reported; with
            // no such row the ceiling stands.
            Ok(None) => match self.get_by_client_id(tenant_id, &client_id_owned).await {
                Ok(existing) if existing.managed_by == ManagedBy::Cimd => Ok(Some(existing)),
                Ok(existing) => Err(AxiamError::Conflict {
                    reason: format!(
                        "client_id {client_id_owned} already names a {} client in this tenant; \
                         a client ID metadata document cannot replace a registration AXIAM's \
                         operator created",
                        existing.managed_by,
                    ),
                }),
                Err(AxiamError::NotFound { .. }) => Ok(None),
                Err(e) => Err(e),
            },
            Err(e) => match self.get_by_client_id(tenant_id, &client_id_owned).await {
                Ok(existing) if existing.managed_by == ManagedBy::Cimd => Ok(Some(existing)),
                _ => Err(e.into()),
            },
        }
    }

    async fn get_by_id(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<OAuth2Client> {
        let id_str = id.to_string();

        let mut result = self
            .db
            .current()
            .query(
                "SELECT * FROM type::record('oauth2_client', $id) \
                 WHERE tenant_id = $tenant_id",
            )
            .bind(("id", id_str.clone()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<OAuth2ClientRow> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "oauth2_client", &id_str)?;

        Ok(row.try_into_client(id)?)
    }

    async fn get_by_client_id(
        &self,
        tenant_id: Uuid,
        client_id: &str,
    ) -> AxiamResult<OAuth2Client> {
        let client_id_owned = client_id.to_string();

        let mut result = self
            .db
            .current()
            .query(CLIENT_BY_CLIENT_ID_SQL)
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("client_id", client_id_owned.clone()))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<OAuth2ClientRowWithId> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(
            rows,
            "oauth2_client",
            &format!("client_id={client_id_owned}"),
        )?;

        row.try_into_client().map_err(Into::into)
    }

    async fn get_by_client_id_cached(
        &self,
        tenant_id: Uuid,
        client_id: &str,
    ) -> AxiamResult<OAuth2Client> {
        let caches = self.record_caches.as_deref();
        if let Some(client) = caches.and_then(|c| c.client(tenant_id, client_id)) {
            return Ok(client);
        }
        let client = self.get_by_client_id(tenant_id, client_id).await?;
        if let Some(caches) = caches {
            caches.put_client(&client);
        }
        Ok(client)
    }

    async fn get_by_client_id_with_context(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        user_id: Option<Uuid>,
    ) -> AxiamResult<ClientLookup> {
        // One request for what a token endpoint reads in sequence: the
        // client, its tenant's liveness and — for introspection — the
        // account behind the token. Each statement is its repository's own
        // (`get_by_client_id`'s, `live_tenant_by_id_sql`,
        // `user_by_id_sql`), so each part has the plan and the answer its own
        // read would have. The caller still authenticates the client before
        // it looks at the tenant or the user; reading them in the same round
        // trip changes what a refused request costs, never what it is told.
        // Served from the record caches when every part asked for is there
        // (`crate::record_cache`: positive answers only, ≤ TTL old, dropped by
        // every write through the owning repository).
        if let Some(caches) = self.record_caches.as_deref()
            && let Some(client) = caches.client(tenant_id, client_id)
            && let Some(tenant) = caches.tenant(tenant_id)
        {
            let user = match user_id {
                None => Some(None),
                Some(user_id) => caches.user(tenant_id, user_id).map(|u| Some(Ok(u))),
            };
            if let Some(user) = user {
                return Ok(ClientLookup {
                    client,
                    tenant: Some(Ok(tenant)),
                    user,
                });
            }
        }

        let client_id_owned = client_id.to_string();
        let query = match user_id {
            Some(_) => format!(
                "{CLIENT_BY_CLIENT_ID_SQL}; {}; {};",
                live_tenant_by_id_sql("$tenant_id"),
                user_by_id_sql("$user_id"),
            ),
            None => format!(
                "{CLIENT_BY_CLIENT_ID_SQL}; {};",
                live_tenant_by_id_sql("$tenant_id"),
            ),
        };
        let mut result = self
            .db
            .current()
            .query(query)
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("client_id", client_id_owned.clone()))
            .bind(("user_id", user_id.map(|u| u.to_string())))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<OAuth2ClientRowWithId> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(
            rows,
            "oauth2_client",
            &format!("client_id={client_id_owned}"),
        )?;
        let client = row.try_into_client()?;

        let tenant = result
            .take::<Vec<TenantRow>>(1)
            .map_err(DbError::from)
            .and_then(|rows| live_tenant_from_rows(rows, tenant_id))
            .map_err(AxiamError::from);
        let user = user_id.map(|user_id| {
            result
                .take::<Vec<UserRow>>(2)
                .map_err(DbError::from)
                .and_then(|rows| user_in_tenant_from_rows(rows, tenant_id, user_id))
                .map_err(AxiamError::from)
        });

        if let Some(caches) = self.record_caches.as_deref() {
            caches.put_client(&client);
            if let Ok(tenant) = &tenant {
                caches.put_tenant(tenant);
            }
            if let Some(Ok(user)) = &user {
                caches.put_user(user);
            }
        }

        Ok(ClientLookup {
            client,
            tenant: Some(tenant),
            user,
        })
    }

    async fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdateOAuth2Client,
    ) -> AxiamResult<OAuth2Client> {
        let _forget = RecordCaches::client_write(self.record_caches.as_deref(), tenant_id, id);
        retry_on_write_conflict(|| self.update_once(tenant_id, id, input.clone(), None))
            .await
            .map_err(contention_after_retries)
    }

    async fn delete(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<()> {
        let _forget = RecordCaches::client_write(self.record_caches.as_deref(), tenant_id, id);
        let id_str = id.to_string();

        self.db
            .current()
            .query(
                "DELETE type::record('oauth2_client', $id) \
                 WHERE tenant_id = $tenant_id",
            )
            .bind(("id", id_str))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        Ok(())
    }

    async fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<OAuth2Client>> {
        let tenant_id_str = tenant_id.to_string();

        // Free-text filter, applied to BOTH queries below so the
        // total counts matches rather than rows — a pager whose page
        // count belongs to a different result set than the page it
        // shows is worse than no pager. Empty when unsearched, so an
        // unfiltered list runs exactly the query it always ran.
        let search = search_filter(&pagination, &["name", "client_id"]);
        let search_term = search_bind(&pagination);

        let mut count_result = self
            .db
            .current()
            .query(format!(
                "SELECT count() AS total FROM oauth2_client \
                 WHERE tenant_id = $tenant_id{search} GROUP ALL"
            ))
            .bind(("tenant_id", tenant_id_str.clone()))
            .bind(("search", search_term.clone()))
            .await
            .map_err(DbError::from)?;
        let count_rows: Vec<CountRow> = count_result.take(0).map_err(DbError::from)?;

        let mut result = self
            .db
            .current()
            .query(format!(
                "SELECT meta::id(id) AS record_id, * FROM oauth2_client \
                 WHERE tenant_id = $tenant_id{search} \
                 ORDER BY created_at ASC \
                 LIMIT $limit START $offset"
            ))
            .bind(("tenant_id", tenant_id_str))
            .bind(("search", search_term))
            .bind(("limit", pagination.limit))
            .bind(("offset", pagination.offset))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<OAuth2ClientRowWithId> = result.take(0).map_err(DbError::from)?;

        let items = rows
            .into_iter()
            .map(|row| row.try_into_client())
            .collect::<Result<Vec<_>, DbError>>()?;

        Ok(paginate(items, count_rows, &pagination))
    }

    /// Compare-and-swap upgrade of a legacy `client_secret_hash` (OBS-1).
    ///
    /// `WHERE ... AND client_secret_hash = $expected_hash` is the CAS: if a
    /// secret rotation landed between the read that produced `expected_hash`
    /// and this write, no row matches, nothing is written, and `false` is
    /// returned — the rotated secret is never clobbered back to the old one.
    async fn upgrade_client_secret_hash(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        expected_hash: &str,
        new_hash: &str,
    ) -> AxiamResult<bool> {
        let _forget =
            RecordCaches::clients_of_tenant_write(self.record_caches.as_deref(), tenant_id);
        let result = self
            .db
            .current()
            .query(
                "UPDATE oauth2_client SET \
                 client_secret_hash = $new_hash \
                 WHERE tenant_id = $tenant_id \
                 AND client_id = $client_id \
                 AND client_secret_hash = $expected_hash",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("client_id", client_id.to_string()))
            .bind(("expected_hash", expected_hash.to_string()))
            .bind(("new_hash", new_hash.to_string()))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        let rows: Vec<OAuth2ClientRow> = result.take(0).map_err(DbError::from)?;
        Ok(!rows.is_empty())
    }

    /// T21.4 — the `dcr_max_clients` ceiling, counted in the datastore.
    ///
    /// `managed_by = $managed_by` rather than `!= 'admin'`: the quota is per
    /// mechanism, so a tenant that later runs both DCR and CIMD gets two
    /// ceilings rather than one shared between them, and a CIMD shadow row
    /// materialised by a legitimate client cannot exhaust the allowance for
    /// self-registration.
    async fn count_by_managed_by(
        &self,
        tenant_id: Uuid,
        managed_by: ManagedBy,
    ) -> AxiamResult<u64> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT count() AS total FROM oauth2_client \
                 WHERE tenant_id = $tenant_id AND managed_by = $managed_by GROUP ALL",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("managed_by", managed_by.as_str().to_owned()))
            .await
            .map_err(DbError::from)?;
        let rows: Vec<CountRow> = result.take(0).map_err(DbError::from)?;
        // No rows at all is `GROUP ALL` over an empty set, which is zero
        // clients rather than a missing answer.
        Ok(rows.first().map_or(0, |r| r.total))
    }

    /// R110W3-02 — confidential clients holding a grant, in live tenants, as
    /// two aggregates in one round trip. See the trait for the contract.
    ///
    /// Absent `token_endpoint_auth_method` is confidential (it decodes to the
    /// default, `client_secret_post`), so the filter says `NONE OR != 'none'`
    /// rather than leaning on how the datastore orders `NONE` against a string.
    /// The live tenants are read once into `$live` and both statements test
    /// membership in it: an inline `IN (SELECT …)` is evaluated again for
    /// every client row that reaches it (R110-02, #712). `LET` takes the first
    /// result slot, so the two counts are slots 1 and 2.
    async fn count_confidential_with_grant(
        &self,
        grant_types: &[&str],
    ) -> AxiamResult<ConfidentialGrantCount> {
        const WHERE: &str = "grant_types CONTAINSANY $grants \
             AND (token_endpoint_auth_method = NONE OR token_endpoint_auth_method != 'none') \
             AND tenant_id IN $live";
        let mut result = self
            .db
            .current()
            .query(format!(
                "LET $live = (SELECT VALUE meta::id(id) FROM tenant WHERE deleted_at = NONE); \
                 SELECT count() AS total FROM oauth2_client WHERE {WHERE} GROUP ALL; \
                 SELECT count() AS total FROM \
                   (SELECT tenant_id FROM oauth2_client WHERE {WHERE} GROUP BY tenant_id) \
                 GROUP ALL;"
            ))
            .bind((
                "grants",
                grant_types
                    .iter()
                    .map(|g| (*g).to_owned())
                    .collect::<Vec<String>>(),
            ))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(DbError::from)?;
        let clients: Vec<CountRow> = result.take(1).map_err(DbError::from)?;
        let tenants: Vec<CountRow> = result.take(2).map_err(DbError::from)?;
        // `GROUP ALL` over an empty set returns no row: zero, not a missing answer.
        Ok(ConfidentialGrantCount {
            clients: clients.first().map_or(0, |r| r.total),
            tenants: tenants.first().map_or(0, |r| r.total),
        })
    }

    /// T21.4 — every row with this provenance, deployment-wide, for the
    /// sweeper. See the trait for why it is not tenant-scoped.
    async fn list_all_by_managed_by(
        &self,
        managed_by: ManagedBy,
    ) -> AxiamResult<Vec<OAuth2Client>> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM oauth2_client \
                 WHERE managed_by = $managed_by ORDER BY created_at ASC",
            )
            .bind(("managed_by", managed_by.as_str().to_owned()))
            .await
            .map_err(DbError::from)?;
        let rows: Vec<OAuth2ClientRowWithId> = result.take(0).map_err(DbError::from)?;
        Ok(rows
            .into_iter()
            .map(|row| row.try_into_client())
            .collect::<Result<Vec<_>, DbError>>()?)
    }

    /// T21.4 — stamp `last_authorized_at`.
    ///
    /// `AND managed_by != 'admin'` in the `WHERE` clause, not only in the
    /// caller: the restriction is what keeps I1 exact, and a guard that lives
    /// only at one call site is a guard the second call site will not have.
    /// The statement is a no-op against an administrator's client whatever the
    /// caller believed.
    async fn touch_last_authorized(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> AxiamResult<()> {
        self.db
            .current()
            .query(
                "UPDATE oauth2_client SET last_authorized_at = $at \
                 WHERE tenant_id = $tenant_id AND client_id = $client_id \
                 AND managed_by != 'admin'",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("client_id", client_id.to_string()))
            .bind(("at", at))
            .await
            .map_err(DbError::from)?;
        Ok(())
    }

    /// T23.4.1 — see the trait. `managed_by` is checked here rather than
    /// trusted, because a management token on any other provenance would be a
    /// self-service write path onto a row nobody registered for themselves.
    async fn create_with_registration_access_token(
        &self,
        input: CreateOAuth2Client,
        registration_access_token_hash: &str,
        max_clients: u32,
    ) -> AxiamResult<Option<(OAuth2Client, String)>> {
        if input.managed_by != ManagedBy::Dcr {
            return Err(AxiamError::Validation {
                message: "only a dynamically registered client is issued an RFC 7592 \
                          registration access token"
                    .into(),
            });
        }
        if registration_access_token_hash.is_empty() {
            return Err(AxiamError::Validation {
                message: "a registration access token digest must not be empty".into(),
            });
        }
        // Item 6 of the 1.1.0 atomicity audit: the `dcr_max_clients` count is
        // made inside the create's transaction, which claims the tenant row.
        self.create_row(
            input,
            Some(registration_access_token_hash),
            Some(max_clients),
        )
        .await
    }

    /// T23.4.1 — the management token's lookup. The `(tenant_id, client_id)`
    /// unique index locates the row and the digest is compared in the same
    /// `WHERE`, beside `managed_by = 'dcr'`; see the trait for why the four
    /// failures share one `None`.
    async fn get_by_registration_access_token(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        registration_access_token_hash: &str,
    ) -> AxiamResult<Option<OAuth2Client>> {
        // An empty digest is not a digest. `NONE != ''` already keeps it from
        // matching a row with no token, and this says so before the query.
        if registration_access_token_hash.is_empty() {
            return Ok(None);
        }
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM oauth2_client \
                 WHERE tenant_id = $tenant_id AND client_id = $client_id \
                 AND managed_by = 'dcr' \
                 AND registration_access_token_hash = $hash \
                 LIMIT 1",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("client_id", client_id.to_owned()))
            .bind(("hash", registration_access_token_hash.to_owned()))
            .await
            .map_err(DbError::from)?;
        let rows: Vec<OAuth2ClientRowWithId> = result.take(0).map_err(DbError::from)?;
        rows.into_iter()
            .next()
            .map(OAuth2ClientRowWithId::try_into_client)
            .transpose()
            .map_err(Into::into)
    }

    /// T23.4.1 — replacement and rotation as one compare-and-swap, in the two
    /// layers X6 uses for every single-use credential (see
    /// `repository::device_grant`'s module header for the measurements).
    ///
    /// 1. The guarded `UPDATE` runs inside `BEGIN`/`COMMIT`, so two concurrent
    ///    replacements on one row conflict and the deployed engine aborts the
    ///    loser, which is answered `None`.
    /// 2. The new digest is the per-attempt nonce: it is read back **after**
    ///    the commit, in a query of its own, and only the caller whose digest
    ///    survived reports success. A loser whose write the engine failed to
    ///    abort finds the winner's digest and is answered `None` — its token
    ///    is dead, which is exactly what it would have been had it lost
    ///    cleanly. Outside the transaction for the reason `SCHEMA_V31` gives.
    async fn replace_dcr_registration(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        expected_hash: &str,
        new_hash: &str,
        replacement: DcrRegistrationReplacement,
    ) -> AxiamResult<Option<OAuth2Client>> {
        let _forget =
            RecordCaches::clients_of_tenant_write(self.record_caches.as_deref(), tenant_id);
        if expected_hash.is_empty() || new_hash.is_empty() || expected_hash == new_hash {
            return Ok(None);
        }
        let result = self
            .db
            .current()
            .query(
                "BEGIN TRANSACTION; \
                 LET $after = (UPDATE oauth2_client SET \
                     name = $name, \
                     redirect_uris = $redirect_uris, \
                     grant_types = $grant_types, \
                     scopes = $scopes, \
                     token_endpoint_auth_method = $token_endpoint_auth_method, \
                     jwks = $jwks, \
                     jwks_uri = $jwks_uri, \
                     allowed_resources = $allowed_resources, \
                     backchannel_token_delivery_mode = $ciba_mode, \
                     backchannel_client_notification_endpoint = $ciba_endpoint, \
                     backchannel_authentication_request_signing_alg = $ciba_signing_alg, \
                     id_token_signed_response_alg = $id_token_alg, \
                     registration_access_token_hash = $new_hash, \
                     updated_at = time::now() \
                     WHERE tenant_id = $tenant_id AND client_id = $client_id \
                     AND managed_by = 'dcr' \
                     AND registration_access_token_hash = $expected_hash \
                     RETURN AFTER); \
                 SELECT meta::id(id) AS record_id, * FROM $after; \
                 COMMIT TRANSACTION",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("client_id", client_id.to_owned()))
            .bind(("expected_hash", expected_hash.to_owned()))
            .bind(("new_hash", new_hash.to_owned()))
            .bind(("name", replacement.name))
            .bind(("redirect_uris", replacement.redirect_uris))
            .bind(("grant_types", replacement.grant_types))
            .bind(("scopes", replacement.scopes))
            .bind((
                "token_endpoint_auth_method",
                replacement.token_endpoint_auth_method.as_str(),
            ))
            .bind(("jwks", normalise_optional(replacement.jwks)))
            .bind(("jwks_uri", normalise_optional(replacement.jwks_uri)))
            .bind(("allowed_resources", replacement.allowed_resources))
            .bind((
                "ciba_mode",
                replacement
                    .ciba
                    .backchannel_token_delivery_mode
                    .map(|m| m.as_str().to_owned()),
            ))
            .bind((
                "ciba_signing_alg",
                replacement
                    .ciba
                    .backchannel_authentication_request_signing_alg
                    .map(|a| a.as_str().to_owned()),
            ))
            .bind((
                "ciba_endpoint",
                normalise_optional(replacement.ciba.backchannel_client_notification_endpoint),
            ))
            .bind((
                "id_token_alg",
                replacement
                    .id_token_signed_response_alg
                    .map(TokenSigningAlg::as_str),
            ))
            .await;
        let mut result = match result {
            Ok(r) => r,
            Err(e) if is_transaction_conflict(&e) => return Ok(None),
            Err(e) => return Err(DbError::from(e).into()),
        };
        // BEGIN=0, LET=1, SELECT=2, COMMIT=3.
        let rows: Vec<OAuth2ClientRowWithId> = match result.take(2) {
            Ok(rows) => rows,
            Err(e) if is_transaction_conflict(&e) => return Ok(None),
            Err(e) => return Err(DbError::from(e).into()),
        };
        let Some(row) = rows.into_iter().next() else {
            // Unknown client, wrong token, a token already rotated away, or a
            // client with none. Nothing was written.
            return Ok(None);
        };

        // Layer 2: outside, and after, the transaction above.
        let stored = self
            .db
            .current()
            .query(
                "SELECT VALUE registration_access_token_hash FROM oauth2_client \
                 WHERE tenant_id = $tenant_id AND client_id = $client_id LIMIT 1",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("client_id", client_id.to_owned()))
            .await;
        let mut stored = match stored {
            Ok(r) => r,
            Err(e) if is_transaction_conflict(&e) => return Ok(None),
            Err(e) => return Err(DbError::from(e).into()),
        };
        let stored: Vec<Option<String>> = match stored.take(0) {
            Ok(v) => v,
            Err(e) if is_transaction_conflict(&e) => return Ok(None),
            Err(e) => return Err(DbError::from(e).into()),
        };
        if stored.into_iter().flatten().next().as_deref() != Some(new_hash) {
            // Our write landed and another replacement's landed after it. That
            // one holds the registration; this caller's new token is not the
            // stored one and must not be handed out as though it were.
            return Ok(None);
        }

        Ok(Some(row.try_into_client()?))
    }

    /// T23.4.1 — deletion, conditional on the digest. Inside a transaction so
    /// that a concurrent `PUT` presenting the same token conflicts with it
    /// rather than interleaving; `RETURN BEFORE` is what tells the caller
    /// which client it deleted, so the handler can revoke that client's
    /// refresh tokens by its `client_id` and audit it.
    async fn delete_by_registration_access_token(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        registration_access_token_hash: &str,
    ) -> AxiamResult<Option<OAuth2Client>> {
        let _forget =
            RecordCaches::clients_of_tenant_write(self.record_caches.as_deref(), tenant_id);
        if registration_access_token_hash.is_empty() {
            return Ok(None);
        }
        let result = self
            .db
            .current()
            .query(
                "BEGIN TRANSACTION; \
                 LET $before = (DELETE oauth2_client \
                     WHERE tenant_id = $tenant_id AND client_id = $client_id \
                     AND managed_by = 'dcr' \
                     AND registration_access_token_hash = $hash \
                     RETURN BEFORE); \
                 SELECT meta::id(id) AS record_id, * FROM $before; \
                 COMMIT TRANSACTION",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("client_id", client_id.to_owned()))
            .bind(("hash", registration_access_token_hash.to_owned()))
            .await;
        let mut result = match result {
            Ok(r) => r,
            Err(e) if is_transaction_conflict(&e) => return Ok(None),
            Err(e) => return Err(DbError::from(e).into()),
        };
        let rows: Vec<OAuth2ClientRowWithId> = match result.take(2) {
            Ok(rows) => rows,
            Err(e) if is_transaction_conflict(&e) => return Ok(None),
            Err(e) => return Err(DbError::from(e).into()),
        };
        rows.into_iter()
            .next()
            .map(OAuth2ClientRowWithId::try_into_client)
            .transpose()
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// X7.1 (T23.1.1 audit) — the decode is the last gate a row edited in the
    /// database passes through before `fapi::enforce_authorization_request`
    /// sees it. An absent value is a pre-v54 row and is the stricter lane; a
    /// value this binary does not implement must resolve to **neither** lane,
    /// because guessing `honour` would act on parameters nobody opted into and
    /// guessing `ignore` would hide that the row is newer than the binary.
    #[test]
    fn the_authn_request_params_decode_fails_closed() {
        assert_eq!(
            decode_authn_request_params(None).unwrap(),
            AuthnRequestParamsMode::Ignore
        );
        assert_eq!(
            decode_authn_request_params(Some("ignore")).unwrap(),
            AuthnRequestParamsMode::Ignore
        );
        assert_eq!(
            decode_authn_request_params(Some("honour")).unwrap(),
            AuthnRequestParamsMode::Honour
        );
        for unknown in ["", "honor", "per_parameter", "true"] {
            assert!(
                decode_authn_request_params(Some(unknown)).is_err(),
                "{unknown:?} must not decode to a lane"
            );
        }
    }

    // --- T23.4.1 / RFC 7592 -------------------------------------------------

    use surrealdb::Surreal;
    use surrealdb::engine::local::Mem;

    async fn setup_db() -> Surreal<surrealdb::engine::local::Db> {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        crate::schema::run_migrations(&db).await.unwrap();
        db
    }

    fn public_client(tenant_id: Uuid, managed_by: ManagedBy) -> CreateOAuth2Client {
        CreateOAuth2Client {
            tenant_id,
            name: "rfc7592".into(),
            redirect_uris: vec!["http://127.0.0.1/callback".into()],
            grant_types: vec!["authorization_code".into()],
            scopes: vec!["openid".into()],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            require_par: false,
            profile: ClientProfile::Standard,
            token_endpoint_auth_method: ClientAuthMethod::None,
            tls_client_auth_subject_dn: None,
            tls_client_auth_san_dns: None,
            tls_client_auth_san_uri: None,
            self_signed_tls_client_auth_thumbprints: Vec::new(),
            tls_client_certificate_bound_access_tokens: false,
            jwks: None,
            jwks_uri: None,
            dpop_bound_access_tokens: false,
            dpop_require_nonce: false,
            authn_request_params: AuthnRequestParamsMode::Ignore,
            browser_sso: false,
            allowed_resources: vec!["https://mcp.example.com/mcp".into()],
            managed_by,
            registered_with_initial_access_token: false,
            ciba: Default::default(),
            default_idp: None,
            id_token_signed_response_alg: None,
        }
    }

    fn replacement(redirect: &str) -> DcrRegistrationReplacement {
        DcrRegistrationReplacement {
            name: "renamed".into(),
            redirect_uris: vec![redirect.into()],
            grant_types: vec!["authorization_code".into(), "refresh_token".into()],
            scopes: vec!["openid".into()],
            token_endpoint_auth_method: ClientAuthMethod::None,
            jwks: None,
            jwks_uri: None,
            allowed_resources: vec!["https://mcp.example.com/mcp".into()],
            ciba: Default::default(),
            id_token_signed_response_alg: Some(TokenSigningAlg::Es384),
        }
    }

    /// The ceiling the RFC 7592 tests register under: far above what they
    /// create.
    const MAX: u32 = 20;

    /// An org and a tenant row: a quota-claimed create claims the tenant row,
    /// and refuses a tenant that has none.
    async fn tenant_in(db: &Surreal<surrealdb::engine::local::Db>, slug: &str) -> Uuid {
        use crate::repository::{SurrealOrganizationRepository, SurrealTenantRepository};
        use axiam_core::models::organization::CreateOrganization;
        use axiam_core::models::tenant::{CreateTenant, TenantKind};
        use axiam_core::repository::{OrganizationRepository, TenantRepository};
        let org = SurrealOrganizationRepository::new(db.clone())
            .create(CreateOrganization {
                name: format!("Org {slug}"),
                slug: format!("org-{slug}"),
                metadata: None,
            })
            .await
            .unwrap();
        SurrealTenantRepository::new(db.clone())
            .create(CreateTenant {
                organization_id: org.id,
                kind: TenantKind::Standard,
                name: format!("Tenant {slug}"),
                slug: format!("tenant-{slug}"),
                metadata: None,
            })
            .await
            .unwrap()
            .id
    }

    /// The digest names one row, in one tenant, under one `client_id`; and
    /// only a `dcr` row can carry one.
    #[tokio::test]
    async fn a_management_token_names_exactly_its_own_row() {
        let db = setup_db().await;
        let tenant = tenant_in(&db, "t").await;
        let repo = SurrealOAuth2ClientRepository::new(db);
        let (client, _) = repo
            .create_with_registration_access_token(public_client(tenant, ManagedBy::Dcr), "h1", MAX)
            .await
            .unwrap()
            .expect("under the ceiling");
        let (other, _) = repo
            .create_with_registration_access_token(public_client(tenant, ManagedBy::Dcr), "h2", MAX)
            .await
            .unwrap()
            .expect("under the ceiling");

        let found = repo
            .get_by_registration_access_token(tenant, &client.client_id, "h1")
            .await
            .unwrap()
            .expect("its own token finds it");
        assert_eq!(found.id, client.id);
        assert_eq!(found.managed_by, ManagedBy::Dcr);

        for (t, id, h) in [
            (tenant, client.client_id.as_str(), "h2"), // another client's token
            (tenant, other.client_id.as_str(), "h1"),  // ... the other way round
            (Uuid::new_v4(), client.client_id.as_str(), "h1"), // another tenant
            (tenant, "oa_unknown", "h1"),              // an unknown client
            (tenant, client.client_id.as_str(), ""),   // no digest at all
        ] {
            assert!(
                repo.get_by_registration_access_token(t, id, h)
                    .await
                    .unwrap()
                    .is_none(),
                "{t} {id} {h:?} must not resolve"
            );
        }

        for provenance in [ManagedBy::Admin, ManagedBy::Cimd] {
            assert!(
                repo.create_with_registration_access_token(
                    public_client(tenant, provenance),
                    "h3",
                    MAX
                )
                .await
                .is_err(),
                "{provenance:?} is never issued a management token"
            );
        }
    }

    /// A row created by the ordinary path has no token, so nothing matches it
    /// — not even a digest of the empty string.
    #[tokio::test]
    async fn a_client_created_without_a_token_matches_no_digest() {
        let db = setup_db().await;
        let tenant = tenant_in(&db, "t").await;
        let repo = SurrealOAuth2ClientRepository::new(db);
        let (client, _) = repo
            .create(public_client(tenant, ManagedBy::Dcr))
            .await
            .unwrap();
        let empty = axiam_auth::token::hash_refresh_token("");
        for digest in ["", empty.as_str(), "NONE"] {
            assert!(
                repo.get_by_registration_access_token(tenant, &client.client_id, digest)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    /// SB-04 (C6) — the provenance flag is stored with the row, survives a
    /// replacement (which must not be able to launder it either way), and reads
    /// `false` for a row created without it.
    #[tokio::test]
    async fn the_registration_provenance_flag_is_stored_and_survives_replacement() {
        let db = setup_db().await;
        let tenant = tenant_in(&db, "t").await;
        let repo = SurrealOAuth2ClientRepository::new(db);

        let (plain, _) = repo
            .create_with_registration_access_token(
                public_client(tenant, ManagedBy::Dcr),
                "plain",
                MAX,
            )
            .await
            .unwrap()
            .expect("under the ceiling");
        assert!(!plain.registered_with_initial_access_token);

        let mut with_iat = public_client(tenant, ManagedBy::Dcr);
        with_iat.registered_with_initial_access_token = true;
        let (client, _) = repo
            .create_with_registration_access_token(with_iat, "iat", MAX)
            .await
            .unwrap()
            .expect("under the ceiling");
        assert!(client.registered_with_initial_access_token);

        let read = repo
            .get_by_client_id(tenant, &client.client_id)
            .await
            .unwrap();
        assert!(read.registered_with_initial_access_token);

        let replaced = repo
            .replace_dcr_registration(
                tenant,
                &client.client_id,
                "iat",
                "iat2",
                replacement("http://127.0.0.1/other"),
            )
            .await
            .unwrap()
            .expect("the current token replaces");
        assert!(
            replaced.registered_with_initial_access_token,
            "a replacement leaves the provenance as it found it"
        );
    }

    /// Replacement rotates: the old digest is dead the moment the new one is
    /// live, the second presentation of the old one finds nothing, and the
    /// columns a registration cannot set are untouched.
    #[tokio::test]
    async fn replacement_rotates_the_token_and_touches_nothing_else() {
        let db = setup_db().await;
        let tenant = tenant_in(&db, "t").await;
        let repo = SurrealOAuth2ClientRepository::new(db);
        let (client, _) = repo
            .create_with_registration_access_token(
                public_client(tenant, ManagedBy::Dcr),
                "old",
                MAX,
            )
            .await
            .unwrap()
            .expect("under the ceiling");

        let replaced = repo
            .replace_dcr_registration(
                tenant,
                &client.client_id,
                "old",
                "new",
                replacement("http://127.0.0.1/other"),
            )
            .await
            .unwrap()
            .expect("the current token replaces");
        assert_eq!(replaced.redirect_uris, vec!["http://127.0.0.1/other"]);
        assert_eq!(replaced.name, "renamed");
        assert_eq!(client.id_token_signed_response_alg, None);
        assert_eq!(
            replaced.id_token_signed_response_alg,
            Some(TokenSigningAlg::Es384)
        );
        assert_eq!(replaced.managed_by, ManagedBy::Dcr);
        assert_eq!(replaced.profile, ClientProfile::Standard);
        assert_eq!(
            replaced.authn_request_params,
            AuthnRequestParamsMode::Ignore
        );
        assert!(!replaced.browser_sso);
        assert_eq!(replaced.tenant_id, tenant);
        assert_eq!(replaced.id, client.id);

        assert!(
            repo.replace_dcr_registration(
                tenant,
                &client.client_id,
                "old",
                "newer",
                replacement("http://127.0.0.1/third"),
            )
            .await
            .unwrap()
            .is_none(),
            "the rotated-away token replaces nothing"
        );
        assert!(
            repo.get_by_registration_access_token(tenant, &client.client_id, "old")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            repo.get_by_registration_access_token(tenant, &client.client_id, "new")
                .await
                .unwrap()
                .is_some()
        );
    }

    /// Deletion is conditional on the digest, and a second one finds nothing.
    #[tokio::test]
    async fn deletion_needs_the_current_token_and_happens_once() {
        let db = setup_db().await;
        let tenant = tenant_in(&db, "t").await;
        let repo = SurrealOAuth2ClientRepository::new(db);
        let (client, _) = repo
            .create_with_registration_access_token(
                public_client(tenant, ManagedBy::Dcr),
                "tok",
                MAX,
            )
            .await
            .unwrap()
            .expect("under the ceiling");
        assert!(
            repo.delete_by_registration_access_token(tenant, &client.client_id, "wrong")
                .await
                .unwrap()
                .is_none()
        );
        let deleted = repo
            .delete_by_registration_access_token(tenant, &client.client_id, "tok")
            .await
            .unwrap()
            .expect("the current token deletes");
        assert_eq!(deleted.client_id, client.client_id);
        assert!(
            repo.delete_by_registration_access_token(tenant, &client.client_id, "tok")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            repo.count_by_managed_by(tenant, ManagedBy::Dcr)
                .await
                .unwrap(),
            0,
            "the deleted row no longer counts against dcr_max_clients"
        );
    }

    // --- Item 6 of the 1.1.0 atomicity audit: the quota in the transaction ---

    /// The claim's slot count is what the creates index the `CREATE` after it
    /// by; a statement added without moving it would read the wrong slot.
    #[test]
    fn the_quota_claim_fills_the_slots_it_declares() {
        let claim = client_quota_claim();
        let statements: usize = ["LET $", "IF ", "UPDATE "]
            .iter()
            .map(|keyword| claim.matches(keyword).count())
            .sum();
        assert_eq!(statements, CLIENT_QUOTA_CLAIM_SLOTS);
    }

    async fn quota_epoch(db: &Surreal<surrealdb::engine::local::Db>, tenant: Uuid) -> Option<i64> {
        let epochs: Vec<Option<i64>> = db
            .query("SELECT VALUE client_quota_epoch FROM type::record('tenant', $id)")
            .bind(("id", tenant.to_string()))
            .await
            .unwrap()
            .take(0)
            .unwrap();
        epochs.into_iter().next().flatten()
    }

    /// The `dcr` ceiling is counted inside the create: at the ceiling nothing
    /// is written and the answer is `None`; every create that lands moves the
    /// tenant row's epoch; another tenant's rows and other provenances do not
    /// count.
    #[tokio::test]
    async fn a_dcr_create_counts_its_ceiling_in_its_own_transaction() {
        let db = setup_db().await;
        let tenant = tenant_in(&db, "a").await;
        let other = tenant_in(&db, "b").await;
        let repo = SurrealOAuth2ClientRepository::new(db.clone());
        // Rows that are not this tenant's `dcr` rows.
        repo.create(public_client(tenant, ManagedBy::Admin))
            .await
            .unwrap();
        repo.create_with_registration_access_token(public_client(other, ManagedBy::Dcr), "o", 2)
            .await
            .unwrap()
            .expect("another tenant's ceiling");

        for n in 0..2 {
            repo.create_with_registration_access_token(
                public_client(tenant, ManagedBy::Dcr),
                &format!("h{n}"),
                2,
            )
            .await
            .unwrap()
            .expect("under the ceiling");
        }
        assert!(
            repo.create_with_registration_access_token(
                public_client(tenant, ManagedBy::Dcr),
                "h-over",
                2
            )
            .await
            .unwrap()
            .is_none(),
            "at the ceiling nothing is created"
        );
        assert_eq!(
            repo.count_by_managed_by(tenant, ManagedBy::Dcr)
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            quota_epoch(&db, tenant).await,
            Some(2),
            "one move per create"
        );
        assert_eq!(quota_epoch(&db, other).await, Some(1));
    }

    /// A tenant with no row has nothing to claim: the create is refused and
    /// writes nothing.
    #[tokio::test]
    async fn a_dcr_create_for_a_tenant_with_no_row_writes_nothing() {
        let repo = SurrealOAuth2ClientRepository::new(setup_db().await);
        let tenant = Uuid::new_v4();
        assert!(matches!(
            repo.create_with_registration_access_token(
                public_client(tenant, ManagedBy::Dcr),
                "h",
                MAX
            )
            .await,
            Err(AxiamError::NotFound { .. })
        ));
        assert_eq!(
            repo.count_by_managed_by(tenant, ManagedBy::Dcr)
                .await
                .unwrap(),
            0
        );
    }

    /// A first CIMD appearance counts against the ceiling in its transaction;
    /// a refresh never counts.
    #[tokio::test]
    async fn a_first_cimd_appearance_counts_its_ceiling_and_a_refresh_does_not() {
        let db = setup_db().await;
        let tenant = tenant_in(&db, "c").await;
        let repo = SurrealOAuth2ClientRepository::new(db.clone());
        let doc = |url: &str| {
            let mut input = public_client(tenant, ManagedBy::Cimd);
            input.name = url.to_owned();
            input
        };
        let a = "https://app.example/a.json";
        let b = "https://app.example/b.json";
        assert!(
            repo.upsert_cimd_client(a, doc(a), 1)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            repo.upsert_cimd_client(b, doc(b), 1)
                .await
                .unwrap()
                .is_none(),
            "a second document at a ceiling of one is not materialised"
        );
        assert!(
            repo.upsert_cimd_client(a, doc(a), 1)
                .await
                .unwrap()
                .is_some(),
            "a refresh of the first never counts"
        );
        assert_eq!(
            repo.count_by_managed_by(tenant, ManagedBy::Cimd)
                .await
                .unwrap(),
            1
        );
        assert_eq!(quota_epoch(&db, tenant).await, Some(1));
    }
}
