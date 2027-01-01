//! SurrealDB implementation of [`SettingsRepository`].

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{TxFail, retry_on_write_conflict};
use crate::repository::opaque_directory::{self, OpaqueDirectoryClaim};
use std::sync::Arc;

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::opaque::{OpaqueKsf, OpaqueMode, OpaqueSuite};
use axiam_core::models::settings::{
    CertificatePolicy, CimdPolicy, DEFAULT_DCR_MAX_CLIENTS, DEFAULT_DCR_UNUSED_CLIENT_TTL_DAYS,
    DynamicRegistrationMode, EmailVerificationPolicy, LockoutPolicy, MfaPolicy, NotificationPolicy,
    OAuth2Policy, OidcPolicy, OpaquePolicy, PasswordPolicy, PrivacyPolicy, RefreshReuseResponse,
    SecuritySettings, SetOrgSettings, SetTenantOverride, SettingsScope, TenantSettingsOverride,
    TokenPolicy, WebauthnPolicy, clamp_overrides_to_org, diff_against_org, effective_settings,
    settings_from_org_input, system_defaults,
};
use axiam_core::models::webauthn_policy::WebauthnUserVerification;
use axiam_core::repository::SettingsRepository;
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

// -----------------------------------------------------------------------
// Row structs (flat, matching DB columns)
// -----------------------------------------------------------------------

/// Flat DB row without the record ID.
#[derive(Debug, SurrealValue)]
struct SettingsRow {
    scope: String,
    scope_id: String,
    // Password
    pw_min_length: u32,
    pw_require_uppercase: bool,
    pw_require_lowercase: bool,
    pw_require_digits: bool,
    pw_require_symbols: bool,
    pw_history_count: u32,
    pw_hibp_check: bool,
    // MFA
    mfa_enforced: bool,
    mfa_challenge_lifetime: u64,
    // Lockout
    lockout_max_attempts: u32,
    lockout_duration: u64,
    lockout_backoff: f64,
    lockout_max_duration: u64,
    // Token
    token_access_lifetime: u64,
    token_refresh_lifetime: u64,
    // Email
    email_verification_required: bool,
    email_grace_period_hours: u32,
    // Certificate
    cert_default_validity: u32,
    cert_max_validity: u32,
    // Notification
    notif_admin_enabled: bool,
    // OPAQUE (V42). `Option` rather than `String` so a row written before the
    // migration — which has no such column at all — still deserializes; it
    // resolves to the `disabled` default, which is what a deployment that has
    // never configured OPAQUE means.
    opaque_mode: Option<String>,
    opaque_suite: Option<String>,
    opaque_ksf: Option<String>,
    // Privacy (V44). `Option` for the same reason as the OPAQUE columns: a row
    // written before the migration has no such column and must still
    // deserialize. It resolves to the 30 days the erasure handler hard-coded.
    privacy_deletion_grace_days: Option<u32>,
    // WebAuthn (V53). `Option` for the same reason again: a row written before
    // the migration has no such column. It resolves to `preferred`, which is
    // what the migration backfills.
    webauthn_user_verification: Option<String>,
    // OIDC (V57 / X7 G8). `Option` for the same reason again. Absent resolves
    // to the value that releases nothing, and to no locale preference.
    oidc_sensitive_scopes_enabled: Option<bool>,
    oidc_default_locale: Option<String>,
    // Dynamic client registration (V64 / T21.4). `Option` for the same reason
    // again: a row written before the migration has no such column. Absent
    // resolves to `disabled` with empty lists, which is what every deployment
    // did before the endpoint existed (I1).
    #[surreal(default)]
    oidc_dynamic_registration: Option<String>,
    #[surreal(default)]
    oidc_dcr_allowed_scopes: Option<Vec<String>>,
    #[surreal(default)]
    oidc_dcr_allowed_redirect_hosts: Option<Vec<String>>,
    #[surreal(default)]
    oidc_external_client_allowed_resources: Option<Vec<String>>,
    #[surreal(default)]
    oidc_dcr_max_clients: Option<u32>,
    #[surreal(default)]
    oidc_dcr_unused_client_ttl_days: Option<u32>,
    // Client ID metadata documents (V65 / T21.5). One column rather than
    // nine, carrying a JSON-encoded `CimdPolicy`, for the reason the policy is
    // nested in the first place: the nine fields are terms of one decision and
    // are written, read and inherited together. `overrides_json` beside it is
    // the same pattern for the same reason. Absent — a pre-V65 row — reads as
    // the default, which is `enabled: false` (I1).
    #[surreal(default)]
    oidc_cimd_json: Option<String>,
    // SAML identity provider switch (V72 / G-2 / D-20). `Option` and
    // defaulted for the same reason as every column above: a pre-V72 row has
    // no such column, and absent resolves to *off*.
    #[surreal(default)]
    oidc_saml_idp_enabled: Option<bool>,
    // SSF transmitter switch (V77 / G-5 / D-45). Absent — a pre-V77 row —
    // resolves to *off*, like the SAML switch above.
    #[surreal(default)]
    oidc_ssf_enabled: Option<bool>,
    // Refresh-token reuse response (V110 / G-C, #818). Absent — a pre-V110
    // row — reads as the default, `revoke_session` (D-N2).
    #[surreal(default)]
    oauth2_refresh_reuse_response: Option<String>,
    // Server certificate names (V67 / T22.14). The organization baseline of
    // the S-7 fence; absent — a pre-V67 row — reads as the empty list, which
    // refuses every `Server` request (I1). A tenant row carries the resolved
    // list here too, but what a tenant *chose* lives in `overrides_json`.
    #[surreal(default)]
    cert_server_allowed_names: Option<Vec<String>>,
    // Sparse override mask (tenant rows only — V16 / CQ-B03).
    // JSON-encoded `TenantSettingsOverride`; `None` for org rows.
    overrides_json: Option<String>,
    // Timestamps
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

/// Flat DB row including the record ID via `meta::id(id)`.
#[derive(Debug, SurrealValue)]
struct SettingsRowWithId {
    record_id: String,
    scope: String,
    scope_id: String,
    // Password
    pw_min_length: u32,
    pw_require_uppercase: bool,
    pw_require_lowercase: bool,
    pw_require_digits: bool,
    pw_require_symbols: bool,
    pw_history_count: u32,
    pw_hibp_check: bool,
    // MFA
    mfa_enforced: bool,
    mfa_challenge_lifetime: u64,
    // Lockout
    lockout_max_attempts: u32,
    lockout_duration: u64,
    lockout_backoff: f64,
    lockout_max_duration: u64,
    // Token
    token_access_lifetime: u64,
    token_refresh_lifetime: u64,
    // Email
    email_verification_required: bool,
    email_grace_period_hours: u32,
    // Certificate
    cert_default_validity: u32,
    cert_max_validity: u32,
    // Notification
    notif_admin_enabled: bool,
    // OPAQUE (V42). `Option` rather than `String` so a row written before the
    // migration — which has no such column at all — still deserializes; it
    // resolves to the `disabled` default, which is what a deployment that has
    // never configured OPAQUE means.
    opaque_mode: Option<String>,
    opaque_suite: Option<String>,
    opaque_ksf: Option<String>,
    // Privacy (V44). `Option` for the same reason as the OPAQUE columns: a row
    // written before the migration has no such column and must still
    // deserialize. It resolves to the 30 days the erasure handler hard-coded.
    privacy_deletion_grace_days: Option<u32>,
    // WebAuthn (V53). `Option` for the same reason again: a row written before
    // the migration has no such column. It resolves to `preferred`, which is
    // what the migration backfills.
    webauthn_user_verification: Option<String>,
    // OIDC (V57 / X7 G8).
    oidc_sensitive_scopes_enabled: Option<bool>,
    oidc_default_locale: Option<String>,
    // Dynamic client registration (V64 / T21.4) — see `SettingsRow`.
    #[surreal(default)]
    oidc_dynamic_registration: Option<String>,
    #[surreal(default)]
    oidc_dcr_allowed_scopes: Option<Vec<String>>,
    #[surreal(default)]
    oidc_dcr_allowed_redirect_hosts: Option<Vec<String>>,
    #[surreal(default)]
    oidc_external_client_allowed_resources: Option<Vec<String>>,
    #[surreal(default)]
    oidc_dcr_max_clients: Option<u32>,
    #[surreal(default)]
    oidc_dcr_unused_client_ttl_days: Option<u32>,
    // Client ID metadata documents (V65 / T21.5). One column rather than
    // nine, carrying a JSON-encoded `CimdPolicy`, for the reason the policy is
    // nested in the first place: the nine fields are terms of one decision and
    // are written, read and inherited together. `overrides_json` beside it is
    // the same pattern for the same reason. Absent — a pre-V65 row — reads as
    // the default, which is `enabled: false` (I1).
    #[surreal(default)]
    oidc_cimd_json: Option<String>,
    // SAML identity provider switch (V72 / G-2 / D-20). `Option` and
    // defaulted for the same reason as every column above: a pre-V72 row has
    // no such column, and absent resolves to *off*.
    #[surreal(default)]
    oidc_saml_idp_enabled: Option<bool>,
    // SSF transmitter switch (V77 / G-5 / D-45). Absent — a pre-V77 row —
    // resolves to *off*, like the SAML switch above.
    #[surreal(default)]
    oidc_ssf_enabled: Option<bool>,
    // Refresh-token reuse response (V110 / G-C, #818). Absent — a pre-V110
    // row — reads as the default, `revoke_session` (D-N2).
    #[surreal(default)]
    oauth2_refresh_reuse_response: Option<String>,
    // Server certificate names (V67 / T22.14). The organization baseline of
    // the S-7 fence; absent — a pre-V67 row — reads as the empty list, which
    // refuses every `Server` request (I1). A tenant row carries the resolved
    // list here too, but what a tenant *chose* lives in `overrides_json`.
    #[surreal(default)]
    cert_server_allowed_names: Option<Vec<String>>,
    // Sparse override mask (tenant rows only — V16 / CQ-B03).
    overrides_json: Option<String>,
    // Timestamps
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

/// A tenant's stored sparse override. A lockout threshold of 0, stored before
/// it was refused on write, is read as the 1 it is enforced as, like the
/// organization's.
fn decode_overrides(json: &str) -> Result<TenantSettingsOverride, serde_json::Error> {
    let mut overrides: TenantSettingsOverride = serde_json::from_str(json)?;
    overrides.max_failed_login_attempts = overrides.max_failed_login_attempts.map(|n| n.max(1));
    Ok(overrides)
}

/// Decode the three OPAQUE columns, tolerating rows written before the V42
/// migration.
///
/// An unparseable value is treated as absent rather than as an error: the
/// alternative is a settings read that hard-fails for the whole org, which
/// would take authentication down over a cosmetic column. The resulting
/// `disabled` is the safe direction — it can only turn OPAQUE *off*, never
/// silently weaken a tenant that had it on.
/// The erasure grace window, defaulting a pre-V44 row to the 30 days the
/// handler used before it was configurable.
fn decode_privacy(days: Option<u32>) -> PrivacyPolicy {
    PrivacyPolicy {
        deletion_grace_period_days: days.unwrap_or(30),
    }
}

/// Decode the WebAuthn policy column.
///
/// An absent or unparseable value falls back to the type's default,
/// `preferred` — matching `decode_opaque` and `decode_privacy` above. The
/// fallback direction is worth being explicit about: for this column the
/// default is *less* strict than the strictest value, so a deployment that has
/// set `required` and then somehow writes an unreadable value would silently
/// relax. That cannot happen through the API — the column carries an `ASSERT`
/// listing the three legal spellings, and `WebauthnUserVerification`'s
/// `Display`/`FromStr` pair is asserted to round-trip in
/// `axiam_core::models::settings::tests` — so the only reachable `None` here is
/// the pre-migration row the migration is about to backfill.
fn decode_webauthn(uv: Option<&str>) -> WebauthnPolicy {
    WebauthnPolicy {
        webauthn_user_verification: uv
            .and_then(|v| v.parse::<WebauthnUserVerification>().ok())
            .unwrap_or_default(),
    }
}

/// Decode the two OIDC columns, tolerating rows written before the V57
/// migration.
///
/// The fallback direction matters here and it is the strict one: an absent or
/// unreadable `oidc_sensitive_scopes_enabled` reads as `false`, so a row this
/// build cannot understand releases nothing. There is no shape of stored data
/// that turns the release on by accident.
/// The dynamic-registration half of the OIDC policy (V64 / T21.4), as stored.
///
/// One struct rather than six parameters on `decode_oidc`, because the six
/// travel together from both row types and a positional call with six
/// same-shaped arguments is a call two of them can be transposed in.
struct StoredDcrColumns<'a> {
    mode: Option<&'a str>,
    allowed_scopes: Option<Vec<String>>,
    allowed_redirect_hosts: Option<Vec<String>>,
    external_client_allowed_resources: Option<Vec<String>>,
    max_clients: Option<u32>,
    unused_client_ttl_days: Option<u32>,
}

/// Decode the V65 `oidc_cimd_json` column.
///
/// The fallback direction is the strict one, for the third time in this file
/// and with the most at stake: a column this build cannot parse reads as
/// [`CimdPolicy::default`], whose `enabled` is `false`. A stored posture that
/// has been corrupted, truncated or written by a future build therefore stops
/// AXIAM fetching anybody's document rather than fetching it under a policy
/// nobody can read. The parse failure is logged because, unlike an absent
/// column, it means something is wrong.
fn decode_cimd(raw: Option<&str>) -> CimdPolicy {
    let Some(raw) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return CimdPolicy::default();
    };
    serde_json::from_str::<CimdPolicy>(raw).unwrap_or_else(|e| {
        tracing::warn!(
            error = %e,
            "stored oidc_cimd_json could not be parsed; client ID metadata documents are \
             disabled for this scope until it is rewritten"
        );
        CimdPolicy::default()
    })
}

fn decode_oidc(
    enabled: Option<bool>,
    locale: Option<&str>,
    dcr: StoredDcrColumns<'_>,
    cimd_json: Option<&str>,
    saml_idp_enabled: Option<bool>,
    ssf_enabled: Option<bool>,
) -> OidcPolicy {
    OidcPolicy {
        sensitive_scopes_enabled: enabled.unwrap_or(false),
        default_locale: locale
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned),
        // T21.4. The fallback direction is the strict one, as it is for
        // `sensitive_scopes_enabled` above: an absent column is a pre-V64 row
        // and reads as `disabled`, and an **unrecognised** value reads as
        // `disabled` too. That second case is the one worth stating — this
        // column gates an unauthenticated write endpoint, so a value this
        // build cannot parse must close the endpoint rather than guess at
        // which of the two open modes was meant. There is no shape of stored
        // data that opens registration by accident.
        dynamic_registration: dcr
            .mode
            .and_then(DynamicRegistrationMode::from_wire)
            .unwrap_or_default(),
        dcr_allowed_scopes: dcr.allowed_scopes.unwrap_or_default(),
        dcr_allowed_redirect_hosts: dcr.allowed_redirect_hosts.unwrap_or_default(),
        external_client_allowed_resources: dcr
            .external_client_allowed_resources
            .unwrap_or_default(),
        // The two numbers fall back to the shipped defaults rather than to
        // zero: a pre-V64 row made no decision about them, and `0` would read
        // as "no self-registered client may exist" and "never sweep" — two
        // decisions nobody took, pointing opposite ways.
        dcr_max_clients: dcr.max_clients.unwrap_or(DEFAULT_DCR_MAX_CLIENTS),
        dcr_unused_client_ttl_days: dcr
            .unused_client_ttl_days
            .unwrap_or(DEFAULT_DCR_UNUSED_CLIENT_TTL_DAYS),
        // T21.5 — see `decode_cimd`.
        cimd: decode_cimd(cimd_json),
        // G-2 / D-20 — the strict direction again: an absent column is a
        // pre-V72 row and reads as off, so there is no shape of stored data
        // that makes a tenant an identity provider by accident.
        saml_idp_enabled: saml_idp_enabled.unwrap_or(false),
        // G-5 / D-45 — the strict direction: an absent column reads as off.
        ssf_enabled: ssf_enabled.unwrap_or(false),
        ssf_inactive_reason: None,
    }
}

/// Decode the V110 `oauth2_refresh_reuse_response` column (G-C, #818).
///
/// Absent — a pre-V110 row — reads as the default, `revoke_session` (D-N2),
/// and so does a value this build cannot parse. Unlike most columns in this
/// file the default *is* the stricter value, so the fallback and the strict
/// direction coincide: no shape of stored data turns the revocation off by
/// accident, and the column's `ASSERT` keeps anything but the two spellings
/// out in the first place.
fn decode_oauth2(raw: Option<&str>) -> OAuth2Policy {
    OAuth2Policy {
        refresh_reuse_response: raw
            .and_then(RefreshReuseResponse::from_wire)
            .unwrap_or_default(),
    }
}

fn decode_opaque(mode: Option<&str>, suite: Option<&str>, ksf: Option<&str>) -> OpaquePolicy {
    OpaquePolicy {
        opaque_mode: mode
            .and_then(|v| v.parse::<OpaqueMode>().ok())
            .unwrap_or_default(),
        opaque_suite: suite
            .and_then(|v| v.parse::<OpaqueSuite>().ok())
            .unwrap_or_default(),
        opaque_ksf: ksf
            .and_then(|v| v.parse::<OpaqueKsf>().ok())
            .unwrap_or_default(),
    }
}

impl SettingsRowWithId {
    fn try_into_security_settings(self) -> Result<SecuritySettings, DbError> {
        let id = Uuid::parse_str(&self.record_id)
            .map_err(|e| DbError::Migration(format!("invalid UUID: {e}")))?;
        let scope_id = Uuid::parse_str(&self.scope_id)
            .map_err(|e| DbError::Migration(format!("invalid scope UUID: {e}")))?;
        let scope: SettingsScope = self
            .scope
            .parse()
            .map_err(|e: String| DbError::Migration(e))?;

        Ok(SecuritySettings {
            id,
            scope,
            scope_id,
            password: PasswordPolicy {
                min_length: self.pw_min_length,
                require_uppercase: self.pw_require_uppercase,
                require_lowercase: self.pw_require_lowercase,
                require_digits: self.pw_require_digits,
                require_symbols: self.pw_require_symbols,
                password_history_count: self.pw_history_count,
                hibp_check_enabled: self.pw_hibp_check,
            },
            mfa: MfaPolicy {
                mfa_enforced: self.mfa_enforced,
                mfa_challenge_lifetime_secs: self.mfa_challenge_lifetime,
            },
            lockout: LockoutPolicy {
                // A 0 stored before it was refused on write is enforced as 1,
                // and read as what is enforced.
                max_failed_login_attempts: self.lockout_max_attempts.max(1),
                lockout_duration_secs: self.lockout_duration,
                lockout_backoff_multiplier: self.lockout_backoff,
                max_lockout_duration_secs: self.lockout_max_duration,
            },
            token: TokenPolicy {
                access_token_lifetime_secs: self.token_access_lifetime,
                refresh_token_lifetime_secs: self.token_refresh_lifetime,
            },
            email: EmailVerificationPolicy {
                email_verification_required: self.email_verification_required,
                email_verification_grace_period_hours: self.email_grace_period_hours,
            },
            certificate: CertificatePolicy {
                default_cert_validity_days: self.cert_default_validity,
                max_cert_validity_days: self.cert_max_validity,
                server_cert_allowed_names: self.cert_server_allowed_names.unwrap_or_default(),
            },
            notification: NotificationPolicy {
                admin_notifications_enabled: self.notif_admin_enabled,
            },
            opaque: decode_opaque(
                self.opaque_mode.as_deref(),
                self.opaque_suite.as_deref(),
                self.opaque_ksf.as_deref(),
            ),
            privacy: decode_privacy(self.privacy_deletion_grace_days),
            webauthn: decode_webauthn(self.webauthn_user_verification.as_deref()),
            oidc: decode_oidc(
                self.oidc_sensitive_scopes_enabled,
                self.oidc_default_locale.as_deref(),
                StoredDcrColumns {
                    mode: self.oidc_dynamic_registration.as_deref(),
                    allowed_scopes: self.oidc_dcr_allowed_scopes.clone(),
                    allowed_redirect_hosts: self.oidc_dcr_allowed_redirect_hosts.clone(),
                    external_client_allowed_resources: self
                        .oidc_external_client_allowed_resources
                        .clone(),
                    max_clients: self.oidc_dcr_max_clients,
                    unused_client_ttl_days: self.oidc_dcr_unused_client_ttl_days,
                },
                self.oidc_cimd_json.as_deref(),
                self.oidc_saml_idp_enabled,
                self.oidc_ssf_enabled,
            ),
            oauth2: decode_oauth2(self.oauth2_refresh_reuse_response.as_deref()),
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

// -----------------------------------------------------------------------
// SQL fragments
// -----------------------------------------------------------------------

const SETTINGS_FIELDS: &str = "\
scope = $scope, scope_id = $scope_id, \
pw_min_length = $pw_min_length, \
pw_require_uppercase = $pw_require_uppercase, \
pw_require_lowercase = $pw_require_lowercase, \
pw_require_digits = $pw_require_digits, \
pw_require_symbols = $pw_require_symbols, \
pw_history_count = $pw_history_count, \
pw_hibp_check = $pw_hibp_check, \
mfa_enforced = $mfa_enforced, \
mfa_challenge_lifetime = $mfa_challenge_lifetime, \
lockout_max_attempts = $lockout_max_attempts, \
lockout_duration = $lockout_duration, \
lockout_backoff = $lockout_backoff, \
lockout_max_duration = $lockout_max_duration, \
token_access_lifetime = $token_access_lifetime, \
token_refresh_lifetime = $token_refresh_lifetime, \
email_verification_required = $email_verification_required, \
email_grace_period_hours = $email_grace_period_hours, \
cert_default_validity = $cert_default_validity, \
cert_max_validity = $cert_max_validity, \
cert_server_allowed_names = $cert_server_allowed_names, \
notif_admin_enabled = $notif_admin_enabled, \
opaque_mode = $opaque_mode, \
opaque_suite = $opaque_suite, \
opaque_ksf = $opaque_ksf, \
privacy_deletion_grace_days = $privacy_deletion_grace_days, \
webauthn_user_verification = $webauthn_user_verification, \
oidc_sensitive_scopes_enabled = $oidc_sensitive_scopes_enabled, \
oidc_default_locale = $oidc_default_locale, \
oidc_dynamic_registration = $oidc_dynamic_registration, \
oidc_dcr_allowed_scopes = $oidc_dcr_allowed_scopes, \
oidc_dcr_allowed_redirect_hosts = $oidc_dcr_allowed_redirect_hosts, \
oidc_external_client_allowed_resources = $oidc_external_client_allowed_resources, \
oidc_dcr_max_clients = $oidc_dcr_max_clients, \
oidc_dcr_unused_client_ttl_days = $oidc_dcr_unused_client_ttl_days, \
oidc_cimd_json = $oidc_cimd_json, \
oidc_saml_idp_enabled = $oidc_saml_idp_enabled, \
oidc_ssf_enabled = $oidc_ssf_enabled, \
oauth2_refresh_reuse_response = $oauth2_refresh_reuse_response, \
overrides_json = $overrides_json";

const SELECT_WITH_ID: &str = "\
SELECT meta::id(id) AS record_id, * \
FROM security_settings \
WHERE scope = $scope AND scope_id = $scope_id";

// -----------------------------------------------------------------------
// Repository
// -----------------------------------------------------------------------

/// SurrealDB implementation of the settings repository.
#[derive(Clone)]
pub struct SurrealSettingsRepository<C: Connection> {
    db: DbHandle<C>,
    /// What an organization without a saved row gets.
    defaults: Arc<SetOrgSettings>,
}

impl<C: Connection> SurrealSettingsRepository<C> {
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        let db = db.into();
        Self {
            db,
            defaults: Arc::new(system_defaults()),
        }
    }

    /// Serve `defaults` to an organization that has saved no settings, in place
    /// of [`system_defaults`]: the server builds them from its configuration,
    /// and every reader of a deployment must get the same ones.
    #[must_use]
    pub fn with_deployment_defaults(mut self, defaults: SetOrgSettings) -> Self {
        self.defaults = Arc::new(defaults);
        self
    }

    /// What an organization without a saved row gets.
    pub fn deployment_defaults(&self) -> &SetOrgSettings {
        &self.defaults
    }

    /// Bind all settings fields from a SecuritySettings onto a query.
    ///
    /// `overrides_json` is `Some(json)` for tenant rows (sparse override mask
    /// for CQ-B03 propagation) and `None` for org rows.
    fn bind_settings(
        &self,
        settings: &SecuritySettings,
        overrides_json: Option<String>,
    ) -> Vec<(&'static str, BindValue)> {
        let mut bindings = vec![
            ("scope", BindValue::Str(settings.scope.to_string())),
            ("scope_id", BindValue::Str(settings.scope_id.to_string())),
            (
                "pw_min_length",
                BindValue::U32(settings.password.min_length),
            ),
            (
                "pw_require_uppercase",
                BindValue::Bool(settings.password.require_uppercase),
            ),
            (
                "pw_require_lowercase",
                BindValue::Bool(settings.password.require_lowercase),
            ),
            (
                "pw_require_digits",
                BindValue::Bool(settings.password.require_digits),
            ),
            (
                "pw_require_symbols",
                BindValue::Bool(settings.password.require_symbols),
            ),
            (
                "pw_history_count",
                BindValue::U32(settings.password.password_history_count),
            ),
            (
                "pw_hibp_check",
                BindValue::Bool(settings.password.hibp_check_enabled),
            ),
            ("mfa_enforced", BindValue::Bool(settings.mfa.mfa_enforced)),
            (
                "mfa_challenge_lifetime",
                BindValue::U64(settings.mfa.mfa_challenge_lifetime_secs),
            ),
            (
                "lockout_max_attempts",
                BindValue::U32(settings.lockout.max_failed_login_attempts),
            ),
            (
                "lockout_duration",
                BindValue::U64(settings.lockout.lockout_duration_secs),
            ),
            (
                "lockout_backoff",
                BindValue::F64(settings.lockout.lockout_backoff_multiplier),
            ),
            (
                "lockout_max_duration",
                BindValue::U64(settings.lockout.max_lockout_duration_secs),
            ),
            (
                "token_access_lifetime",
                BindValue::U64(settings.token.access_token_lifetime_secs),
            ),
            (
                "token_refresh_lifetime",
                BindValue::U64(settings.token.refresh_token_lifetime_secs),
            ),
            (
                "email_verification_required",
                BindValue::Bool(settings.email.email_verification_required),
            ),
            (
                "email_grace_period_hours",
                BindValue::U32(settings.email.email_verification_grace_period_hours),
            ),
            (
                "cert_default_validity",
                BindValue::U32(settings.certificate.default_cert_validity_days),
            ),
            (
                "cert_max_validity",
                BindValue::U32(settings.certificate.max_cert_validity_days),
            ),
            (
                "cert_server_allowed_names",
                BindValue::StrList(settings.certificate.server_cert_allowed_names.clone()),
            ),
            (
                "notif_admin_enabled",
                BindValue::Bool(settings.notification.admin_notifications_enabled),
            ),
        ];
        bindings.push((
            "opaque_mode",
            BindValue::Str(settings.opaque.opaque_mode.to_string()),
        ));
        bindings.push((
            "opaque_suite",
            BindValue::Str(settings.opaque.opaque_suite.to_string()),
        ));
        bindings.push((
            "opaque_ksf",
            BindValue::Str(settings.opaque.opaque_ksf.to_string()),
        ));
        bindings.push((
            "privacy_deletion_grace_days",
            BindValue::U32(settings.privacy.deletion_grace_period_days),
        ));
        bindings.push((
            "webauthn_user_verification",
            BindValue::Str(settings.webauthn.webauthn_user_verification.to_string()),
        ));
        // W7 / X7 G8. `Bool` rather than an `Option`: the effective settings
        // this function writes are already fully resolved, so "off" is a
        // decision the row records rather than an absence a reader has to
        // interpret.
        bindings.push((
            "oidc_sensitive_scopes_enabled",
            BindValue::Bool(settings.oidc.sensitive_scopes_enabled),
        ));
        bindings.push((
            "oidc_default_locale",
            BindValue::OptionStr(settings.oidc.default_locale.clone()),
        ));
        // T21.4. Fully-resolved values, as the two OIDC bindings above: the
        // row records a decision rather than an absence, so nothing reading it
        // back has to decide what an empty column meant.
        bindings.push((
            "oidc_dynamic_registration",
            BindValue::Str(settings.oidc.dynamic_registration.as_str().to_owned()),
        ));
        bindings.push((
            "oidc_dcr_allowed_scopes",
            BindValue::StrList(settings.oidc.dcr_allowed_scopes.clone()),
        ));
        bindings.push((
            "oidc_dcr_allowed_redirect_hosts",
            BindValue::StrList(settings.oidc.dcr_allowed_redirect_hosts.clone()),
        ));
        bindings.push((
            "oidc_external_client_allowed_resources",
            BindValue::StrList(settings.oidc.external_client_allowed_resources.clone()),
        ));
        bindings.push((
            "oidc_dcr_max_clients",
            BindValue::U32(settings.oidc.dcr_max_clients),
        ));
        bindings.push((
            "oidc_dcr_unused_client_ttl_days",
            BindValue::U32(settings.oidc.dcr_unused_client_ttl_days),
        ));
        // T21.5 — the nine-field posture as one JSON column, always written
        // (never `None` on a row this build wrote), so a reader never has to
        // distinguish "no CIMD decision" from "CIMD off": both are the
        // serialised default. Serialisation of a plain struct of scalars and
        // string lists cannot fail; if it somehow did, the column is written
        // absent, which reads back as the default — the same closed posture.
        bindings.push((
            "oidc_cimd_json",
            BindValue::OptionStr(serde_json::to_string(&settings.oidc.cimd).ok()),
        ));
        // G-2 / D-20 — fully resolved, like the other OIDC bindings.
        bindings.push((
            "oidc_saml_idp_enabled",
            BindValue::Bool(settings.oidc.saml_idp_enabled),
        ));
        // G-5 / D-45 — fully resolved, like the SAML switch.
        bindings.push((
            "oidc_ssf_enabled",
            BindValue::Bool(settings.oidc.ssf_enabled),
        ));
        // G-C (#818) — fully resolved, always written.
        bindings.push((
            "oauth2_refresh_reuse_response",
            BindValue::Str(settings.oauth2.refresh_reuse_response.as_str().to_owned()),
        ));
        bindings.push(("overrides_json", BindValue::OptionStr(overrides_json)));
        bindings
    }

    /// Look up the organization_id for a tenant from the tenant table.
    ///
    /// A tombstoned tenant (#523) is `NotFound`, as from the tenant repository:
    /// its overrides can be neither read nor written while it waits for the
    /// purge.
    async fn lookup_org_id(&self, tenant_id: Uuid) -> Result<Uuid, DbError> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT organization_id FROM tenant \
                 WHERE meta::id(id) = $tenant_id AND deleted_at = NONE",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<TenantOrgRow> = result.take(0).map_err(DbError::from)?;
        let row = rows.into_iter().next().ok_or_else(|| DbError::NotFound {
            entity: "tenant".into(),
            id: tenant_id.to_string(),
        })?;

        Uuid::parse_str(&row.organization_id)
            .map_err(|e| DbError::Migration(format!("invalid org UUID: {e}")))
    }

    /// Fetch a settings row by scope and scope_id.
    async fn fetch_row(
        &self,
        scope: &str,
        scope_id: &str,
    ) -> Result<Option<SecuritySettings>, DbError> {
        let mut result = self
            .db
            .current()
            .query(SELECT_WITH_ID)
            .bind(("scope", scope.to_string()))
            .bind(("scope_id", scope_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<SettingsRowWithId> = result.take(0).map_err(DbError::from)?;
        match rows.into_iter().next() {
            Some(row) => Ok(Some(row.try_into_security_settings()?)),
            None => Ok(None),
        }
    }

    /// Fetch a settings row, returning both the resolved `SecuritySettings`
    /// and the raw `overrides_json` string (CQ-B03).
    async fn fetch_row_with_overrides(
        &self,
        scope: &str,
        scope_id: &str,
    ) -> Result<Option<(SecuritySettings, Option<String>)>, DbError> {
        let mut result = self
            .db
            .current()
            .query(SELECT_WITH_ID)
            .bind(("scope", scope.to_string()))
            .bind(("scope_id", scope_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<SettingsRowWithId> = result.take(0).map_err(DbError::from)?;
        match rows.into_iter().next() {
            Some(row) => {
                let overrides_json = row.overrides_json.clone();
                Ok(Some((row.try_into_security_settings()?, overrides_json)))
            }
            None => Ok(None),
        }
    }

    /// Upsert a complete settings row. Reuses the existing record ID
    /// and preserves `created_at` when a row already exists (UPDATE).
    /// Creates a new row otherwise (CREATE).
    ///
    /// `overrides_json` is `Some(json)` for tenant rows (sparse override mask,
    /// CQ-B03) and `None` for org rows.
    async fn upsert(
        &self,
        settings: &SecuritySettings,
        overrides_json: Option<String>,
    ) -> Result<SecuritySettings, DbError> {
        self.upsert_once(settings, overrides_json, None)
            .await
            .map_err(|fail| match fail {
                TxFail::Db(e) => e,
                // Only a claimed write refuses; an unclaimed one has nothing
                // to compare.
                TxFail::Refused(e) => DbError::Migration(e.to_string()),
            })
    }

    /// [`Self::upsert`] behind the opaque/directory claims (item 10 of the
    /// 1.1.0 atomicity audit; `repository/opaque_directory.rs`), retried on an
    /// engine conflict — after which the compare fails and the answer is
    /// `Conflict`.
    async fn upsert_claimed(
        &self,
        settings: &SecuritySettings,
        overrides_json: Option<String>,
        claims: &[OpaqueDirectoryClaim],
        org_id: Option<Uuid>,
    ) -> AxiamResult<SecuritySettings> {
        retry_on_write_conflict(|| {
            self.upsert_once(settings, overrides_json.clone(), Some((claims, org_id)))
        })
        .await
        .map_err(AxiamError::from)
    }

    /// One attempt at an upsert, opened by the claims when there are any
    /// (`org_id` set: also refuse a live tenant of that organization the
    /// claims do not name).
    async fn upsert_once(
        &self,
        settings: &SecuritySettings,
        overrides_json: Option<String>,
        claimed: Option<(&[OpaqueDirectoryClaim], Option<Uuid>)>,
    ) -> Result<SecuritySettings, TxFail> {
        // Use a deterministic record ID derived from (scope, scope_id) so
        // that concurrent requests for the same key converge on the same
        // row.  UPDATE on a deterministic ID is a single-statement upsert
        // that is safe under concurrency (no read-then-create race).
        let scope_str = settings.scope.to_string();
        let scope_id_str = settings.scope_id.to_string();
        let deterministic_id = Uuid::new_v5(
            &Uuid::NAMESPACE_OID,
            format!("{scope_str}:{scope_id_str}").as_bytes(),
        );
        let id_str = deterministic_id.to_string();

        // UPSERT: single statement — creates the row if it doesn't
        // exist, updates it otherwise. Timestamps are handled inline:
        // `created_at` is only set on initial creation via
        // `time::now()` default, and `updated_at` is always refreshed.
        let upsert = format!(
            "UPSERT type::record('security_settings', $id) SET \
             {SETTINGS_FIELDS}, \
             created_at = created_at OR time::now(), \
             updated_at = time::now()",
        );
        // Claimed: BEGIN=0, the claim's slots, UPSERT, COMMIT. Unclaimed: the
        // UPSERT alone, slot 0.
        let (query, row_slot) = match claimed {
            Some((_, org_id)) => {
                let org_scoped = org_id.is_some();
                (
                    format!(
                        "BEGIN TRANSACTION; {claim}{upsert}; COMMIT TRANSACTION",
                        claim = opaque_directory::claim_statement(org_scoped),
                    ),
                    1 + opaque_directory::claim_slots(org_scoped),
                )
            }
            None => (upsert, 0),
        };

        let bindings = self.bind_settings(settings, overrides_json);
        let db = self.db.current();
        let mut builder = db.query(&query).bind(("id", id_str.clone()));
        if let Some((claims, org_id)) = claimed {
            builder = builder
                .bind(("opaque_claims", opaque_directory::bind_claims(claims)))
                .bind(("org_id", org_id.map(|o| o.to_string())));
        }
        for (name, value) in bindings {
            builder = match value {
                BindValue::Str(v) => builder.bind((name, v)),
                BindValue::OptionStr(v) => builder.bind((name, v)),
                BindValue::StrList(v) => builder.bind((name, v)),
                BindValue::Bool(v) => builder.bind((name, v)),
                BindValue::U32(v) => builder.bind((name, v)),
                BindValue::U64(v) => builder.bind((name, v)),
                BindValue::F64(v) => builder.bind((name, v)),
            };
        }

        let mut result = builder.await.map_err(DbError::from)?;
        if claimed.is_some() {
            opaque_directory::outcome(result.take_errors(), "security_settings")?;
        } else {
            result = result
                .check()
                .map_err(|e| DbError::Migration(e.to_string()))?;
        }

        let rows: Vec<SettingsRow> = result.take(row_slot).map_err(DbError::from)?;
        let row = rows.into_iter().next().ok_or_else(|| DbError::NotFound {
            entity: "security_settings".into(),
            id: id_str,
        })?;

        Ok(SecuritySettings {
            id: deterministic_id,
            scope: settings.scope,
            scope_id: settings.scope_id,
            password: PasswordPolicy {
                min_length: row.pw_min_length,
                require_uppercase: row.pw_require_uppercase,
                require_lowercase: row.pw_require_lowercase,
                require_digits: row.pw_require_digits,
                require_symbols: row.pw_require_symbols,
                password_history_count: row.pw_history_count,
                hibp_check_enabled: row.pw_hibp_check,
            },
            mfa: MfaPolicy {
                mfa_enforced: row.mfa_enforced,
                mfa_challenge_lifetime_secs: row.mfa_challenge_lifetime,
            },
            lockout: LockoutPolicy {
                max_failed_login_attempts: row.lockout_max_attempts.max(1),
                lockout_duration_secs: row.lockout_duration,
                lockout_backoff_multiplier: row.lockout_backoff,
                max_lockout_duration_secs: row.lockout_max_duration,
            },
            token: TokenPolicy {
                access_token_lifetime_secs: row.token_access_lifetime,
                refresh_token_lifetime_secs: row.token_refresh_lifetime,
            },
            email: EmailVerificationPolicy {
                email_verification_required: row.email_verification_required,
                email_verification_grace_period_hours: row.email_grace_period_hours,
            },
            certificate: CertificatePolicy {
                default_cert_validity_days: row.cert_default_validity,
                max_cert_validity_days: row.cert_max_validity,
                server_cert_allowed_names: row.cert_server_allowed_names.unwrap_or_default(),
            },
            notification: NotificationPolicy {
                admin_notifications_enabled: row.notif_admin_enabled,
            },
            opaque: decode_opaque(
                row.opaque_mode.as_deref(),
                row.opaque_suite.as_deref(),
                row.opaque_ksf.as_deref(),
            ),
            privacy: decode_privacy(row.privacy_deletion_grace_days),
            webauthn: decode_webauthn(row.webauthn_user_verification.as_deref()),
            oidc: decode_oidc(
                row.oidc_sensitive_scopes_enabled,
                row.oidc_default_locale.as_deref(),
                StoredDcrColumns {
                    mode: row.oidc_dynamic_registration.as_deref(),
                    allowed_scopes: row.oidc_dcr_allowed_scopes.clone(),
                    allowed_redirect_hosts: row.oidc_dcr_allowed_redirect_hosts.clone(),
                    external_client_allowed_resources: row
                        .oidc_external_client_allowed_resources
                        .clone(),
                    max_clients: row.oidc_dcr_max_clients,
                    unused_client_ttl_days: row.oidc_dcr_unused_client_ttl_days,
                },
                row.oidc_cimd_json.as_deref(),
                row.oidc_saml_idp_enabled,
                row.oidc_ssf_enabled,
            ),
            oauth2: decode_oauth2(row.oauth2_refresh_reuse_response.as_deref()),
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

/// Helper enum to avoid Box<dyn> for query bindings.
enum BindValue {
    Str(String),
    OptionStr(Option<String>),
    /// T21.4 — the three dynamic-registration allow-lists. A `Vec<String>`
    /// rather than a JSON string so the column is an array SurrealDB can read
    /// back as one, matching `oauth2_client.allowed_resources` next door.
    StrList(Vec<String>),
    Bool(bool),
    U32(u32),
    U64(u64),
    F64(f64),
}

/// Row for looking up a tenant's organization_id.
#[derive(Debug, SurrealValue)]
struct TenantOrgRow {
    organization_id: String,
}

impl<C: Connection> SettingsRepository for SurrealSettingsRepository<C> {
    async fn get_org_settings(&self, org_id: Uuid) -> AxiamResult<SecuritySettings> {
        match self.fetch_row("org", &org_id.to_string()).await? {
            Some(s) => Ok(s),
            None => {
                // Return the deployment's defaults with a deterministic ID and
                // stable timestamps so clients see consistent values
                // across reads (no row persisted yet).
                let deterministic_id =
                    Uuid::new_v5(&Uuid::NAMESPACE_OID, format!("org:{org_id}").as_bytes());
                let mut settings =
                    settings_from_org_input(deterministic_id, org_id, &self.defaults);
                settings.created_at = DateTime::<Utc>::UNIX_EPOCH;
                settings.updated_at = DateTime::<Utc>::UNIX_EPOCH;
                Ok(settings)
            }
        }
    }

    async fn set_org_settings(
        &self,
        org_id: Uuid,
        input: SetOrgSettings,
    ) -> AxiamResult<SecuritySettings> {
        // ID will be determined by upsert (reuses existing or generates new).
        // Org rows carry no overrides_json (None = org-scope row).
        let settings = settings_from_org_input(Uuid::nil(), org_id, &input);
        let result = self.upsert(&settings, None).await?;
        Ok(result)
    }

    async fn get_tenant_override(
        &self,
        tenant_id: Uuid,
    ) -> AxiamResult<Option<TenantSettingsOverride>> {
        // Always look up the org so we can fall back to diff-against-org
        // for pre-V16 rows (no overrides_json present).
        let org_id = self.lookup_org_id(tenant_id).await?;
        let org = self.get_org_settings(org_id).await?;

        match self
            .fetch_row_with_overrides("tenant", &tenant_id.to_string())
            .await?
        {
            None => Ok(None),
            Some((tenant_settings, overrides_json_opt)) => {
                let overrides = if let Some(ref json) = overrides_json_opt {
                    // V16+ row: return the stored sparse mask directly.
                    decode_overrides(json)
                        .unwrap_or_else(|_| diff_against_org(&org, &tenant_settings))
                } else {
                    // Pre-V16 row: compute from diff.
                    diff_against_org(&org, &tenant_settings)
                };
                Ok(Some(overrides))
            }
        }
    }

    /// Store tenant settings as a sparse override (CQ-B03/SEC-033).
    ///
    /// Diffs the supplied merged `settings` against the current org baseline
    /// so that only genuinely overridden fields are persisted in the
    /// `overrides_json` column.  `get_effective_settings` reads from
    /// `overrides_json` at read time, so a later org baseline change
    /// propagates to any field the tenant did not explicitly override.
    async fn store_effective_tenant_settings(
        &self,
        tenant_id: Uuid,
        settings: SecuritySettings,
    ) -> AxiamResult<SecuritySettings> {
        // Look up the current org baseline so we can isolate the true overrides.
        let org_id = self.lookup_org_id(tenant_id).await?;
        let org = self.get_org_settings(org_id).await?;

        // Compute only the fields that genuinely differ from the org baseline.
        let sparse_overrides = diff_against_org(&org, &settings);

        // Persist the sparse override mask alongside the merged row.
        let overrides_json = serde_json::to_string(&sparse_overrides)
            .map_err(|e| DbError::Migration(format!("failed to serialize overrides: {e}")))?;

        // Re-merge to produce the canonical stored row.  The `overrides_json`
        // column preserves which fields were explicitly set so that
        // `get_effective_settings` can distinguish intent from inheritance.
        let merged = effective_settings(&org, &sparse_overrides, tenant_id, settings.id);

        let result = self.upsert(&merged, Some(overrides_json)).await?;
        Ok(result)
    }

    async fn set_tenant_override(
        &self,
        tenant_id: Uuid,
        input: SetTenantOverride,
    ) -> AxiamResult<TenantSettingsOverride> {
        // Look up the tenant's org_id to fetch the org baseline.
        let org_id = self.lookup_org_id(tenant_id).await?;
        let org = self.get_org_settings(org_id).await?;

        // Persist the sparse override mask (CQ-B03) so that a later org
        // baseline change propagates to fields the tenant did not override.
        let overrides_json = serde_json::to_string(&input)
            .map_err(|e| DbError::Migration(format!("failed to serialize overrides: {e}")))?;

        // Merge org baseline + overrides into a complete tenant row to be
        // stored; the full merged values populate all required schema fields.
        let merged = effective_settings(&org, &input, tenant_id, Uuid::nil());

        self.upsert(&merged, Some(overrides_json)).await?;
        // Return the sparse diff against the org baseline so the caller sees
        // only the explicitly-set overrides (not inherited values).
        Ok(diff_against_org(&org, &merged))
    }

    async fn delete_tenant_override(&self, tenant_id: Uuid) -> AxiamResult<()> {
        self.db
            .current()
            .query(
                "DELETE security_settings WHERE scope = 'tenant' \
                 AND scope_id = $scope_id",
            )
            .bind(("scope_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;
        Ok(())
    }

    async fn get_effective_settings(
        &self,
        org_id: Uuid,
        tenant_id: Uuid,
    ) -> AxiamResult<SecuritySettings> {
        let org = self.get_org_settings(org_id).await?;

        // If there is a stored tenant row, resolve effective settings by
        // merging the current org baseline with the tenant's sparse overrides.
        // The sparse overrides are stored in `overrides_json` (V16, CQ-B03).
        // For rows written before V16 we fall back to diff-against-org for
        // backward compatibility.
        if let Some((tenant_row, overrides_json_opt)) = self
            .fetch_row_with_overrides("tenant", &tenant_id.to_string())
            .await?
        {
            let mut overrides: TenantSettingsOverride = if let Some(ref json) = overrides_json_opt {
                // V16+ row: use the stored sparse override mask directly so
                // that fields the tenant did NOT override pick up the current
                // org baseline (CQ-B03).
                decode_overrides(json).unwrap_or_else(|_| diff_against_org(&org, &tenant_row))
            } else {
                // Pre-V16 row: fall back to diff-against-org.  This may
                // produce stale results until the row is next written through
                // `set_tenant_override` or `store_effective_tenant_settings`.
                diff_against_org(&org, &tenant_row)
            };

            // A tenant may only ever tighten. `validate_tenant_override`
            // enforces that when an override is written; this enforces it when
            // one is READ, which is the half that was missing.
            //
            // An organization baseline is not a constant. Raising `min_length`,
            // or moving `opaque_mode` from `disabled` to `required`, left every
            // tenant that had ever written an override for that field sitting
            // below the new floor — indefinitely, and invisibly: the
            // organization row said the control was on, tenants without an
            // override did inherit it, and only the ones that had visited their
            // own settings page quietly did not.
            //
            // Clamping here rather than only at write time also covers the rows
            // no write path will revisit: pre-V16 rows resolved by
            // `diff_against_org`, and anything a migration or bulk import wrote
            // directly. The effective policy cannot be weaker than the
            // organization's, whatever is stored.
            let cleared = clamp_overrides_to_org(&org, &mut overrides);
            if !cleared.is_empty() {
                tracing::debug!(
                    target: "axiam::settings",
                    tenant_id = %tenant_id,
                    fields = ?cleared,
                    "tenant overrides weaker than the org baseline were ignored"
                );
            }

            let mut merged = effective_settings(&org, &overrides, tenant_id, tenant_row.id);
            // Preserve the persisted timestamps rather than using
            // Utc::now() from the merge function.
            merged.created_at = tenant_row.created_at;
            merged.updated_at = tenant_row.updated_at;
            return Ok(merged);
        }

        // No tenant row — org settings (or system defaults) apply.
        // Re-scope as tenant so callers always receive a tenant-scoped
        // result with a stable deterministic ID and sentinel timestamps
        // (epoch = "never explicitly configured").
        let deterministic_id = Uuid::new_v5(
            &Uuid::NAMESPACE_OID,
            format!("tenant:{tenant_id}").as_bytes(),
        );
        Ok(SecuritySettings {
            id: deterministic_id,
            scope: SettingsScope::Tenant,
            scope_id: tenant_id,
            created_at: DateTime::<Utc>::UNIX_EPOCH,
            updated_at: DateTime::<Utc>::UNIX_EPOCH,
            ..org
        })
    }
}

impl<C: Connection> SurrealSettingsRepository<C> {
    /// Give the organization rows that schema v168 marked this deployment's
    /// lifetimes and grace period, and clear the mark; returns how many (TA-67).
    /// The server runs it at every start, and finds work only after the upgrade.
    ///
    /// A value is only raised: a lower server value already bounds what is in
    /// effect, and lowering the row would drop tenant overrides that were
    /// allowed under it. A row saved since the migration is left alone. The one
    /// statement changes value and mark together, so a crash or a second replica
    /// finds the row either done or still to do.
    pub async fn adopt_deployment_lifetimes(&self) -> AxiamResult<usize> {
        let defaults = &self.defaults;
        let mut result = retry_on_write_conflict(|| async {
            self.db
                .current()
                .query(
                    "UPDATE security_settings SET \
                     token_access_lifetime = math::max([token_access_lifetime, $access_secs]), \
                     token_refresh_lifetime = math::max([token_refresh_lifetime, $refresh_secs]), \
                     mfa_challenge_lifetime = math::max([mfa_challenge_lifetime, $mfa_secs]), \
                     email_grace_period_hours = math::max([email_grace_period_hours, $grace_hours]), \
                     adopt_deployment_lifetimes = NONE \
                     WHERE adopt_deployment_lifetimes = true \
                     AND updated_at - created_at < 1ms \
                     RETURN VALUE scope_id",
                )
                .bind(("access_secs", defaults.access_token_lifetime_secs))
                .bind(("refresh_secs", defaults.refresh_token_lifetime_secs))
                .bind(("mfa_secs", defaults.mfa_challenge_lifetime_secs))
                .bind(("grace_hours", defaults.email_verification_grace_period_hours))
                .await?
                .check()
        })
        .await
        .map_err(DbError::from)?;
        let adopted: Vec<String> = result.take(0).map_err(DbError::from)?;
        Ok(adopted.len())
    }
}

// -----------------------------------------------------------------------
// Claimed writes — an enabled directory and `required` never coexist
// (item 10 of the 1.1.0 atomicity audit; `repository/opaque_directory.rs`)
// -----------------------------------------------------------------------

impl<C: Connection> SurrealSettingsRepository<C> {
    /// The claim a write that would make `tenant_id`'s effective `opaque_mode`
    /// `required` — or a directory save that would leave the tenant's
    /// directory enabled — reads first, before the read its rule decides on.
    /// `NotFound` when the tenant does not exist.
    pub async fn opaque_directory_claim(
        &self,
        tenant_id: Uuid,
    ) -> AxiamResult<OpaqueDirectoryClaim> {
        let mut result = self
            .db
            .current()
            .query(opaque_directory::READ_ONE)
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;
        let rows: Vec<opaque_directory::ClaimRow> = result.take(0).map_err(DbError::from)?;
        let row = rows.into_iter().next().ok_or_else(|| DbError::NotFound {
            entity: "tenant".into(),
            id: tenant_id.to_string(),
        })?;
        Ok(row.into_claim()?)
    }

    /// The claims an organization baseline of `required` reads first: one per
    /// live tenant of the organization.
    pub async fn opaque_directory_claims(
        &self,
        org_id: Uuid,
    ) -> AxiamResult<Vec<OpaqueDirectoryClaim>> {
        let mut result = self
            .db
            .current()
            .query(opaque_directory::READ_ORG)
            .bind(("org_id", org_id.to_string()))
            .await
            .map_err(DbError::from)?;
        let rows: Vec<opaque_directory::ClaimRow> = result.take(0).map_err(DbError::from)?;
        Ok(rows
            .into_iter()
            .map(opaque_directory::ClaimRow::into_claim)
            .collect::<Result<Vec<_>, _>>()?)
    }

    /// [`SettingsRepository::set_org_settings`] under the organization's
    /// claims ([`Self::opaque_directory_claims`]): `Conflict` when any tenant's
    /// epoch moved since the read, or the organization holds a live tenant the
    /// claims do not name.
    pub async fn set_org_settings_claimed(
        &self,
        org_id: Uuid,
        input: SetOrgSettings,
        claims: &[OpaqueDirectoryClaim],
    ) -> AxiamResult<SecuritySettings> {
        let settings = settings_from_org_input(Uuid::nil(), org_id, &input);
        self.upsert_claimed(&settings, None, claims, Some(org_id))
            .await
    }

    /// [`SettingsRepository::store_effective_tenant_settings`] under the
    /// tenant's claim: `Conflict` when its epoch moved since the read.
    pub async fn store_effective_tenant_settings_claimed(
        &self,
        tenant_id: Uuid,
        settings: SecuritySettings,
        claim: OpaqueDirectoryClaim,
    ) -> AxiamResult<SecuritySettings> {
        let org_id = self.lookup_org_id(tenant_id).await?;
        let org = self.get_org_settings(org_id).await?;
        let sparse_overrides = diff_against_org(&org, &settings);
        let overrides_json = serde_json::to_string(&sparse_overrides)
            .map_err(|e| DbError::Migration(format!("failed to serialize overrides: {e}")))?;
        let merged = effective_settings(&org, &sparse_overrides, tenant_id, settings.id);
        self.upsert_claimed(&merged, Some(overrides_json), &[claim], None)
            .await
    }

    /// [`SettingsRepository::set_tenant_override`] under the tenant's claim:
    /// `Conflict` when its epoch moved since the read.
    pub async fn set_tenant_override_claimed(
        &self,
        tenant_id: Uuid,
        input: SetTenantOverride,
        claim: OpaqueDirectoryClaim,
    ) -> AxiamResult<TenantSettingsOverride> {
        let org_id = self.lookup_org_id(tenant_id).await?;
        let org = self.get_org_settings(org_id).await?;
        let overrides_json = serde_json::to_string(&input)
            .map_err(|e| DbError::Migration(format!("failed to serialize overrides: {e}")))?;
        let merged = effective_settings(&org, &input, tenant_id, Uuid::nil());
        self.upsert_claimed(&merged, Some(overrides_json), &[claim], None)
            .await?;
        Ok(diff_against_org(&org, &merged))
    }
}
