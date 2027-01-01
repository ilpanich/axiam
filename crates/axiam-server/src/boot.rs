//! The composition root: everything `main` does after the secrets are resolved
//! and the datastore is migrated.
//!
//! [`serve`] lives in the library, and is generic over the datastore
//! connection, so that a test can compose the whole server — repositories,
//! services, the dispatcher, the REST and gRPC listeners — over the embedded
//! in-memory engine and drive it over HTTP, with no broker and no datastore
//! server (G-8, T23.8.1). `main` calls it with the HTTP engine.
//!
//! What `serve` takes is what a running server has by then: the resolved
//! [`AppConfig`] (secrets included, which is why they are fields rather than
//! reads from a provider here) and a migrated pool. Process-wide installs that
//! must happen exactly once — the tracing subscriber, the rustls provider, the
//! client-secret hasher — stay with the caller.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use actix_web::{App, HttpServer, web};
use axiam_amqp::{
    AmqpConfig, AmqpManager, MailOutboundPublisher, OutboundDeliverers, OutboundRetryConfig,
};
use axiam_api_grpc::{GrpcConfig, start_grpc_server};
use axiam_api_rest::middleware::request_span::RedactingRootSpanBuilder;
use axiam_api_rest::middleware::security_headers::SecurityHeadersMiddleware;
use axiam_api_rest::state::AppState;
use axiam_api_rest::state::bundles;
use axiam_api_rest::{
    HealthChecker, RateLimitConfig, RouteOptions, ServerConfig, build_cors, health_routes,
    openapi_routes, register_api_v1_routes_with,
};
use axiam_audit::{AuditMiddleware, DEAD_LETTER_FILE_ENV, DeadLetterWriter};
use axiam_auth::config::AuthConfig;
use axiam_auth::{
    AttestationCaCache, AuthService, EmailVerificationService, MfaMethodService,
    PasswordResetService, WebauthnService,
};
use axiam_core::at_rest::{AtRestFormat, AtRestKeyring};
use axiam_core::models::deployment::DeploymentProfile;
use axiam_core::outbound::OutboundKind;
use axiam_core::repository::ServiceAccountRepository;
use axiam_db::attestation_metadata_source::MdsAttestationMetadataSource;
use axiam_db::{
    DbConfig, SurrealAccountDeletionRepository, SurrealAccountLockReportRepository,
    SurrealAmqpNonceRepository, SurrealAssertionReplayRepository, SurrealAuditLogRepository,
    SurrealAuthorizationCodeRepository, SurrealCaCertificateRepository,
    SurrealCertificateRepository, SurrealDeviceGrantRepository, SurrealEmailConfigRepository,
    SurrealEmailTemplateRepository, SurrealEmailVerificationTokenRepository,
    SurrealErasureProofRepository, SurrealExportJobRepository, SurrealFederationConfigRepository,
    SurrealFederationLinkRepository, SurrealFederationLoginStateRepository, SurrealGroupRepository,
    SurrealMdsRepository, SurrealNotificationRuleRepository, SurrealOAuth2ClientRepository,
    SurrealOrganizationRepository, SurrealPasswordHistoryRepository,
    SurrealPasswordResetTokenRepository, SurrealPermissionRepository, SurrealPgpKeyRepository,
    SurrealProofReplayRepository, SurrealPushedAuthRequestRepository, SurrealReactorRepository,
    SurrealRefreshTokenRepository, SurrealResourceRepository, SurrealRoleRepository,
    SurrealScimTokenRepository, SurrealScopeRepository, SurrealServiceAccountRepository,
    SurrealSessionClientRepository, SurrealSessionRepository, SurrealSettingsRepository,
    SurrealSsoHandoffCodeRepository, SurrealTenantRepository, SurrealUserRepository,
    SurrealWebauthnAttestationPolicyRepository, SurrealWebauthnCredentialRepository,
    SurrealWebhookRepository,
};
use axiam_federation::jwks_cache::JwksCache;
use axiam_federation::oidc::OidcFederationService;
#[cfg(feature = "saml")]
use axiam_federation::saml::SamlFederationService;
use axiam_oauth2::authorize::AuthorizeService;
use axiam_oauth2::device_service::DeviceAuthorizationService;
use axiam_oauth2::jwks_cache::JwksCache as Oauth2JwksCache;
use axiam_oauth2::par::ParService;
use axiam_oauth2::token::TokenService;
use axiam_oauth2::token_exchange::TokenExchangeService;
use axiam_pki::{CaService, CertService, DeviceAuthService, PgpService, PkiConfig};
use serde::Deserialize;
use surrealdb::Connection;
use tracing_actix_web::TracingLogger;

use crate::cleanup;
use crate::fatal_stop::{FatalStop, spawn_fatal_stop};
use crate::messaging::{MailTransportPublisher, OutboundTransport};
use crate::mtls_anchors::BundleOwner;
use crate::profile::{self, LeaseTiming, OnLeaseLost};

/// How many passkeys the algorithm backfill (#1106) reads at a time.
const ALGORITHM_BACKFILL_BATCH: u32 = 200;

/// Returns the default cleanup interval in seconds (5 minutes).
fn default_cleanup_interval_secs() -> u64 {
    300
}

/// Default audit retention, in days (T-119). Two years.
///
/// Chosen to be longer than the retention most compliance regimes ask of an
/// access-control audit trail, because the failure modes are asymmetric:
/// keeping records too long is a storage cost and a GDPR data-minimisation
/// argument, while discarding them too early destroys the evidence an incident
/// investigation runs on, irreversibly and silently. A deployment with a
/// shorter lawful basis should shorten it deliberately rather than inherit a
/// default that decided for them.
fn default_audit_retention_days() -> u64 {
    730
}

/// Top-level configuration aggregating all sub-configs.
/// `AXIAM__AUDIT__*` — what reaches the append-only log (T-110).
///
/// Its own struct rather than a flat `audit_minimise` field because the
/// config layer maps `AXIAM__AUDIT__MINIMISE` onto `audit.minimise`, and
/// `AXIAM__AUDIT_RETENTION_DAYS` (single underscore, T-119) is deliberately
/// left where it is — renaming a shipped variable to tidy a namespace is a
/// breaking change for every deployment that sets it.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
pub struct AuditCollectionConfig {
    /// See [`AppConfig::audit`].
    pub minimise: bool,
}

/// How AXIAM's own outgoing TLS connections behave: HTTPS (Vault, identity
/// providers, webhooks, SCIM targets, mail APIs), the broker, LDAP, SMTP and
/// the datastore. The listeners do not read it.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
pub struct OutboundTlsConfig {
    /// `AXIAM__OUTBOUND_TLS__PREFER_STRONGEST_KEX`, off by default (PQ-1): offer
    /// the key-exchange group `SecP384r1MLKEM1024` before `X25519MLKEM768`. A
    /// preference: a peer that lacks it still gets another group. A value that
    /// is not a boolean stops the start.
    pub prefer_strongest_kex: bool,
}

/// Holds raw keys: its `Debug`, below, shows none.
#[derive(Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub db: DbConfig,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub grpc: GrpcConfig,
    #[serde(default)]
    pub authz: axiam_authz::AuthzConfig,
    /// B3: `GET /oauth2/jwks` HTTP caching config (currently just the
    /// `Cache-Control` max-age). Configured via `AXIAM__OAUTH2__*` env vars,
    /// e.g. `AXIAM__OAUTH2__JWKS_CACHE_MAX_AGE_SECS`.
    #[serde(default)]
    pub oauth2: axiam_oauth2::jwks_cache::JwksCacheConfig,
    #[serde(default)]
    pub amqp: AmqpConfig,
    /// The outgoing TLS connections. `main` reads it before it installs the
    /// process-wide rustls provider, which cannot be replaced afterwards.
    #[serde(default)]
    pub outbound_tls: OutboundTlsConfig,
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    /// How often (in seconds) the background cleanup task sweeps expired rows.
    /// Configurable via `AXIAM__SERVER__CLEANUP_INTERVAL_SECS`. Bounded to
    /// `60..=3600` at startup (T-04-35).
    #[serde(default = "default_cleanup_interval_secs")]
    pub cleanup_interval_secs: u64,
    /// How long audit entries are kept, in days (T-119).
    ///
    /// `AXIAM__AUDIT_RETENTION_DAYS`. `0` disables pruning entirely and
    /// restores the previous unbounded-growth behaviour — an explicit opt-out
    /// for deployments that archive out-of-band, not an accident you can fall
    /// into, since the default is [`default_audit_retention_days`].
    #[serde(default = "default_audit_retention_days")]
    pub audit_retention_days: u64,
    /// Whether this deployment minimises what it collects into the audit log
    /// (T-110).
    ///
    /// `AXIAM__AUDIT__MINIMISE`. `false` — today's behaviour — by default,
    /// because turning it on reduces forensic precision and that is a
    /// lawful-basis judgement a deployment must make deliberately rather than
    /// inherit. Deployment-wide and deliberately not per tenant: audit is an
    /// accountability control the deployment relies on *including against a
    /// tenant administrator*, and a tenant-level switch would let a tenant
    /// weaken the evidence used to investigate that tenant.
    ///
    /// Both states are logged at startup, exactly as retention is.
    #[serde(default)]
    pub audit: AuditCollectionConfig,
    /// The user IDs that are deployment operators beside the account created at
    /// bootstrap (H-105): `AXIAM__DEPLOYMENT_OPERATORS`, separated by commas.
    /// An entry that is not a user ID stops the start.
    #[serde(default)]
    pub deployment_operators: axiam_core::models::deployment::DeploymentOperators,
    /// AES-256-GCM key (32 bytes) for encrypting email provider secrets at rest
    /// (D-17). Loaded from `AXIAM__AUTH__EMAIL_ENCRYPTION_KEY` (hex-encoded, 64 chars).
    /// Skipped by serde — populated manually from env at startup.
    #[serde(skip)]
    pub email_encryption_key: Option<[u8; 32]>,
    /// AES-256-GCM key (32 bytes) for encrypting each tenant's directory (LDAP /
    /// Active Directory) bind secret at rest (G-3, D-15). Fetched from the
    /// secret provider as `directory_encryption_key`
    /// (`AXIAM__AUTH__DIRECTORY_ENCRYPTION_KEY` under the default provider).
    ///
    /// **Optional, and never a reason to refuse boot**: absent, the directory
    /// feature is unavailable — saving a directory configuration is refused
    /// with an error naming the key — and everything else is unaffected.
    /// Skipped by serde — populated from the secret provider at startup.
    #[serde(skip)]
    pub directory_encryption_key: Option<[u8; 32]>,
    /// The SAML IdP's pairwise-identifier key (32 bytes, D-22), from the secret
    /// provider as `saml_pairwise_key` (`AXIAM__AUTH__SAML_PAIRWISE_KEY` under
    /// the default provider).
    ///
    /// **Optional, never a reason to refuse boot, and must never rotate**:
    /// absent, a sign-on to a service provider whose `NameID` is the persistent
    /// pairwise identifier is answered `Responder` (an `emailAddress` SP still
    /// works); rotated or lost, every user becomes a new, unknown account at
    /// every such SP. Skipped by serde — populated from the secret provider.
    #[serde(skip)]
    pub saml_pairwise_key: Option<[u8; 32]>,
    /// HMAC-SHA256 pepper (32 bytes) for GDPR audit pseudonymization (D-02).
    /// Loaded from `AXIAM__AUTH__GDPR_PSEUDONYM_PEPPER` (hex-encoded, 64 chars).
    /// Skipped by serde — populated manually from env at startup.
    #[serde(skip)]
    pub gdpr_pseudonym_pepper: Option<[u8; 32]>,
    /// AES-256-GCM key (32 bytes) shared by the PKI custodian, webhook secrets,
    /// SSF push credentials, SCIM targets and CIBA notification credentials
    /// (`pki_encryption_key` from the secret provider). Skipped by serde —
    /// populated from the secret provider at startup, so `serve` takes its
    /// secrets from the configuration it is handed rather than from a provider.
    #[serde(skip)]
    pub pki_encryption_key: Option<[u8; 32]>,
    /// The other `email_encryption_key` of a key change (#1105): it opens what is
    /// stored and never encrypts. As the two below, `None` outside a key change.
    #[serde(skip)]
    pub email_encryption_key_previous: Option<[u8; 32]>,
    /// The other `directory_encryption_key` of a key change.
    #[serde(skip)]
    pub directory_encryption_key_previous: Option<[u8; 32]>,
    /// The other `pki_encryption_key` of a key change.
    #[serde(skip)]
    pub pki_encryption_key_previous: Option<[u8; 32]>,
    /// The keys that sign and verify the audit log (TA-25), from the secret
    /// provider. Without a private one the log is not signed.
    #[serde(skip)]
    pub audit_keys: Arc<axiam_auth::audit_keys::AuditKeys>,
    /// Whether `AXIAM__AUTH__AT_REST_FORMAT` was set. Where it was not,
    /// [`Self::settle_at_rest_format`] decides.
    #[serde(skip)]
    pub at_rest_format_is_set: bool,
}

impl AppConfig {
    /// The keys of [`Self::email_encryption_key`], for a service to keep. Every
    /// store of encrypted values gets its ring from one of these, never from the
    /// key alone, which would leave out the previous key and the format.
    #[must_use]
    pub fn email_keyring(&self) -> Option<AtRestKeyring> {
        self.keyring_of(
            &self.email_encryption_key,
            &self.email_encryption_key_previous,
        )
    }

    /// The keys of [`Self::directory_encryption_key`].
    #[must_use]
    pub fn directory_keyring(&self) -> Option<AtRestKeyring> {
        self.keyring_of(
            &self.directory_encryption_key,
            &self.directory_encryption_key_previous,
        )
    }

    /// The keys of [`Self::pki_encryption_key`].
    #[must_use]
    pub fn pki_keyring(&self) -> Option<AtRestKeyring> {
        self.keyring_of(&self.pki_encryption_key, &self.pki_encryption_key_previous)
    }

    /// The keys of every encrypted field, for `rekey`. The same rings as the
    /// services get.
    #[must_use]
    pub fn rekey_keys(&self) -> axiam_db::repository::RekeyKeys {
        axiam_db::repository::RekeyKeys {
            mfa: self.auth.mfa_keyring(),
            opaque_setup: self.auth.opaque_setup_keyring(),
            pki: self.pki_keyring(),
            federation: self.auth.federation_keyring(),
            email: self.email_keyring(),
            directory: self.directory_keyring(),
        }
    }

    /// The configuration of this process: `config/default.*` below the working
    /// directory, and the `AXIAM__*` environment variables over it.
    ///
    /// # Errors
    ///
    /// A source that cannot be read, or a value its setting does not take.
    pub fn load() -> Result<Self, config::ConfigError> {
        Self::from_sources(
            config::Config::builder()
                .add_source(config::File::with_name("config/default").required(false))
                .add_source(config::Environment::with_prefix("AXIAM").separator("__"))
                .build()?,
        )
    }

    /// The configuration that `sources` hold.
    ///
    /// # Errors
    ///
    /// A value its setting does not take.
    pub fn from_sources(sources: config::Config) -> Result<Self, config::ConfigError> {
        // Blank is unset: the deployment files pass the variable through empty.
        let format_set = sources
            .get_string("auth.at_rest_format")
            .is_ok_and(|value| !value.trim().is_empty());
        let mut config: Self = sources.try_deserialize()?;
        config.at_rest_format_is_set = format_set;
        Ok(config)
    }

    /// The form of stored values where the configuration names none (P-9): what
    /// [`axiam_db::installation_at_rest_format`] recorded when the database was
    /// created, and for an older database the form of 1.8. A configured form
    /// always wins.
    pub fn settle_at_rest_format(&mut self, installation: Option<AtRestFormat>) {
        if !self.at_rest_format_is_set {
            self.auth.at_rest_format = installation.unwrap_or_default();
        }
    }

    /// Read every key that encrypts stored values, and the previous ones.
    ///
    /// # Errors
    ///
    /// The server must not start: a key that cannot be read, or what
    /// [`Self::read_previous_keys`] refuses.
    pub fn read_encryption_keys(
        &mut self,
        provider: &dyn axiam_core::secrets::SecretProvider,
    ) -> axiam_core::error::AxiamResult<()> {
        use axiam_core::secrets as keys;
        self.auth.mfa_encryption_key = provider.get_key(keys::MFA_ENCRYPTION_KEY)?;
        self.auth.federation_encryption_key = provider.get_key(keys::FEDERATION_ENCRYPTION_KEY)?;
        self.auth.opaque_session_key = provider.get_key(keys::OPAQUE_SESSION_KEY)?;
        self.auth.opaque_setup_key = provider.get_key(keys::OPAQUE_SETUP_KEY)?;
        self.email_encryption_key = provider.get_key(keys::EMAIL_ENCRYPTION_KEY)?;
        self.directory_encryption_key = provider.get_key(keys::DIRECTORY_ENCRYPTION_KEY)?;
        // Also seals webhook secrets, SSF push credentials, SCIM targets and
        // CIBA notification credentials.
        self.pki_encryption_key = provider.get_key(keys::PKI_ENCRYPTION_KEY)?;
        self.read_previous_keys(provider)
    }

    /// Read the keys of the audit log's signatures (TA-25).
    ///
    /// # Errors
    ///
    /// The server must not start: a key that cannot be read or is no P-384 key.
    pub fn read_audit_keys(
        &mut self,
        provider: &dyn axiam_core::secrets::SecretProvider,
    ) -> axiam_core::error::AxiamResult<()> {
        use axiam_core::secrets as keys;
        let read = |name| provider.get_secret(name).map(|pem| pem.unwrap_or_default());
        let signing = read(keys::AUDIT_SIGNING_KEY_PEM)?;
        let previous = read(keys::AUDIT_PREVIOUS_PUBLIC_KEYS_PEM)?;
        let found = axiam_auth::audit_keys::AuditKeys::from_pem(&signing, &previous)
            .map_err(axiam_core::error::AxiamError::Internal)?;
        self.audit_keys = Arc::new(found);
        Ok(())
    }

    /// How long audit rows are kept; `None` for ever.
    #[must_use]
    pub fn audit_retention(&self) -> Option<chrono::Duration> {
        // Capped: chrono panics on a nonsense value, and a thousand years is
        // "never" as well.
        (self.audit_retention_days > 0)
            .then(|| chrono::Duration::days(self.audit_retention_days.min(365_000) as i64))
    }

    fn keyring_of(
        &self,
        current: &Option<[u8; 32]>,
        previous: &Option<[u8; 32]>,
    ) -> Option<AtRestKeyring> {
        AtRestKeyring::configured(
            current.as_ref(),
            previous.as_ref(),
            self.auth.at_rest_format,
        )
    }

    /// Read the previous encryption keys (#1105), after the current ones.
    ///
    /// # Errors
    ///
    /// The server must not start: a malformed previous key, or one without its
    /// current key.
    pub fn read_previous_keys(
        &mut self,
        provider: &dyn axiam_core::secrets::SecretProvider,
    ) -> axiam_core::error::AxiamResult<()> {
        use axiam_core::secrets as keys;
        let read = |name: &str, current: &Option<[u8; 32]>| {
            axiam_auth::secrets::previous_key(provider, name, current.as_ref())
        };
        let auth = &mut self.auth;
        auth.mfa_encryption_key_previous =
            read(keys::MFA_ENCRYPTION_KEY_PREVIOUS, &auth.mfa_encryption_key)?;
        auth.federation_encryption_key_previous = read(
            keys::FEDERATION_ENCRYPTION_KEY_PREVIOUS,
            &auth.federation_encryption_key,
        )?;
        auth.opaque_session_key_previous =
            read(keys::OPAQUE_SESSION_KEY_PREVIOUS, &auth.opaque_session_key)?;
        auth.opaque_setup_key_previous =
            read(keys::OPAQUE_SETUP_KEY_PREVIOUS, &auth.opaque_setup_key)?;
        self.email_encryption_key_previous = read(
            keys::EMAIL_ENCRYPTION_KEY_PREVIOUS,
            &self.email_encryption_key,
        )?;
        self.directory_encryption_key_previous = read(
            keys::DIRECTORY_ENCRYPTION_KEY_PREVIOUS,
            &self.directory_encryption_key,
        )?;
        self.pki_encryption_key_previous =
            read(keys::PKI_ENCRYPTION_KEY_PREVIOUS, &self.pki_encryption_key)?;
        Ok(())
    }
}

/// The secret provider `AXIAM__AUTH__SECRET_PROVIDER` names, with every secret
/// AXIAM knows fetched.
///
/// # Errors
///
/// Its configuration is invalid, or it cannot be reached or read.
pub async fn secret_provider()
-> axiam_core::error::AxiamResult<Box<dyn axiam_core::secrets::SecretProvider>> {
    use axiam_auth::secrets::{SecretProviderKind, bootstrap_client};
    use axiam_core::secrets::{ALL_KEYS, ALL_SECRETS};
    // A short-lived client: this runs once, before the shared one exists. It
    // carries the Vault token, so it never follows a redirect (T-476).
    SecretProviderKind::from_env()?
        .build(&bootstrap_client()?, ALL_KEYS, ALL_SECRETS)
        .await
}

/// The one LDAP client every directory path shares (G-3), with the
/// deployment's connector guards (T23.3.7, D-19, D-32):
///
/// * the **address policy** — loopback, link-local (the metadata service),
///   unspecified, multicast and special-purpose addresses are always refused,
///   private ranges only inside `AXIAM__DIRECTORY__ALLOWED_PRIVATE_NETWORKS`,
///   and this host's addresses on AXIAM's own REST and gRPC ports never — applied
///   to every directory connection, with the resolved address pinned;
/// * the **frame cap** on every LDAP message a directory sends
///   (`AXIAM__DIRECTORY__MAX_MESSAGE_BYTES`, default 2 MiB).
///
/// Both are deployment configuration a tenant administrator cannot change, and
/// both are logged here, once, at startup.
pub fn directory_client(config: &AppConfig) -> Arc<axiam_directory::DirectoryClient> {
    use axiam_directory::address::{ALLOWED_PRIVATE_NETWORKS_ENV, parse_allowed_networks};
    use axiam_directory::frame::{MAX_MESSAGE_BYTES_ENV, max_message_bytes_from};

    let raw_networks = std::env::var(ALLOWED_PRIVATE_NETWORKS_ENV).unwrap_or_default();
    let (networks, rejected) = parse_allowed_networks(&raw_networks);
    if !rejected.is_empty() {
        // A typo admits nothing (fail closed), but it must not pass silently.
        tracing::error!(
            setting = ALLOWED_PRIVATE_NETWORKS_ENV,
            rejected = %rejected.join(","),
            "directory allow-list entries that are not CIDR blocks or addresses were ignored"
        );
    }
    if networks.is_empty() {
        tracing::info!(
            "directory address guard: no private network admitted ({} unset) — a tenant's \
             directory must resolve to a globally routable address",
            ALLOWED_PRIVATE_NETWORKS_ENV
        );
    } else {
        tracing::warn!(
            networks = %networks.iter().map(ToString::to_string).collect::<Vec<_>>().join(","),
            "directory address guard: tenant directories may resolve into these private \
             networks ({}); loopback, link-local, metadata and AXIAM's own listeners stay \
             refused",
            ALLOWED_PRIVATE_NETWORKS_ENV
        );
    }
    let policy = axiam_directory::AddressPolicy::new()
        .with_allowed_private_networks(networks)
        .with_listener_ports([config.server.port, config.grpc.port]);

    let (max_message_bytes, adjusted) =
        max_message_bytes_from(std::env::var(MAX_MESSAGE_BYTES_ENV).ok().as_deref());
    if adjusted {
        tracing::warn!(
            setting = MAX_MESSAGE_BYTES_ENV,
            effective = max_message_bytes,
            "directory frame cap: the configured value was not usable or out of range; \
             using the effective value"
        );
    }
    tracing::info!(
        max_message_bytes,
        "directory frame guard: LDAP messages from a directory above this size end the connection"
    );

    Arc::new(
        axiam_directory::DirectoryClient::new(axiam_directory::ClientLimits::default())
            .with_address_policy(Arc::new(policy))
            .with_max_message_bytes(max_message_bytes)
            .with_prefer_strongest_kex(config.outbound_tls.prefer_strongest_kex),
    )
}

/// The email provider's outbound address policy (#529, T-473): the SMTP host
/// through the connector address guard the directory uses — loopback,
/// link-local (the metadata service), unspecified, multicast and
/// special-purpose addresses always refused, private ranges only inside
/// `AXIAM__EMAIL__ALLOWED_PRIVATE_NETWORKS`, this host's addresses on AXIAM's
/// own REST and gRPC ports never, the connection pinned to the vetted address —
/// and an HTTP provider's `api_url` through `guarded_fetch_no_redirect`
/// (`AXIAM__PKI__SSRF_ALLOWED_HOSTS` is its exception list). Deployment
/// configuration a tenant administrator cannot change, logged here once.
pub fn email_egress(config: &AppConfig) -> axiam_email::EmailEgress {
    use axiam_email::egress::{
        ALLOWED_PRIVATE_NETWORKS_ENV, AddressPolicy, EmailEgress, parse_allowed_networks,
    };

    let raw_networks = std::env::var(ALLOWED_PRIVATE_NETWORKS_ENV).unwrap_or_default();
    let (networks, rejected) = parse_allowed_networks(&raw_networks);
    if !rejected.is_empty() {
        // A typo admits nothing (fail closed), but it must not pass silently.
        tracing::error!(
            setting = ALLOWED_PRIVATE_NETWORKS_ENV,
            rejected = %rejected.join(","),
            "email allow-list entries that are not CIDR blocks or addresses were ignored"
        );
    }
    if networks.is_empty() {
        tracing::info!(
            "email address guard: no private network admitted ({} unset) — an SMTP \
             provider must resolve to a globally routable address",
            ALLOWED_PRIVATE_NETWORKS_ENV
        );
    } else {
        tracing::warn!(
            networks = %networks.iter().map(ToString::to_string).collect::<Vec<_>>().join(","),
            "email address guard: SMTP providers may resolve into these private networks \
             ({}); loopback, link-local, metadata and AXIAM's own listeners stay refused",
            ALLOWED_PRIVATE_NETWORKS_ENV
        );
    }
    EmailEgress::new(
        AddressPolicy::new()
            .with_allowed_private_networks(networks)
            .with_listener_ports([config.server.port, config.grpc.port]),
    )
}

/// Every field but the values of keys. The compiler refuses a new field that is
/// missing here. The parts that hold secrets show none of their own accord.
impl std::fmt::Debug for AppConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        macro_rules! show {
            (keys { $($key:ident)* } shown { $($shown:ident)* }) => {{
                let Self { $($key,)* $($shown,)* } = self;
                let mut out = f.debug_struct("AppConfig");
                $(out.field(stringify!($key), &$key.map(|_| "[redacted]"));)*
                $(out.field(stringify!($shown), $shown);)*
                out.finish()
            }};
        }
        show! {
            keys {
                email_encryption_key
                directory_encryption_key
                saml_pairwise_key
                gdpr_pseudonym_pepper
                pki_encryption_key
                email_encryption_key_previous
                directory_encryption_key_previous
                pki_encryption_key_previous
            }
            shown {
                server
                db
                auth
                grpc
                authz
                oauth2
                amqp
                outbound_tls
                rate_limit
                cleanup_interval_secs
                audit_retention_days
                audit
                deployment_operators
                audit_keys
                at_rest_format_is_set
            }
        }
    }
}

impl Default for AppConfig {
    /// The configuration of a server with nothing set: every section at its
    /// default, no secret. What `serde(default)` gives each field, so an
    /// embedding caller (a test) builds on it and fills in what it needs.
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            db: DbConfig::default(),
            auth: AuthConfig::default(),
            grpc: GrpcConfig::default(),
            authz: axiam_authz::AuthzConfig::default(),
            oauth2: axiam_oauth2::jwks_cache::JwksCacheConfig::default(),
            amqp: AmqpConfig::default(),
            outbound_tls: OutboundTlsConfig::default(),
            rate_limit: RateLimitConfig::default(),
            cleanup_interval_secs: default_cleanup_interval_secs(),
            audit_retention_days: default_audit_retention_days(),
            audit: AuditCollectionConfig::default(),
            deployment_operators: Default::default(),
            email_encryption_key: None,
            directory_encryption_key: None,
            saml_pairwise_key: None,
            gdpr_pseudonym_pepper: None,
            pki_encryption_key: None,
            email_encryption_key_previous: None,
            directory_encryption_key_previous: None,
            pki_encryption_key_previous: None,
            audit_keys: Default::default(),
            at_rest_format_is_set: false,
        }
    }
}

/// What the log says at start about the deployment's operators (H-105).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct OperatorReport {
    /// One line per configured ID that cannot act as an operator. Not a reason
    /// to refuse the start: whoever may delete that account could stop the
    /// server with it.
    pub warnings: Vec<String>,
    /// Said when no account can act as one, on a deployment that is set up.
    pub nobody: Option<String>,
}

/// Compares the configured operators and the bootstrap record with the stored
/// accounts.
pub async fn report_deployment_operators<C: Connection>(
    operators: &axiam_core::models::deployment::DeploymentOperators,
    db: &surrealdb::Surreal<C>,
) -> Result<OperatorReport, axiam_db::DbError> {
    use axiam_core::models::deployment::DEPLOYMENT_OPERATORS_ENV as ENV;
    use axiam_db::deployment_operator::{BootstrapAccount, bootstrap_account, operator_obstacle};

    let mut report = OperatorReport::default();
    let mut usable = false;
    for id in operators.ids() {
        match operator_obstacle(db, *id).await? {
            None => usable = true,
            Some(obstacle) => report.warnings.push(format!(
                "{ENV} lists {id}, which cannot act as a deployment operator: {obstacle}"
            )),
        }
    }
    let reason = match bootstrap_account(db).await? {
        // The bootstrap to come creates the first operator.
        BootstrapAccount::None => return Ok(report),
        BootstrapAccount::Unrecorded => {
            "this deployment was set up before the server recorded the bootstrap account"
        }
        BootstrapAccount::Recorded(id) => match operator_obstacle(db, id).await? {
            None => return Ok(report),
            Some(_) => "the account created at bootstrap can no longer act as one",
        },
    };
    if !usable {
        report.nobody = Some(format!(
            "No deployment operator, so nobody can create an organization: {reason}. To name \
             one, set {ENV} to a user ID and restart (docs/deployment/README.md, \"Deployment \
             operators\")"
        ));
    }
    Ok(report)
}

/// The bound on one REST request for the configured database engine.
fn rest_request_deadline(db: &axiam_db::DbConfig) -> Option<std::time::Duration> {
    // `0` is `Some(ZERO)`, which the middleware reads as no bound.
    Some(std::time::Duration::from_secs(match db.engine {
        axiam_db::DbEngine::Ws => db.ws_request_deadline_secs,
        // H-114: a datastore that never answers must not hold requests.
        axiam_db::DbEngine::Http => db.http_request_deadline_secs,
    }))
}

/// Everything [`compose_app`] reads, owned once and cloned per worker.
///
/// A struct rather than a long argument list so that the composition the
/// listener runs and the one `tests/audit_wraps_routes.rs` runs are the same
/// function over different values.
#[derive(Clone)]
pub struct AppDeps<C: Connection + Clone + 'static> {
    /// The request-audit middleware that wraps the whole `App`.
    pub audit_middleware: AuditMiddleware,
    /// `AXIAM__SERVER__CORS_ALLOWED_ORIGINS`.
    pub cors_allowed_origins: Vec<String>,
    /// The authorisation checker the RBAC-protected handlers read.
    pub rest_authz: Arc<dyn axiam_api_rest::authz::AuthzChecker>,
    /// Token verification configuration.
    pub auth_config: AuthConfig,
    /// Whether a session is still live.
    pub session_validator: Arc<dyn axiam_api_rest::SessionValidator>,
    /// Whether a machine token's service account or client may still act (H-026).
    pub machine_admission: Arc<dyn axiam_auth::machine::MachineAdmission>,
    /// DPoP proof replay guard.
    pub dpop_replay_guard: Arc<dyn axiam_api_rest::DpopReplayGuard>,
    /// Resolves the tenants a principal may act in.
    pub tenant_scope_resolver: Arc<dyn axiam_api_rest::TenantScopeResolver>,
    /// Resolves the reach of a principal.
    pub principal_reach_resolver: Arc<dyn axiam_api_rest::PrincipalReachResolver>,
    /// Resolves SCIM bearer tokens.
    pub scim_token_resolver: Arc<dyn axiam_api_rest::ScimTokenResolver>,
    /// The single `AppState<C>` composition root.
    pub app_state: AppState<C>,
    /// The resolved rate-limit configuration.
    pub rate_limit: RateLimitConfig,
    /// Which optional route groups are mounted.
    pub route_options: RouteOptions,
    /// The REST request deadline of the database engine in use
    /// (`AXIAM__DB__{HTTP,WS}_REQUEST_DEADLINE_SECS`); `None` or zero for none.
    pub request_deadline: Option<std::time::Duration>,
}

/// The `App` the REST listener serves, factored out of [`serve`] unchanged so
/// a test can compose the same wraps and routes (#733).
pub fn compose_app<C>(
    deps: AppDeps<C>,
) -> App<
    impl actix_web::dev::ServiceFactory<
        actix_web::dev::ServiceRequest,
        Config = (),
        Response = actix_web::dev::ServiceResponse<impl actix_web::body::MessageBody>,
        Error = actix_web::Error,
        InitError = (),
    >,
>
where
    C: Connection + Clone + 'static,
{
    App::new()
        // Innermost, so everything outside it — audit, CORS, tracing — sees a
        // request that outlived it as an ordinary 503.
        .wrap(
            axiam_api_rest::middleware::request_deadline::RequestDeadline::new(
                deps.request_deadline,
            ),
        )
        // X-02: before any extractor, so no route reads an encoded body.
        .wrap(actix_web::middleware::from_fn(
            axiam_api_rest::middleware::content_encoding::refuse_content_encoding,
        ))
        .wrap(SecurityHeadersMiddleware)
        // F4 P23W3-03 (T-325): the default builder's field set, with query
        // values (a SAML handle, `RelayState`, `state`, a reset token) and
        // `{token}` path segments redacted from `http.target`.
        .wrap(TracingLogger::<RedactingRootSpanBuilder>::new())
        // SA-02 (N1): inside the audit wrap, so the organization it resolves
        // for a system-partition request row is there when the row is built.
        .wrap(actix_web::middleware::from_fn(
            axiam_api_rest::audit_organization::system_audit_organization::<C, _>,
        ))
        .wrap(deps.audit_middleware)
        .wrap(build_cors(&deps.cors_allowed_origins))
        // T-585: outside CORS and audit, so a connection whose client
        // certificate is not valid reaches nothing.
        .wrap(actix_web::middleware::from_fn(
            crate::tls::refuse_expired_client_certificate,
        ))
        // web::Data::new wraps rest_authz (Arc<dyn AuthzChecker>) to produce
        // web::Data<Arc<dyn AuthzChecker>>, matching the AuthzData type alias used
        // by every RBAC-protected handler. web::Data::from would unwrap the Arc and
        // register it as web::Data<dyn AuthzChecker>, causing "Requested application
        // data is not configured correctly" 500s on every admin endpoint.
        //
        // QUAL-01: this is 1 of 3 dependencies that stay registered OUTSIDE
        // AppState<C> alongside the single AppState registration below — see
        // `axiam_api_rest::state` module docs for the full rationale (Rust
        // generics/dyn-safety: 118 handler call sites use `AuthzData` directly,
        // `AuthenticatedUser`'s non-generic `FromRequest` impl needs
        // `AuthConfig`/`SessionValidator` without knowing `C`, and
        // `axiam-audit::AuditMiddleware` — a different crate wrapping the whole
        // App — independently looks up `web::Data<AuthConfig>`).
        .app_data(web::Data::new(deps.rest_authz))
        .app_data(web::Data::new(deps.auth_config))
        .app_data(web::Data::new(deps.session_validator))
        .app_data(web::Data::new(deps.machine_admission))
        .app_data(web::Data::new(deps.dpop_replay_guard))
        .app_data(web::Data::new(deps.tenant_scope_resolver))
        .app_data(web::Data::new(deps.principal_reach_resolver))
        .app_data(web::Data::new(deps.scim_token_resolver))
        // QUAL-01: single composition root — every other REST handler
        // dependency (repos, services, the 4 hoisted QUAL-07 singletons)
        // lives on this one AppState<C> value (see above).
        .app_data(web::Data::new(deps.app_state))
        .configure(health_routes::<C>)
        .configure(|cfg| {
            register_api_v1_routes_with::<C>(cfg, &deps.rate_limit, deps.route_options)
        })
        // R3.1 (B4): SCIM 2.0 provisioning, mounted under /scim/v2.
        // R5.2: hand it the SAME resolved RateLimitConfig the /api/v1
        // wiring gets, so `AXIAM__RATE_LIMIT__SCIM_PER_MIN` (and the
        // posture log line) actually govern the provisioning surface.
        .configure(|cfg| axiam_scim::scim_routes_with_rate_limits::<C>(cfg, &deps.rate_limit))
        .configure(openapi_routes)
}

/// How [`serve`] is embedded, beyond the configuration. The default is what
/// `main` uses.
pub struct ServeOptions {
    /// A REST listener the caller already bound. `None` binds
    /// `server.host:server.port` (or serves TLS, when `server.tls` is enabled,
    /// which always binds its own).
    pub rest_listener: Option<std::net::TcpListener>,
    /// The timing of the minimal profile's singleton lease.
    pub lease_timing: LeaseTiming,
    /// The **backstop** for an orderly stop forced on the instance: the
    /// minimal profile's lost lease, or a consumer or the gRPC server that died
    /// (full profile). Such an instance stops in order — the REST listener
    /// stops accepting, gRPC stops, the audit queue is drained, the cleanup
    /// task finishes — and [`serve`] returns an error, so `main` exits non-zero
    /// (T23.8.2, P23W5-A1, P23W5-A12). This runs only if that has not finished
    /// within [`LeaseTiming::lost_stop_deadline`] (a lost lease, whose stop is
    /// budgeted by [`LEASE_LOSS_STOP`]) or `FATAL_STOP_BACKSTOP` (a dead
    /// component, [`ORDERLY_STOP`] and 1 s); production exits the process.
    pub lease_lost_backstop: OnLeaseLost,
    /// **Test seam, never set in production.** Lets the webhook and SSF push
    /// deliverers reach a loopback `http://` receiver (their own
    /// `admitting_private_networks_for_tests`), so a test can watch a delivery
    /// arrive. Everything else — the SSRF guard on every other fetch — is
    /// untouched.
    #[doc(hidden)]
    pub admit_private_networks_for_tests: bool,
    /// **Test seam, never set in production** (#598). A step the cleanup task
    /// runs first in each tick, so a test can hold a tick open across a stop
    /// and watch the bounded join cut it.
    #[doc(hidden)]
    pub cleanup_step_for_tests: Option<cleanup::CleanupStepForTests>,
    /// **Test seam, never set in production** (#692). Holds the audit
    /// middleware's appends until the value is `true`, so a test can see that
    /// the audit drain, not the worker's ordinary write, put a row in the trail.
    #[doc(hidden)]
    pub audit_hold_for_tests: Option<crate::audit_hold::AuditHoldForTests>,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            rest_listener: None,
            lease_timing: LeaseTiming::PRODUCTION,
            lease_lost_backstop: profile::exit_on_lease_lost(),
            admit_private_networks_for_tests: false,
            cleanup_step_for_tests: None,
            audit_hold_for_tests: None,
        }
    }
}

/// Connect to RabbitMQ and declare the queues of every consumer and publisher.
async fn connect_broker(config: &AmqpConfig) -> Result<AmqpManager, axiam_amqp::AmqpError> {
    let amqp = AmqpManager::connect_with_retry(config).await?;
    amqp.declare_queues().await?;
    // CORR-03/D-06/D-07: primary/retry/DLQ webhook delivery topology (26-03).
    amqp.declare_webhook_topology().await?;
    // G-5 / T23.5.3: the SSF push kind of the shared dispatcher (D-36) gets its
    // own sibling queues (`axiam.ssf_push`, `.retry`, `.dlq`); declaring them
    // changes nothing for the webhook queues above.
    amqp.declare_outbound_topology(OutboundKind::SsfPush)
        .await?;
    // G-6 / T23.6.2: the outbound SCIM kind (D-57) — `axiam.scim_push`,
    // `.retry`, `.dlq` (the DLQ with the seven-day TTL: it holds user ids).
    amqp.declare_outbound_topology(OutboundKind::ScimPush)
        .await?;
    // G-7 / T23.7.2: the CIBA ping kind (D-65) — `axiam.ciba_ping`, `.retry`,
    // `.dlq` (the DLQ with the seven-day TTL: a record id names a person's
    // sign-in attempt).
    amqp.declare_outbound_topology(OutboundKind::CibaPing)
        .await?;
    Ok(amqp)
}

/// Compose and run the server until the REST listener stops.
///
/// Everything `main` does after secrets are resolved and the datastore is
/// migrated: the minimal profile's boot guards (when `amqp.enabled` is false),
/// the broker connection (when it is true), every repository and service, the
/// dispatcher and its consumers, the gRPC listener, the cleanup scheduler and
/// the REST listener.
pub async fn serve<C>(
    mut config: AppConfig,
    pool: Arc<axiam_db::DbPool<C>>,
    health_checker: Arc<dyn HealthChecker>,
    mut opts: ServeOptions,
) -> std::io::Result<()>
where
    C: Connection + Clone + 'static,
{
    // H-034: a list that cannot be read stops the start, before a lease is
    // taken or the broker is contacted.
    let authz_reply_queues = config
        .amqp
        .authz_reply_queues()
        .map_err(std::io::Error::other)?;

    let audit_minimisation =
        axiam_core::audit_minimisation::AuditMinimisation::new(config.audit.minimise);
    // The messaging profile (G-8, D-59). `AXIAM__AMQP__ENABLED=false` composes
    // the minimal profile: no connection, no topology, and nothing below that
    // needs the broker is started — the four outbound kinds and transactional
    // mail run on in-process queues instead. Chosen once, here.
    let deployment_profile = if config.amqp.enabled {
        DeploymentProfile::Full
    } else {
        DeploymentProfile::Minimal
    };
    let instance_id = uuid::Uuid::new_v4();

    // The minimal profile's boot guards: broadcast off, no enabled reactor
    // registration, and the singleton lease that proves this is the only
    // instance. Each refusal names the profile and the fix.
    //
    // Losing the lease later raises `lease_lost`; the REST listener's run below
    // waits on it and stops in order (T23.8.2, P23W5-A1).
    let (lease_lost_tx, lease_lost) = tokio::sync::watch::channel(false);
    // A consumer or the gRPC server that dies raises this; the REST listener's
    // run below stops in order for it as it does for a lost lease (P23W5-A12).
    let (fatal_stop, component_died) = FatalStop::new();
    let lease_renewal = if deployment_profile.is_minimal() {
        let guards = profile::enforce_minimal_profile(
            config.authz.decision_cache_broadcast_enabled,
            &SurrealReactorRepository::new(pool.handle_for_repo()),
            axiam_db::SurrealMinimalProfileLeaseRepository::new(pool.handle_for_repo()),
            &instance_id.to_string(),
            opts.lease_timing,
            profile::signal_on_lease_lost(lease_lost_tx),
        )
        .await;
        match guards {
            Ok(handle) => Some(handle),
            Err(refusal) => {
                tracing::error!(%refusal, "the minimal profile refuses to start");
                return Err(std::io::Error::other(refusal.to_string()));
            }
        }
    } else {
        None
    };

    // Connect to RabbitMQ and declare queues.
    // Shared behind an Arc so background consumers can hold a handle and
    // recreate their channel on a transient broker blip (CQ-B53) instead of
    // taking the whole process down.
    let amqp: Option<Arc<AmqpManager>> = if config.amqp.enabled {
        let amqp = connect_broker(&config.amqp).await.map_err(|e| {
            // Names the right the account lacks, if that is why.
            tracing::error!(error = %e, "the broker cannot be used; the server does not start");
            std::io::Error::other(e)
        })?;
        tracing::info!("RabbitMQ connected and queues declared");
        let amqp = Arc::new(amqp);
        let fatal = fatal_stop.clone();
        let backstop = Arc::clone(&opts.lease_lost_backstop);
        amqp.watch_library(move || {
            fatal.raise("AMQP client library");
            // Also after an orderly stop that got through: locked up, the
            // library blocks threads of the async runtime, perhaps all of them,
            // and the process cannot end before they do.
            std::thread::sleep(FATAL_STOP_BACKSTOP);
            backstop();
        })?;
        Some(amqp)
    } else {
        tracing::warn!(
            "AXIAM__AMQP__ENABLED=false — minimal profile: no broker connection. Webhooks, \
             SSF push, outbound SCIM, CIBA ping and transactional mail run on in-process \
             queues that are LOST ON RESTART; reactors, asynchronous authorization over AMQP, \
             external audit ingestion and cross-replica cache invalidation are unavailable. \
             This instance must be the only one."
        );
        None
    };

    // LIVE pooled-connection reference — registered in `AppState` so handlers
    // that need direct access (e.g. /api/v1/admin/bootstrap) resolve the
    // CURRENT connection per query and therefore follow a reconnect-loop
    // handle swap, exactly as the repositories do.
    let db_handle = pool.handle_for_repo();
    let org_repo = SurrealOrganizationRepository::new(pool.handle_for_repo());
    // Record caches (`axiam_db::record_cache`): one set per process, shared by
    // the tenant, OAuth2 client, user and service-account repositories below so a write through
    // any of them drops what every reader would have served. 5 s by default,
    // the bound decided for the session-validation and decision caches;
    // `AXIAM__DB__RECORD_CACHE_TTL_SECS=0` turns them off.
    let record_caches = match config.db.record_cache_ttl_secs {
        0 => {
            tracing::info!(
                "record caches disabled (tenant, client, user and service-account lookups read the \
                 datastore every time; AXIAM__DB__RECORD_CACHE_TTL_SECS=0)"
            );
            None
        }
        ttl_secs => {
            tracing::info!(
                ttl_secs,
                max_entries = config.db.record_cache_max_entries,
                "record caches enabled — a tenant, client, user or service account changed on \
                 another replica is seen here within ttl_secs; set \
                 AXIAM__DB__RECORD_CACHE_TTL_SECS=0 to disable"
            );
            Some(Arc::new(axiam_db::RecordCaches::new(
                std::time::Duration::from_secs(ttl_secs),
                config.db.record_cache_max_entries,
            )))
        }
    };
    let tenant_repo = {
        let repo = SurrealTenantRepository::new(pool.handle_for_repo());
        match &record_caches {
            Some(c) => repo.with_record_caches(Arc::clone(c)),
            None => repo,
        }
    };
    // G-6 / T23.6.2 (D-57): the one provisioning event source. Every repository
    // that can write a provisioned field (users, groups and their memberships,
    // the GDPR deletion request's status write) reports to this handle after its
    // write committed. It is bound to the SCIM provisioner below, once the
    // dispatcher's publisher exists (it needs the broker); until then it is
    // inactive and the repositories issue the queries they always did.
    let provisioning_sink: Arc<
        axiam_core::models::ssf::Late<dyn axiam_core::provisioning::ProvisioningSink>,
    > = Arc::default();
    // Every path that counts a failed attempt works on a clone of this
    // repository. Bound once the notification sink exists, before anything is
    // served.
    let lockout_sink: Arc<
        axiam_core::models::ssf::Late<dyn axiam_core::models::account_lockout::AccountLockoutSink>,
    > = Arc::default();
    let user_repo =
        SurrealUserRepository::with_peppers(pool.handle_for_repo(), config.auth.peppers())
            .with_provisioning_sink(provisioning_sink.clone())
            .with_lockout_sink(lockout_sink.clone());
    let user_repo = match &record_caches {
        Some(c) => user_repo.with_record_caches(Arc::clone(c)),
        None => user_repo,
    };
    let group_repo = SurrealGroupRepository::new(pool.handle_for_repo())
        .with_provisioning_sink(provisioning_sink.clone());
    let role_repo = SurrealRoleRepository::new(pool.handle_for_repo());
    let permission_repo = SurrealPermissionRepository::new(pool.handle_for_repo());
    let resource_repo = SurrealResourceRepository::new(pool.handle_for_repo());
    let scope_repo = SurrealScopeRepository::new(pool.handle_for_repo());
    let scim_token_repo = SurrealScimTokenRepository::new(pool.handle_for_repo());
    let service_account_repo = {
        let repo = SurrealServiceAccountRepository::new(pool.handle_for_repo());
        match &record_caches {
            Some(c) => repo.with_record_caches(Arc::clone(c)),
            None => repo,
        }
    };

    // §15.2 / §16.6 — legacy service-account secret hashes.
    //
    // `upgrade_client_secret_hash` only fires on a successful verification.
    // Service accounts can now authenticate (OAuth2 client-credentials accepts
    // an `sa_…` client id), so legacy rows migrate on first use just like
    // `oauth2_client` rows. What migration still cannot reach is a service
    // account that never authenticates — and its backlog is what decides
    // whether the legacy hash arm can be retired. Surfacing the count at
    // startup makes that answerable.
    match service_account_repo.count_legacy_secret_hashes(None).await {
        Ok(0) => {
            tracing::debug!("All service-account client secrets use the current hash scheme");
        }
        Ok(n) => {
            tracing::warn!(
                legacy_rows = n,
                "{n} service account(s) still store a legacy-SCHEME client-secret hash. Each migrates automatically the first time it authenticates (OAuth2 client-credentials); one that never authenticates will not, so rotate it (POST /api/v1/service-accounts/{{id}}/rotate-secret). Until this reaches 0, the legacy hash arm cannot be retired. NOTE: this counts the hash SCHEME only — a row already in the current scheme but keyed to a superseded AXIAM__AUTH__PEPPER is not counted here, because the stored format is identical; pepper-era rows migrate on the same first authentication."
            );
        }
        Err(e) => {
            // Diagnostic only — never a reason to refuse to start.
            tracing::debug!(error = %e, "Could not count legacy service-account secret hashes");
        }
    }

    // T-39/T-143: the revocation feed. Resolved once, and the same value both
    // mounts the route and turns on the write side — two switches for one
    // feature is how a deployment ends up publishing an empty feed forever, or
    // writing rows nothing serves.
    let revocation_feed_ttl = config
        .auth
        .revocation_feed_enabled
        .then(|| chrono::Duration::seconds(config.auth.access_token_lifetime_secs as i64));
    let route_options = RouteOptions {
        revocation_feed_enabled: config.auth.revocation_feed_enabled,
        tenant_issuer_paths: config.auth.tenant_issuer_paths,
    };
    // T21.6 — one line at boot, because an operator who set the flag needs to
    // see the issuer form their MCP servers must name, and one who did not
    // needs to see that `?tenant_id=` is still the only selector.
    if config.auth.tenant_issuer_paths {
        tracing::info!(
            root_issuer = %config.auth.root_issuer(),
            "per-tenant path issuers are ON (AXIAM__AUTH__TENANT_ISSUER_PATHS=true) — \
             the issuer of tenant T is {{root}}/t/{{T}}, discovery is served at all three \
             RFC 8414 §3 and OIDC Discovery §4 forms, and one JWKS signs every tenant"
        );
    }
    if let Some(ttl) = revocation_feed_ttl {
        tracing::info!(
            ttl_secs = ttl.num_seconds(),
            "session revocation feed is ON (AXIAM__AUTH__REVOCATION_FEED_ENABLED=true) — \
             GET /oauth2/revocations publishes hashed session ids for one access-token \
             lifetime; an SDK guard that polls it rejects a revoked session within one \
             poll interval rather than one token lifetime"
        );
    } else {
        tracing::info!(
            "session revocation feed is OFF (AXIAM__AUTH__REVOCATION_FEED_ENABLED) — \
             GET /oauth2/revocations is not served and no revocation row is written; a \
             revoked session's access token stays verifiable locally until it expires"
        );
    }

    // G-5 / T23.5.3 (D-52): the session repository reports every revocation to a
    // sink that is bound to the SSF emitter once the emitter exists (it needs the
    // outbox, which needs the broker); until then it is inactive and the
    // repository issues the queries it always did. The directory sync's
    // deactivation reports through the second.
    let ssf_session_sink: Arc<
        axiam_core::models::ssf::Late<dyn axiam_core::models::ssf::SessionRevocationSink>,
    > = Arc::default();
    let ssf_account_sink: Arc<
        axiam_core::models::ssf::Late<dyn axiam_core::models::ssf::SsfSystemAccountSink>,
    > = Arc::default();
    let session_repo = SurrealSessionRepository::new(pool.handle_for_repo())
        .with_revocation_sink(ssf_session_sink.clone())
        // M-5: and the relying parties that joined a session to the sender of
        // back-channel logouts.
        .with_logout_sink(Arc::new(
            axiam_api_rest::backchannel_logout::LogoutDispatcher::new(
                SurrealOAuth2ClientRepository::new(pool.handle_for_repo()),
                config.auth.clone(),
            ),
        ));
    let session_repo = match revocation_feed_ttl {
        Some(ttl) => session_repo.with_revocation_feed(ttl),
        None => session_repo,
    };
    // Built here, beside the writer, and only when the feed is on: the sweep
    // that prunes the table and the path that fills it are two halves of one
    // decision and must not be able to disagree about whether it was taken.
    let revoked_session_repo = revocation_feed_ttl.map(|_| {
        Arc::new(axiam_db::SurrealRevokedSessionRepository::new(
            pool.handle_for_repo(),
        ))
    });
    // I6: short-TTL session-validation cache, on by default (5 s;
    // `AXIAM__AUTH__SESSION_VALIDATION_CACHE_TTL_SECS`, 0 = off);
    // every session-deleting path in the repository invalidates it, so on a
    // single replica revocation stays immediate and the TTL only bounds
    // cross-replica staleness — the same contract as the D7 decision cache.
    let session_repo = match config.auth.session_validation_cache_ttl_secs {
        0 => {
            tracing::info!(
                "session-validation cache disabled (every authenticated request \
                 re-reads its session row; \
                 AXIAM__AUTH__SESSION_VALIDATION_CACHE_TTL_SECS=0)"
            );
            session_repo
        }
        ttl_secs => {
            let cache = Arc::new(axiam_db::SessionValidationCache::new(
                std::time::Duration::from_secs(ttl_secs),
            ));
            tracing::info!(
                ttl_secs,
                "session-validation cache enabled (I6) — a session revoked on \
                 another replica may remain acceptable here for up to ttl_secs; \
                 set AXIAM__AUTH__SESSION_VALIDATION_CACHE_TTL_SECS=0 to disable"
            );
            session_repo.with_validation_cache(cache)
        }
    };
    // REQ-7 / D-15: per-request session-validity check so revoked sessions'
    // access tokens are rejected immediately (the AuthenticatedUser extractor
    // consults this on every authenticated request).
    let session_validator: std::sync::Arc<dyn axiam_api_rest::SessionValidator> =
        std::sync::Arc::new(session_repo.clone());
    // Organization scope: resolves the tenant named in `X-Axiam-Tenant` so the
    // `AuthenticatedUser` extractor can decide whether this caller may act on
    // it. Registered as its own app_data for the same reason
    // `session_validator` is — the extractor's `FromRequest` impl is
    // non-generic and cannot name `AppState<C>`.
    //
    // Without it the extractor fails closed and *every* `X-Axiam-Tenant`
    // request is refused, which would leave an organization-level super-admin
    // unable to act on any tenant — the exact gap organization scope exists to
    // close. See `claude_dev/organization-scope-design.md`.
    let tenant_scope_resolver: std::sync::Arc<dyn axiam_api_rest::TenantScopeResolver> =
        std::sync::Arc::new(SurrealTenantRepository::new(pool.handle_for_repo()));
    // How far an organization-level principal's roles reach across the tenants
    // of its organization, so a switch to a tenant outside that reach is
    // refused once, at the header, instead of as a 403 on every page that
    // follows. Registered the same way and for the same reason as the resolver
    // above — see `axiam_api_rest::PrincipalReachResolver`, which also explains
    // why its absence degrades to "unrestricted" rather than failing closed.
    let principal_reach_resolver: std::sync::Arc<dyn axiam_api_rest::PrincipalReachResolver> =
        std::sync::Arc::new(axiam_db::SurrealRoleRepository::new(pool.handle_for_repo()));
    // SCIM provisioning tokens: resolves the long-lived handle an IdP presents
    // on /scim/v2 into the tenant user it is bound to. Registered as its own
    // app_data (rather than reached through AppState) for the same reason
    // `session_validator` is — `ScimPrincipal`'s FromRequest impl is
    // non-generic and cannot name `AppState<C>`.
    // See `claude_dev/scim-provisioning-token-design.md`.
    let scim_token_resolver: std::sync::Arc<dyn axiam_api_rest::ScimTokenResolver> =
        std::sync::Arc::new(axiam_api_rest::SurrealScimTokenResolver::new(
            scim_token_repo.clone(),
            axiam_db::SurrealUserRepository::with_peppers(
                pool.handle_for_repo(),
                config.auth.peppers(),
            ),
            // SA-13 (N16): a tombstoned or suspended tenant's tokens resolve to
            // no principal.
            SurrealTenantRepository::new(pool.handle_for_repo()),
        ));
    let audit_repo = SurrealAuditLogRepository::new(pool.handle_for_repo())
        .with_minimisation(audit_minimisation);
    let ca_cert_repo = SurrealCaCertificateRepository::new(pool.handle_for_repo());
    let federation_link_repo_for_auth =
        SurrealFederationLinkRepository::new(pool.handle_for_repo());
    // A separate refresh-token repo instance for AuthService (used by
    // revoke_all_sessions / revoke_all_sessions_except on password change and reset).
    let auth_refresh_token_repo = SurrealRefreshTokenRepository::new(pool.handle_for_repo());
    // Single shared bounding semaphore for all CPU-bound crypto operations (CQ-B02 / REQ-14 AC-2).
    // Limits concurrent Argon2 and PKI keygen/sign operations to prevent runtime-thread
    // starvation AND an unauthenticated memory-DoS (each Argon2id arena is ~19 MiB; B1).
    // Permit count is `AXIAM__AUTH__MAX_CONCURRENT_HASHES` (0 = auto → min(cores, 4)).
    // Constructed once, cloned (Arc) into each service.
    let crypto_hash_permits = config.auth.resolved_max_concurrent_hashes();
    tracing::info!(
        permits = crypto_hash_permits,
        acquire_timeout_secs = config.auth.hash_acquire_timeout_secs,
        "crypto hash gate configured (B1)"
    );
    let crypto_semaphore = Arc::new(tokio::sync::Semaphore::new(crypto_hash_permits));
    let user_repo = user_repo.with_hash_gate(
        Arc::clone(&crypto_semaphore),
        std::time::Duration::from_secs(config.auth.hash_acquire_timeout_secs),
    );

    // SEC-022/SECHRD-08: Resolve the mandatory AMQP master signing key. In a
    // debug build this falls back to a documented dev-only default when
    // unset; in a release build (the production container image) an unset
    // key fails closed at startup — there is no unsigned code path (D-05c).
    // With the broker off (G-8, D-59) there is nothing to sign, so the key is
    // neither required nor resolved.
    //
    // Resolved here because THREE things need it and this is the earliest of
    // them: the X1 reactor gate below (which signs reactor events and verifies
    // reactor replies with the same §8 v2 scheme), §4.2's cross-replica
    // cache-invalidation publisher, and the AMQP consumers.
    let amqp_signing_key: Option<Vec<u8>> = if config.amqp.enabled {
        let key = config.amqp.resolve_signing_key().expect(
            "AMQP signing key must resolve (SECHRD-08 / D-05c) — see AXIAM__AMQP__SIGNING_KEY",
        );
        tracing::info!("AMQP signing key resolved (SEC-022/SECHRD-08)");
        Some(key)
    } else {
        None
    };

    // -------------------------------------------------------------------
    // X1 — the reactor gate (R2.2)
    // -------------------------------------------------------------------
    //
    // ONE gate, shared by all five hook sites: `login.post_auth` in
    // `AuthService`, `token.pre_issue` in `TokenService`, and
    // `user.pre_create` / `user.pre_update` / `grant.pre_assign` in the REST
    // handlers via `AppState`. One gate means one routing table, one
    // per-tenant concurrency bound and one audit sink — five gates would mean
    // five caps that each admit 64 in-flight interceptions per tenant.
    //
    // The routing table is TTL-cached, so a tenant with no registered reactor
    // costs one hash-map lookup per hooked operation and never touches the
    // database or the broker.
    let reactor_routing = Arc::new(axiam_amqp::ReactorRoutingTable::new(
        axiam_amqp::RepositoryReactorSource(SurrealReactorRepository::new(pool.handle_for_repo())),
        axiam_amqp::reactor::DEFAULT_ROUTING_TTL,
    ));
    let reactor_audit_sink = axiam_amqp::RepositoryAuditSink(
        SurrealAuditLogRepository::new(pool.handle_for_repo())
            .with_minimisation(audit_minimisation),
    );
    let reactor_gate: axiam_core::models::reactor::SharedReactorGate =
        match (&amqp, &amqp_signing_key) {
            (Some(amqp), Some(signing_key)) => Arc::new(axiam_amqp::DispatchingReactorGate::new(
                Arc::clone(&reactor_routing),
                // R2.4: the real lapin RPC transport (§22.1's scope note is
                // closed). `prepare` is infallible and its task supervises its own
                // broker session — a broker that is slow at boot or restarts later must
                // not stop the server from serving logins. While it has no
                // session every dispatch fails fast as a transport error and the
                // registration's `failure_policy` decides, which is the same
                // closed set §22.8 puts a timeout in.
                {
                    let (transport, replies) = axiam_amqp::LapinReactorTransport::prepare(
                        Arc::clone(amqp),
                        signing_key.clone(),
                    );
                    fatal_stop.spawn_consumer("AMQP reactor reply consumer", replies, None);
                    transport
                },
                reactor_audit_sink,
                signing_key.clone(),
                axiam_amqp::ReactorGateConfig::default(),
            )),
            // The minimal profile (G-8, D-59): no broker, so the transport that
            // can never dispatch is composed (`can_dispatch() == false`, which
            // is what turns an enabling reactor write into a 409 / FAILED_PRECONDITION).
            // Boot already refused a datastore with an enabled registration, so
            // no tenant has a reactor for the gate to apply a failure policy to.
            // There is no signing key and nothing to sign.
            _ => Arc::new(axiam_amqp::DispatchingReactorGate::new(
                Arc::clone(&reactor_routing),
                axiam_amqp::UnavailableReactorTransport,
                reactor_audit_sink,
                Vec::new(),
                axiam_amqp::ReactorGateConfig::default(),
            )),
        };
    let reactor_routing_invalidator: Arc<dyn Fn(uuid::Uuid) + Send + Sync> = {
        let routing = Arc::clone(&reactor_routing);
        Arc::new(move |tenant_id| routing.invalidate_tenant(tenant_id))
    };
    if deployment_profile.is_minimal() {
        tracing::info!(
            "X1 reactors: unavailable in the minimal profile — the dispatch gate is wired \
             with the transport that cannot dispatch, and enabling a registration is \
             refused (409 / FAILED_PRECONDITION)"
        );
    } else {
        tracing::info!(
            "X1 reactors: the dispatch gate is wired into all seven interceptor \
         events over the lapin AMQP transport. A tenant with NO registered \
         reactor is unaffected and never touches the broker. While the broker \
         is unreachable a REGISTERED reactor's failure_policy applies to every \
         dispatch — a fail_closed registration (the default for login.post_auth, \
         user.pre_create, user.pre_update, grant.pre_assign and the two network.pre_*_write \
         events) will DENY those \
         operations, and every one of those denials is audited as \
         'reactor.dispatch_failed'."
        );
    }

    // G-3 (T23.3.2, T23.3.4): one directory authenticator, shared by the sign-in
    // path and the group mapper, so both read the same configuration and draw
    // on the same bounded connection pool.
    let directory_config_repo = axiam_db::SurrealDirectoryConfigRepository::new(
        pool.handle_for_repo(),
        config.directory_keyring(),
    );
    let directory_authenticator = Arc::new(
        axiam_directory::RepositoryDirectoryAuthenticator::with_client(
            directory_config_repo.clone(),
            directory_client(&config),
        ),
    );
    // The mapper flushes the authorization decision cache for a user whose
    // memberships it changed, as the group-membership routes do. The cache does
    // not exist yet, so the hook is set below, once `rest_authz` is built.
    let directory_membership_slot = axiam_directory::MembershipChangeSlot::new();
    // One mapper and one audit sink, shared by the sign-in path and the sync job
    // (T23.3.5): the job applies the very same function, flushes the very same
    // decision cache, and writes to the very same append-only log.
    let directory_group_mapper = Arc::new(
        axiam_directory::RepositoryGroupMapper::new(
            Arc::clone(&directory_authenticator),
            // The mapping adds and removes directory-sourced memberships: it
            // reports them like every other writer (D-57).
            axiam_db::SurrealGroupRepository::new(pool.handle_for_repo())
                .with_provisioning_sink(provisioning_sink.clone()),
        )
        .with_change_slot(directory_membership_slot.clone())
        // TA-03: a group that holds a role passes it on.
        .with_reactor_gate(Arc::clone(&reactor_gate)),
    );
    let directory_audit_sink = Arc::new(axiam_auth::service::RepositoryDirectoryAuditSink(
        SurrealAuditLogRepository::new(pool.handle_for_repo())
            .with_minimisation(audit_minimisation),
    ));
    // The sync job revokes through the same repository the sign-in path owns, so
    // the session validation cache and the revocation feed see what it revokes.
    let directory_sync_refresh_repo = auth_refresh_token_repo.clone();
    // Built here, with the handle the rest of this block uses: `pool` is moved
    // into the health checker further down.
    let directory_sync_state_repo =
        axiam_db::SurrealDirectorySyncStateRepository::new(pool.handle_for_repo());
    // U-5: where a sign-in refused for the account's status is recorded — an
    // audit row on the same append-only repository (and minimisation) as every
    // other, and, once the mail queue exists below, a quiet fresh verification
    // mail for an account still pending. The caller is answered `invalid
    // credentials` either way.
    let sign_in_refusal_sink = Arc::new(
        axiam_auth::sign_in_refusal::RepositorySignInRefusalSink::new(
            SurrealAuditLogRepository::new(pool.handle_for_repo())
                .with_minimisation(audit_minimisation),
        ),
    );
    // TA-67 — the one settings repository, cloned to every reader: an
    // organization that saved nothing gets this deployment's values.
    let settings_repo = SurrealSettingsRepository::new(pool.handle_for_repo())
        .with_deployment_defaults(axiam_auth::tenant_config::deployment_defaults(&config.auth));
    // TA-67: first-run rows take them once, before anything reads a setting.
    let adopted = settings_repo
        .adopt_deployment_lifetimes()
        .await
        .expect("Failed to apply the deployment's lifetimes to the first-run settings");
    if adopted > 0 {
        tracing::info!(
            organizations = adopted,
            "organization settings never changed since their first save took the deployment's \
             lifetimes"
        );
    }
    // #1166 — each tenant's effective settings, for every place that mints a
    // credential or decides a sign-in or a mail. Cached as long as the records
    // are, so a change is in force within that on every replica.
    let tenant_settings: axiam_core::models::tenant_settings::SharedTenantSettings = Arc::new(
        axiam_core::models::tenant_settings::CachedTenantSettings::new(
            tenant_repo.clone(),
            settings_repo.clone(),
            std::time::Duration::from_secs(config.db.record_cache_ttl_secs),
        ),
    );
    let auth_service = AuthService::new(
        user_repo.clone(),
        session_repo.clone(),
        federation_link_repo_for_auth,
        auth_refresh_token_repo,
        config.auth.clone(),
        Arc::clone(&crypto_semaphore),
    )
    .with_reactor_gate(Arc::clone(&reactor_gate))
    // G-3 (T23.3.2): directory accounts authenticate through the tenant's LDAP /
    // Active Directory server. Always attached: without
    // `directory_encryption_key` the repository cannot decrypt a bind secret,
    // so every directory sign-in fails closed as `Unavailable` (never a local
    // hash), and tenants without a directory are untouched.
    .with_directory_authenticator(Arc::clone(&directory_authenticator) as _)
    // G-3 (T23.3.4, D-30): the tenant's mapping table is applied on every
    // successful directory sign-in, before anything is issued; a mapping that
    // cannot be applied (the directory cannot be asked, the 1 000-group cap) is
    // a refused sign-in. A tenant with an empty table asks the directory nothing.
    .with_directory_group_mapper(Arc::clone(&directory_group_mapper) as _)
    // G-3 (T23.3.3): the rows for just-in-time provisioning, its refusals and
    // the linking of an account, on the same append-only repository (and the
    // same minimisation) as every other audit row.
    .with_directory_audit(Arc::clone(&directory_audit_sink) as _)
    // U-5: a sign-in refused for the account's status is audited and, for a
    // pending account, answered with a fresh verification mail.
    .with_sign_in_refusal_sink(Arc::clone(&sign_in_refusal_sink) as _)
    // SA-13 (N16, D-3): a suspended tenant's sign-in and refresh are refused.
    .with_tenant_admission(Arc::new(tenant_repo.clone()))
    .with_tenant_settings(Arc::clone(&tenant_settings));
    // Password history repository — used by the password-change handler.
    let password_history_repo = SurrealPasswordHistoryRepository::new(pool.handle_for_repo());
    let consent_repo = axiam_db::SurrealConsentRepository::new(pool.handle_for_repo());
    // The deletion request sets the account `Inactive` in its own transaction,
    // so this repository reports it (D-57).
    let account_deletion_repo = SurrealAccountDeletionRepository::new(pool.handle_for_repo())
        .with_provisioning_sink(provisioning_sink.clone());
    let account_deletion_repo = match &record_caches {
        Some(c) => account_deletion_repo.with_record_caches(Arc::clone(c)),
        None => account_deletion_repo,
    };
    let export_job_repo = SurrealExportJobRepository::new(pool.handle_for_repo());
    let erasure_proof_repo = SurrealErasureProofRepository::new(pool.handle_for_repo());

    let webauthn_cred_repo = SurrealWebauthnCredentialRepository::new(pool.handle_for_repo());
    let webauthn_service = WebauthnService::new(webauthn_cred_repo.clone(), config.auth.clone())
        .expect("Failed to build WebauthnService")
        .with_tenant_settings(Arc::clone(&tenant_settings));
    let mfa_method_service = MfaMethodService::new(
        user_repo.clone(),
        webauthn_cred_repo.clone(),
        session_repo.clone(),
        // D-N40 (#841): the reset revokes the user's OAuth2 refresh tokens
        // through the same repository the password reset uses.
        directory_sync_refresh_repo.clone(),
    );

    // X3 wave 3: attestation-policy resolution, MDS metadata, and the
    // process-wide CA-list cache the attested registration ceremony needs.
    let webauthn_attestation_policy_repo =
        SurrealWebauthnAttestationPolicyRepository::new(pool.handle_for_repo());
    let mds_repo = SurrealMdsRepository::new(pool.handle_for_repo());
    let attestation_metadata_source = MdsAttestationMetadataSource::new(mds_repo.clone());
    // Shared (Arc) so the REST handlers (policy update, MDS refresh) and the
    // background MDS refresh job below invalidate the SAME cache instance
    // (W2-D3) rather than each maintaining an unreachable private one.
    let attestation_ca_cache = Arc::new(AttestationCaCache::new());

    // PKI service — encryption key for CA private keys (SEC-012).
    // Absent key → None; operations that encrypt private key material will fail fast
    // with a clear error rather than silently using an all-zero key.
    //
    // X3 (D10): FIDO MDS3 ingestion config. `PkiConfig` doesn't derive
    // `Deserialize` (it holds `[u8; 32]`/`PathBuf`, same reason
    // `encryption_key` above is loaded manually rather than through
    // `AppConfig`), so these five `AXIAM__PKI__MDS_*` vars are parsed here by
    // hand. `mds_enabled` defaults to
    // `false` — "off means zero outbound calls" — so an unset env var
    // reproduces `PkiConfig::default()`'s documented behavior exactly.
    let pki_config = PkiConfig {
        encryption_key: config.pki_encryption_key,
        encryption_key_previous: config.pki_encryption_key_previous,
        at_rest_format: config.auth.at_rest_format,
        // S2-R4: off unless the operator turns it on.
        allow_system_common_names: std::env::var("AXIAM__PKI__ALLOW_SYSTEM_COMMON_NAMES")
            .is_ok_and(|v| matches!(v.to_lowercase().as_str(), "true" | "1" | "yes")),
        mds_enabled: std::env::var("AXIAM__PKI__MDS_ENABLED")
            .map(|v| matches!(v.to_lowercase().as_str(), "true" | "1" | "yes"))
            .unwrap_or(false),
        mds_blob_url: std::env::var("AXIAM__PKI__MDS_BLOB_URL")
            .unwrap_or_else(|_| axiam_pki::config::DEFAULT_MDS_BLOB_URL.to_string()),
        mds_blob_path: std::env::var("AXIAM__PKI__MDS_BLOB_PATH")
            .ok()
            .map(std::path::PathBuf::from),
        mds_refresh_interval_secs: std::env::var("AXIAM__PKI__MDS_REFRESH_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(axiam_pki::config::DEFAULT_MDS_REFRESH_INTERVAL_SECS),
        mds_leaf_dns: std::env::var("AXIAM__PKI__MDS_LEAF_DNS")
            .unwrap_or_else(|_| axiam_pki::config::DEFAULT_MDS_LEAF_DNS.to_string()),
        // T-153. An unparseable value falls back to 0 (disabled) rather than
        // to some non-zero default: silently inventing a staleness bound the
        // operator did not ask for would start refusing registrations for a
        // reason nothing in their configuration mentions.
        mds_max_stale_days: std::env::var("AXIAM__PKI__MDS_MAX_STALE_DAYS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
    };
    // SEC-107: install the operator's SSRF host exception list, once, here in
    // the composition root so it is visible in one place and logged at
    // startup. Unset — the default and what every deployment gets unless
    // somebody decides otherwise — installs nothing and the address rule
    // admits no exceptions at all. See `axiam_pki::ssrf::set_allowed_hosts`
    // for why this is a host list rather than a boolean or a CIDR range.
    match std::env::var(axiam_pki::ssrf::ALLOWED_HOSTS_ENV) {
        Ok(raw) if !raw.trim().is_empty() => {
            let hosts = axiam_pki::ssrf::parse_allowed_hosts(&raw);
            let installed = axiam_pki::ssrf::set_allowed_hosts(hosts.clone());
            tracing::warn!(
                count = installed,
                hosts = %hosts.join(","),
                "SSRF host exceptions installed ({}): these hosts may resolve to \
                 private/loopback addresses. Every use is logged. Cloud metadata \
                 endpoints remain blocked for them, and redirect targets are still \
                 validated strictly.",
                axiam_pki::ssrf::ALLOWED_HOSTS_ENV
            );
        }
        _ => {
            tracing::info!(
                "SSRF guard: no host exceptions configured ({} unset) — every outbound \
                 fetch to an admin-supplied URL must resolve to a globally routable \
                 address",
                axiam_pki::ssrf::ALLOWED_HOSTS_ENV
            );
        }
    }

    tracing::info!(
        mds_enabled = pki_config.mds_enabled,
        mds_refresh_interval_secs = pki_config.mds_refresh_interval_secs,
        mds_blob_source = if pki_config.mds_blob_path.is_some() {
            "local_file"
        } else {
            "network"
        },
        "FIDO MDS3 ingestion config resolved (D10)"
    );
    // Who holds the CA signing keys. `database` unless an operator configured
    // Vault, which is what every existing deployment already had — and a
    // deliberate `vault` that is not actually reachable stops startup here,
    // rather than being quietly served from the database instead. A deployment
    // that configured neither issues no certificates and boots without either;
    // it learns what to set when it first tries to generate a CA.
    let ca_custodians = Arc::new(
        axiam_pki::custodians_from_env(pki_config.keyring())
            .map_err(|e| std::io::Error::other(format!("CA key custody: {e}")))?,
    );
    match ca_custodians.default_custody() {
        Some(custody) => tracing::info!(
            %custody,
            vault_inherited = ca_custodians.vault_inherited(),
            "CA signing key custody resolved"
        ),
        None => tracing::info!(
            "no CA signing key custodian configured; CA generation and import will be \
             refused until AXIAM__AUTH__PKI_ENCRYPTION_KEY or AXIAM__PKI__VAULT_ADDR is set"
        ),
    }
    // The arrangement nobody picks deliberately, and the one the 1.0.0-beta01
    // log showed: a reachable Vault, and every CA signing key sealed into a
    // `ca_certificate` row anyway. Reachable now only by naming `database`
    // explicitly, so it is a warning rather than a refusal — but it says what
    // is actually at stake, because the two differ by whether one database dump
    // hands over every CA in the deployment.
    if ca_custodians.database_custody_despite_vault() {
        tracing::warn!(
            "CA signing keys are being sealed into the database although Vault custody is \
             configured and reachable. A database dump plus one process's \
             AXIAM__AUTH__PKI_ENCRYPTION_KEY then yields every CA private key in this \
             deployment, and nothing records the read. Unset \
             AXIAM__PKI__CA_KEY_STORE (or set it to `vault`) to hold them in Vault \
             instead, then migrate the CAs you already have with \
             `POST /api/v1/organizations/{{org_id}}/ca-certificates/{{id}}/migrate-custody`."
        );
    }

    // #565 (T-102): a certificate revocation list per issuing CA. The list's
    // `nextUpdate` interval, and where certificates say it is published: an
    // explicit `AXIAM__PKI__CRL_BASE_URL`, else the issuer. A value set and
    // wrong stops startup rather than being replaced by a guess — every
    // certificate issued afterwards carries it.
    let crl_next_update_secs = match std::env::var("AXIAM__PKI__CRL_NEXT_UPDATE_SECS") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<u64>()
            .map_err(|e| e.to_string())
            .and_then(axiam_pki::crl::validate_next_update_secs)
            .map_err(|e| std::io::Error::other(format!("AXIAM__PKI__CRL_NEXT_UPDATE_SECS: {e}")))?,
        _ => axiam_pki::crl::DEFAULT_CRL_NEXT_UPDATE_SECS,
    };
    let crl_distribution = axiam_pki::CrlDistribution::resolve(
        std::env::var("AXIAM__PKI__CRL_BASE_URL").ok().as_deref(),
        config.auth.root_issuer(),
    )
    .map_err(|e| std::io::Error::other(format!("AXIAM__PKI__CRL_BASE_URL: {e}")))?;
    match &crl_distribution {
        Some(distribution) => tracing::info!(
            crl_next_update_secs,
            example = %distribution.uri_for(uuid::Uuid::nil(), uuid::Uuid::nil()),
            "certificate revocation lists published; every certificate AXIAM signs from now \
             on names its issuer's list"
        ),
        None => tracing::warn!(
            crl_next_update_secs,
            "certificate revocation lists are served at /pki/v1/{{org_id}}/ca/{{ca_id}}/crl, but \
             no certificate will name one: neither AXIAM__PKI__CRL_BASE_URL nor the \
             issuer (AXIAM__AUTH__OAUTH2_ISSUER_URL, else AXIAM__AUTH__JWT_ISSUER) is an absolute \
             http(s) URL, so there is no address \
             to write into the CRL distribution points extension. Relying parties must be \
             configured with the list's URL by hand"
        ),
    }

    let cert_repo = SurrealCertificateRepository::new(pool.handle_for_repo());
    // #671: the PKI routes wait for a crypto permit as long as Argon2id does.
    let pki_permit_wait = std::time::Duration::from_secs(config.auth.hash_acquire_timeout_secs);
    let ca_service = CaService::new(
        ca_cert_repo.clone(),
        pki_config.clone(),
        Arc::clone(&crypto_semaphore),
        Arc::clone(&ca_custodians),
    )
    .with_crl_distribution(crl_distribution.clone())
    .with_permit_wait(pki_permit_wait);
    let pgp_repo = SurrealPgpKeyRepository::new(pool.handle_for_repo());
    let pgp_service = PgpService::new(pgp_repo, pki_config.clone(), Arc::clone(&crypto_semaphore))
        .with_permit_wait(pki_permit_wait);
    let cert_service = CertService::new(
        ca_cert_repo,
        cert_repo.clone(),
        // X3: `pki_config` is needed again below (AppState field + the MDS
        // background job), so this is now a clone rather than the final move
        // it used to be.
        pki_config.clone(),
        Arc::clone(&crypto_semaphore),
        Arc::clone(&ca_custodians),
    )
    .with_crl_distribution(crl_distribution)
    .with_permit_wait(pki_permit_wait);
    let crl_service = axiam_pki::CrlService::new(
        SurrealCaCertificateRepository::new(pool.handle_for_repo()),
        cert_repo.clone(),
        Arc::clone(&crypto_semaphore),
        Arc::clone(&ca_custodians),
        crl_next_update_secs,
    );
    // SEC-024: DeviceAuthService now holds a CA repo for chain verification.
    // SurrealCaCertificateRepository is cloned; each clone shares the underlying Surreal<C>.
    let device_auth_service = DeviceAuthService::new(
        cert_repo.clone(),
        SurrealCaCertificateRepository::new(pool.handle_for_repo()),
    );
    let reactor_repo = SurrealReactorRepository::new(pool.handle_for_repo());
    let webhook_repo = SurrealWebhookRepository::new(pool.handle_for_repo());
    // SEC-031/SEC-059: Webhook secrets stored AES-256-GCM encrypted using the
    // same PKI encryption key. Absent key -> None (SEC-012 fail-closed
    // pattern, mirrors `pki_config.encryption_key` above): the server still
    // boots, but webhook registration and delivery are refused with an
    // explicit error + `warn!` until a real key is configured. NEVER an
    // all-zero/constant fallback key.
    let webhook_delivery = axiam_api_rest::webhook::WebhookDeliveryService::new(
        webhook_repo.clone(),
        config.pki_keyring(),
    );
    let webhook_delivery = if opts.admit_private_networks_for_tests {
        webhook_delivery.admitting_private_networks_for_tests()
    } else {
        webhook_delivery
    };
    let opaque_credential_repo = {
        let repo = axiam_db::SurrealOpaqueCredentialRepository::new(pool.handle_for_repo());
        match &record_caches {
            Some(c) => repo.with_record_caches(Arc::clone(c)),
            None => repo,
        }
    };
    let opaque_setup_repo =
        axiam_db::SurrealOpaqueServerSetupRepository::new(pool.handle_for_repo());
    // Notification-rule repository — required by the notification_rules handlers'
    // `web::Data<SurrealNotificationRuleRepository>` extractor. Without this
    // registration every /api/v1/notification-rules request 500s with
    // "App data is not configured".
    let notification_rule_repo = SurrealNotificationRuleRepository::new(pool.handle_for_repo());
    // Email-config repository (28-04, FUNC-03) — required by the
    // `handlers::email_config::*` handlers' `web::Data<SurrealEmailConfigRepository<C>>`
    // extractor. Only constructed when AXIAM__AUTH__EMAIL_ENCRYPTION_KEY is present (same
    // fail-closed, no-zero-key-fallback posture as the mail consumer above): when the
    // key is absent, `email_config_repo` stays `None` and is NOT registered as
    // app_data below, so the six email-config routes fail closed with actix's
    // "App data is not configured" 500 rather than silently encrypting with a
    // constant/zero key.
    let email_config_repo: Option<SurrealEmailConfigRepository<C>> = match config.email_keyring() {
        Some(email_key) => Some(SurrealEmailConfigRepository::new(
            pool.handle_for_repo(),
            email_key,
        )),
        None => {
            tracing::warn!(
                "AXIAM__AUTH__EMAIL_ENCRYPTION_KEY missing — email-config admin endpoints disabled"
            );
            None
        }
    };
    let federation_config_repo = SurrealFederationConfigRepository::new(pool.handle_for_repo());
    let federation_link_repo = SurrealFederationLinkRepository::new(pool.handle_for_repo());
    let assertion_replay_repo = SurrealAssertionReplayRepository::new(pool.handle_for_repo());
    // X5.1 — the single-use `jti` store shared by RFC 7523 client assertions
    // and RFC 9449 DPoP proofs.
    let proof_replay_repo = SurrealProofReplayRepository::new(pool.handle_for_repo());
    // RFC 9449 §11.1: makes a DPoP proof single-use at the *resource*
    // endpoints, which the token endpoint has done since X5.1 and the
    // extractors could not — recording a `jti` is a write, and they verified
    // proofs synchronously. Registered as its own app_data for the same reason
    // `session_validator` is: the extractors are non-generic and cannot name
    // `AppState<C>`.
    //
    // Cloned from `proof_replay_repo` rather than built beside it, so that the
    // resource endpoints and the token endpoint share one store *by
    // construction*. A proof is single-use, not single-use per endpoint, and
    // two stores would let one proof be spent once at each.
    //
    // Without it the extractors fail closed for any request presenting a DPoP
    // proof — the correct direction, and the reason this sits on the next line
    // rather than somewhere it could be forgotten.
    let dpop_replay_guard: std::sync::Arc<dyn axiam_api_rest::DpopReplayGuard> =
        std::sync::Arc::new(proof_replay_repo.clone());
    // NEW-4: durable AMQP nonce store for replay protection, shared by the
    // authz + audit consumers and swept by the periodic cleanup task.
    let amqp_nonce_repo = SurrealAmqpNonceRepository::new(pool.handle_for_repo());
    // SA-14 (N3): the server-internal queues (mail and the four outbound
    // kinds) carry a signed envelope under a server-only key derived from the
    // AMQP master key. Built here, where the key and the nonce store both exist.
    let internal_queues = amqp_signing_key.as_ref().map(|key| {
        (
            axiam_amqp::InternalSigner::new(key.clone()),
            axiam_amqp::InternalQueueGate::new(
                key.clone(),
                config.amqp.internal_queues.require_signature,
                config.amqp.replay_skew(),
                // QR1-2 / SR1-2: the work queues' own age bound, not the
                // 5-minute skew of the SDK-facing queues.
                config.amqp.internal_queue_max_age(),
                amqp_nonce_repo.clone(),
            ),
        )
    });
    if !config.amqp.internal_queues.require_signature && amqp.is_some() {
        tracing::warn!(
            "AXIAM__AMQP__INTERNAL_QUEUES__REQUIRE_SIGNATURE=false: unsigned messages on the \
             mail and outbound queues are accepted. Use this for one rolling deployment \
             only (SA-14)."
        );
    }
    // The transport of the four outbound kinds, chosen with the profile.
    let mut outbound = match (&amqp, &internal_queues) {
        (Some(amqp), Some((signer, gate))) => OutboundTransport::amqp(
            Arc::clone(amqp),
            signer.clone(),
            gate.clone(),
            fatal_stop.clone(),
        ),
        (Some(_), None) => unreachable!("the broker profile resolves the AMQP signing key"),
        (None, _) => OutboundTransport::in_process(),
    };
    let federation_login_state_repo =
        SurrealFederationLoginStateRepository::new(pool.handle_for_repo());
    let sso_handoff_code_repo = SurrealSsoHandoffCodeRepository::new(pool.handle_for_repo());
    let federation_link_step_up_repo =
        axiam_db::SurrealFederationLinkStepUpRepository::new(pool.handle_for_repo());
    let federation_link_offer_repo =
        axiam_db::SurrealFederationLinkOfferRepository::new(pool.handle_for_repo());
    // T23.2.3 — pending SAML AuthnRequests (schema v73). Built in every build:
    // the table exists whether or not SAML is compiled in, and the sweep below
    // keeps it bounded either way.
    let saml_pending_repo =
        axiam_db::SurrealPendingSamlRequestRepository::new(pool.handle_for_repo());
    // T23.2.4 — the single-logout stores (schema v76): which SPs hold which
    // session, and the logout chain. Built in every build for the same reason.
    let saml_participant_repo =
        axiam_db::SurrealSamlSpSessionRepository::new(pool.handle_for_repo());
    let saml_logout_run_repo =
        axiam_db::SurrealSamlLogoutRunRepository::new(pool.handle_for_repo());
    // Process-wide JWKS cache shared by all OIDC federation handlers (D-01/D-02/D-03).
    let jwks_cache = Arc::new(JwksCache::new());
    // B3: process-wide in-process cache for AXIAM's OWN `GET /oauth2/jwks`
    // response (distinct from the federation JWKS cache above -- see
    // `axiam_oauth2::jwks_cache` module docs).
    let oauth2_jwks_cache = Arc::new(Oauth2JwksCache::new());
    // Disable automatic redirects to prevent SSRF bypass (an HTTPS URL
    // could redirect to http:// or an internal host). Apply a global
    // timeout for consistent outbound HTTP behaviour.
    let http_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("failed to build reqwest client");
    let oauth2_client_repo = {
        let repo = SurrealOAuth2ClientRepository::new(pool.handle_for_repo());
        match &record_caches {
            Some(c) => repo.with_record_caches(Arc::clone(c)),
            None => repo,
        }
    };
    // H-026, #1112: what refuses the token of a disabled or deleted service
    // account or from before its secret was rotated, and any token of a deleted
    // OAuth2 client, on every request — REST, UMA, SSF and gRPC. Over clones of
    // the two repositories the admin API writes through, so that a write here
    // drops the cached record at once.
    let machine_admission: Arc<dyn axiam_auth::machine::MachineAdmission> =
        Arc::new(axiam_auth::machine::MachinePrincipals::new(
            service_account_repo.clone(),
            oauth2_client_repo.clone(),
        ));
    // R110W3-02 (#675): once per process, beside boot, counts only — see the module.
    let _ = crate::device_grant_scan::spawn_boot_scan(oauth2_client_repo.clone());
    // F-02: names stored before the 256-byte limit are refused by every check
    // now. Say which, once, beside boot.
    {
        let permissions = SurrealPermissionRepository::new(pool.handle_for_repo());
        let scopes = SurrealScopeRepository::new(pool.handle_for_repo());
        tokio::spawn(async move {
            for (table, rows) in [
                ("permission", permissions.over_long_actions().await),
                ("scope", scopes.over_long_names().await),
            ] {
                match rows {
                    Ok(rows) => {
                        for (tenant_id, id) in rows {
                            tracing::warn!(
                                table,
                                %tenant_id,
                                %id,
                                "a stored action or scope name is longer than the limit; \
                                 authorization checks naming it are refused, rename it"
                            );
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, table, "could not look for over-long names");
                    }
                }
            }
        });
    }
    // T21.4 — RFC 7591 initial access tokens. Read by the unauthenticated
    // registration endpoint and swept by the cleanup task.
    let oauth2_registration_token_repo =
        axiam_db::SurrealOAuth2RegistrationTokenRepository::new(pool.handle_for_repo());
    let auth_code_repo = SurrealAuthorizationCodeRepository::new(pool.handle_for_repo());
    let refresh_token_repo = SurrealRefreshTokenRepository::new(pool.handle_for_repo());
    // Separate instance for password-reset/change handlers that need direct
    // RefreshTokenRepository access via web::Data (TokenService owns the main one).
    let handler_refresh_token_repo = SurrealRefreshTokenRepository::new(pool.handle_for_repo());

    // A2/J2: the `tenant_id -> organization_id` cache. Built here rather than
    // in the `AppState` literal because the tenant scope policy below shares
    // it: one mapping, one place a deleted tenant is dropped from.
    let tenant_org_cache: Arc<axiam_api_rest::tenant_org_cache::TenantOrgCache> =
        Arc::new(Default::default());
    // #613 (T-289) — the tenant's effective `dcr_allowed_scopes`, read by every
    // service that decides what an externally registered client's token may
    // carry. Left unwired, those services refuse such clients with
    // `server_error` rather than trust the client row.
    let settings_policy = Arc::new(axiam_api_rest::scope_policy::SettingsScopePolicy::new(
        tenant_repo.clone(),
        settings_repo.clone(),
        Arc::clone(&tenant_org_cache),
    ));
    let scope_policy: axiam_oauth2::scope_ceiling::SharedScopePolicy = settings_policy.clone();
    // G-C (#818) — the tenant's effective `oauth2.refresh_reuse_response`, read
    // by the token endpoint only after a refresh-token replay was refused.
    let refresh_reuse_policy: axiam_oauth2::refresh_reuse::SharedRefreshReusePolicy =
        settings_policy;
    // SA-18 (N15) — the subject's global role names for the access token's
    // `roles` claim, read by every grant whose scopes carry `roles` (code,
    // refresh, client credentials, CIBA, device, native sign-in, exchange).
    // Left unwired, such a grant is refused with `server_error`.
    let role_source: axiam_oauth2::roles_claim::SharedRoleSource = Arc::new(
        axiam_oauth2::roles_claim::RepositoryRoleSource::new(role_repo.clone()),
    );

    // OAuth2 authorization code grant services.
    let authorize_service = AuthorizeService::new(
        oauth2_client_repo.clone(),
        auth_code_repo.clone(),
        config.auth.auth_code_lifetime_secs,
    )
    .with_scope_policy(Arc::clone(&scope_policy));
    let token_service = TokenService::new(
        oauth2_client_repo.clone(),
        // Service accounts authenticate via client-credentials too; the handler
        // dispatches on the `sa_` client-id prefix.
        service_account_repo.clone(),
        auth_code_repo,
        tenant_repo.clone(),
        refresh_token_repo,
        user_repo.clone(),
        // W4 — the session behind a refresh grant, so a re-issued ID token's
        // `auth_time` equals the original's (OIDC Core §12.2). Read only for a
        // client on the honour lane.
        session_repo.clone(),
        // T-254 — where a refresh token presented after rotation is recorded,
        // whether it was accepted under the FAPI grace or refused.
        audit_repo.clone(),
        config.auth.clone(),
        i64::try_from(config.auth.refresh_token_lifetime_secs)
            .expect("refresh_token_lifetime_secs exceeds i64::MAX"),
        // #565 (T-102) — `tls_client_auth` and `self_signed_tls_client_auth`
        // refuse a certificate AXIAM issued and revoked, by the fingerprint
        // lookup device sign-in makes.
        Arc::new(axiam_oauth2::mtls::InventoryCertificateLookup::new(
            cert_repo.clone(),
            SurrealCaCertificateRepository::new(pool.handle_for_repo()),
        )),
    )
    .with_tenant_settings(Arc::clone(&tenant_settings))
    // X1 — the same gate `AuthService` holds, so `token.pre_issue` and
    // `login.post_auth` share one routing table and one per-tenant cap.
    .with_reactor_gate(Arc::clone(&reactor_gate))
    // #613 (T-289) — see `scope_policy` above.
    .with_scope_policy(Arc::clone(&scope_policy))
    // G-C (#818) — see `refresh_reuse_policy` above.
    .with_refresh_reuse_policy(refresh_reuse_policy)
    // SA-18 (N15) — see `role_source` above.
    .with_role_source(Arc::clone(&role_source))
    // TA-19 — a client that registered itself gets tokens only while the user's
    // consent stands. Left unwired, its grants are refused with `server_error`.
    .with_client_consents(Arc::new(
        axiam_oauth2::grant_consent::RepositoryClientConsents(consent_repo.clone()),
    ))
    // X5.1 — `private_key_jwt` (RFC 7523 §2.2), one of FAPI 2.0's two
    // client-authentication families.
    //
    // Without this the crypto still exists and nothing can reach it:
    // `TokenService` answers a client registered for the method with
    // "no assertion verifier configured" and refuses — deliberately, rather
    // than falling back to another credential — so the effect of not wiring it
    // is that no client anywhere can authenticate this way. The whole
    // 56-module FAPI `private_key_jwt` conformance lane failed on that one
    // missing line.
    //
    // The JWKS cache is the FEDERATION one, shared with the OIDC IdP handlers
    // on purpose: a client's `jwks_uri` is a URL the server fetches on demand,
    // which is the same SEC-054 SSRF surface whichever feature asked for it,
    // and a second cache would be a second place for a guard to be missing.
    .with_assertion_verifier(Arc::new(
        axiam_oauth2::private_key_jwt::JwksAssertionVerifier::new(
            (*jwks_cache).clone(),
            http_client.clone(),
            proof_replay_repo.clone(),
            // Its issuers, which discovery publishes from the same
            // configuration, per-tenant ones included.
            config.auth.clone(),
        ),
    ));

    // B2 — device authorization grant (RFC 8628).
    //
    // `verification_uri` is derived from the OIDC issuer rather than
    // configured separately: a verification URI on a different origin from
    // the issuer is a phishing shape, and deriving it means the two cannot
    // drift. The device is told this URI and a user types it from memory, so
    // it is the one string in the flow that no client can validate.
    let device_grant_repo = SurrealDeviceGrantRepository::new(pool.handle_for_repo());
    let device_verification_uri = format!(
        "{}/device",
        config.auth.oauth2_issuer_url.trim_end_matches('/')
    );
    let device_authorization_service = DeviceAuthorizationService::new(
        device_grant_repo.clone(),
        SurrealRefreshTokenRepository::new(pool.handle_for_repo()),
        user_repo.clone(),
        audit_repo.clone(),
        config.auth.clone(),
        i64::try_from(config.auth.refresh_token_lifetime_secs)
            .expect("refresh_token_lifetime_secs exceeds i64::MAX"),
        device_verification_uri,
    )
    .with_tenant_settings(Arc::clone(&tenant_settings))
    .with_scope_policy(Arc::clone(&scope_policy))
    .with_role_source(Arc::clone(&role_source))
    // X1 / SB-18 (N17) — the device grant mints an access token, so it holds
    // the same gate `TokenService` does and runs `token.pre_issue`.
    .with_reactor_gate(Arc::clone(&reactor_gate));

    // G-7 — CIBA. The pending-request store seals a ping-mode request's
    // notification credentials under `pki_encryption_key`, the key webhook
    // secrets use; without it a ping-mode request is refused and poll works.
    // The sweep below (`ciba_request` on `/health/jobs`) shares this store.
    let ciba_request_repo =
        axiam_db::SurrealCibaRequestRepository::new(pool.handle_for_repo(), config.pki_keyring());
    // The ping kind's publisher (T23.7.2, D-65): one channel for the decision
    // path's enqueue and for the consumer's TTL-delayed retries, below. A
    // queued message is the request's record id and tenant — never the
    // `auth_req_id` or the notification token.
    let ciba_ping_publisher = outbound.publisher(OutboundKind::CibaPing).await;
    let ciba_service = axiam_oauth2::ciba::CibaService::new(
        ciba_request_repo.clone(),
        user_repo.clone(),
        config.auth.clone(),
        // #599 (T-424) — the per-(client, hint) cap on `bc-authorize` counts in
        // the shared rate-limit table every replica writes, so it holds across
        // replicas; its bucket keys are an HMAC under a key derived from the
        // signing key every replica already shares. Its allowance is
        // `AXIAM__RATE_LIMIT__BC_AUTHORIZE_PER_HINT` (#639; never preset, so
        // the value read here is final; `0` stops the start-up here with
        // `validate`'s message).
        axiam_oauth2::ciba::CibaHintCap::derived_from(
            Arc::new(axiam_db::SurrealRateLimitBucketRepository::new(
                pool.handle_for_repo(),
            )),
            config.auth.jwt_private_key_pem.as_bytes(),
        )
        .with_per_hint(config.rate_limit.bc_authorize_per_hint_checked()),
    )
    // D-61 — signed authentication requests (CIBA Core §7.1.1, FAPI-CIBA).
    // The keys come through the same federation JWKS cache the
    // `private_key_jwt` verifier above uses (one SSRF guard, one cache entry
    // per client), and the `jti` goes into the same proof-replay table. Not
    // wiring it would refuse every signed request with `server_error` — never
    // accept one unverified.
    .with_signed_request_verifier(Arc::new(
        axiam_oauth2::ciba_signed_request::JwksSignedRequestVerifier::new(
            (*jwks_cache).clone(),
            http_client.clone(),
            proof_replay_repo.clone(),
        ),
    ))
    // D-65 — an approval or a refusal of a ping-mode request queues its
    // notification on the dispatcher (the consumer is spawned with the other
    // kinds' below).
    .with_ping_publisher(Arc::clone(&ciba_ping_publisher));

    // B3 — token exchange (RFC 8693).
    //
    // The ordinary access-token lifetime is the exchanged-token ceiling: an
    // exchange is a narrowing, so it has no business producing something
    // longer-lived than a normal token. It is applied on top of "never
    // outlives its subject", not instead of it.
    let token_exchange_service = TokenExchangeService::new(
        tenant_repo.clone(),
        config.auth.clone(),
        i64::try_from(config.auth.access_token_lifetime_secs)
            .expect("access_token_lifetime_secs exceeds i64::MAX"),
    )
    .with_tenant_settings(Arc::clone(&tenant_settings))
    .with_role_source(Arc::clone(&role_source))
    // X1 / SB-18 (N17) — the exchange runs `token.pre_issue` on both paths and
    // `login.post_auth` on the external one, through the same gate
    // `AuthService` and `TokenService` hold.
    .with_reactor_gate(Arc::clone(&reactor_gate))
    // Wave-5 review F2 — a user subject or actor token must name a live
    // session (the validator every REST request uses) of an account that may
    // still act.
    .with_subject_liveness(Arc::new(
        axiam_api_rest::token_exchange::SessionAndAccountLiveness::new(
            Arc::clone(&session_validator),
            user_repo.clone(),
            // #1112: without the record caches; see `SubjectLiveness::machine`.
            Arc::new(axiam_auth::machine::MachinePrincipals::new(
                SurrealServiceAccountRepository::new(pool.handle_for_repo()),
                SurrealOAuth2ClientRepository::new(pool.handle_for_repo()),
            )),
        ),
    ))
    // And a refusal for the account's status is recorded as a refused sign-in is.
    .with_sign_in_refusal_sink(Arc::clone(&sign_in_refusal_sink) as _)
    // B10: its log lines name the stated client address as the rows do.
    .with_audit_minimisation(audit_minimisation);

    // B5 / RFC 9126. Composed here at the root, not lazily: an AppState field
    // that only the test builder populates is exactly the gap that left B2's
    // grant unreachable in a real deployment.
    let session_client_repo = SurrealSessionClientRepository::new(pool.handle_for_repo());
    // X2 — UMA 2.0 permission tickets. Built here with the other repositories
    // because `pool` is moved before the `AppState` literal is assembled.
    let permission_ticket_repo =
        axiam_db::repository::SurrealPermissionTicketRepository::new(pool.handle_for_repo());
    let par_service = ParService::new(
        oauth2_client_repo.clone(),
        SurrealPushedAuthRequestRepository::new(pool.handle_for_repo()),
    );

    // QUAL-07: hoist the 13 per-request service constructions
    // (password_reset.rs/email_verification.rs/federation.rs) into
    // once-at-startup singletons.
    //
    // These two repos were NEVER registered in main.rs before this plan (a
    // pre-existing bug — see 29-03-SUMMARY.md): `SurrealPasswordResetTokenRepository`
    // and `SurrealEmailVerificationTokenRepository` are constructed here
    // purely to build the two hoisted services below; no handler touches
    // them directly, so they are not their own AppState field.
    let password_reset_token_repo =
        SurrealPasswordResetTokenRepository::new(pool.handle_for_repo());
    let email_verification_token_repo =
        SurrealEmailVerificationTokenRepository::new(pool.handle_for_repo());

    let password_reset_service = PasswordResetService::new(
        user_repo.clone(),
        password_reset_token_repo,
        federation_link_repo.clone(),
        password_history_repo.clone(),
        session_repo.clone(),
        handler_refresh_token_repo.clone(),
        Arc::clone(&crypto_semaphore),
        config.auth.hash_acquire_timeout_secs,
    );
    let email_verification_service = EmailVerificationService::new(
        user_repo.clone(),
        email_verification_token_repo,
        federation_link_repo.clone(),
    );
    // OidcFederationService bakes in the federation encryption key at
    // construction (unlike SamlFederationService, which needs none) — so
    // absence of AXIAM__AUTH__FEDERATION_ENCRYPTION_KEY is resolved ONCE
    // here (`None`) rather than per-request; the 4 OIDC handler call sites
    // return the identical fail-closed error as before.
    let oidc_federation_service = config.auth.federation_keyring().map(|keyring| {
        OidcFederationService::new(
            federation_config_repo.clone(),
            federation_link_repo.clone(),
            user_repo.clone(),
            http_client.clone(),
            Arc::clone(&jwks_cache),
            keyring,
        )
        // #877 (SA-13): a suspended tenant's callback is refused once the
        // provider's answer verifies, before a user or link is written.
        .with_tenant_admission(Arc::new(tenant_repo.clone()))
    });
    // SamlFederationService::new needs no encryption key — constructed
    // unconditionally regardless of the saml Cargo feature's own gating
    // (only the SAML REST handlers/routes stay #[cfg(feature = "saml")]).
    //
    // R101W2-01: the ACS's and the metadata's signature verification run on
    // the blocking pool under the deployment's crypto semaphore.
    #[cfg(feature = "saml")]
    let saml_federation_service = SamlFederationService::new(
        federation_config_repo.clone(),
        federation_link_repo.clone(),
        user_repo.clone(),
        assertion_replay_repo.clone(),
        http_client.clone(),
    )
    // #654: the same bounded wait as Argon2id and the CRL re-sign give it.
    .with_crypto_gate(axiam_federation::saml_gate::CryptoGate::new(
        Arc::clone(&crypto_semaphore),
        std::time::Duration::from_secs(config.auth.hash_acquire_timeout_secs),
    ))
    // #877 (SA-13): as the OIDC service above.
    .with_tenant_admission(Arc::new(tenant_repo.clone()))
    .with_idp_issuer_reporter(axiam_api_rest::handlers::federation::saml_issuer_reporter(
        audit_repo.clone(),
    ));
    // T23.2.3 (G-2) — the SAML IdP: the SP registry, the pending-request store,
    // the tenant signing-credential service (D-21: its keys are sealed through
    // the database custodian of the same custodian set the CAs use) and the
    // issuer, built on the deployment's root issuer and the pairwise key.
    let saml_idp_state = bundles::SamlIdpState {
        sp_repo: axiam_db::SurrealSamlServiceProviderRepository::new(pool.handle_for_repo()),
        pending_repo: saml_pending_repo.clone(),
        participant_repo: saml_participant_repo.clone(),
        logout_run_repo: saml_logout_run_repo.clone(),
        credential_service: axiam_pki::saml_signing::SamlIdpCredentialService::new(
            cert_service.clone(),
            Arc::clone(&ca_custodians),
            axiam_db::SurrealSamlIdpCredentialRepository::new(pool.handle_for_repo()),
        ),
        #[cfg(feature = "saml")]
        issuer: Arc::new(axiam_federation::saml_idp::SamlIdpIssuer::new(
            config.auth.root_issuer(),
            config
                .saml_pairwise_key
                .map(axiam_federation::saml_idp::PairwiseKey::new),
        )),
    };

    // G-5 / T23.5.2 — the SSF stream registry. Push credentials are sealed
    // under the key webhook secrets use (D-49); without it a stream with a push
    // header cannot be stored and everything else works.
    let ssf_stream_repo =
        axiam_db::SurrealSsfStreamRepository::new(pool.handle_for_repo(), config.pki_keyring());
    // T23.5.3 — the poll/hold buffer and the one emitter every change site calls
    // (D-52). The emitter does nothing until the outbox is bound (below, once the
    // broker's publisher exists); the two ports are bound to it now.
    let ssf_event_buffer_repo =
        axiam_db::SurrealSsfEventBufferRepository::new(pool.handle_for_repo());
    // D-53 (1): the step-up record the honour lane writes and the return leg
    // consumes; its ten-minute expiry is swept by the cleanup scheduler.
    let ssf_step_up_repo = axiam_db::SurrealSsfStepUpRepository::new(pool.handle_for_repo());
    // H-009: the first legs of authorization requests that demand an
    // interaction; the ten-minute expiry is swept by the cleanup scheduler.
    let login_hop_repo = axiam_db::SurrealLoginHopRepository::new(pool.handle_for_repo());
    // D-55: SSF requires per-tenant issuers in a deployment of more than one
    // tenant. One gate for the process: the emitter, the poll endpoint,
    // discovery and the push deliverer ask it; a change is audited per tenant
    // with SSF on.
    let ssf_gate = Arc::new(axiam_oauth2::ssf::SsfIssuerGate::new(
        config.auth.tenant_issuer_paths,
        Arc::new(tenant_repo.clone()),
    ));
    ssf_gate.bind_observer(Arc::new(
        axiam_api_rest::ssf_emitter::SharedIssuerAudit::new(
            org_repo.clone(),
            tenant_repo.clone(),
            settings_repo.clone(),
            audit_repo.clone(),
        ),
    ));
    let ssf_emitter = axiam_api_rest::ssf_emitter::SsfEmitter::new(
        ssf_stream_repo.clone(),
        tenant_repo.clone(),
        settings_repo.clone(),
        user_repo.clone(),
        config.auth.clone(),
        ssf_gate.clone(),
    );
    ssf_session_sink.bind(Arc::new(ssf_emitter.clone()));
    ssf_account_sink.bind(Arc::new(ssf_emitter.clone()));

    // G7: resolve the deployment rate-limit posture BEFORE validation and
    // before `config.rate_limit` / `config.grpc` are cloned into the App
    // factory and the gRPC task. `AXIAM__RATE_LIMIT__PROFILE` (default
    // `internet`) presets the machine-traffic family — key mode, token,
    // introspect, revoke, REST authz and the gRPC authz ceiling — as one
    // coherent unit; any `AXIAM__RATE_LIMIT__*` / `AXIAM__GRPC__*` env var the
    // operator set explicitly still wins. Human endpoints (login, register,
    // password reset, MFA) are never preset — see `RateLimitProfile`.
    let mut rate_limit_posture = config.rate_limit.apply_profile_from_env();
    if let Some(per_sec) = rate_limit_posture.grpc_authz_per_sec_preset
        && !config.grpc.apply_rate_limit_preset_from_env(per_sec)
    {
        rate_limit_posture
            .operator_overrides
            .push(axiam_api_grpc::config::ENV_GRPC_AUTHZ_PER_SEC);
    }

    config.rate_limit.validate();

    // G7: one non-secret line stating the posture this process is actually
    // enforcing, so an operator can see what they shipped (all values are
    // configuration, never credentials).
    tracing::info!(
        profile = config.rate_limit.profile.as_str(),
        preset_applied = rate_limit_posture.preset_applied,
        key_mode = config.rate_limit.key.as_str(),
        login_per_min = config.rate_limit.login_per_min,
        register_per_min = config.rate_limit.register_per_min,
        password_reset_per_min = config.rate_limit.password_reset_per_min,
        mfa_per_min = config.rate_limit.mfa_per_min,
        token_per_min = config.rate_limit.token_per_min,
        introspect_per_min = config.rate_limit.introspect_per_min,
        revoke_per_min = config.rate_limit.revoke_per_min,
        authz_check_per_min = config.rate_limit.authz_check_per_min,
        bc_authorize_per_hint = config.rate_limit.bc_authorize_per_hint,
        grpc_authz_per_sec = config.grpc.grpc_authz_per_sec,
        operator_overrides = %rate_limit_posture.overrides_display(),
        "Rate-limit posture active"
    );

    // R-4 (narrows T-212/T-233): the number AND the rule that derives it, in
    // one line, next to the posture it shapes.
    //
    // `trusted_hops` decides which entry of `X-Forwarded-For` becomes the
    // rate-limit key, on BOTH listeners — they read the same variable. One too
    // high and the header is discarded on every request, every client keys on
    // the proxy's address, and the whole deployment shares one bucket. That is
    // T-212's off-by-one, and it went unnoticed because nothing said so. The
    // extractors now warn and count when it happens
    // (`axiam_rate_limit_xff_discarded_total`); this line is the other half —
    // an operator reading boot logs sees the value in force and the rule
    // together, and can check one against their own topology before any traffic
    // arrives.
    let trusted_hops: usize = std::env::var("AXIAM__RATE_LIMIT__TRUSTED_HOPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    tracing::info!(
        trusted_hops,
        rule = "trusted_hops = proxies - 1",
        implies_proxies = trusted_hops + 1,
        metric = "axiam_rate_limit_xff_discarded_total",
        "Rate-limit client-IP derivation: X-Forwarded-For is trusted for \
         {trusted_hops} appended hop(s), i.e. this server expects {} proxy/proxies \
         in front of it. Both listeners read the same value. If that count is \
         wrong the header is discarded and every client keys on the peer — \
         watch axiam_rate_limit_xff_discarded_total.",
        trusted_hops + 1
    );

    // #711 (R110-01, T-212): which peers may write `X-Forwarded-For` at all.
    // Parsed here so a list that does not parse stops the boot instead of
    // silently reading every peer's header; every extractor then reads the
    // same list (`TrustedProxies::configured`). The empty list keeps the
    // header read from every peer — the shipped `k8s/` topology re-encrypts
    // from ingress-nginx to this native TLS listener — so on a native TLS
    // listener it is said once, here: that is the listener a client with no
    // proxy in front (the FreeRADIUS recipe's mutual TLS) reaches directly.
    let trusted_proxies =
        trusted_proxies_for_boot(|name| std::env::var(name)).unwrap_or_else(|e| panic!("{e}"));
    // The WARN / INFO for this list is emitted below, once the gRPC listener's
    // TLS is resolved: it names whichever listener(s) terminate TLS here.

    // §4 item 1 (security-analysis-2026-08-02): the bucket key for
    // `/oauth2/{token,introspect,revoke}` is derived from the raw form body
    // BEFORE the credential check, so under `AXIAM__RATE_LIMIT__KEY=client_id`
    // it is attacker-mintable. Silent for the shipped default (`ip`); `warn!`
    // for `client_id`; a softer `info!` note for the partially-mintable
    // `ip_client_id`. Same shape as the I3 advisory below and the
    // session-validation cache's startup `warn!` — announce the opt-in mode
    // that carries the caveat, say nothing when the safe default is active.
    config.rate_limit.warn_on_mintable_key();

    // T-244: a default tenant that does not parse is treated as unset, which
    // is the right behaviour — discovery is a public, unauthenticated document
    // and a fat-fingered UUID must not `500` for every relying party — and was
    // also completely silent, so a deployment that set it concluded the
    // setting does not work. Said once here, never on the request path (the
    // accessor is called per discovery request, and a warning there is a log
    // flood any anonymous caller can drive), and describing the value's shape
    // rather than the value: this variable is not proven to hold a tenant id,
    // so it is not proven to hold something safe to print.
    if let Some(problem) = config.auth.default_tenant_id_diagnostic() {
        tracing::warn!(
            variable = "AXIAM__AUTH__OAUTH2_DEFAULT_TENANT_ID",
            value_shape = %problem,
            "the configured default tenant is not a UUID and is being ignored; \
             discovery will serve the document it serves when the variable is \
             unset, and no endpoint URL will carry a tenant"
        );
    }

    // I3: should the machine-traffic throttling advisory be armed on the
    // shared rate-limit counter built further down? Only when the shipped
    // `internet` defaults are what this process is actually enforcing —
    // i.e. no posture preset was applied AND no machine limit was pinned by
    // hand. An operator who chose `gateway`/`mesh`, or who set the numbers
    // themselves, has already made this sizing decision.
    let arm_machine_traffic_advisory = {
        use axiam_api_rest::config::rate_limit::{
            ENV_AUTHZ_CHECK_PER_MIN, ENV_INTROSPECT_PER_MIN, ENV_REVOKE_PER_MIN, ENV_TOKEN_PER_MIN,
        };
        config.rate_limit.profile == axiam_api_rest::config::rate_limit::RateLimitProfile::Internet
            && ![
                ENV_TOKEN_PER_MIN,
                ENV_INTROSPECT_PER_MIN,
                ENV_REVOKE_PER_MIN,
                ENV_AUTHZ_CHECK_PER_MIN,
            ]
            .iter()
            .any(|name| std::env::var_os(name).is_some())
    };

    let bind_addr = config.server.bind_address();
    let server_config = config.server.clone();
    // Direct-TLS is opt-in (default: terminate at the proxy layer). Cloned out
    // of `config.server` before `server_config` is moved into the App factory
    // closure below so the bind decision can still read it (F-04).
    let mut tls_config = config.server.tls.clone();

    // Build the mTLS client trust store from the organization CAs an operator
    // flagged in the admin UI (`mtls_trust_anchor`). Only their PUBLIC
    // certificates are exported; the signing keys stay with their custodian.
    // See `crate::mtls_anchors` for the whole argument, including why an
    // operator's own `client_auth` / `client_ca_path` is never overridden.
    //
    // Read here rather than at the bind below because rustls builds its
    // `RootCertStore` once, from this config — and because a flagged CA has to
    // reach `tls_config` before it is moved into the App factory.
    // Wave-5 review F4(a): who chose `client_ca_path`, read before `apply`
    // can rewrite it — afterwards a path boot set to the bundle and an
    // operator's own file at that same path look alike.
    let client_ca_origin = crate::tls::ClientCaOrigin::of_configured(&tls_config);
    let operator_owns_bundle = crate::mtls_anchors::operator_owns_bundle_path(&tls_config);
    // A fresh handle: `ca_cert_repo` was moved into the CA service above, and
    // the repositories are cheap clones over one shared pool.
    let anchor_repo = SurrealCaCertificateRepository::new(pool.handle_for_repo());
    let anchor_result = anchor_repo
        .read_mtls_trust_anchors()
        .await
        .map(crate::mtls_anchors::AnchorSet::of);
    // S4-AB1: an import took any text that began with a CA until now.
    match anchor_repo.list_with_several_certificates().await {
        Ok(cas) => {
            for ca in cas {
                tracing::warn!(
                    ca_id = %ca.record_id,
                    organization_id = %ca.organization_id,
                    subject = %ca.subject,
                    mtls_trust_anchor = ca.mtls_trust_anchor.unwrap_or(false),
                    "the stored text of this CA holds more than one PEM block; AXIAM uses only \
                     the certificate it is recorded and shown as. If another CA was meant to be \
                     trusted too, import it on its own"
                );
            }
        }
        Err(e) => tracing::warn!(error = %e, "could not look for CAs with several certificates"),
    }
    // What the listeners below will hold of the flagged CAs, `None` when that
    // could not be read; the periodic re-read compares with it (H-140).
    let mut installed_anchors: Option<String> = None;
    let mut bundle_written = true;
    let mut boot_disk = crate::mtls_anchors::Disk::default();
    let mut skipped_anchors = Vec::new();
    match anchor_result {
        Ok(anchors) => {
            anchors.report_skipped();
            let plan = crate::mtls_anchors::plan(&tls_config, &anchors);
            match &plan {
                crate::mtls_anchors::AnchorPlan::NoAnchors => {}
                crate::mtls_anchors::AnchorPlan::NoBundlePath => {
                    tracing::warn!(
                        anchors = anchors.count,
                        "CA certificates are flagged as mTLS trust anchors but there is \
                         nowhere to write the bundle — set \
                         AXIAM__SERVER__TLS__CLIENT_CA_BUNDLE_PATH (or \
                         AXIAM__SERVER__TLS__CERT_PATH, beside which it defaults). \
                         Client-certificate authentication is NOT enabled."
                    );
                }
                crate::mtls_anchors::AnchorPlan::OperatorOwnsBundlePath { path, anchor_count } => {
                    tracing::warn!(
                        anchors = anchor_count,
                        client_ca_path = %path.display(),
                        "CA certificates are flagged as mTLS trust anchors, but \
                         AXIAM__SERVER__TLS__CLIENT_CA_PATH names the file the flagged-CA \
                         bundle would be written to. That file is the operator's and is left \
                         exactly as it is; the flagged CAs are NOT trusted. Point \
                         AXIAM__SERVER__TLS__CLIENT_CA_BUNDLE_PATH elsewhere, or unset \
                         CLIENT_CA_PATH, to use them."
                    );
                }
                crate::mtls_anchors::AnchorPlan::Write {
                    pem, anchor_count, ..
                } => {
                    if let Some(path) = crate::mtls_anchors::apply(&mut tls_config, &plan) {
                        let bundle = path.display().to_string();
                        tracing::info!(
                            anchors = anchor_count,
                            %bundle,
                            client_auth = ?tls_config.client_auth,
                            "mTLS client trust store built from flagged organization CAs"
                        );
                        // S4-AB2: the listeners below are built from `pem`, not
                        // from this file, so a volume that refuses it or does
                        // not answer is reported and tried again, no more.
                        let pem = pem.clone();
                        let written = boot_disk
                            .run("writing the bundle", move || {
                                crate::mtls_anchors::write_bundle(&path, &pem)
                            })
                            .await;
                        bundle_written = matches!(written, Ok(Ok(())));
                        if !bundle_written {
                            tracing::error!(
                                %bundle,
                                result = ?written,
                                "could not write the mTLS client-CA bundle; the listeners do \
                                 not depend on it"
                            );
                        }
                    }
                }
            }
            installed_anchors = Some(anchors.pem);
            skipped_anchors = anchors.skipped;
        }
        Err(e) => tracing::error!(
            error = %e,
            "could not read the mTLS trust anchors — \
             client-certificate authentication is left as configured"
        ),
    }

    // The seam that lets flagging a CA take effect without a restart.
    //
    // Built from the bundle path resolved against the *final* `tls_config`, so
    // a reload writes the same file the next boot reads and the two cannot
    // drift. Constructed even when nothing is flagged today: the whole point is
    // that the first CA an operator flags applies immediately, and a reloader
    // that only existed when anchors already existed would miss exactly that
    // case.
    let managed_bundle = if operator_owns_bundle {
        None
    } else {
        crate::mtls_anchors::bundle_path(&tls_config)
    };
    if let Some(old) = crate::tls::grpc_client_ca()
        .and_then(|ca| crate::mtls_anchors::grpc_reads_old_default(&tls_config, &ca))
    {
        tracing::warn!(
            grpc_client_ca = %old.display(),
            bundle = ?tls_config.client_ca_bundle_path,
            "AXIAM__GRPC_TLS_CLIENT_CA_PATH names the place where the bundle of the flagged CAs \
             used to be written, and AXIAM__SERVER__TLS__CLIENT_CA_BUNDLE_PATH now names \
             another. The gRPC listener trusts what the old file lists, and un-flagging or \
             revoking a CA does not change that. Point both at the same file to have the \
             listener follow the flagged CAs"
        );
    }
    // With nothing flagged, whose the file is decides what a gRPC listener on it
    // starts with. Asked here, once, so that the reloader below knows what is
    // left to do about it.
    let mut bundle_owner = None;
    if let Some(bundle) = managed_bundle.as_deref()
        && installed_anchors.as_ref().is_some_and(String::is_empty)
        && crate::tls::grpc_listener_reads(bundle)
    {
        let owner = BundleOwner::of(tokio::fs::read_to_string(bundle).await, &anchor_repo).await;
        let bundle = bundle.display();
        match &owner {
            BundleOwner::Axiam { lists_cas: false } => {}
            BundleOwner::Axiam { lists_cas: true } => tracing::warn!(
                %bundle,
                "no CA is flagged as an mTLS trust anchor, but the bundle AXIAM wrote still \
                 lists some; they are NOT trusted, and the file is replaced"
            ),
            BundleOwner::Operator(_) => tracing::warn!(
                %bundle,
                "no CA is flagged as an mTLS trust anchor; the gRPC listener trusts the CAs in \
                 this file, which AXIAM did not write as far as it can tell. Flagging a CA \
                 replaces the file. To keep it, name another file in \
                 AXIAM__GRPC_TLS_CLIENT_CA_PATH; to have the listener follow the flagged CAs, \
                 delete it"
            ),
            BundleOwner::Unknown(error) => tracing::error!(
                %bundle,
                %error,
                "no CA is flagged as an mTLS trust anchor, and whether AXIAM wrote this file \
                 could not be told; the gRPC listener does not trust the CAs in it until it can"
            ),
        }
        bundle_owner = Some(owner);
    }
    let mut trust_anchor_reload = crate::mtls_anchors::TrustAnchorReload::new(
        SurrealCaCertificateRepository::new(pool.handle_for_repo()),
        // F4(a): never the operator's own file.
        managed_bundle.clone(),
    )
    .with_installed(installed_anchors.clone(), bundle_written)
    .with_skipped(skipped_anchors)
    .with_disk(boot_disk);
    if let Some(owner) = &bundle_owner {
        trust_anchor_reload = trust_anchor_reload.with_bundle_owner(owner);
    }
    // H-140: tell the other replicas after a change, and hear of theirs. The
    // message only says "read again"; the task spawned beside the listeners
    // below does the reading, and also does it on an interval, so a lost
    // message or a deployment without a broker converges too.
    if let (Some(amqp), Some(signing_key)) = (amqp.as_ref(), amqp_signing_key.as_ref()) {
        let replica_id = uuid::Uuid::new_v4();
        trust_anchor_reload = trust_anchor_reload.with_announcer(Arc::new(
            axiam_amqp::TrustAnchorReloadPublisher::new(
                Arc::clone(amqp) as Arc<dyn axiam_amqp::PublisherChannelFactory>,
                axiam_amqp::InternalSigner::new(signing_key.clone()),
                replica_id,
            ),
        ));
        let consumer = axiam_amqp::keep_trust_anchor_reload_consumer(
            Arc::clone(amqp) as Arc<dyn axiam_amqp::PublisherChannelFactory>,
            trust_anchor_reload.wake(),
            signing_key.clone(),
            replica_id,
            config.amqp.replay_skew(),
        );
        fatal_stop.spawn_consumer("AMQP trust-anchor reload consumer", consumer, None);
    }
    let trust_anchor_reload = Arc::new(trust_anchor_reload);
    let trust_anchor_reloader: Option<Arc<dyn axiam_api_rest::TrustAnchorReloader>> =
        Some(trust_anchor_reload.clone());

    let rate_limit_cfg = config.rate_limit.clone();
    let auth_config = config.auth.clone();

    // PERF-01: initialize the process-wide HIBP circuit breaker from
    // AuthConfig (config-crate wired, not a manual env parse) before the
    // HTTP server starts serving.
    axiam_auth::hibp_breaker::init_global(
        auth_config.hibp_breaker_threshold,
        auth_config.hibp_breaker_cooldown_secs,
    );

    tracing::info!(bind = %bind_addr, "Starting REST API server");

    // D7: build the shared authorization decision cache — on by default;
    // `None` when `AXIAM__AUTHZ__DECISION_CACHE_ENABLED=false`, and then every
    // engine below is constructed without a cache. The SAME
    // `Arc<DecisionCache>` is cloned into the REST, gRPC and AMQP engines so
    // an invalidation triggered from a REST mutation handler is observed on
    // every read path (all role/permission/resource mutations are REST
    // endpoints).
    let decision_cache = config.authz.build_decision_cache();
    if let Some(cache) = decision_cache.as_ref() {
        tracing::info!(
            // §17.1: the accessor, not the raw field. This was the workspace's
            // sole non-test raw read, and it logged the operator's *requested*
            // TTL while the cache ran on the clamped one — so an operator who
            // set 86400 saw "86400" here and reasonably concluded the clamp
            // had not applied. `configured_ttl_secs` is emitted only when the
            // two differ, which is exactly when the discrepancy needs
            // explaining.
            ttl_secs = config.authz.decision_cache_ttl_secs(),
            configured_ttl_secs = (config.authz.decision_cache_ttl_secs
                != config.authz.decision_cache_ttl_secs())
            .then_some(config.authz.decision_cache_ttl_secs),
            max_entries = config.authz.decision_cache_max_entries,
            // Multi-replica posture stated at the point of enablement, not
            // only in the docs. Without the §4.2 broadcast channel,
            // invalidation is process-local, so on any deployment with more
            // than one replica the worst-case revocation latency for the
            // deployment is the TTL. See the `decision_cache` module docs.
            revocation_scope = if config.authz.decision_cache_broadcast_enabled {
                "cross-replica: invalidations fan out over AMQP (§4.2)"
            } else {
                "process-local: other replicas stay stale up to ttl_secs"
            },
            "AuthZ decision cache ENABLED (D7)"
        );
        // Observability for the cache's own bounds (plan H5 item 4): without
        // this there is no way to tell a cache holding its full
        // `max_entries` from one that is silently evicting, nor to see the
        // FIFO queue length that used to grow without bound. Cheap: one
        // snapshot per interval, off the request path.
        let cache = Arc::clone(cache);
        let interval_secs = std::env::var("AXIAM__AUTHZ__DECISION_CACHE_STATS_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(60);
        if interval_secs > 0 {
            tokio::spawn(async move {
                let mut ticker =
                    tokio::time::interval(std::time::Duration::from_secs(interval_secs));
                ticker.tick().await; // the first tick fires immediately
                loop {
                    ticker.tick().await;
                    let s = cache.snapshot();
                    let total = s.hits + s.misses;
                    tracing::info!(
                        entries = s.entries,
                        tenants = s.tenants,
                        queue_slots = s.queue_slots,
                        hits = s.hits,
                        misses = s.misses,
                        hit_rate_pct = if total == 0 {
                            0.0
                        } else {
                            (s.hits as f64 / total as f64) * 100.0
                        },
                        // §4.2: `trusted=false` / a rising `bypassed` means this
                        // replica cannot hear cross-replica invalidations and is
                        // evaluating everything against the database.
                        trusted = s.trusted,
                        bypassed = s.bypassed,
                        overtaken = s.overtaken,
                        "AuthZ decision cache stats (D7)"
                    );
                }
            });
        }
    }

    // `amqp_signing_key` (SEC-022/SECHRD-08) is resolved further up, next to
    // the X1 reactor gate — the gate signs reactor events with the same master
    // key, and it is constructed before `AuthService`. §4.2's cross-replica
    // cache-invalidation publisher, below, signs with that same value.
    //
    // NEW-4: freshness skew window shared by both consumers.
    let amqp_replay_skew = config.amqp.replay_skew();

    // §4.2: cross-replica decision-cache invalidation over the existing
    // RabbitMQ transport. Requires BOTH the decision cache and the broadcast
    // switch; with either off this is `None` and every `invalidate_*` stays
    // local-only and infallible, exactly as documented before §4.2.
    //
    // `replica_id` is fresh per process: it names this replica's own fanout
    // queue and is stamped into every broadcast so the publisher recognises
    // (and ignores) its own echo.
    //
    // #1120: the engines publish through the layer that keeps what the broker
    // did not confirm. The teardown stops its task.
    let (invalidation_broadcaster, invalidation_retries): (
        Option<Arc<dyn axiam_authz::InvalidationBroadcaster>>,
        Option<axiam_authz::RetryTask>,
    ) = match (
        config.authz.cross_replica_invalidation_enabled(),
        decision_cache.as_ref(),
        amqp.as_ref(),
        amqp_signing_key.as_ref(),
    ) {
        // Without the broker the broadcast is refused at boot (minimal profile),
        // so this arm is only ever reached with AMQP on.
        (true, Some(cache), Some(amqp), Some(amqp_signing_key)) => {
            let replica_id = uuid::Uuid::new_v4();
            let broadcast_skew = config.authz.decision_cache_broadcast_skew();

            // §13.4 observation 2: the publisher takes the *manager*, not a
            // channel. It opens a publisher-confirm channel lazily and reopens
            // it after any channel-level exception. Previously this was one
            // channel created here and held for the process lifetime, so a
            // single exception made every access-narrowing mutation 503 until
            // the process restarted — the consumer side was supervised with
            // backoff, this side was not.
            //
            // Publisher confirms remain mandatory: without them the broker
            // answers `NotRequested` and a broadcast the broker never accepted
            // would be reported as success — the exact silent failure §4.2
            // exists to remove.
            let publisher = Arc::new(axiam_amqp::CacheInvalidationPublisher::new(
                Arc::clone(amqp) as Arc<dyn axiam_amqp::PublisherChannelFactory>,
                amqp_signing_key.clone(),
                replica_id,
            ));

            // §13.4 observation 1: trust otherwise follows consumer liveness
            // alone, which a `queue.unbind` defeats silently. This tracks
            // whether our own broadcasts still come back to us.
            let liveness = Arc::new(axiam_amqp::InvalidationLiveness::new());

            // The consumer grants the cache its trust, and takes it back on every
            // exit; this keeps it running.
            let consumer = axiam_amqp::keep_cache_invalidation_consumer(
                Arc::clone(amqp),
                Arc::clone(cache),
                amqp_signing_key.clone(),
                replica_id,
                broadcast_skew,
                Some(Arc::clone(&liveness)),
            );
            fatal_stop.spawn_consumer("AMQP cache-invalidation consumer", consumer, None);

            // §13.4 observation 1 — the liveness watchdog. It can take the
            // cache's trust and have the consumer subscribe again, never
            // give trust.
            if let Some(interval) = config.authz.decision_cache_broadcast_heartbeat() {
                let heartbeat = axiam_amqp::keep_cache_invalidation_heartbeat(
                    Arc::clone(&publisher),
                    Arc::clone(cache),
                    Arc::clone(&liveness),
                    interval
                        .to_std()
                        .expect("heartbeat interval is a small positive duration"),
                );
                fatal_stop.spawn_consumer("AMQP cache-invalidation heartbeat", heartbeat, None);
            }
            // No `else`: `decision_cache_broadcast_heartbeat()` returns `Some`
            // whenever broadcast is on (§15.2). Heartbeats are not disableable —
            // they are the only thing that detects a replica whose queue has been
            // unbound, and an earlier revision let one environment variable turn
            // that off with nothing but a warning.

            tracing::info!(
                replica_id = %replica_id,
                exchange = axiam_amqp::exchanges::AUTHZ_CACHE_INVALIDATE,
                skew_secs = config.authz.decision_cache_broadcast_skew_secs,
                heartbeat_secs = config.authz.decision_cache_broadcast_heartbeat_secs,
                "Cross-replica AuthZ decision-cache invalidation ENABLED (§4.2, fanout) — a \
                 mutation whose broadcast the broker does not confirm returns 503 and its \
                 broadcast is retried, and this replica will not serve from cache while its \
                 invalidation consumer is down"
            );
            let (broadcaster, retries) = axiam_authz::RetryingBroadcaster::spawn(publisher);
            (Some(broadcaster), Some(retries))
        }
        _ => (None, None),
    };

    // Build REST-facing authorization checker (D-01, D-02).
    let rest_authz: Arc<dyn axiam_api_rest::authz::AuthzChecker> = {
        let engine = axiam_authz::AuthorizationEngine::new(
            role_repo.clone(),
            permission_repo.clone(),
            resource_repo.clone(),
            scope_repo.clone(),
            group_repo.clone(),
        )
        .with_batch_config(
            config.authz.batch_strategy,
            config.authz.batch_max_concurrency,
        );
        let engine = match decision_cache.as_ref() {
            Some(cache) => engine.with_decision_cache(cache.clone()),
            None => engine,
        };
        Arc::new(match invalidation_broadcaster.as_ref() {
            Some(b) => engine.with_invalidation_broadcaster(b.clone()),
            None => engine,
        })
    };

    // G-3 (T23.3.4): a membership the directory mapping changes at sign-in
    // flushes that one subject's cached decisions locally and on every replica
    // (the same call the group-membership routes make), so a role that arrived
    // through a group the directory has since removed does not outlive the
    // sign-in that noticed. A failed broadcast is logged here and retried by
    // the broadcaster (#1120); the local cache is already flushed.
    {
        let authz = Arc::clone(&rest_authz);
        directory_membership_slot.set(Arc::new(move |tenant_id, user_id| {
            let authz = Arc::clone(&authz);
            Box::pin(async move {
                if let Err(error) = authz.invalidate_subject(tenant_id, user_id).await {
                    tracing::error!(
                        target: "axiam::directory",
                        %tenant_id,
                        %user_id,
                        %error,
                        "the decision-cache flush after a directory change of an account \
                         could not be broadcast to the other replicas yet; it is retried"
                    );
                }
            })
        }));
    }

    // The asynchronous authorization consumer and the external audit-ingestion
    // consumer are AMQP-only (G-8, D-59): without the broker nothing arrives to
    // be consumed. AXIAM's own audit events never touch AMQP — the audit
    // middleware writes SurrealDB directly — so they are unaffected.
    if let (Some(amqp), Some(amqp_signing_key)) = (&amqp, &amqp_signing_key) {
        // Spawn AMQP authorization consumer on a background task.
        let amqp_channel = amqp
            .create_channel()
            .await
            .expect("Failed to create AMQP authz consumer channel");
        let authz_amqp = Arc::clone(amqp);
        let amqp_engine = {
            let engine = axiam_authz::AuthorizationEngine::new(
                role_repo.clone(),
                permission_repo.clone(),
                resource_repo.clone(),
                scope_repo.clone(),
                group_repo.clone(),
            )
            .with_batch_config(
                config.authz.batch_strategy,
                config.authz.batch_max_concurrency,
            );
            let engine = match decision_cache.as_ref() {
                Some(cache) => engine.with_decision_cache(cache.clone()),
                None => engine,
            };
            match invalidation_broadcaster.as_ref() {
                Some(b) => engine.with_invalidation_broadcaster(b.clone()),
                None => engine,
            }
        };
        let amqp_signing_key_clone = amqp_signing_key.clone();
        let authz_nonce_repo = amqp_nonce_repo.clone();
        // SA-13 (N16): a suspended tenant's authz requests are denied.
        let authz_tenant_repo = tenant_repo.clone();
        let authz_consumer = axiam_amqp::authz_consumer::start_authz_consumer(
            authz_amqp,
            amqp_channel,
            amqp_engine,
            amqp_signing_key_clone,
            authz_nonce_repo,
            authz_tenant_repo,
            amqp_replay_skew,
            authz_reply_queues,
        );
        fatal_stop.spawn_consumer("AMQP authz consumer", authz_consumer, None);

        // Create notification publisher (available for services to emit events).
        // CQ-B29: publisher created but not yet wired into app_data — see comment at
        // app_data registration site. Prefixed with _ to suppress unused-variable warning.
        let notif_channel = amqp
            .create_publisher_channel()
            .await
            .expect("Failed to create AMQP notification channel");
        let _notification_publisher = axiam_amqp::NotificationPublisher::new(notif_channel);

        // Spawn AMQP audit event consumer on a background task.
        let audit_channel = amqp
            .create_channel()
            .await
            .expect("Failed to create AMQP audit consumer channel");
        let amqp_audit_repo = audit_repo.clone();
        let audit_signing_key = amqp_signing_key.clone();
        // A suspended or deleted tenant's audit events are refused.
        let audit_tenant_repo = tenant_repo.clone();
        let audit_consumer = axiam_amqp::audit_consumer::start_audit_consumer(
            audit_channel,
            amqp_audit_repo,
            audit_signing_key,
            audit_tenant_repo,
            amqp_replay_skew,
        );
        fatal_stop.spawn_consumer("AMQP audit consumer", audit_consumer, None);
    }

    // Outbound mail (password-reset, email-verify, notification rules, GDPR
    // export notices, CIBA approval mail). With the broker: a publisher channel
    // on `axiam.mail.outbound`. Without it (G-8, D-59): a bounded in-process
    // channel whose worker is spawned with the mail consumer below — or, with no
    // email encryption key, no worker at all and a publisher that refuses and
    // says why.
    let (mail_outbound_publisher, mail_queue) = match &amqp {
        Some(amqp) => {
            let mail_pub_channel = amqp
                .create_publisher_channel()
                .await
                .expect("Failed to create AMQP mail outbound publisher channel");
            (
                MailTransportPublisher::Amqp(
                    MailOutboundPublisher::new(mail_pub_channel, internal_signer(&internal_queues))
                        .with_topology_repair(Arc::clone(amqp)),
                ),
                None,
            )
        }
        None if config.email_encryption_key.is_some() => {
            let (publisher, queue) = axiam_amqp::in_process_mail_channel();
            (MailTransportPublisher::InProcess(publisher), Some(queue))
        }
        None => (
            MailTransportPublisher::InProcess(axiam_amqp::InProcessMailPublisher::disabled()),
            None,
        ),
    };

    // U-5: the mail queue exists now, so a sign-in refused because the account
    // is still pending verification can quietly be sent a fresh activation
    // link (one per account per cooldown, inside the resend endpoint's daily
    // cap). The mailer reads nothing back to the caller.
    sign_in_refusal_sink.attach_mailer(Arc::new(
        axiam_auth::sign_in_refusal::VerificationMailer::new(
            email_verification_service.clone(),
            tenant_repo.clone(),
            mail_outbound_publisher.clone(),
            config.auth.clone(),
        ),
    ));

    // Webhook delivery publisher (CORR-03/D-06/D-07) — used by emit() to
    // enqueue onto the webhook kind (the durable axiam.webhook queue with the
    // broker, the in-process dispatcher without), and by the consumer below to
    // schedule retries.
    let webhook_publisher = outbound.publisher(OutboundKind::Webhook).await;

    // Spawn the webhook consumer on a background task (CORR-03/D-06).
    // The webhook kind of the shared outbound dispatcher (D-36): the webhook
    // deliverer (WebhookDeliveryService::deliver_once behind the core
    // OutboundDeliverer port) is registered with the consumer loop, which with
    // the broker schedules retries natively via the retry-queue TTL+DLX
    // (D-07/D-08, bounded exponential backoff read from AXIAM__WEBHOOK__* —
    // D-20) and, either way, writes per-attempt/terminal audit records (D-09).
    // Later kinds (SSF push, outbound SCIM, CIBA ping) register their own
    // deliverer here.
    {
        let mut outbound_deliverers = OutboundDeliverers::new();
        outbound_deliverers
            .register(Arc::new(webhook_delivery.clone()))
            .expect("Failed to register the webhook deliverer");
        outbound.spawn_consumer(
            OutboundKind::Webhook,
            outbound_deliverers,
            audit_repo.clone(),
            OutboundRetryConfig::from_env_for(OutboundKind::Webhook),
        );
        tracing::info!("Webhook consumer spawned");
    }

    // G-5 / T23.5.3 — the SSF push kind of the same dispatcher (D-36): one
    // publisher channel for enqueueing events and for the consumer's TTL-delayed
    // retries, the outbox every producer submits to (D-48), and a consumer
    // supervisor that is the webhook one's copy (the duplication is known and
    // carried to F4). Retry env vars are `AXIAM__SSF_PUSH__*`.
    let ssf_publisher = outbound.publisher(OutboundKind::SsfPush).await;
    let ssf_outbox: Arc<dyn axiam_core::models::ssf::SsfOutbox> =
        Arc::new(axiam_oauth2::ssf_delivery::SsfOutboxService::new(
            ssf_event_buffer_repo.clone(),
            Arc::clone(&ssf_publisher),
        ));
    ssf_emitter.bind_outbox(Arc::clone(&ssf_outbox));
    {
        let mut ssf_deliverers = OutboundDeliverers::new();
        let ssf_deliverer = axiam_oauth2::ssf_delivery::SsfPushDeliverer::new(
            ssf_stream_repo.clone(),
            ssf_event_buffer_repo.clone(),
            config.auth.clone(),
            ssf_gate.clone(),
        );
        let ssf_deliverer = if opts.admit_private_networks_for_tests {
            ssf_deliverer.admitting_private_networks_for_tests()
        } else {
            ssf_deliverer
        };
        ssf_deliverers
            .register(Arc::new(ssf_deliverer))
            .expect("Failed to register the SSF push deliverer");
        outbound.spawn_consumer(
            OutboundKind::SsfPush,
            ssf_deliverers,
            audit_repo.clone(),
            OutboundRetryConfig::from_env_for(OutboundKind::SsfPush),
        );
        tracing::info!("SSF push consumer spawned");
    }

    // Notification rules reach the audit stream through this sink: the HTTP audit
    // middleware's worker (further down) feeds it every request's row, and, since
    // T23.6.3 (D-58), the SCIM consumer below feeds it the dispatcher's own rows
    // — a dead letter is not an HTTP request, so without that second path a rule
    // for `scim_delivery_failed` would match nothing in a running server.
    //
    // A rule mails each recipient once per (rule, event, window) — the rule's
    // `window_minutes` — and counts the rest, the next mail saying how many
    // (#551, T-117). The window is claimed in the datastore, so every replica
    // sees the same one. The SCIM consumer's dead letters keep their own gate
    // (one per target per hour, D-73) and are not windowed again.
    let notification_sink: Arc<dyn axiam_audit::AuditEventSink> = Arc::new(
        axiam_audit::NotificationSink::new(
            notification_rule_repo.clone(),
            axiam_db::SurrealNotificationWindowRepository::new(pool.handle_for_repo()),
            mail_outbound_publisher.clone(),
        )
        .with_tenant_settings(Arc::clone(&tenant_settings)),
    );

    // A lockout is not visible in the request's own row, so it is written as a
    // row of its own, which the rules for `account_locked` match. The extra
    // seconds cover an exchange finished at the very end of its lifetime.
    lockout_sink.bind(Arc::new(
        axiam_audit::AccountLockoutAudit::new(
            axiam_audit::NotifyingAuditLog::new(
                audit_repo.clone(),
                notification_sink.clone(),
                tenant_repo.clone(),
                Arc::new(axiam_audit::NotifyEveryRow),
            ),
            user_repo.clone(),
            std::time::Duration::from_secs(axiam_auth::opaque::SESSION_LIFETIME_SECS as u64 + 10),
        )
        .with_owner_notice(Arc::new(
            axiam_api_rest::handlers::password_notice::PasswordDisabledMail::new(
                user_repo.clone(),
                tenant_repo.clone(),
                mail_outbound_publisher.clone(),
            ),
        )),
    ));

    // G-6 / T23.6.2 (D-57) — outbound SCIM provisioning, the third kind of the
    // same dispatcher: one publisher channel (enqueue, and the consumer's
    // TTL-delayed retries), the provisioner every repository reports to, and the
    // deliverer behind the same `spawn_outbound_consumer` as the other kinds.
    // Retry env vars are `AXIAM__SCIM_PUSH__*`. Targets' credentials are sealed
    // under the key webhook secrets use; without it the deliverer cannot open
    // one and a target cannot be stored (the management API is T23.6.4).
    // The deliverer is also the reconciliation job's way out to the downstream
    // (T23.6.3, D-58): one instance, so that both share its credential path and
    // its access-token cache.
    // The management API starts an on-demand run through the same instance
    // (T23.6.4, `POST /api/v1/scim-targets/{id}/reconcile`).
    let (scim_reconciliation, scim_reconcile_trigger): (
        Arc<dyn axiam_scim::outbound::ScimReconciliation>,
        Arc<dyn axiam_api_rest::state::bundles::ScimReconcileTrigger>,
    ) = {
        let scim_publisher = outbound.publisher(OutboundKind::ScimPush).await;
        let scim_retry = OutboundRetryConfig::from_env_for(OutboundKind::ScimPush);
        let scim_target_repo =
            axiam_db::SurrealScimTargetRepository::new(db_handle.clone(), config.pki_keyring());
        let bound = provisioning_sink.bind(Arc::new(axiam_scim::outbound::ScimProvisioner::new(
            scim_target_repo.clone(),
            Arc::clone(&scim_publisher),
        )));
        debug_assert!(bound, "the provisioning sink is bound exactly once");
        // The attempt ceiling is told to the deliverer so that the dead letter
        // the consumer makes of a last failed attempt is counted on the target
        // once; the backoff, so that the per-target breaker's window follows
        // the schedule the operator set (#550, T-414).
        let scim_deliverer = Arc::new(
            axiam_scim::outbound::ScimPushDeliverer::new(
                scim_target_repo,
                axiam_db::SurrealScimTargetLinkRepository::new(db_handle.clone()),
                axiam_db::SurrealScimTargetStateRepository::new(db_handle.clone()),
                user_repo.clone(),
                group_repo.clone(),
                Arc::clone(&scim_publisher),
            )
            .with_max_attempts(scim_retry.max_attempts)
            .with_backoff(
                Duration::from_millis(scim_retry.backoff_base_ms),
                Duration::from_millis(scim_retry.backoff_ceiling_ms),
            ),
        );
        let mut scim_deliverers = OutboundDeliverers::new();
        scim_deliverers
            .register(scim_deliverer.clone())
            .expect("Failed to register the SCIM push deliverer");
        outbound.spawn_consumer(
            OutboundKind::ScimPush,
            scim_deliverers,
            // The dispatcher's `scim_push.delivery_failed` row is the record of a
            // dead letter and what a `scim_delivery_failed` notification rule
            // matches (D-58): written through the notifying wrapper, which lets
            // one per target per hour reach the rules (W5 F4 review, T-418,
            // D-73) — every row is still appended.
            crate::scim_notification::scim_dead_letter_audit(
                audit_repo.clone(),
                notification_sink.clone(),
                tenant_repo.clone(),
                axiam_db::SurrealScimTargetStateRepository::new(db_handle.clone()),
            ),
            scim_retry,
        );
        tracing::info!("SCIM push consumer spawned");
        (
            scim_deliverer.clone(),
            Arc::new(axiam_scim::outbound::ReconcileLauncher::new(scim_deliverer)),
        )
    };

    // G-7 / T23.7.2 (D-65) — the CIBA ping kind of the same dispatcher: the
    // deliverer re-reads the request and the client, opens the request's sealed
    // notification credentials and POSTs through `guarded_fetch_no_redirect`.
    // Retry env vars are `AXIAM__CIBA_PING__*`. No new loop: the same
    // `spawn_outbound_consumer` as every other kind.
    {
        let mut ciba_ping_deliverers = OutboundDeliverers::new();
        ciba_ping_deliverers
            .register(Arc::new(axiam_oauth2::ciba_ping::CibaPingDeliverer::new(
                ciba_request_repo.clone(),
                oauth2_client_repo.clone(),
            )))
            .expect("Failed to register the CIBA ping deliverer");
        outbound.spawn_consumer(
            OutboundKind::CibaPing,
            ciba_ping_deliverers,
            audit_repo.clone(),
            OutboundRetryConfig::from_env_for(OutboundKind::CibaPing),
        );
        tracing::info!("CIBA ping consumer spawned");
    }
    // All four consumers are running: what stops them in order at the teardown
    // (P23W5-A4). The broker keeps its queues; the in-process dispatcher writes
    // a `delivery_abandoned` row for what it still holds.
    let outbound_shutdown = outbound.shutdown();

    // #529: one outbound rule for every email provider connection — the
    // consumer's sends and the management routes' save check and test send.
    let email_outbound = email_egress(&config);

    // The AMQP mail consumer's stop signal and task, for the teardown.
    let (mail_stop_tx, mail_stop_rx) = tokio::sync::watch::channel(false);
    let mut mail_consumer_task = None;

    // Spawn the mail consumer on a background task (D-14): the AMQP consumer
    // with the broker, the in-process worker without it (G-8, D-59).
    // Only spawned when AXIAM__AUTH__EMAIL_ENCRYPTION_KEY is present; otherwise
    // mail delivery is disabled and a warning was logged at startup (T-5-key-absent).
    if let Some(email_key) = config.email_keyring() {
        let mail_egress = email_outbound.clone();
        let mail_email_config_repo =
            SurrealEmailConfigRepository::new(db_handle.clone(), email_key);
        let mail_audit_repo = audit_repo.clone();
        let mail_user_repo = user_repo.clone();
        let mail_template_repo = SurrealEmailTemplateRepository::new(db_handle.clone());
        // The tenant and organization the mail is about, so `{{tenant_name}}`
        // and `{{org_name}}` resolve. Every built-in template uses them and no
        // publisher supplied them, so activation mail went out reading
        // "activate your {{tenant_name}} account".
        let mail_tenant_repo = SurrealTenantRepository::new(db_handle.clone());
        let mail_org_repo = SurrealOrganizationRepository::new(db_handle.clone());
        // L4: the EmailChangeNotice recipient exception is checked against its
        // notice record before any mail leaves.
        let mail_notice_repo = SurrealAccountLockReportRepository::new(db_handle.clone());
        if let Some(amqp) = &amqp {
            let mail_channel = amqp
                .create_channel()
                .await
                .expect("Failed to create AMQP mail consumer channel");
            let mail_amqp = Arc::clone(amqp);
            let (mail_signer, mail_gate) = internal_queues
                .clone()
                .expect("the broker profile resolves the AMQP signing key");
            let mut stop = mail_stop_rx;
            // Asked to stop, it did not die.
            let stop_asked = Arc::new(AtomicBool::new(false));
            let asked = Arc::clone(&stop_asked);
            let mail_consumer = axiam_amqp::start_mail_consumer_until(
                async move {
                    let _ = stop.wait_for(|stop| *stop).await;
                    asked.store(true, Ordering::Release);
                },
                mail_amqp,
                mail_channel,
                mail_gate,
                mail_signer,
                mail_egress,
                mail_email_config_repo,
                mail_audit_repo,
                mail_user_repo,
                mail_template_repo,
                mail_tenant_repo,
                mail_org_repo,
                mail_notice_repo,
            );
            mail_consumer_task = Some(fatal_stop.spawn_consumer(
                "AMQP mail consumer",
                mail_consumer,
                Some(stop_asked),
            ));
        } else if let Some(queue) = mail_queue {
            axiam_amqp::spawn_in_process_mail_worker_default(
                queue,
                mail_egress,
                mail_email_config_repo,
                mail_audit_repo,
                mail_user_repo,
                mail_template_repo,
                mail_tenant_repo,
                mail_org_repo,
                mail_notice_repo,
            );
        }
        tracing::info!("Mail consumer spawned");
    } else {
        // Error, not warn, and it names the consequence rather than the cause.
        //
        // Without this consumer nothing ever *delivers* a message: every
        // password reset, activation mail and GDPR export notice is published to
        // the queue and read by nobody. The API cannot tell the caller — the
        // reset endpoint answers a uniform `{"sent": true}` for every outcome by
        // design (D-15), so an operator with no mail has a working-looking API,
        // a silent inbox, and one line of startup output between them.
        tracing::error!(
            "Mail consumer NOT spawned — AXIAM__AUTH__EMAIL_ENCRYPTION_KEY is missing. \
             NO transactional mail will be delivered: password-reset links, \
             email-verification links and GDPR export notices are queued and \
             never sent. Set the key and restart."
        );
    }

    // X3 (D10): weekly FIDO MDS3 background refresh job. `should_spawn_refresh_job`
    // is the single gate — `mds_enabled: false` (the shipped default) or
    // `mds_refresh_interval_secs == 0` both mean this branch is never taken,
    // so a default deployment makes ZERO outbound MDS calls (see
    // `crate::mds_job`'s unit tests for the pure decision function
    // this reads, since `main()` itself cannot be linked from `tests/`).
    if crate::mds_job::should_spawn_refresh_job(&pki_config) {
        let mds_repo_for_job = mds_repo.clone();
        let mds_blob_url = pki_config.mds_blob_url.clone();
        let mds_blob_path = pki_config.mds_blob_path.clone();
        let mds_leaf_dns = pki_config.mds_leaf_dns.clone();
        let mds_interval_secs = pki_config.mds_refresh_interval_secs;
        let mds_ca_cache_for_job = Arc::clone(&attestation_ca_cache);
        tokio::spawn(async move {
            // Jitter the FIRST fire only, so replicas that start at the same
            // moment don't all hit the MDS BLOB source in the same second
            // (D10). `Uuid::new_v4` is already a dependency of this binary
            // (used for `replica_id` above) — no new crate for randomness.
            let jitter =
                crate::mds_job::jitter_secs(mds_interval_secs, uuid::Uuid::new_v4().as_u128());
            tracing::info!(
                interval_secs = mds_interval_secs,
                jitter_secs = jitter,
                blob_source = if mds_blob_path.is_some() {
                    "local_file"
                } else {
                    "network"
                },
                "FIDO MDS3 background refresh job starting (D10)"
            );
            tokio::time::sleep(Duration::from_secs(jitter)).await;

            let mut ticker = tokio::time::interval(Duration::from_secs(mds_interval_secs));
            loop {
                ticker.tick().await;
                // D11: every outcome is logged — `mds.refreshed` on success
                // (axiam_db::mds_ingest::ingest_blob) and `mds.refresh_failed`
                // on a fetch/verify failure (axiam_pki::mds's
                // `log_fetch_failure`, invoked from `ingest_from_url`/
                // `ingest_from_file`) — both fire from inside these calls
                // regardless of caller, so the admin-triggered
                // `POST /api/v1/mds/refresh` endpoint and this background job
                // share exactly one audit-emitting code path.
                let outcome = if let Some(path) = &mds_blob_path {
                    axiam_db::mds_ingest::ingest_from_file(&mds_repo_for_job, path, &mds_leaf_dns)
                        .await
                } else {
                    axiam_db::mds_ingest::ingest_from_url(
                        &mds_repo_for_job,
                        &mds_blob_url,
                        &mds_leaf_dns,
                        false, // production: never allow private/loopback targets
                    )
                    .await
                };

                match outcome {
                    // W2-D3: the CA-list cache only needs rebuilding when the
                    // set of known attestation roots actually changed — a
                    // no-op refresh or a rejected rollback left it untouched.
                    Ok(
                        o @ (axiam_db::mds_ingest::MdsIngestOutcome::Initial { .. }
                        | axiam_db::mds_ingest::MdsIngestOutcome::Replaced { .. }),
                    ) => {
                        tracing::info!(
                            outcome = ?o,
                            "FIDO MDS3 background refresh completed with new entries"
                        );
                        mds_ca_cache_for_job.invalidate();
                    }
                    Ok(o) => {
                        tracing::info!(outcome = ?o, "FIDO MDS3 background refresh completed (no change)");
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "FIDO MDS3 background refresh failed");
                    }
                }
            }
        });
        tracing::info!(
            interval_secs = pki_config.mds_refresh_interval_secs,
            "FIDO MDS3 background refresh job spawned (D10)"
        );
    } else {
        tracing::info!(
            mds_enabled = pki_config.mds_enabled,
            refresh_interval_secs = pki_config.mds_refresh_interval_secs,
            "FIDO MDS3 background refresh job NOT spawned (disabled, or refresh interval is 0) \
             — zero outbound MDS calls"
        );
    }

    // Build gRPC services and spawn server on a background task.
    let grpc_addr = config.grpc.bind_address();
    // One knob for both listeners: the reloader walks every registered leaf,
    // so a separate gRPC interval would be a number with nothing to control.
    let config_tls_reload_interval_secs = config.server.tls.reload_interval_secs;
    let grpc_engine = {
        let engine = axiam_authz::AuthorizationEngine::new(
            role_repo.clone(),
            permission_repo.clone(),
            resource_repo.clone(),
            scope_repo.clone(),
            group_repo.clone(),
        )
        .with_batch_config(
            config.authz.batch_strategy,
            config.authz.batch_max_concurrency,
        );
        let engine = match decision_cache.as_ref() {
            Some(cache) => engine.with_decision_cache(cache.clone()),
            None => engine,
        };
        match invalidation_broadcaster.as_ref() {
            Some(b) => engine.with_invalidation_broadcaster(b.clone()),
            None => engine,
        }
    };
    // X1 / R2.3 — `ReactorAdminServiceImpl`'s own `AuthorizationEngine`.
    // `AuthorizationEngine` does not implement `Clone`, so it cannot share
    // `grpc_engine`'s instance; built identically (same repositories, same
    // decision cache, same invalidation broadcaster) so the two stay
    // coherent — see `start_grpc_server`'s `reactor_engine` doc comment.
    let grpc_reactor_engine = {
        let engine = axiam_authz::AuthorizationEngine::new(
            role_repo.clone(),
            permission_repo.clone(),
            resource_repo.clone(),
            scope_repo.clone(),
            group_repo.clone(),
        )
        .with_batch_config(
            config.authz.batch_strategy,
            config.authz.batch_max_concurrency,
        );
        let engine = match decision_cache.as_ref() {
            Some(cache) => engine.with_decision_cache(cache.clone()),
            None => engine,
        };
        match invalidation_broadcaster.as_ref() {
            Some(b) => engine.with_invalidation_broadcaster(b.clone()),
            None => engine,
        }
    };
    // SA-12 (N4, D-2) — `UserServiceImpl`'s own `AuthorizationEngine`, built
    // identically for the same reason as `grpc_reactor_engine` above.
    let grpc_user_engine = {
        let engine = axiam_authz::AuthorizationEngine::new(
            role_repo.clone(),
            permission_repo.clone(),
            resource_repo.clone(),
            scope_repo.clone(),
            group_repo.clone(),
        )
        .with_batch_config(
            config.authz.batch_strategy,
            config.authz.batch_max_concurrency,
        );
        let engine = match decision_cache.as_ref() {
            Some(cache) => engine.with_decision_cache(cache.clone()),
            None => engine,
        };
        match invalidation_broadcaster.as_ref() {
            Some(b) => engine.with_invalidation_broadcaster(b.clone()),
            None => engine,
        }
    };
    let grpc_reactor_repo = reactor_repo.clone();
    // `pool` is moved into `health_checker` before this point (see the
    // comment near `session_client_repo` above), so this reuses the
    // `audit_repo` instance built earlier from `pool.handle_for_repo()`
    // rather than calling `pool` again.
    // Behind the notification rules (TA-66): `ValidateCredentials` writes its
    // rows itself, and a refused password there is a `login_failure`.
    let grpc_reactor_audit_repo = crate::grpc_notification::grpc_audit_log(
        audit_repo.clone(),
        Arc::clone(&notification_sink),
        tenant_repo.clone(),
    );
    let grpc_reactor_routing_invalidator = Arc::clone(&reactor_routing_invalidator);
    // SEC-101: read off the SAME gate the REST layer holds, so the gRPC and
    // REST reactor-admin surfaces cannot disagree about whether a registration
    // is acceptable. Refusing on one and accepting on the other would leave
    // the outage one `grpcurl` away.
    let grpc_reactor_dispatch_available = {
        use axiam_core::models::reactor::ReactorGate;
        reactor_gate.can_dispatch()
    };
    let grpc_user_repo = user_repo.clone();
    let grpc_auth_config = config.auth.clone();
    let grpc_config = config.grpc.clone();
    // SECHRD-03 gap closure (24-07 follow-up): thread the same shared
    // Surreal<C> handle used by the REST repositories so the gRPC shared
    // rate-limit pre-check can enforce the multi-replica bucket store
    // (GrpcSharedRateLimitLayer), not just the per-replica in-memory
    // governor.
    //
    // `start_grpc_server` builds its OWN `SharedRateLimitCounter` from this
    // handle (see `shared_rate_limit_counter` below for the REST one). Two
    // counters in one process is correct, not a bug: their bucket keys never
    // overlap — the gRPC layer only ever writes `grpc_authz:<ip>`, while the
    // REST middleware writes `<rest_endpoint>:<key_part>` — so neither can
    // fragment the other's local count. Both read the same
    // `AXIAM__RATE_LIMIT__SHARED*` env knobs, so they behave identically.
    let grpc_db = db_handle.clone();
    let grpc_batch_max_concurrency = config.authz.batch_max_concurrency;
    // A4/J10: hand the gRPC listener the SAME session repository the REST path
    // uses — same instance, therefore same validation cache, therefore every
    // REST-side invalidation hook (logout, password change, MFA reset, refresh
    // rotation) already serves gRPC and event-path revocation is immediate in
    // strict mode too. A freshly constructed repository here would have its own
    // cache that nothing invalidates, which is precisely the stale allow this
    // mode exists to prevent.
    let grpc_strict_revocation: Option<
        std::sync::Arc<dyn axiam_api_grpc::middleware::strict_revocation::SessionRevocationCheck>,
    > = if grpc_config.strict_revocation {
        Some(std::sync::Arc::new(session_repo.clone()))
    } else {
        None
    };
    // B1 — the gRPC listener shares the ONE crypto semaphore built above (and
    // handed to `AppState` below), not a second instance: the permit count
    // bounds peak concurrent ~19 MiB Argon2id arenas process-wide, and
    // `UserService/ValidateCredentials` verifies passwords just like REST login.
    let grpc_crypto_semaphore = Arc::clone(&crypto_semaphore);
    // The tenant-effective lockout policy, resolved from the SAME settings and
    // tenant repositories the REST login handler reads. Both transports check
    // credentials, so both must meter failures against the administrator's
    // configured `max_failed_login_attempts` — a gRPC path still counting to the
    // deployment default would be a brute-force budget the admin UI does not
    // show and cannot lower.
    let grpc_lockout_policy: Arc<dyn axiam_auth::lockout::LockoutPolicySource> =
        Arc::new(axiam_auth::lockout::SettingsLockoutPolicy::new(
            settings_repo.clone(),
            tenant_repo.clone(),
            axiam_auth::lockout::policy_from_config(&config.auth),
        ));
    // R-1 / T-234 — the gRPC listener's TLS, built HERE rather than inside
    // `axiam-api-grpc`, because the reloadable certificate resolver lives in
    // this crate (layer 8) and that one is layer 6.
    //
    // Built before the REST listener's config (further down, at the bind) on
    // purpose-free grounds — order does not matter. `shared_resolver` returns
    // the SAME `ReloadableCertResolver` to whichever of the two asks second,
    // whenever both name the same cert and key, which is the documented
    // topology ("there is no second certificate and there must not be", Pi
    // runbook §14.4). One `SIGHUP`, both listeners renewed.
    //
    // Panics on a set-but-unreadable path: T-233 rests on "a typo is a failed
    // boot", because the alternative is a port an operator believes is TLS
    // quietly serving plaintext.
    let grpc_start = match managed_bundle.as_deref() {
        Some(bundle) if crate::tls::grpc_listener_reads(bundle) => {
            let start = match &installed_anchors {
                // S4-AB2: the set boot read, not the file it may have failed to
                // write.
                Some(pem) if !pem.is_empty() => crate::tls::FlaggedStart::Set(pem.clone()),
                // H-140, S4-AB4: nothing is flagged, so a bundle that lists a
                // CA counts only if it is an operator's own.
                Some(_) => match bundle_owner {
                    Some(BundleOwner::Operator(text)) => crate::tls::FlaggedStart::File(text),
                    _ => crate::tls::FlaggedStart::Set(String::new()),
                },
                None => crate::tls::FlaggedStart::FileOrEmpty,
            };
            Some((bundle, start))
        }
        _ => None,
    };
    let grpc_tls = match crate::tls::grpc_tls_from_env(grpc_start) {
        Some(config) => {
            // The seam that lets an ACME renewal take effect without a
            // restart. Called on BOTH listeners' paths since R-1 — either can
            // be the only one with TLS on — and idempotent, so the REST bind
            // calling it again below is a no-op.
            crate::tls::spawn_leaf_reloader(config_tls_reload_interval_secs);
            crate::tls::grpc_tls(config)
        }
        None => axiam_api_grpc::GrpcTls::Plaintext,
    };

    // #731 (R111W2-01, T-212): the empty-list WARN, decided on both listeners'
    // native TLS. Here rather than beside the parse because the gRPC settings
    // resolve here (they need the reload interval, read from the config far
    // below the parse), and a bad list still stops the boot at the parse.
    if let Some(warning) = trusted_proxies.boot_warning_for(
        config.server.tls.enabled,
        matches!(grpc_tls, axiam_api_grpc::GrpcTls::Rustls(..)),
    ) {
        tracing::warn!(
            variable = axiam_core::forwarded_for::TRUSTED_PROXIES_VAR,
            "{warning}"
        );
    } else if trusted_proxies.is_none() {
        tracing::info!(
            "Rate-limit client-IP derivation: {} is `none`; X-Forwarded-For is read from \
             no peer and every request is keyed on its own address, on both listeners.",
            axiam_core::forwarded_for::TRUSTED_PROXIES_VAR
        );
    } else if !trusted_proxies.is_empty() {
        let networks: Vec<String> = trusted_proxies
            .networks()
            .iter()
            .map(ToString::to_string)
            .collect();
        tracing::info!(
            trusted_proxies = %networks.join(","),
            "Rate-limit client-IP derivation: X-Forwarded-For is read only from these \
             peers; every other request is keyed on its own address. Both listeners \
             read the same list."
        );
    }

    // Resolved by the teardown once the REST listener has stopped (P23W5-A11);
    // dropping the sender, on an early return, resolves it too.
    let (grpc_stop, grpc_stopped) = tokio::sync::oneshot::channel::<()>();
    let died = fatal_stop.clone();
    let grpc_machine_admission = Arc::clone(&machine_admission);
    let grpc_task = tokio::spawn(async move {
        // Set once the server has been told to stop: an end before that is a
        // failure, whatever it returns (A-02).
        let stop_asked = Arc::new(AtomicBool::new(false));
        let asked = Arc::clone(&stop_asked);
        let server = start_grpc_server(
            grpc_addr,
            grpc_engine,
            grpc_user_repo,
            grpc_auth_config,
            &grpc_config,
            grpc_db,
            grpc_batch_max_concurrency,
            grpc_strict_revocation,
            grpc_reactor_engine,
            grpc_reactor_repo,
            grpc_reactor_audit_repo,
            grpc_reactor_routing_invalidator,
            grpc_reactor_dispatch_available,
            grpc_crypto_semaphore,
            grpc_lockout_policy,
            grpc_user_engine,
            grpc_machine_admission,
            grpc_tls,
            deployment_profile,
            async move {
                let _ = grpc_stopped.await;
                asked.store(true, Ordering::Release);
            },
        );
        died.watch("gRPC server", server, &stop_asked).await;
    });

    // `notification_sink` (built above, before the outbound consumers) is how
    // notification rules reach the audit stream. Without it
    // `NotificationDispatcher` is constructed nowhere and every rule an
    // administrator configures is inert — stored, listed by the API, shown in the
    // admin UI, and consulted by nothing.
    //
    // A request-audit row that is dropped (queue full) or fails to append is
    // counted, reported on `/health/jobs` and, when `AXIAM__GDPR_AUDIT_DLQ_FILE`
    // names a file, written to it (T-108). The GDPR records (the export and
    // erasure requests, the erasure sweep's, a tenant deletion's) take the same
    // file, so this is the one boot-time warning for all of them (#552).
    // `AXIAM__GDPR_AUDIT_DLQ_MAX_BYTES` bounds the file (R1W2-02); a value that
    // is not a whole number of bytes, or is below the minimum, fails the boot
    // rather than leaving the file unbounded.
    let dead_letter = DeadLetterWriter::from_env()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    if !dead_letter.is_configured() {
        tracing::warn!(
            env_var = DEAD_LETTER_FILE_ENV,
            "no audit dead-letter file is configured — an audit row the datastore refuses \
             (request-audit rows that are dropped or fail to append, and the GDPR export, \
             erasure and tenant-deletion records) is counted and logged but cannot be \
             recovered; point it at a volume that outlives the container"
        );
    }
    let audit_middleware = match opts.audit_hold_for_tests.take() {
        Some(released) => AuditMiddleware::spawn_configured(
            crate::audit_hold::HeldAuditLog {
                inner: audit_repo.clone(),
                released,
            },
            Some(notification_sink.clone()),
            dead_letter,
            axiam_audit::middleware::CHANNEL_CAPACITY,
        ),
        None => AuditMiddleware::spawn_configured(
            audit_repo.clone(),
            Some(notification_sink.clone()),
            dead_letter,
            axiam_audit::middleware::CHANNEL_CAPACITY,
        ),
    }
    // N-108: minimised before a row is queued or dead-lettered, not only as the
    // repository stores it.
    .with_minimisation(audit_minimisation);
    // A handle kept outside the App factory closure, which takes ownership of
    // the middleware. Cloning shares the shutdown flag — see
    // `AuditMiddleware::begin_shutdown` — so this is the same worker, reachable
    // after `http_server.run()` returns.
    let audit_shutdown = audit_middleware.clone();
    // The in-process dispatcher's refused enqueues leave their `delivery_abandoned`
    // row in this middleware's non-blocking queue rather than writing it on the
    // producer's path (#596). No-op with the broker.
    outbound.bind_audit(&audit_middleware);

    // Audit retention (T-119). Resolved here, and LOGGED either way: a policy
    // that silently deletes records is worse than one that deletes none, so
    // the window in force has to be visible in the startup log rather than
    // inferable only from the config file.
    let audit_retention = config.audit_retention();
    match config.audit_retention_days {
        0 => {
            tracing::warn!(
                "audit retention is DISABLED (AXIAM__AUDIT_RETENTION_DAYS=0) — audit_log will \
                 grow without bound; archive and prune out-of-band, or set a retention in days"
            );
        }
        days => {
            tracing::info!(
                retention_days = days,
                "audit retention active — entries older than this are pruned by the cleanup sweep"
            );
        }
    }

    // T-129: one tracker, shared by the sweep loop (which writes) and
    // `AppState` (which reads for `GET /health/jobs`). Registering the jobs
    // up front matters: a sweep that has never run once must still appear,
    // because "absent from the list" and "never executed" are the same
    // silence this is meant to break.
    let job_health =
        crate::job_health::JobHealth::new(Duration::from_secs(config.cleanup_interval_secs))
            .with_request_audit(audit_middleware.loss());
    // The list is `job_health::sweep_jobs`, which a test checks against what the
    // cleanup loop records. The revocation feed's prune is in it only when the
    // feed is on, which is the only time the loop records it.
    for job in crate::job_health::sweep_jobs(revoked_session_repo.is_some()) {
        job_health.register(job);
    }

    // Spawn the periodic cleanup task (D-09, D-24).
    // Shutdown channel: the teardown sends `true` once the REST listener has
    // returned, before the gRPC stop and the lease release; after a lost lease
    // the lease-loss stop sends it at the loss as the renewal detects it (#628).
    let (cleanup_shutdown_tx, cleanup_shutdown_rx) = tokio::sync::watch::channel(false);
    // TA-25: sign the audit log. Also started without a key where signed batches
    // exist: a key that went missing is a failure to report, not a setting.
    let audit_evidence = axiam_db::repository::SurrealAuditEvidenceRepository::new(
        db_handle.clone(),
        config.audit_keys.clone(),
        audit_retention,
    );
    if audit_evidence.signs() || matches!(audit_evidence.newest().await, Ok(Some(_))) {
        job_health.register(crate::audit_signing::JOB);
        tokio::spawn(
            crate::audit_signing::AuditSigning::new(
                audit_evidence.clone(),
                notification_rule_repo.clone(),
                axiam_audit::NotifyingAuditLog::new(
                    audit_repo.clone(),
                    notification_sink.clone(),
                    tenant_repo.clone(),
                    Arc::new(axiam_audit::NotifyEveryRow),
                ),
                job_health.clone(),
                instance_id.to_string(),
            )
            .run(
                cleanup_shutdown_rx.clone(),
                Duration::from_secs(config.cleanup_interval_secs),
            ),
        );
    }

    // #1106: record the algorithm of the passkeys an earlier release stored. In
    // the background, so it delays neither the start nor readiness.
    {
        let webauthn = webauthn_service.clone();
        let shutdown = cleanup_shutdown_rx.clone();
        tokio::spawn(async move {
            match webauthn
                .backfill_algorithms(ALGORITHM_BACKFILL_BATCH, || *shutdown.borrow())
                .await
            {
                Ok(done) if done.filled + done.skipped > 0 => tracing::info!(
                    filled = done.filled,
                    skipped = done.skipped,
                    "recorded the signature algorithm of stored passkeys"
                ),
                Ok(_) => {}
                Err(error) => tracing::warn!(
                    %error,
                    "recording the signature algorithm of stored passkeys failed; the next \
                     start retries"
                ),
            }
        });
    }
    // #673: the in-process rate-limiter maps (REST and gRPC) are swept once a
    // minute. The task ends on the same signal as the cleanup task, so it stops
    // with the server; it holds nothing a cut could leave half done.
    let _limiter_sweep = crate::limiter_sweep::spawn(
        cleanup_shutdown_rx.clone(),
        crate::limiter_sweep::SWEEP_EVERY,
    );
    // Mail publisher for export-ready notifications from the cleanup task.
    let cleanup_mail_publisher: Arc<MailTransportPublisher> = Arc::new(match &amqp {
        Some(amqp) => {
            let cleanup_mail_pub_channel = amqp
                .create_publisher_channel()
                .await
                .expect("Failed to create AMQP cleanup mail channel");
            MailTransportPublisher::Amqp(
                MailOutboundPublisher::new(
                    cleanup_mail_pub_channel,
                    internal_signer(&internal_queues),
                )
                .with_topology_repair(Arc::clone(amqp)),
            )
        }
        // The same in-process channel the rest of the process publishes to.
        None => mail_outbound_publisher.clone(),
    });
    let cleanup_federation_link_repo =
        axiam_db::SurrealFederationLinkRepository::new(db_handle.clone());
    let cleanup_opaque_credential_repo = {
        let repo = axiam_db::SurrealOpaqueCredentialRepository::new(db_handle.clone());
        match &record_caches {
            Some(c) => repo.with_record_caches(Arc::clone(c)),
            None => repo,
        }
    };
    let cleanup = cleanup::CleanupTask::new(
        Arc::new(assertion_replay_repo.clone()),
        Arc::new(federation_login_state_repo.clone()),
        Arc::new(sso_handoff_code_repo.clone()),
        Arc::new(saml_pending_repo.clone()),
        Arc::new(saml_participant_repo.clone()),
        Arc::new(saml_logout_run_repo.clone()),
        Arc::new(amqp_nonce_repo.clone()),
        Arc::new(axiam_db::SurrealProviderIdTokenReplayRepository::new(
            db_handle.clone(),
        )),
        Arc::new(axiam_db::SurrealExternalTokenReplayRepository::new(
            db_handle.clone(),
        )),
        Arc::new(user_repo.clone()),
        Arc::new(auth_service.clone()),
        Arc::new(audit_repo.clone()),
        Arc::new(account_deletion_repo.clone()),
        Arc::new(erasure_proof_repo.clone()),
        Arc::new(cleanup_federation_link_repo),
        Arc::new(role_repo.clone()),
        Arc::new(permission_repo.clone()),
        Arc::new(group_repo.clone()),
        Arc::new(webauthn_cred_repo.clone()),
        Arc::new(password_history_repo.clone()),
        // #533: an erased account's certificates are revoked by the purge.
        Arc::new(cert_repo.clone()),
        // SB-14 (N13): and its OPAQUE record and SCIM provisioning tokens.
        // It shares the record caches, so its writes drop the cached user.
        Arc::new(cleanup_opaque_credential_repo),
        Arc::new(axiam_db::SurrealScimTokenRepository::new(db_handle.clone())),
        Arc::new(export_job_repo.clone()),
        Arc::new(consent_repo.clone()),
        Arc::new(tenant_repo.clone()),
        Arc::new(session_repo.clone()),
        cleanup_mail_publisher,
        config.gdpr_pseudonym_pepper,
        config.email_keyring(),
        Duration::from_secs(config.cleanup_interval_secs),
        audit_retention,
        revoked_session_repo,
        // T21.4 — the dynamic-registration sweeps.
        Arc::new(oauth2_client_repo.clone()),
        Arc::new(oauth2_registration_token_repo.clone()),
        Arc::new(settings_repo.clone()),
        // #517, #610 (d) — a swept client's refresh tokens, codes, pushed requests,
        // device grants and CIBA requests.
        Arc::new(cleanup::SweptClientGrants::new(
            axiam_db::SurrealRefreshTokenRepository::new(db_handle.clone()),
            axiam_db::SurrealAuthorizationCodeRepository::new(db_handle.clone()),
            axiam_db::SurrealPushedAuthRequestRepository::new(db_handle.clone()),
            axiam_db::SurrealDeviceGrantRepository::new(db_handle.clone()),
            axiam_db::SurrealCibaRequestRepository::new(db_handle.clone(), None),
        )),
        // #753 — an erasure deletes the user's refresh-token rows; a sweep ages
        // out the expired ones.
        Arc::new(axiam_db::SurrealRefreshTokenRepository::new(
            db_handle.clone(),
        )),
        job_health.clone(),
        cleanup_shutdown_rx,
    )
    // D7 (#802): the erasure's role pass flushes the erased account's cached
    // decisions, locally and on every replica, as the role routes do. A failed
    // broadcast is logged here and retried by the broadcaster (#1120): the local
    // cache is already flushed, the account inactive and its sessions revoked.
    .with_subject_flush({
        let authz = Arc::clone(&rest_authz);
        Arc::new(move |tenant_id, user_id| {
            let authz = Arc::clone(&authz);
            Box::pin(async move {
                if let Err(error) = authz.invalidate_subject(tenant_id, user_id).await {
                    tracing::error!(
                        %tenant_id,
                        %user_id,
                        %error,
                        "the decision-cache flush after an erasure's role pass could not be \
                         broadcast to the other replicas yet; it is retried"
                    );
                }
            })
        })
    })
    // The ExportReady mail's download link is absolute on the issuer origin,
    // as every other link AXIAM mails is.
    .with_public_base_url(config.auth.oauth2_issuer_url.clone())
    // G-6 (T23.6.3, D-58): the nightly SCIM reconciliation, last in each tick.
    .with_scim_reconciliation(scim_reconciliation)
    // G-5 (T23.5.3): the buffer's seven-day sweep, and the `account-purged` of an
    // erasure.
    .with_ssf(
        Arc::new(ssf_event_buffer_repo.clone()),
        Arc::new(ssf_step_up_repo.clone()),
        ssf_account_sink.clone(),
    )
    // H-009: the login hops nobody came back from.
    .with_login_hops(login_hop_repo.clone())
    // H-134: the proven sign-ins no change was made with.
    .with_link_step_ups(federation_link_step_up_repo.clone())
    // LINK-AT-SIGN-IN: the offers nobody accepted or declined.
    .with_link_offers(federation_link_offer_repo.clone())
    // CA-08: replaced webhook secrets that no longer sign.
    .with_webhooks(webhook_repo.clone())
    // G-7 (T23.7.1): the CIBA pending-request expiry.
    .with_ciba(Arc::new(ciba_request_repo.clone()))
    // #638: the shared rate-limit table's stale buckets.
    .with_rate_limit_buckets(Arc::new(axiam_db::SurrealRateLimitBucketRepository::new(
        db_handle.clone(),
    )))
    // O-7b (L5): email-change notices dead for more than thirty days.
    .with_email_change_notices(Arc::new(axiam_db::SurrealAccountLockReportRepository::new(
        db_handle.clone(),
    )))
    // H-139: organization delete marks left by a crashed delete.
    .with_organization_marks(Arc::new(axiam_db::SurrealOrganizationRepository::new(
        db_handle.clone(),
    )))
    // H-143: used and expired password-reset and verification tokens.
    .with_mail_tokens(
        Arc::new(SurrealPasswordResetTokenRepository::new(db_handle.clone())),
        Arc::new(SurrealEmailVerificationTokenRepository::new(
            db_handle.clone(),
        )),
    )
    // T-470: `vault_pki` revocations a revoke request could not forward.
    .with_vault_revocations(Arc::new(cert_service.clone()))
    .with_step_for_tests(opts.cleanup_step_for_tests.take());
    // #655, #624: the tenant purges and erasures run as tasks of their own,
    // which the teardown joins after the cleanup task (`join_cleanup`).
    let cleanup_units = cleanup.audited_work();
    // G-3 (T23.3.5, D-31): the directory sync job runs on this scheduler, last in
    // each tick, one tenant at a time. There is no multi-replica guard (none of
    // the sweeps has one): every replica runs it, and every write is idempotent
    // or a compare-and-set. It is handed to the scheduler, which starts then,
    // once the `AppState` its address changes are mailed through exists.
    let directory_sync = axiam_directory::DirectorySync::new(
        directory_config_repo.clone(),
        Arc::clone(&directory_authenticator),
        user_repo.clone(),
        session_repo.clone(),
        directory_sync_refresh_repo,
        directory_sync_state_repo.clone(),
        Arc::clone(&directory_group_mapper) as _,
        Arc::clone(&directory_audit_sink) as _,
    )
    // G-5 (D-52): a directory deactivation is an SSF `account-disabled`.
    .with_ssf_sink(ssf_account_sink.clone())
    // A deactivation drops the account's cached decisions, as a changed mapping does.
    .with_change_slot(directory_membership_slot.clone());

    // SECHRD-03 / D-01a (H2 performance fix): ONE write-behind shared
    // rate-limit counter for the whole process.
    //
    // It must be built here — outside the `HttpServer::new` worker closure —
    // and only ever CLONED into `AppState` (a cheap `Arc` clone). The counter
    // accumulates each replica's unflushed increments in process memory, so
    // one instance per worker would fragment the local count and weaken the
    // effective limit by up to the worker count. Its single background
    // flusher is spawned here too, on this runtime.
    //
    // Config (identical knobs for the gRPC listener, read the same way):
    // `AXIAM__RATE_LIMIT__SHARED` (on|off, default on) and
    // `AXIAM__RATE_LIMIT__SHARED_SYNC_MS` (default 1000, clamped
    // 50..=60000). No configured *limit* is affected.
    let shared_rate_limit_counter = axiam_db::SharedRateLimitCounter::from_env(Arc::new(
        axiam_db::SurrealRateLimitBucketRepository::new(db_handle.clone()),
    ));

    // I3: arm the machine-traffic throttling advisory ONLY when the shipped
    // `internet` defaults are the active posture AND the operator has not
    // pinned any machine limit by hand. Anyone who deliberately selected
    // `gateway`/`mesh`, or set the numbers themselves, has already made this
    // sizing decision and does not need to be told about it. Riding on the
    // write-behind counter's existing flusher — no extra task, no extra
    // timer.
    if arm_machine_traffic_advisory {
        shared_rate_limit_counter.arm_machine_traffic_advisory();
    }

    // R112W4-02 (T-444): a cleared network write runs, with its row and its
    // D7 flush, on this runtime rather than on the worker's, which a stop drops
    // as soon as its last connection is gone; the teardown waits for it below.
    let network_writes =
        axiam_api_rest::network_gate::NetworkWriteTasks::on(tokio::runtime::Handle::current());
    // QUAL-01: single composition root — one AppState<C> built here and
    // registered once per worker below, replacing the ~49 individual
    // `.app_data(web::Data::new(...))` calls this closure used to make.
    let app_state = AppState {
        tenant_settings: Arc::clone(&tenant_settings),
        authz_config: config.authz.clone(),
        auth_config: auth_config.clone(),
        db: db_handle.clone(),
        health_checker: health_checker.clone(),
        ready_cache: Arc::default(),
        revocation_feed_cache: Arc::default(),
        // T-129: the same tracker the cleanup loop writes to.
        job_health: std::sync::Arc::new(job_health.clone()),
        deployment_profile,
        deployment_operators: config.deployment_operators.clone(),
        audit_repo: audit_repo.clone(),
        audit_evidence,
        network_writes: network_writes.clone(),
        org_repo: org_repo.clone(),
        tenant_repo: tenant_repo.clone(),
        // A2/J2: refresh rotation reads the tenant only for `organization_id`,
        // an immutable field — cache it rather than pay a round trip per
        // refresh (see axiam_api_rest::tenant_org_cache). Shared with the
        // tenant scope policy (#613), so it is built above.
        tenant_org_cache,
        // The authorize path reads a client once more only to learn
        // `managed_by`, which never changes for a `client_id` — cache it
        // (see axiam_api_rest::client_managed_by_cache).
        client_managed_by_cache: Arc::new(Default::default()),
        // QR2-8 / SR2-4: bounds the system-audit organization lookup (see
        // axiam_api_rest::audit_organization).
        system_audit_org_cache: Arc::new(Default::default()),
        user_repo: user_repo.clone(),
        group_repo: group_repo.clone(),
        role_repo: role_repo.clone(),
        permission_repo: permission_repo.clone(),
        resource_repo: resource_repo.clone(),
        scope_repo: scope_repo.clone(),
        scim_token_repo: scim_token_repo.clone(),
        service_account_repo: service_account_repo.clone(),
        auth_service: auth_service.clone(),
        mfa_method_service: mfa_method_service.clone(),
        session_repo: session_repo.clone(),
        session_validator: session_validator.clone(),
        refresh_token_repo: handler_refresh_token_repo.clone(),
        password_history_repo: password_history_repo.clone(),
        oauth2_client_repo: oauth2_client_repo.clone(),
        oauth2_registration_token_repo: oauth2_registration_token_repo.clone(),
        // The device endpoints size their own governors from this (see
        // `server.rs`), so the handlers need the same numbers the middleware
        // was built from — not a second default that could disagree.
        rate_limit_cfg: config.rate_limit.clone(),
        settings_repo: settings_repo.clone(),
        opaque_credential_repo: opaque_credential_repo.clone(),
        opaque_setup_repo: opaque_setup_repo.clone(),
        // `None` unless *both* OPAQUE keys are set, which makes the OPAQUE
        // endpoints answer 503 rather than silently leaving clients on
        // password login — see `AuthConfig::opaque_session_key`.
        opaque_server: config
            .auth
            .opaque_server_keys()
            .map(axiam_auth::OpaqueServer::new),
        http_client: http_client.clone(),
        jwks_cache: jwks_cache.clone(),
        crypto_semaphore: Arc::clone(&crypto_semaphore),
        shared_rate_limit: shared_rate_limit_counter.clone(),
        // R101W3-04: one per process; sized from `rate_limit_cfg` on first use.
        ciba_list_limiter: Arc::new(Default::default()),
        // RADIUS Live profile (W6.4): one per process, like the limiter above.
        network_decide: Arc::new(Default::default()),
        pki: bundles::PkiState {
            ca_service: ca_service.clone(),
            cert_service: cert_service.clone(),
            crl_service: crl_service.clone(),
            cert_repo: cert_repo.clone(),
            ca_cert_repo: SurrealCaCertificateRepository::new(db_handle.clone()),
            pgp_service: pgp_service.clone(),
            device_auth_service: device_auth_service.clone(),
            trust_anchor_reloader: trust_anchor_reloader.clone(),
        },
        webauthn: bundles::WebauthnState {
            webauthn_service: webauthn_service.clone(),
            webauthn_credential_repo: webauthn_cred_repo.clone(),
            webauthn_attestation_policy_repo: webauthn_attestation_policy_repo.clone(),
            mds_repo: mds_repo.clone(),
            attestation_metadata_source: attestation_metadata_source.clone(),
            attestation_ca_cache: Arc::clone(&attestation_ca_cache),
            pki_config: pki_config.clone(),
        },
        gdpr: bundles::GdprState {
            consent_repo: consent_repo.clone(),
            account_deletion_repo: account_deletion_repo.clone(),
            export_job_repo: export_job_repo.clone(),
            erasure_proof_repo: erasure_proof_repo.clone(),
        },
        mail: bundles::MailState {
            mail_outbound_publisher: Arc::new(mail_outbound_publisher.clone())
                as Arc<dyn axiam_api_rest::state::DynMailPublisher>,
            email_config_repo: email_config_repo.clone(),
            email_encryption_key: config.email_keyring(),
            egress: email_outbound.clone(),
            email_verification_service: email_verification_service.clone(),
            password_reset_service: password_reset_service.clone(),
            account_lock_report_repo: {
                let repo =
                    axiam_db::SurrealAccountLockReportRepository::new(pool.handle_for_repo())
                        .with_provisioning_sink(provisioning_sink.clone());
                // O-7b: the redemption writes the user row, so it forgets the
                // cached copy the user repository would otherwise serve.
                match &record_caches {
                    Some(c) => repo.with_record_caches(Arc::clone(c)),
                    None => repo,
                }
            },
        },
        events: bundles::EventsState {
            reactor_repo: reactor_repo.clone(),
            // X1 — the REST-side hooks (`user.pre_create`, `user.pre_update`,
            // `grant.pre_assign`) call the same gate the two services hold.
            reactor_gate: Arc::clone(&reactor_gate),
            reactor_routing_invalidator: Some(Arc::clone(&reactor_routing_invalidator)),
            webhook_repo: webhook_repo.clone(),
            webhook_delivery: webhook_delivery.clone(),
            // CQ-B22: hand the delivery publisher to AppState so handlers can
            // dispatch domain events via `state.emit_webhook(...)`.
            webhook_publisher: Some(Arc::clone(&webhook_publisher)),
            notification_rule_repo: notification_rule_repo.clone(),
        },
        oauth2: bundles::OAuth2State {
            authorize_service: authorize_service.clone(),
            token_service: token_service.clone(),
            device_authorization_service: device_authorization_service.clone(),
            ciba_service: ciba_service.clone(),
            // G-7 (T23.7.2) — a stored request reaches its user as one mail on
            // the mail queue, linking to the approval page under the issuer's
            // origin; the caller throttles it to three a minute per user.
            ciba_notifier: Arc::new(axiam_oauth2::ciba_notifier::CibaMailNotifier::new(
                user_repo.clone(),
                tenant_repo.clone(),
                mail_outbound_publisher.clone(),
                &config.auth.oauth2_issuer_url,
            )),
            token_exchange_service: token_exchange_service.clone(),
            par_service: par_service.clone(),
            // X2 — UMA 2.0. The repository rather than an assembled service,
            // because the service also needs the `AuthzChecker`, which is
            // registered as its own `web::Data`; handlers compose the two with
            // `AppState::uma_service`.
            permission_ticket_repo: permission_ticket_repo.clone(),
            rpt_max_lifetime_secs: axiam_core::models::uma::DEFAULT_RPT_MAX_LIFETIME_SECS,
            session_client_repo: session_client_repo.clone(),
            device_grant_repo: device_grant_repo.clone(),
            proof_replay_repo: proof_replay_repo.clone(),
            oauth2_jwks_cache: oauth2_jwks_cache.clone(),
            oauth2_jwks_cache_config: config.oauth2.clone(),
            // T21.5 — built once here, cloned into every worker with the
            // rest of `AppState`; see `OAuth2State::cimd_cache`.
            cimd_cache: axiam_oauth2::cimd::ClientMetadataCache::new()
                .with_operator_http(config.oauth2.cimd_allow_http),
            login_hop_repo,
        },
        federation: bundles::FederationState {
            federation_config_repo: federation_config_repo.clone(),
            federation_link_repo: federation_link_repo.clone(),
            federation_login_state_repo: federation_login_state_repo.clone(),
            sso_handoff_code_repo: sso_handoff_code_repo.clone(),
            assertion_replay_repo: assertion_replay_repo.clone(),
            // G-A (W2.3) — the native sign-in grant's replay guard; the same
            // table the cleanup sweep above prunes.
            provider_id_token_replay_repo: axiam_db::SurrealProviderIdTokenReplayRepository::new(
                db_handle.clone(),
            ),
            // H-092 — the external exchange's single-use guard; swept above too.
            external_token_replay_repo: axiam_db::SurrealExternalTokenReplayRepository::new(
                db_handle.clone(),
            ),
            // U-2b — administrators' invitations to link a provider.
            federation_link_invitation_repo:
                axiam_db::SurrealFederationLinkInvitationRepository::new(db_handle.clone()),
            // H-134 — proven sign-ins that confirm a change to the links.
            federation_link_step_up_repo,
            // LINK-AT-SIGN-IN — offers to link a provider during a sign-in.
            federation_link_offer_repo,
            oidc_federation_service: oidc_federation_service.clone(),
            #[cfg(feature = "saml")]
            saml_federation_service: saml_federation_service.clone(),
        },
        // G-3 (T23.3.8): the management routes share the sign-in path's
        // configuration repository (and so its encryption key) and its
        // connector — the address policy a write is checked against is the
        // policy every connection is checked against.
        directory: bundles::DirectoryState {
            config_repo: directory_config_repo.clone(),
            sync_state_repo: directory_sync_state_repo,
            client: Arc::clone(directory_authenticator.client()),
        },
        saml_idp: saml_idp_state,
        // G-5 / T23.5.2, T23.5.3 — the stream registry seals push credentials under
        // the key webhook secrets use (D-49); the outbox routes every produced
        // event to the dispatcher or the poll buffer (D-48).
        ssf: bundles::SsfState {
            stream_repo: ssf_stream_repo,
            buffer_repo: ssf_event_buffer_repo,
            step_up_repo: ssf_step_up_repo,
            outbox: Some(ssf_outbox),
            emitter: ssf_emitter,
            session_sink: ssf_session_sink,
            account_sink: ssf_account_sink,
            poll_waiters: Arc::default(),
            gate: ssf_gate,
        },
        // G-6 / T23.6.4 — the target registry's management routes seal the
        // credential under the same key the deliverer opens it with.
        scim_targets: bundles::ScimTargetsState {
            target_repo: axiam_db::SurrealScimTargetRepository::new(
                db_handle.clone(),
                config.pki_keyring(),
            ),
            state_repo: axiam_db::SurrealScimTargetStateRepository::new(db_handle.clone()),
            reconcile: Some(scim_reconcile_trigger),
        },
    };

    // X4 — accept subject tokens from trusted external IdPs.
    //
    // Enabled here rather than at construction because it needs the OIDC
    // federation service, which is itself conditional on the federation
    // encryption key. Nothing changes for a deployment that has not switched
    // `token_exchange.enabled` on for any provider: the path exists, and every
    // issuer fails to resolve.
    let mut app_state = app_state;
    if app_state.enable_external_token_exchange() {
        tracing::info!(
            "X4: external-IdP token exchange is available (per-provider trust \
             still decides whether any issuer is accepted)"
        );
    } else {
        tracing::info!(
            "X4: external-IdP token exchange is OFF — no OIDC federation service \
             (AXIAM__AUTH__FEDERATION_ENCRYPTION_KEY is unset)"
        );
    }
    let app_state = app_state;

    // SCIM-NOTICE: the previous address is told of a change the directory made.
    let cleanup =
        cleanup.with_directory_sync(Arc::new(directory_sync.with_address_sink(Arc::new(
            axiam_api_rest::directory_address_notice::DirectoryAddressNotices::new(
                app_state.clone(),
            ),
        ))));
    let cleanup_handle = tokio::spawn(cleanup.run());

    let deps = AppDeps {
        audit_middleware: audit_middleware.clone(),
        cors_allowed_origins: server_config.cors_allowed_origins.clone(),
        rest_authz,
        auth_config,
        session_validator,
        machine_admission,
        dpop_replay_guard,
        tenant_scope_resolver,
        principal_reach_resolver,
        scim_token_resolver,
        app_state,
        rate_limit: rate_limit_cfg,
        route_options,
        request_deadline: rest_request_deadline(&config.db),
    };
    // TA-81: the closure runs on every worker thread. Without a common set each
    // would count requests for itself, and admit the whole of every limit.
    let quotas = axiam_api_rest::middleware::request_quota::SharedQuotas::default();
    let http_server = HttpServer::new(move || quotas.build(|| compose_app(deps.clone())))
        // D3 native mTLS: lift the rustls-VERIFIED client certificate off the TLS
        // connection into the per-connection extensions so cert-auth handlers read
        // the verified peer cert (via `HttpRequest::conn_data`) instead of a
        // spoofable proxy header. Only fires on the rustls bind with client-auth
        // enabled; on plaintext / server-auth-only connections there is no peer cert
        // and nothing is inserted (backward compatible).
        //
        // The body lives in `crate::tls::lift_verified_client_certificate` so the
        // route-level `tls_client_auth` tests (`tests/server_leaf_profile.rs`)
        // install the very hook this listener does (#610).
        .on_connect(crate::tls::lift_verified_client_certificate);

    // G8/B2: optional HTTP/2 window tuning for the TLS bind. Unset keys are
    // never forwarded to actix, so the default build is bit-identical to
    // before. See `crate::tls::Http2Tuning`.
    let h2_tuning = crate::tls::Http2Tuning::load()?;
    let mut http_server = http_server;
    if let Some(size) = h2_tuning.initial_stream_window_size {
        http_server = http_server.h2_initial_window_size(size);
    }
    if let Some(size) = h2_tuning.initial_connection_window_size {
        http_server = http_server.h2_initial_connection_window_size(size);
    }

    // I5: set TCP_NODELAY explicitly on accepted connections. actix-web leaves
    // this unset by default, which means "do not touch the socket option" — so
    // Nagle's algorithm stayed enabled on the REST listener while the gRPC
    // listener (tonic, `tcp_nodelay: true` by default) has always had it off.
    // Nagle interacting with Linux's 40 ms delayed-ACK timer is the leading
    // explanation for the flat ~43 ms TLS client-credentials plateau observed
    // in benchmark run 4. `AXIAM__SERVER__TCP_NODELAY=false` restores the
    // previous behaviour so run 5 can A/B it.
    let tcp_nodelay = config.server.tcp_nodelay;
    http_server = http_server.tcp_nodelay(tcp_nodelay);
    tracing::info!(
        tcp_nodelay,
        "TCP_NODELAY configured on the REST listener (I5)"
    );

    // How long a stop waits for requests in flight (#569). actix's default is
    // 30 s; it is set so that the whole `ORDERLY_STOP` — this, then gRPC, the
    // lease release, the outbound and audit drains and the cleanup join — adds
    // up to less than the container's stop grace period (40 s in the shipped
    // Compose files and Kubernetes manifests), or a stop with a request still
    // running is killed during the audit drain. It is fixed here, at bind time,
    // for every stop; a lost lease's shorter drain is an outer cut
    // (`LEASE_LOSS_STOP`, below).
    http_server = http_server.shutdown_timeout(ORDERLY_STOP.rest.as_secs());

    // Bind plaintext (proxy-terminated TLS, the default) or, when
    // `server.tls.enabled`, bind with rustls restricted to TLS 1.3 (F-04 /
    // ASVS V9.1.2). `build_rustls_server_config` fails fast on any cert/key
    // misconfiguration, so a misconfigured TLS server never starts insecurely.
    let http_server = if tls_config.enabled {
        // Also fails fast on `http2=false`, which the actix rustls bind cannot
        // honour (it re-prepends h2 to ALPN) — see `crate::tls`.
        let rustls_config = crate::tls::build_rustls_server_config_with_flagged(
            &tls_config,
            client_ca_origin,
            installed_anchors.as_deref(),
        )?;
        // The seam that lets an ACME renewal take effect without a restart.
        // Spawned only on the TLS path: with no listener there is no leaf to
        // reload, and a SIGHUP handler that logs "nothing to reload" on a
        // plaintext deployment is noise an operator has to learn to ignore.
        crate::tls::spawn_leaf_reloader(tls_config.reload_interval_secs);
        tracing::info!(
            reload_interval_secs = tls_config.reload_interval_secs,
            bind = %bind_addr,
            alpn = "h2,http/1.1",
            resumption = "tls1.3-tickets",
            early_data = false,
            h2_stream_window = h2_tuning.effective_stream_window(),
            h2_connection_window = h2_tuning.effective_connection_window(),
            h2_tuning_default = h2_tuning.is_default(),
            "Direct TLS enabled — negotiating TLS 1.3 only"
        );
        http_server.bind_rustls_0_23(&bind_addr, rustls_config)?
    } else if let Some(listener) = opts.rest_listener.take() {
        // A listener the caller already bound (an embedded boot, a test).
        http_server.listen(listener)?
    } else {
        http_server.bind(&bind_addr)?
    };
    // H-140: only now, with both listeners built, is there something to keep in
    // step with the flagged CAs. A process that verifies no client certificate
    // reads nothing.
    if crate::tls::has_reloadable_verifier() {
        crate::mtls_anchors::spawn_trust_anchor_sync(
            trust_anchor_reload,
            tls_config.trust_anchor_reload_interval(),
        );
    }
    let mut http_server = http_server.run();

    // The minimal profile: a lost lease stops this instance through the same
    // orderly path as a SIGTERM — no new connections, in-flight requests
    // finished, then the teardown below — instead of ending the process
    // wherever it is, which lost every audit row still queued (T23.8.2,
    // P23W5-A1). The backstop runs only if that overruns its deadline.
    //
    // Its requests in flight get `LEASE_LOSS_STOP.rest`, not the 20 s actix was
    // bound with (#598): the cut below ends them, so the teardown — the audit
    // drain above all — runs before the lease's backstop instead of with it.
    //
    // The cleanup task is told to stop at the loss as the renewal detects it
    // (up to `renew_every` after a successor took the expired lease), not once
    // the REST drain, the cut and the gRPC stop are over (#628): from then on
    // this instance starts no further sweep, erasure, export or tenant purge
    // beside the successor. A unit already past its point
    // of no return runs on to its audit row within the stop's budget
    // (`join_cleanup`).
    let (rest_cut_tx, rest_cut) = tokio::sync::oneshot::channel::<()>();
    let lease_loss_stop = lease_renewal.as_ref().map(|_| {
        let handle = http_server.handle();
        let cleanup_stop = cleanup_shutdown_tx.clone();
        profile::spawn_lease_loss_stop(
            lease_lost.clone(),
            move || {
                cleanup_stop.send_replace(true);
                // `stop` sends its command eagerly; the returned future only
                // reports completion, which the teardown below observes.
                tokio::spawn(handle.stop(true));
            },
            LEASE_LOSS_STOP.rest,
            move || {
                let _ = rest_cut_tx.send(());
            },
            opts.lease_timing.lost_stop_deadline,
            Arc::clone(&opts.lease_lost_backstop),
        )
    });

    // A consumer or the gRPC server that dies stops this instance the same way:
    // in order, then non-zero (P23W5-A12). Its backstop covers the whole
    // `ORDERLY_STOP` — not the lease's 15 s, which is tied to lease safety and
    // shorter than the REST shutdown timeout alone.
    let component_died_stop = {
        let handle = http_server.handle();
        spawn_fatal_stop(
            component_died.clone(),
            move || {
                tokio::spawn(handle.stop(true));
            },
            FATAL_STOP_BACKSTOP,
            Arc::clone(&opts.lease_lost_backstop),
        )
    };

    // The REST listener runs until a stop has drained it — or, after a lost
    // lease, until the cut: actix cannot be given a second, shorter drain once
    // a graceful stop is under way (it handles one stop command), so the cut
    // drops the server, which force-stops its workers and ends the requests
    // they still hold. Without a lease there is no cut (the sender is dropped).
    let rest_cut = async {
        if rest_cut.await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    let served = tokio::select! {
        served = &mut http_server => Some(served),
        () = rest_cut => None,
    };
    match served {
        Some(served) => served?,
        None => {
            drop(http_server);
            tracing::error!(
                after_secs = LEASE_LOSS_STOP.rest.as_secs_f64(),
                "requests still in flight after a lost minimal-profile lease were cut, so the \
                 audit drain runs before the lease's backstop"
            );
        }
    }
    let lease_was_lost = *lease_lost.borrow();
    let dead_component = *component_died.borrow();
    // The teardown's bounds: a lost lease has the shorter budget its backstop
    // allows; every other stop has the one the grace period allows.
    let budget = if lease_was_lost {
        LEASE_LOSS_STOP
    } else {
        ORDERLY_STOP
    };

    // Signal the cleanup task first, so it winds down while gRPC stops and the
    // queues drain: it starts no further sweep, erasure, export or tenant purge,
    // and finishes the one it is in if that ends before the bounded join below
    // (#598). An erasure or a tenant purge under way gives itself up here if it
    // has not reached its point of no return, and otherwise runs on, in a task
    // of its own, to its audit row (#655, #624). It comes before the lease
    // release (#628): once the lease is given up a successor may start, and
    // this instance must not start work beside it. (After a lost lease the
    // lease-loss stop sent it at the loss as detected; sending it again is a no-op.)
    cleanup_shutdown_tx.send_replace(true);
    // The mail consumer takes no further mail; the sends that run are waited
    // for below, beside the outbound queues.
    mail_stop_tx.send_replace(true);

    // The REST listener has stopped: stop gRPC after it, and wait for it before
    // the audit drain below, so a call that audits through gRPC is not cut off
    // by the drain (P23W5-A11). Bounded: a client holding a stream open cannot
    // hold the stop up.
    let _ = grpc_stop.send(());
    if tokio::time::timeout(budget.grpc, grpc_task).await.is_err() {
        tracing::warn!(
            deadline_secs = budget.grpc.as_secs_f64(),
            "the gRPC server did not stop in time — stopping without it"
        );
    }

    // An orderly stop gives the minimal profile's lease up, so a successor (a
    // rolling update's next instance) does not wait out the TTL. A lost lease
    // is not ours to release (and the release is conditional on the holder);
    // the flag is read again here, so a loss the renewal saw during the gRPC
    // stop skips the release too. Bounded (#628): a datastore that does not
    // answer at the stop cannot hold the teardown past `budget.lease_release`,
    // and the successor then waits out the TTL instead.
    if let Some(renewal) = lease_renewal {
        renewal.abort();
        if !*lease_lost.borrow() {
            let leases = axiam_db::SurrealMinimalProfileLeaseRepository::new(db_handle.clone());
            let holder = instance_id.to_string();
            profile::release_lease_within(leases.release(&holder), budget.lease_release).await;
        }
    }

    // The minimal profile's in-process outbound queues hold deliveries that die
    // with this process: say so in the audit trail, one `delivery_abandoned` row
    // per delivery queued or waiting for a retry (P23W5-A4). Nothing produces any
    // more (the listeners have stopped; the cleanup task, signalled above, may
    // still enqueue one, and a refused enqueue writes its own row), and the rows
    // go straight to the repository, so this runs before the audit drain and
    // within its own bound.
    // A mail send still running at the bound is cut; the broker delivers its
    // message again.
    let mail_stopped = async {
        if let Some(task) = mail_consumer_task
            && tokio::time::timeout(budget.outbound, task).await.is_err()
        {
            tracing::warn!("mail was still being sent at the stop; it is delivered again");
        }
    };
    let (unfinished, ()) = tokio::join!(outbound_shutdown.stop(budget.outbound), mail_stopped);
    if !unfinished.is_empty() {
        tracing::error!(
            deadline_secs = budget.outbound.as_secs_f64(),
            kinds = ?unfinished,
            "in-process outbound deliveries could not be accounted for in time — they are lost \
             without an audit row"
        );
    }

    // Write what the audit middleware still holds before the runtime goes
    // (T23.8.2). `drain` also tells the worker the close is the orderly one,
    // so a clean stop does not log `Audit worker channel closed` at WARN — see
    // `AuditMiddleware::begin_shutdown` for why that matters. Bounded: a
    // datastore that never answers cannot hold the stop up.
    if !audit_shutdown.drain(budget.audit).await {
        tracing::error!(
            deadline_secs = budget.audit.as_secs_f64(),
            "audit entries still queued at shutdown could not be written in time — \
             they are lost (see the `Failed to write audit log entry` warnings above)"
        );
    }

    // The cleanup task, bounded (#598): it was told to stop above and starts
    // nothing new, but a sweep already running — a GDPR erasure, an export, a
    // tenant purge, a statement against a slow datastore — could otherwise hold
    // the stop past the grace period, where the orchestrator's SIGKILL ends it
    // anyway and the backstops are moot. At the bound it is cut where it is,
    // and so is the erasure or tenant purge it left in flight (#655, #624).
    //
    // Within the same bound, the cleared network writes still in flight
    // (R112W4-02): each is a write, its D7 flush and its audit row in one task
    // on this runtime, which the workers' stop did not take with it. One whose
    // client had gone was not counted by the REST drain; it is waited for here,
    // so an orderly stop keeps a write and its row together. Past the bound it
    // is dropped with the runtime when `serve` returns. So are the directory
    // sync's address-change notices (their mails and audit rows), tracked with
    // them.
    let cleanup_deadline = tokio::time::Instant::now() + budget.cleanup;
    let writes_done = drain_background(
        cleanup_handle,
        &cleanup_units,
        &network_writes,
        budget.cleanup,
    )
    .await;
    if !writes_done {
        tracing::error!(
            deadline_secs = budget.cleanup.as_secs_f64(),
            in_flight = network_writes.in_flight(),
            "a cleared network write, a SCIM group write or a directory address-change \
             notice did not finish in time — it is cut where it is: a network write that \
             committed may have no `network_role.*` row (see T-484), and a notice may not \
             have been sent"
        );
    }

    // Last, in what is left of that bound: the cache invalidations the broker has
    // not confirmed (#1120), which the work above may have added to.
    if let Some(retries) = invalidation_retries {
        let bound = cleanup_deadline.saturating_duration_since(tokio::time::Instant::now());
        let lost = retries.stop(bound).await;
        if lost > 0 {
            tracing::error!(
                lost,
                "cache invalidations the broker never confirmed end with this process; other \
                 replicas may serve the decisions they were to drop until the decision-cache TTL"
            );
        }
    }

    // The teardown is done: disarm the backstops.
    component_died_stop.abort();
    if let Some(stop) = lease_loss_stop {
        stop.abort();
    }
    // Read again, not `lease_was_lost`: a loss the renewal saw after the REST
    // listener returned (during a `SIGTERM` stop's gRPC stop) is a lost lease
    // too, and exits non-zero as the deployment guide says (#628).
    if *lease_lost.borrow() {
        return Err(std::io::Error::other(
            "the minimal-profile lease was taken by another instance; this instance stopped \
             in order and exits non-zero (AXIAM__AMQP__ENABLED=false is single-instance by \
             definition)",
        ));
    }

    if let Some(component) = dead_component {
        return Err(std::io::Error::other(format!(
            "the {component} stopped; this instance stopped in order and exits non-zero"
        )));
    }

    Ok(())
}

/// How long each step of an orderly stop may take (#569, #598). The steps run
/// one after the other, in this order, so a stop takes at most [`Self::total`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownBudget {
    /// How long the REST listener waits for requests in flight once the stop
    /// begins. For `SIGTERM` this is actix's `shutdown_timeout`; for a lost
    /// lease the requests still in flight are cut at it (see
    /// [`LEASE_LOSS_STOP`]).
    pub rest: Duration,
    /// How long the teardown waits for the gRPC server to finish its calls once
    /// the REST listener has stopped (P23W5-A11).
    pub grpc: Duration,
    /// How long the teardown waits for the minimal profile's lease to be given
    /// up (#628). The release is one conditional `DELETE`; past this bound it
    /// is abandoned and the successor waits out the lease's TTL instead. Zero
    /// where there is nothing to release: a lost lease is not this instance's.
    pub lease_release: Duration,
    /// How long the teardown waits for the in-process outbound consumers to
    /// write the `delivery_abandoned` rows of what they still hold (P23W5-A4,
    /// minimal profile). A consumer gives the attempt it is in
    /// `IN_FLIGHT_STOP_GRACE` (500 ms) to finish before it abandons it too.
    pub outbound: Duration,
    /// How long the teardown waits for the audit middleware's queue to be
    /// written (T23.8.2). The queue holds at most 4 096 entries; written one at a
    /// time against a healthy datastore that is well under this.
    pub audit: Duration,
    /// How long the teardown waits for the cleanup task once the audit queue is
    /// drained (#598). The task was told to stop before the gRPC stop and the
    /// lease release — after a lost lease, at the loss as the renewal detects it (#628) — and starts no
    /// sweep (nor erasure, nor export, nor tenant purge) after that;
    /// a sweep still running at this bound is cut where it is. The same bound
    /// covers the erasure or tenant purge the task leaves in flight, a task of
    /// its own (`cleanup::AuditedWork`, #655, #624): it is waited for until
    /// then, and cut at it. So do the cleared network writes still in flight
    /// (`network_gate::NetworkWriteTasks`, R112W4-02), waited for beside the
    /// cleanup task, as are the directory sync's address-change notices. What
    /// is left of it goes to the cache
    /// invalidations still to be broadcast (#1120).
    pub cleanup: Duration,
}

impl ShutdownBudget {
    /// The longest the stop can take: every step at its bound.
    #[must_use]
    pub const fn total(&self) -> Duration {
        Duration::from_millis(
            (self.rest.as_millis()
                + self.grpc.as_millis()
                + self.lease_release.as_millis()
                + self.outbound.as_millis()
                + self.audit.as_millis()
                + self.cleanup.as_millis()) as u64,
        )
    }
}

/// The stop for `SIGTERM` and for a dead consumer or gRPC server: REST 20 s,
/// gRPC 5, lease release 1, outbound 2, audit 5, cleanup 5 — 38 s, inside the
/// shipped 40 s grace period with a 2 s margin that [`FATAL_STOP_BACKSTOP`]
/// sits in. The lease release (#628) was unbounded until 1.1.0 and outside this
/// sum; its 1 s came out of the margin, which was 3 s.
pub const ORDERLY_STOP: ShutdownBudget = ShutdownBudget {
    // actix's default is 30 s; set explicitly so the whole stop fits the grace.
    rest: Duration::from_secs(20),
    grpc: Duration::from_secs(5),
    // The minimal profile only; one conditional `DELETE` (#628).
    lease_release: Duration::from_secs(1),
    outbound: Duration::from_secs(2),
    audit: Duration::from_secs(5),
    cleanup: Duration::from_secs(5),
};

/// The stop after a lost minimal-profile lease (#598): REST 5 s, gRPC 2,
/// outbound 1, audit 3, cleanup 2 — 13 s (no lease release: the lease is no
/// longer this instance's), inside
/// [`LeaseTiming::lost_stop_deadline`] (15 s), which is tied to lease safety —
/// how long the instance may run beside its successor — and is not lengthened
/// for it. The REST drain is actix's, fixed at bind time at
/// [`ORDERLY_STOP`]'s 20 s, so this stop cannot ask actix for less: the
/// requests still in flight `rest` after the loss are **cut** (the server is
/// dropped, which force-stops its workers) and the teardown runs on.
pub const LEASE_LOSS_STOP: ShutdownBudget = ShutdownBudget {
    rest: Duration::from_secs(5),
    grpc: Duration::from_secs(2),
    lease_release: Duration::ZERO,
    outbound: Duration::from_secs(1),
    audit: Duration::from_secs(3),
    cleanup: Duration::from_secs(2),
};

/// The internal-queue signer of the broker profile (SA-14). Only called where
/// the broker is enabled, which resolves the AMQP signing key.
fn internal_signer(
    internal_queues: &Option<(axiam_amqp::InternalSigner, axiam_amqp::InternalQueueGate)>,
) -> axiam_amqp::InternalSigner {
    internal_queues
        .as_ref()
        .map(|(signer, _)| signer.clone())
        .expect("the broker profile resolves the AMQP signing key")
}

/// Wait for the cleanup task for at most `bound` (#598); past it, abort the task
/// — it is cut at the await it is in — and say so. Then wait, until the same
/// deadline, for the unit of audited work it left in flight (an erasure, a
/// tenant purge: `cleanup::AuditedWork`, #655, #624), which the abort does not
/// reach; past the deadline, abort that too, so a replica that lost its lease
/// writes nothing of its own code after its budget (a statement already sent may
/// still commit).
///
/// What a cut leaves behind is for the next start to resume: every sweep's
/// writes are idempotent or a compare-and-set, and every sweep is re-run by the
/// next tick. An erasure or tenant purge that has not reached its point of no
/// return (the anonymization; the removal of the tenant row) gives itself up at
/// the stop — the account stays due, the tenant tombstoned and its claim
/// released — so the next start redoes it at once. The states a cut can still
/// leave, listed in T-444: an erasure or tenant purge that crossed its point of
/// no return before the stop and still had not written its audit row
/// (`gdpr.user_pseudonymized`; `tenants.purged`) when the bound ran out — the
/// whole teardown window after the stop, for its last statements — whose row
/// the next start writes from the marker the point of no return left (#689);
/// and an export cut after it was marked ready and before its mail was queued
/// (a download nobody was told about, which expires).
async fn join_cleanup<T>(
    mut handle: tokio::task::JoinHandle<T>,
    units: &cleanup::AuditedWork,
    bound: Duration,
) {
    let deadline = tokio::time::Instant::now() + bound;
    match tokio::time::timeout_at(deadline, &mut handle).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => tracing::warn!(error = ?e, "cleanup task join error"),
        Err(_) => {
            handle.abort();
            // Once the abort has landed the task can no longer hand a unit
            // over, so the join below sees the last one.
            let _ = handle.await;
            tracing::error!(
                deadline_secs = bound.as_secs_f64(),
                "the cleanup task's sweep did not finish in time — it is cut where it is (the \
                 next start resumes it; see T-444 for what a cut can leave unfinished)"
            );
        }
    }
    if !units.join(deadline).await {
        tracing::error!(
            deadline_secs = bound.as_secs_f64(),
            "an erasure or tenant purge that had passed its point of no return did not reach \
             its audit row in time — it is cut where it is, and its `gdpr.user_pseudonymized` \
             or `tenants.purged` row is written by the next start's sweep (see T-444)"
        );
    }
}

/// [`join_cleanup`] and the tracked tasks, within one `bound`; `false` when a
/// tracked task was still running at it.
async fn drain_background<T>(
    cleanup: tokio::task::JoinHandle<T>,
    units: &cleanup::AuditedWork,
    tasks: &axiam_api_rest::network_gate::NetworkWriteTasks,
    bound: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + bound;
    // The tasks run whether or not anyone waits, so waiting for them second
    // costs no time; it covers what a sweep still running spawns meanwhile.
    join_cleanup(cleanup, units, bound).await;
    tasks
        .wait_within(deadline.saturating_duration_since(tokio::time::Instant::now()))
        .await
}

/// The stop grace period the shipped Compose files and Kubernetes manifest give
/// the server (#569). Not read by the code; it is here so the checks below can
/// fail the build if the stop outgrows it.
const SHIPPED_STOP_GRACE_PERIOD: Duration = Duration::from_secs(40);

/// When the backstop ends a process stopped by a dead consumer or gRPC server
/// (#554): the whole of [`ORDERLY_STOP`] and 1 s (39 s), so it only runs for a
/// stop that has overrun, and still 1 s before the orchestrator's `SIGKILL`. A lost
/// lease keeps its own `LeaseTiming::lost_stop_deadline`.
const FATAL_STOP_BACKSTOP: Duration =
    Duration::from_millis(ORDERLY_STOP.total().as_millis() as u64 + 1_000);

// The arithmetic, checked when the crate is built (#569, #598). Each stop fits
// its backstop, and the `SIGTERM` stop's backstop fits the grace period: a
// backstop that fires after the orchestrator's own SIGKILL is moot, and one
// that fires before the stop could finish cuts a stop that was in time.
const _: () = assert!(ORDERLY_STOP.total().as_millis() < FATAL_STOP_BACKSTOP.as_millis());
const _: () = assert!(FATAL_STOP_BACKSTOP.as_millis() < SHIPPED_STOP_GRACE_PERIOD.as_millis());
const _: () = assert!(
    LEASE_LOSS_STOP.total().as_millis() < LeaseTiming::PRODUCTION.lost_stop_deadline.as_millis()
);
// A lost lease is not released (#628): its stop has no such step.
const _: () = assert!(LEASE_LOSS_STOP.lease_release.is_zero());
// The lease-loss cut is only a cut if it comes before actix's own timeout.
const _: () = assert!(LEASE_LOSS_STOP.rest.as_millis() < ORDERLY_STOP.rest.as_millis());
// actix takes the timeout in whole seconds.
const _: () = assert!(ORDERLY_STOP.rest.subsec_nanos() == 0);
// An outbound deadline has to outlast the consumers' grace, or a stuck attempt
// always overruns it.
const _: () =
    assert!(axiam_amqp::IN_FLIGHT_STOP_GRACE.as_millis() < ORDERLY_STOP.outbound.as_millis());
const _: () =
    assert!(axiam_amqp::IN_FLIGHT_STOP_GRACE.as_millis() < LEASE_LOSS_STOP.outbound.as_millis());

/// The rate-limit trusted-proxy list as the boot reads it, or the message it
/// stops on (R111W2-02, #732): an unset variable is the empty list; a value
/// that does not parse, or is not UTF-8, refuses to start rather than read as
/// empty and honour every peer's `X-Forwarded-For`.
fn trusted_proxies_for_boot(
    lookup: impl FnOnce(&str) -> Result<String, std::env::VarError>,
) -> Result<axiam_core::forwarded_for::TrustedProxies, String> {
    axiam_core::forwarded_for::TrustedProxies::from_lookup(lookup)
        .map_err(|e| format!("invalid rate-limit configuration: {e}"))
}

/// `AXIAM__AUTH__ALLOW_MISSING_AUD_AS_USER`, read by hand in `main` (the
/// spelling operators already use).
///
/// The same variable is first read by the layered config loader
/// (`load_config`), which binds it to `AuthConfig::allow_missing_aud_as_user`
/// like every other `AXIAM__*` boolean. The loader accepts only `1`, `true`,
/// `on`, `yes`, `0`, `false`, `off` and `no` (case-insensitive, untrimmed);
/// any other value — an empty Compose `${VAR:-}`, a padded value, a typo —
/// fails the load and the server does not start. This function never sees
/// such a value.
///
/// It runs after a successful load and fails closed (S-9): only `true`, `1`
/// or `yes` enable the switch. Of the values the loader accepts, the one
/// whose outcome it changes is `on`: the loader reads it as `true`, and this
/// override turns it back off.
pub fn allow_missing_aud_override(value: &str) -> bool {
    let value = value.trim();
    ["true", "1", "yes"]
        .iter()
        .any(|on| value.eq_ignore_ascii_case(on))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    /// Q-9: the rolling-upgrade escape hatch loads from its documented
    /// environment spelling — the `config` crate coerces the string to a
    /// `bool` — and the default stays strict.
    #[test]
    fn require_access_token_typ_is_read_from_the_environment() {
        assert!(config_from(&[]).auth.require_access_token_typ);
        for off in ["false", "FALSE", "0", "no", "off"] {
            let cfg = config_from(&[("AXIAM__AUTH__REQUIRE_ACCESS_TOKEN_TYP", off)]);
            assert!(!cfg.auth.require_access_token_typ, "{off:?} must relax it");
        }
        let on = config_from(&[("AXIAM__AUTH__REQUIRE_ACCESS_TOKEN_TYP", "true")]);
        assert!(on.auth.require_access_token_typ);

        // A value that is not a boolean stops the load (and so the server)
        // rather than silently leaving either posture in force.
        let typo: HashMap<String, String> = [(
            "AXIAM__AUTH__REQUIRE_ACCESS_TOKEN_TYP".to_owned(),
            "flase".to_owned(),
        )]
        .into();
        let loaded = config::Config::builder()
            .add_source(
                config::Environment::with_prefix("AXIAM")
                    .separator("__")
                    .source(Some(typo)),
            )
            .build()
            .and_then(|c| c.try_deserialize::<super::AppConfig>());
        assert!(loaded.is_err(), "a typo must not load");
    }

    /// A directory sync still under way at the stop leaves its notices behind
    /// after the stop has begun to wait; they are waited for too .
    #[tokio::test]
    async fn a_task_the_cleanup_leaves_behind_is_waited_for() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let tasks =
            axiam_api_rest::network_gate::NetworkWriteTasks::on(tokio::runtime::Handle::current());
        let sent = Arc::new(AtomicBool::new(false));
        let (_stop, stopped) = tokio::sync::watch::channel(false);
        let units = super::cleanup::AuditedWork::new(stopped);
        let (spawner, flag) = (tasks.clone(), Arc::clone(&sent));
        let cleanup = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            spawner.spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                flag.store(true, Ordering::SeqCst);
            });
        });

        assert!(super::drain_background(cleanup, &units, &tasks, Duration::from_secs(10)).await);
        assert!(sent.load(Ordering::SeqCst));
    }

    /// A panic message or a log line that prints the configuration gives no key
    /// away, and still says whether each is set.
    #[test]
    fn debug_shows_no_key() {
        let keys: [[u8; 32]; 8] = std::array::from_fn(|_| rand::random());
        let mut keys_left = keys.into_iter();
        let mut next = || keys_left.next();
        let config = super::AppConfig {
            email_encryption_key: next(),
            directory_encryption_key: next(),
            saml_pairwise_key: next(),
            gdpr_pseudonym_pepper: next(),
            pki_encryption_key: next(),
            email_encryption_key_previous: next(),
            directory_encryption_key_previous: next(),
            pki_encryption_key_previous: next(),
            ..Default::default()
        };
        for shown in [format!("{config:?}"), format!("{config:#?}")] {
            // The pretty form breaks an array into lines.
            let shown: String = shown.split_whitespace().collect();
            for (n, key) in keys.iter().enumerate() {
                let decimal = key.map(|byte| byte.to_string()).join(",");
                assert!(!shown.contains(&decimal), "key #{n}");
                assert!(!shown.contains(&hex::encode(key)), "key #{n}");
            }
            assert!(shown.contains(r#"pki_encryption_key:Some("[redacted]""#));
            assert!(shown.contains("cleanup_interval_secs:300"));
        }
    }

    /// #1105: unset and blank are the form 1.8 reads; a typo stops the start,
    /// for either guess would be wrong for somebody.
    #[test]
    fn the_at_rest_format_is_read_from_the_environment() {
        use axiam_core::at_rest::{AT_REST_FORMAT_VAR, AtRestFormat};
        let default = config_from(&[]).auth.at_rest_format;
        assert_eq!(default, AtRestFormat::Compat18);
        for (value, format) in [
            ("", AtRestFormat::Compat18),
            (" ", AtRestFormat::Compat18),
            ("compat_1_8", AtRestFormat::Compat18),
            ("envelope", AtRestFormat::Envelope),
            ("envelope_only", AtRestFormat::EnvelopeOnly),
        ] {
            let read = config_from(&[(AT_REST_FORMAT_VAR, value)]);
            assert_eq!(read.auth.at_rest_format, format, "{value:?}");
        }
        let typo = HashMap::from([(AT_REST_FORMAT_VAR.to_owned(), "envelop".to_owned())]);
        let error = config::Config::builder()
            .add_source(
                config::Environment::with_prefix("AXIAM")
                    .separator("__")
                    .source(Some(typo)),
            )
            .build()
            .and_then(|c| c.try_deserialize::<super::AppConfig>())
            .unwrap_err();
        assert!(error.to_string().contains(AT_REST_FORMAT_VAR), "{error}");
    }

    /// TA-34 (P-9): the installation's record decides only where the setting is
    /// unset or blank.
    #[test]
    fn a_configured_at_rest_format_wins_over_the_installation() {
        use axiam_core::at_rest::{AT_REST_FORMAT_VAR, AtRestFormat};
        let settled = |env: &[(&str, &str)], installation| {
            let mut config = config_from(env);
            config.settle_at_rest_format(installation);
            config.auth.at_rest_format
        };
        let new = Some(AtRestFormat::EnvelopeOnly);
        for unset in [&[][..], &[(AT_REST_FORMAT_VAR, "")][..]] {
            assert_eq!(settled(unset, new), AtRestFormat::EnvelopeOnly);
            assert_eq!(settled(unset, None), AtRestFormat::Compat18);
        }
        for (value, format) in [
            ("compat_1_8", AtRestFormat::Compat18),
            ("envelope", AtRestFormat::Envelope),
            ("envelope_only", AtRestFormat::EnvelopeOnly),
        ] {
            let env = [(AT_REST_FORMAT_VAR, value)];
            assert_eq!(settled(&env, new), format, "{value}");
            assert_eq!(settled(&env, None), format, "{value}");
        }
    }

    /// #1105: every previous key lands in its own field, and one without its
    /// current key stops the start, whichever it is.
    #[test]
    fn each_previous_key_is_read_beside_its_current_key() {
        use axiam_auth::secrets::VaultSecretProvider;
        use axiam_core::secrets::PREVIOUS_KEYS;

        let random = rand::random::<[u8; 32]>;
        let with_current_keys = || {
            let mut config = super::AppConfig::default();
            config.auth.mfa_encryption_key = Some(random());
            config.auth.federation_encryption_key = Some(random());
            config.auth.opaque_session_key = Some(random());
            config.auth.opaque_setup_key = Some(random());
            config.email_encryption_key = Some(random());
            config.directory_encryption_key = Some(random());
            config.pki_encryption_key = Some(random());
            config
        };
        let read = |config: &super::AppConfig, name: &str| match name {
            "mfa_encryption_key_previous" => config.auth.mfa_encryption_key_previous,
            "federation_encryption_key_previous" => config.auth.federation_encryption_key_previous,
            "opaque_session_key_previous" => config.auth.opaque_session_key_previous,
            "opaque_setup_key_previous" => config.auth.opaque_setup_key_previous,
            "email_encryption_key_previous" => config.email_encryption_key_previous,
            "directory_encryption_key_previous" => config.directory_encryption_key_previous,
            "pki_encryption_key_previous" => config.pki_encryption_key_previous,
            other => panic!("{other} has no field"),
        };
        for set in PREVIOUS_KEYS {
            let key = random();
            let provider = VaultSecretProvider::from_values(
                HashMap::from([(set.to_string(), key)]),
                HashMap::new(),
            );
            let mut config = with_current_keys();
            config.read_previous_keys(&provider).unwrap();
            for name in PREVIOUS_KEYS {
                assert!(
                    read(&config, name) == (name == set).then_some(key),
                    "{name}"
                );
            }

            let refused = super::AppConfig::default().read_previous_keys(&provider);
            assert!(refused.unwrap_err().to_string().contains(set), "{set}");
        }
    }

    /// S-9: the `allow_missing_aud_as_user` override enables only on an
    /// explicit affirmative. These are helper-level cases: at startup the
    /// config loader has already refused every value it cannot read as a
    /// boolean (empty, padded, a typo), so of the inputs below only `on`
    /// reaches this function from a running server and changes its outcome.
    #[test]
    fn the_missing_aud_override_enables_only_on_an_affirmative() {
        for on in ["true", "TRUE", " True ", "1", "yes", "YES", " yes\n"] {
            assert!(super::allow_missing_aud_override(on), "{on:?}");
        }
        for off in [
            "", " ", "false", "0", "no", "off", "on?", "ture", "enabled", "2",
        ] {
            assert!(!super::allow_missing_aud_override(off), "{off:?}");
        }
    }

    #[test]
    fn a_non_utf8_trusted_proxies_value_stops_the_boot() {
        use std::os::unix::ffi::OsStringExt;
        let refused = super::trusted_proxies_for_boot(|_| {
            Err(std::env::VarError::NotUnicode(
                std::ffi::OsString::from_vec(vec![0xff, 0xfe]),
            ))
        })
        .expect_err("boot must refuse");
        assert!(
            refused.starts_with("invalid rate-limit configuration"),
            "{refused}"
        );
        assert!(refused.contains("TRUSTED_PROXIES"), "{refused}");
        let unparsable = super::trusted_proxies_for_boot(|_| Ok("nope".into()));
        assert!(unparsable.is_err());
        let absent = super::trusted_proxies_for_boot(|_| Err(std::env::VarError::NotPresent));
        assert!(absent.expect("absent is empty").is_empty());
    }

    /// Builds the configuration the way `load_config` does, from an injected
    /// environment instead of the process's.
    fn config_from(env: &[(&str, &str)]) -> super::AppConfig {
        let source: HashMap<String, String> = env
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        super::AppConfig::from_sources(
            config::Config::builder()
                .add_source(
                    config::Environment::with_prefix("AXIAM")
                        .separator("__")
                        .source(Some(source)),
                )
                .build()
                .expect("build"),
        )
        .expect("deserialize")
    }

    /// The deployment files pass the second pair (#1109) and the three rollover
    /// settings (#1104) blank: blank is unset, and such a server starts with
    /// its one key.
    #[test]
    fn blank_jwt_rollover_settings_are_unset() {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("a key pair");
        let (private, public) = (pair.serialize_pem(), pair.public_key_pem());
        for blank in ["", " "] {
            let mut config = config_from(&[
                ("AXIAM__AUTH__JWT_PRIVATE_KEY_PEM", &private),
                ("AXIAM__AUTH__JWT_PUBLIC_KEY_PEM", &public),
                ("AXIAM__AUTH__JWT_SECOND_PRIVATE_KEY_PEM", blank),
                ("AXIAM__AUTH__JWT_SECOND_PUBLIC_KEY_PEM", blank),
                ("AXIAM__AUTH__JWT_NEXT_PUBLIC_KEYS_PEM", blank),
                ("AXIAM__AUTH__JWT_PREVIOUS_PUBLIC_KEYS_PEM", blank),
                ("AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL", blank),
            ]);
            config.auth.resolve_keys().expect("blank is unset");
            let ring = config.auth.keyring().expect("resolved");
            assert_eq!(ring.published(chrono::Utc::now()).count(), 1);
        }
    }

    /// The list-valued settings load from their variables, as names separated
    /// by commas, and from a TOML array.
    #[test]
    fn origin_lists_are_read_from_the_environment_and_from_a_file() {
        const SPA: &str = "AXIAM__AUTH__SSO_SPA_ORIGINS";
        const CORS: &str = "AXIAM__SERVER__CORS_ALLOWED_ORIGINS";
        const A: &str = "https://app.example.com";
        const B: &str = "http://localhost:5173";
        for (value, expected) in [
            (A.to_owned(), vec![A]),
            (format!(" {A} ,, {B}, "), vec![A, B]),
            (" ".to_owned(), vec![]),
        ] {
            let cfg = config_from(&[(SPA, &value), (CORS, &value)]);
            assert_eq!(cfg.auth.sso_spa_origins, expected, "{value:?}");
            assert_eq!(cfg.server.cors_allowed_origins, expected, "{value:?}");
        }

        let file = format!(
            "[auth]\nsso_spa_origins = [\"{A}\", \"{B}\"]\n\
             [server]\ncors_allowed_origins = [\"{A}\", \"{B}\"]\n"
        );
        let cfg: super::AppConfig = config::Config::builder()
            .add_source(config::File::from_str(&file, config::FileFormat::Toml))
            .build()
            .and_then(|c| c.try_deserialize())
            .expect("the TOML form");
        assert_eq!(cfg.auth.sso_spa_origins, [A, B]);
        assert_eq!(cfg.server.cors_allowed_origins, [A, B]);
    }

    /// PQ-1: the variable reaches the LDAP client, which does not take the
    /// process default. (`tests/outbound_kex_preference.rs` has the others.)
    #[test]
    fn the_outbound_key_exchange_preference_reaches_the_directory_client() {
        const ENV: &str = "AXIAM__OUTBOUND_TLS__PREFER_STRONGEST_KEX";
        for (env, expected) in [
            (vec![], false),
            (vec![(ENV, "false")], false),
            (vec![(ENV, "true")], true),
        ] {
            let client = super::directory_client(&config_from(&env));
            assert_eq!(client.prefers_strongest_kex(), expected, "{env:?}");
        }
    }

    /// H-105: the variable reaches the field, unset and blank name nobody, and
    /// a wrong entry stops the load with a message that names the variable.
    #[test]
    fn the_deployment_operators_are_read_or_refused() {
        const ENV: &str = axiam_core::models::deployment::DEPLOYMENT_OPERATORS_ENV;
        let id = uuid::Uuid::new_v4();
        for nobody in [config_from(&[]), config_from(&[(ENV, "")])] {
            assert!(nobody.deployment_operators.ids().is_empty());
        }
        let set = config_from(&[(ENV, &format!("{id}, {}", uuid::Uuid::new_v4()))]);
        assert!(set.deployment_operators.contains(id));
        assert_eq!(set.deployment_operators.ids().len(), 2);

        let source: HashMap<String, String> = [(ENV.to_owned(), format!("{id},not-an-id"))].into();
        let refused = config::Config::builder()
            .add_source(
                config::Environment::with_prefix("AXIAM")
                    .separator("__")
                    .source(Some(source)),
            )
            .build()
            .and_then(|c| c.try_deserialize::<super::AppConfig>())
            .expect_err("the server must not start")
            .to_string();
        assert!(
            refused.contains(ENV) && refused.contains("not-an-id"),
            "{refused}"
        );
    }

    /// H-105: what the log says at start, for each state a deployment can be in.
    #[tokio::test]
    async fn the_deployment_operator_report() {
        use axiam_core::models::deployment::DeploymentOperators;
        use surrealdb::engine::local::Mem;

        let db = surrealdb::Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        let ids: [uuid::Uuid; 5] = std::array::from_fn(|_| uuid::Uuid::new_v4());
        let [usable, disabled, local, unknown, root] = ids;
        let listed = |ids: &[uuid::Uuid]| -> DeploymentOperators {
            serde_json::from_value(serde_json::json!(ids)).unwrap()
        };
        let report = async |ids: &[uuid::Uuid]| {
            super::report_deployment_operators(&listed(ids), &db)
                .await
                .unwrap()
        };

        // Not set up yet: silent, unless somebody is listed.
        assert_eq!(report(&[]).await, super::OperatorReport::default());
        assert_eq!(report(&[unknown]).await.warnings.len(), 1);

        db.query(
            "CREATE tenant:scope SET organization_id = 'o', name = 's', slug = 's', \
             kind = 'organization', status = 'Active', metadata = {}; \
             CREATE tenant:plain SET organization_id = 'o', name = 'p', slug = 'p', \
             kind = 'standard', status = 'Active', metadata = {}; \
             FOR $u IN $users { CREATE type::record('user', $u[0]) SET tenant_id = $u[1], \
             username = $u[0], email = $u[0], password_hash = '', status = $u[2], \
             mfa_enabled = false, failed_login_attempts = 0, metadata = {} };",
        )
        .bind((
            "users",
            [
                (usable, "scope", "Active"),
                (disabled, "scope", "Inactive"),
                (local, "plain", "Active"),
                (root, "scope", "Active"),
            ]
            .map(|(id, tenant, status)| vec![id.to_string(), tenant.to_owned(), status.to_owned()])
            .to_vec(),
        ))
        .await
        .unwrap()
        .check()
        .unwrap();

        // Set up before the account was recorded.
        let old = report(&[]).await;
        assert!(old.warnings.is_empty());
        let nobody = old.nobody.expect("said");
        assert!(nobody.contains("AXIAM__DEPLOYMENT_OPERATORS"), "{nobody}");
        assert!(nobody.contains("before the server recorded"), "{nobody}");

        let mixed = report(&[usable, disabled, local, unknown]).await;
        assert_eq!(mixed.nobody, None);
        assert_eq!(mixed.warnings.len(), 3, "{:#?}", mixed.warnings);
        for (id, why) in [
            (disabled, "disabled"),
            (local, "belongs to a tenant"),
            (unknown, "no user account"),
        ] {
            let id = id.to_string();
            assert!(
                mixed
                    .warnings
                    .iter()
                    .any(|w| w.contains(&id) && w.contains(why)),
                "{:#?}",
                mixed.warnings
            );
        }
        assert!(report(&[disabled]).await.nobody.is_some());

        // Recorded: enough on its own, until that account is shut out.
        db.query("CREATE bootstrap_lock:global SET admin_user_id = $root")
            .bind(("root", root.to_string()))
            .await
            .unwrap()
            .check()
            .unwrap();
        assert_eq!(report(&[]).await, super::OperatorReport::default());
        db.query("UPDATE type::record('user', $root) SET status = 'Deleted'")
            .bind(("root", root.to_string()))
            .await
            .unwrap()
            .check()
            .unwrap();
        assert!(report(&[]).await.nobody.unwrap().contains("no longer"));
        assert_eq!(report(&[usable]).await.nobody, None);
    }

    /// H-099: plaintext client ID metadata documents are off unless the
    /// operator says otherwise.
    #[test]
    fn the_cimd_http_flag_is_off_unless_set() {
        assert!(!config_from(&[]).oauth2.cimd_allow_http);
        let on = config_from(&[(axiam_oauth2::cimd::ALLOW_HTTP_ENV, "true")]);
        assert!(on.oauth2.cimd_allow_http);
    }

    /// #639: `AXIAM__RATE_LIMIT__BC_AUTHORIZE_PER_HINT` is read into the hint
    /// cap's allowance; unset, it is the shipped three; `0` is refused at
    /// startup, by `validate` and by the accessor the composition root hands
    /// the CIBA service.
    #[test]
    fn the_hint_cap_allowance_is_read_from_the_environment() {
        let cfg = config_from(&[("AXIAM__RATE_LIMIT__BC_AUTHORIZE_PER_HINT", "25")]);
        assert_eq!(cfg.rate_limit.bc_authorize_per_hint, 25);
        assert_eq!(cfg.rate_limit.bc_authorize_per_hint_checked().get(), 25);
        cfg.rate_limit.validate();

        let shipped = config_from(&[]);
        assert_eq!(shipped.rate_limit.bc_authorize_per_hint, 3);

        let zero = config_from(&[("AXIAM__RATE_LIMIT__BC_AUTHORIZE_PER_HINT", "0")]);
        for refused in [
            std::panic::catch_unwind(|| zero.rate_limit.validate()),
            std::panic::catch_unwind(|| {
                zero.rate_limit.bc_authorize_per_hint_checked();
            }),
        ] {
            let message = refused.expect_err("0 is refused");
            let message = message
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| message.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_default();
            assert!(
                message.contains("bc_authorize_per_hint must be >= 1"),
                "{message}"
            );
        }
    }

    /// H-114: a REST request is bounded with either database engine.
    #[test]
    fn a_rest_request_is_bounded_with_either_database_engine() {
        use super::rest_request_deadline;
        use std::time::Duration;

        let http = config_from(&[]);
        assert_eq!(
            rest_request_deadline(&http.db),
            Some(Duration::from_secs(300))
        );
        let off = config_from(&[("AXIAM__DB__HTTP_REQUEST_DEADLINE_SECS", "0")]);
        assert_eq!(rest_request_deadline(&off.db), Some(Duration::ZERO));
        let ws = config_from(&[("AXIAM__DB__ENGINE", "ws")]);
        assert_eq!(rest_request_deadline(&ws.db), Some(Duration::from_secs(60)));
    }
}
