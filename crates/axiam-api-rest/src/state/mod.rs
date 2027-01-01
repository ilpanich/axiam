//! `AppState<C>` — the single composition root for every REST handler
//! dependency (QUAL-01).
//!
//! Before this module, `axiam-server/src/main.rs` registered ~49 individual
//! `.app_data(web::Data::new(...))` calls and every handler extracted its own
//! subset of `web::Data<Repo<C>>` / `web::Data<Service<...>>` params. Now
//! `main.rs` builds ONE `AppState<C>` and registers it once; handlers extract
//! `web::Data<AppState<C>>` and access dependencies as fields
//! (`state.user_repo`, `state.auth_service`, ...).
//!
//! ## Three dependencies stay registered outside `AppState<C>` (documented deviation)
//!
//! `AuthConfig`, `Arc<dyn SessionValidator>`, and `Arc<dyn AuthzChecker>` are
//! deliberately KEPT as their own standalone `web::Data<T>` registrations in
//! `main.rs`, in addition to being available as `AppState<C>` fields
//! (`state.auth_config`, `state.session_validator`) for handler-level
//! consistency where it is convenient. This is not an oversight:
//!
//! - `impl actix_web::FromRequest for AuthenticatedUser`
//!   (`extractors/auth.rs`) is a fixed, non-generic impl. It cannot know the
//!   concrete `C` used by `AppState<C>` at the call site, so it cannot do
//!   `req.app_data::<web::Data<AppState<C>>>()` — there is no `C` in scope.
//!   It must keep looking up the connection-agnostic `web::Data<AuthConfig>`
//!   and `web::Data<Arc<dyn SessionValidator>>` types directly.
//! - `axiam-audit::middleware::AuditMiddleware` (a different crate, wrapping
//!   the *entire* `App` in `main.rs`, with no dependency on
//!   `axiam-api-rest::AppState`) independently does
//!   `req.app_data::<web::Data<AuthConfig>>()`. It has no way to resolve a
//!   generic `AppState<C>` either.
//! - 118 handler call sites across the crate use the `AuthzData` type alias
//!   (`web::Data<Arc<dyn AuthzChecker>>`) directly via
//!   `authz.get_ref().as_ref()` — none of that call-site shape changes in
//!   this plan (only the 283 `web::Data<T>` sites named in 29-03-PLAN.md's
//!   scope note are migrated), so `Arc<dyn AuthzChecker>` must remain
//!   registered under its own type too.
//!
//! `SurrealPasswordResetTokenRepository<C>` and
//! `SurrealEmailVerificationTokenRepository<C>` were NEVER registered in
//! `main.rs` at all (a pre-existing bug — see 29-03-SUMMARY.md) despite being
//! required by `password_reset.rs`/`email_verification.rs`; since both
//! services are now hoisted singletons, these two repos are constructed
//! once in `main.rs` purely to build `password_reset_service` /
//! `email_verification_service` and do not need their own `AppState` field.

pub mod bundles;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axiam_auth::config::AuthConfig;
use axiam_auth::tenant_config::deployment_defaults;
use axiam_auth::{
    AttestationCaCache, AuthService, EmailVerificationService, MfaMethodService, OpaqueServer,
    PasswordResetService, WebauthnService,
};
use axiam_authz::AuthzConfig;
use axiam_core::at_rest::AtRestKeyring;
use axiam_core::models::tenant_settings::{CachedTenantSettings, SharedTenantSettings};
use axiam_db::DbHandle;
use axiam_db::attestation_metadata_source::MdsAttestationMetadataSource;
use axiam_db::repository::SurrealPermissionTicketRepository;
use axiam_db::{
    SharedRateLimitCounter, SurrealAccountDeletionRepository, SurrealAssertionReplayRepository,
    SurrealAuditLogRepository, SurrealAuthorizationCodeRepository, SurrealCertificateRepository,
    SurrealConsentRepository, SurrealDeviceGrantRepository, SurrealEmailConfigRepository,
    SurrealErasureProofRepository, SurrealExportJobRepository, SurrealFederationConfigRepository,
    SurrealFederationLinkRepository, SurrealFederationLoginStateRepository, SurrealGroupRepository,
    SurrealMdsRepository, SurrealNotificationRuleRepository, SurrealOAuth2ClientRepository,
    SurrealOAuth2RegistrationTokenRepository, SurrealOpaqueCredentialRepository,
    SurrealOpaqueServerSetupRepository, SurrealOrganizationRepository,
    SurrealPasswordHistoryRepository, SurrealPermissionRepository, SurrealProofReplayRepository,
    SurrealPushedAuthRequestRepository, SurrealRateLimitBucketRepository, SurrealReactorRepository,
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
use axiam_oauth2::cimd::ClientMetadataCache;
use axiam_oauth2::device_service::DeviceAuthorizationService;
use axiam_oauth2::jwks_cache::{
    JwksCache as Oauth2JwksCache, JwksCacheConfig as Oauth2JwksCacheConfig,
};
use axiam_oauth2::par::ParService;
use axiam_oauth2::token::TokenService;
use axiam_oauth2::token_exchange::TokenExchangeService;
use axiam_pki::{CaService, CertService, DeviceAuthService, PgpService, PkiConfig};
use surrealdb::Connection;
use tokio::sync::Semaphore;

use crate::extractors::auth::SessionValidator;
use crate::health::HealthChecker;
use crate::short_cache::{RevocationFeedSnapshot, ShortCache};
use crate::webhook::WebhookDeliveryService;

// ---------------------------------------------------------------------------
// DynMailPublisher — object-safe seam over axiam_core::repository::MailPublisher
// ---------------------------------------------------------------------------
//
// `MailPublisher::publish` returns `impl Future` (RPITIT), which is not
// dyn-safe on its own. `AppState<C>` needs ONE concrete, non-generic field
// type that works for both the real AMQP-backed `MailOutboundPublisher`
// (production — requires a live `lapin::Channel`) and test harnesses (no
// broker available). This mirrors the exact boxed-future seam
// `extractors::auth::SessionValidator` already uses for the identical
// reason. Mechanical call sites are unaffected: `state.mail_outbound_publisher
// .publish(msg).await` reads identically to the old `mail_publisher.publish(msg).await`.

/// Object-safe wrapper trait over [`axiam_core::repository::MailPublisher`].
pub trait DynMailPublisher: Send + Sync {
    fn publish<'a>(
        &'a self,
        msg: axiam_core::models::mail::OutboundMailMessage,
    ) -> Pin<Box<dyn Future<Output = axiam_core::error::AxiamResult<()>> + Send + 'a>>;
}

impl<T> DynMailPublisher for T
where
    T: axiam_core::repository::MailPublisher + Send + Sync,
{
    fn publish<'a>(
        &'a self,
        msg: axiam_core::models::mail::OutboundMailMessage,
    ) -> Pin<Box<dyn Future<Output = axiam_core::error::AxiamResult<()>> + Send + 'a>> {
        Box::pin(axiam_core::repository::MailPublisher::publish(self, msg))
    }
}

/// Always-succeeds no-op mail publisher for test harnesses that don't
/// exercise a mail-sending route (the common case — see 29-03-SUMMARY.md).
/// Mirrors the `AllowAllAuthzChecker` test-fixture precedent already
/// established in this crate (`crate::authz::AllowAllAuthzChecker`).
pub struct NoopMailPublisher;

impl DynMailPublisher for NoopMailPublisher {
    fn publish<'a>(
        &'a self,
        _msg: axiam_core::models::mail::OutboundMailMessage,
    ) -> Pin<Box<dyn Future<Output = axiam_core::error::AxiamResult<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

// ---------------------------------------------------------------------------
// Concrete service type aliases (mirror the ones already declared per-handler
// file, e.g. handlers/auth.rs::AuthSvc<C>, handlers/oauth2.rs::ConcreteTokenService<C>)
// ---------------------------------------------------------------------------

pub type AuthServiceT<C> = AuthService<
    SurrealUserRepository<C>,
    SurrealSessionRepository<C>,
    SurrealFederationLinkRepository<C>,
    SurrealRefreshTokenRepository<C>,
>;

pub type WebauthnServiceT<C> = WebauthnService<axiam_db::SurrealWebauthnCredentialRepository<C>>;

pub type MfaMethodServiceT<C> = MfaMethodService<
    SurrealUserRepository<C>,
    axiam_db::SurrealWebauthnCredentialRepository<C>,
    SurrealSessionRepository<C>,
    SurrealRefreshTokenRepository<C>,
>;

pub type CaServiceT<C> = CaService<axiam_db::SurrealCaCertificateRepository<C>>;

pub type CertServiceT<C> =
    CertService<axiam_db::SurrealCaCertificateRepository<C>, SurrealCertificateRepository<C>>;

pub type PgpServiceT<C> = PgpService<axiam_db::SurrealPgpKeyRepository<C>>;

pub type CrlServiceT<C> = axiam_pki::CrlService<
    axiam_db::SurrealCaCertificateRepository<C>,
    SurrealCertificateRepository<C>,
>;

pub type DeviceAuthServiceT<C> =
    DeviceAuthService<SurrealCertificateRepository<C>, axiam_db::SurrealCaCertificateRepository<C>>;

pub type WebhookDeliveryServiceT<C> = WebhookDeliveryService<SurrealWebhookRepository<C>>;

pub type AuthorizeServiceT<C> =
    AuthorizeService<SurrealOAuth2ClientRepository<C>, SurrealAuthorizationCodeRepository<C>>;

pub type TokenServiceT<C> = TokenService<
    SurrealOAuth2ClientRepository<C>,
    SurrealAuthorizationCodeRepository<C>,
    SurrealTenantRepository<C>,
    SurrealRefreshTokenRepository<C>,
    SurrealUserRepository<C>,
    SurrealServiceAccountRepository<C>,
    SurrealSessionRepository<C>,
    SurrealAuditLogRepository<C>,
>;

/// B2 — the device-authorization grant's own service. Separate from
/// [`TokenServiceT`] on purpose: the device flow needs one repository nothing
/// else needs, and threading it through a service that already carries six
/// would change every construction site in the codebase to serve one grant.
/// The REST layer keeps the seam at a single `match` arm on `grant_type`.
pub type DeviceAuthorizationServiceT<C> = DeviceAuthorizationService<
    SurrealDeviceGrantRepository<C>,
    SurrealRefreshTokenRepository<C>,
    SurrealUserRepository<C>,
    SurrealAuditLogRepository<C>,
>;

/// G-7 — the CIBA service: `bc-authorize` and the approval API T23.7.2's
/// identity pages call. The token endpoint redeems through
/// `TokenService::exchange_ciba`, handed this service's request store.
pub type CibaServiceT<C> = axiam_oauth2::ciba::CibaService<
    axiam_db::SurrealCibaRequestRepository<C>,
    SurrealUserRepository<C>,
>;

/// B3 — RFC 8693 token exchange. Needs only the tenant repository: the
/// exchanging client is authenticated by `TokenService::authenticate_client`
/// and handed in, so there is exactly one secret-verification path in the
/// codebase rather than two to keep correct.
pub type TokenExchangeServiceT<C> = TokenExchangeService<SurrealTenantRepository<C>>;

/// B5 — RFC 9126 pushed authorization requests. Two repositories: the client
/// registry (to validate `redirect_uri` at push time, while the client is
/// authenticated) and the pushed-request store.
pub type ParServiceT<C> =
    ParService<SurrealOAuth2ClientRepository<C>, SurrealPushedAuthRequestRepository<C>>;

pub type PasswordResetServiceT<C> = PasswordResetService<
    SurrealUserRepository<C>,
    axiam_db::SurrealPasswordResetTokenRepository<C>,
    SurrealFederationLinkRepository<C>,
    SurrealPasswordHistoryRepository<C>,
    SurrealSessionRepository<C>,
    SurrealRefreshTokenRepository<C>,
>;

pub type EmailVerificationServiceT<C> = EmailVerificationService<
    SurrealUserRepository<C>,
    axiam_db::SurrealEmailVerificationTokenRepository<C>,
    SurrealFederationLinkRepository<C>,
>;

pub type OidcFederationServiceT<C> = OidcFederationService<
    SurrealFederationConfigRepository<C>,
    SurrealFederationLinkRepository<C>,
    SurrealUserRepository<C>,
>;

/// The tenant SAML IdP signing-credential service (T23.2.1, D-21).
pub type SamlIdpCredentialServiceT<C> = axiam_pki::saml_signing::SamlIdpCredentialService<
    axiam_db::SurrealCaCertificateRepository<C>,
    SurrealCertificateRepository<C>,
    axiam_db::SurrealSamlIdpCredentialRepository<C>,
>;

#[cfg(feature = "saml")]
pub type SamlFederationServiceT<C> = SamlFederationService<
    SurrealFederationConfigRepository<C>,
    SurrealFederationLinkRepository<C>,
    SurrealUserRepository<C>,
    SurrealAssertionReplayRepository<C>,
>;

// ---------------------------------------------------------------------------
// AppState<C>
// ---------------------------------------------------------------------------

/// Single composition root for every REST handler dependency (QUAL-01).
///
/// Generic bound mirrors `server.rs::register_api_v1_routes<C>` exactly, so
/// the same `AppState<C>` instantiation backs both production
/// (`AppState<axiam_db::DbClient>`) and every test harness
/// (`AppState<surrealdb::engine::local::Db>`).
///
/// All fields are `pub` — this struct is an internal DI container, not a
/// public API surface with invariants to protect; tests need to override
/// individual fields (e.g. swap `authz_checker`... see note above: that one
/// stays outside `AppState`, but e.g. a test overriding `health_checker`)
/// after calling [`AppState::for_test`].
///
/// # Shape (F3)
///
/// Twenty-nine fields that most of the crate reads — the tenant and user
/// repositories, the auth config, the session machinery — plus **seven
/// cohesive sub-states** for the forty-six that a single handler module each
/// reads. Before that split this struct had seventy-five fields and every
/// handler saw all of them.
///
/// The sub-states are a *field-grouping* change and nothing more: every type
/// is what it was and monomorphisation is what it was, so the authorization
/// hot path is untouched. See [`bundles`] for why boxing them behind trait
/// objects would have been the wrong fix.
#[derive(Clone)]
pub struct AppState<C: Connection + Clone> {
    pub authz_config: AuthzConfig,
    pub auth_config: AuthConfig,
    /// LIVE reference to the pooled SurrealDB connection (NOT a boot-time
    /// clone): handlers that query directly — `/api/v1/admin/bootstrap`, the
    /// tenant seeder — must follow a reconnect-loop handle swap just as the
    /// repositories do, or they permanently 401 after an eviction.
    pub db: DbHandle<C>,
    pub health_checker: Arc<dyn HealthChecker>,
    /// N-010: the answers of `GET /ready` and `GET /oauth2/revocations`, shared
    /// by every worker.
    pub ready_cache: Arc<ShortCache<bool>>,
    pub revocation_feed_cache: Arc<ShortCache<Option<Arc<RevocationFeedSnapshot>>>>,
    /// T-129: last-known outcome of each background sweep, surfaced by
    /// `GET /health/jobs` so a job that silently stopped running is
    /// alertable rather than merely logged.
    pub job_health: Arc<dyn crate::health::JobHealthReporter>,
    /// G-8 / D-59: whether this process runs with a broker (`full`) or without
    /// one (`minimal`, `AXIAM__AMQP__ENABLED=false`). Read by `GET /health`
    /// (`profile`, `unavailable`) and by the reactor-administration routes,
    /// which answer `409` rather than `503` in the minimal profile.
    pub deployment_profile: axiam_core::models::deployment::DeploymentProfile,
    /// H-105: the user IDs the server configuration names as deployment
    /// operators (`AXIAM__DEPLOYMENT_OPERATORS`), beside the account created at
    /// bootstrap. Read by `POST /api/v1/organizations`.
    pub deployment_operators: axiam_core::models::deployment::DeploymentOperators,
    pub audit_repo: SurrealAuditLogRepository<C>,
    /// TA-25: the audit log's signed batches, for the two `verify` routes.
    pub audit_evidence: axiam_db::repository::SurrealAuditEvidenceRepository<C>,
    /// R112W4-02 (T-444): where a cleared network write's task runs, and the
    /// tracker an orderly stop waits on so the write keeps its row.
    pub network_writes: crate::network_gate::NetworkWriteTasks,
    pub org_repo: SurrealOrganizationRepository<C>,
    pub tenant_repo: SurrealTenantRepository<C>,
    /// #1166 — each tenant's effective settings, as the token services hold
    /// them, for the handlers that mint on their own.
    pub tenant_settings: SharedTenantSettings,
    /// A2/J2: `tenant_id -> organization_id`, so the refresh rotation path
    /// stops paying a datastore round trip per request for one immutable
    /// field. See [`crate::tenant_org_cache`] for why caching this — and only
    /// this — is safe.
    pub tenant_org_cache: Arc<crate::tenant_org_cache::TenantOrgCache>,
    /// `(tenant_id, client_id) -> managed_by`, so `/oauth2/authorize` stops
    /// paying a second client read per request just to learn whether the
    /// external-consent gate applies. See [`crate::client_managed_by_cache`]
    /// for why that field — and only that field — is safe to remember.
    pub client_managed_by_cache: Arc<crate::client_managed_by_cache::ClientManagedByCache>,
    /// QR2-8 / SR2-4: what an organization or tenant id named in a token-less
    /// request's path resolved to, for the system audit partition's
    /// organization. See [`crate::audit_organization`] for what it bounds.
    pub system_audit_org_cache: Arc<crate::audit_organization::SystemAuditOrgCache>,
    pub user_repo: SurrealUserRepository<C>,
    pub group_repo: SurrealGroupRepository<C>,
    pub role_repo: SurrealRoleRepository<C>,
    pub permission_repo: SurrealPermissionRepository<C>,
    pub resource_repo: SurrealResourceRepository<C>,
    pub scope_repo: SurrealScopeRepository<C>,
    /// SCIM provisioning tokens (`claude_dev/scim-provisioning-token-design.md`).
    /// Read on every `/scim/v2/*` request that presents a provisioning handle
    /// rather than a JWT, and written by the `/api/v1/scim-tokens` admin
    /// endpoints.
    pub scim_token_repo: SurrealScimTokenRepository<C>,
    pub service_account_repo: SurrealServiceAccountRepository<C>,
    pub auth_service: AuthServiceT<C>,
    pub mfa_method_service: MfaMethodServiceT<C>,
    pub session_repo: SurrealSessionRepository<C>,
    pub session_validator: Arc<dyn SessionValidator>,
    pub refresh_token_repo: SurrealRefreshTokenRepository<C>,
    pub password_history_repo: SurrealPasswordHistoryRepository<C>,
    pub oauth2_client_repo: SurrealOAuth2ClientRepository<C>,
    /// RFC 7591 initial access tokens (T21.4). Read by the unauthenticated
    /// `POST /oauth2/register` when the tenant runs the protected registration
    /// profile, and written by the `/oauth2-clients/registration-tokens`
    /// admin endpoints.
    pub oauth2_registration_token_repo: SurrealOAuth2RegistrationTokenRepository<C>,
    pub settings_repo: SurrealSettingsRepository<C>,
    /// Stored OPAQUE registration records. Read by
    /// `/auth/opaque/login/start` and written by every path that legitimately
    /// holds a plaintext password.
    pub opaque_credential_repo: SurrealOpaqueCredentialRepository<C>,
    /// Per-tenant OPAQUE server key material, minted on first use.
    pub opaque_setup_repo: SurrealOpaqueServerSetupRepository<C>,
    /// The OPAQUE engine, present only when both
    /// `AXIAM__AUTH__OPAQUE_SESSION_KEY` and `AXIAM__AUTH__OPAQUE_SETUP_KEY`
    /// are configured. `None` makes the OPAQUE endpoints answer `503`
    /// regardless of policy — see [`axiam_auth::AuthConfig::opaque_session_key`]
    /// for why that is preferable to falling back to password login.
    ///
    /// Both keys are required together: one without the other can either seal
    /// an exchange it cannot key, or key a tenant it cannot seal a session
    /// for, and neither half is useful alone.
    pub opaque_server: Option<OpaqueServer>,
    pub http_client: reqwest::Client,
    /// Federation JWKS cache: caches REMOTE identity providers' JWKS
    /// documents fetched during OIDC federation login. NOT related to
    /// `oauth2_jwks_cache` below -- see `axiam_oauth2::jwks_cache` module
    /// docs for the distinction.
    pub jwks_cache: Arc<JwksCache>,
    pub crypto_semaphore: Arc<Semaphore>,
    /// Process-wide write-behind shared rate-limit counter used by
    /// [`crate::middleware::rate_limit_shared::RateLimitShared`]
    /// (SECHRD-03 / D-01a; H2 performance fix).
    ///
    /// **MUST be one instance per process**, cloned (not rebuilt) into every
    /// actix worker: the counter accumulates each replica's unflushed
    /// increments in process memory, so N per-worker instances would fragment
    /// the local count and weaken the effective limit by up to N×. Living in
    /// `AppState` — registered exactly once as `web::Data<AppState<C>>` in
    /// `main.rs` — is what guarantees that; the `Clone` here is the cheap
    /// `Arc` clone, not a new counter.
    ///
    /// Absence of the whole `AppState` (a misconfigured harness) makes the
    /// middleware fail open, exactly as a missing DB handle did before.
    pub shared_rate_limit: SharedRateLimitCounter,
    /// R101W3-04: the in-process per-(tenant, user) limiter the CIBA pending
    /// list spends when the shared counter is switched off
    /// (`AXIAM__RATE_LIMIT__SHARED=off`), which admits everything. One per
    /// process, like the counter. See [`crate::ciba_list_limiter`].
    pub ciba_list_limiter: Arc<crate::ciba_list_limiter::CibaListLimiter>,
    /// RADIUS Live profile (W6.4): the decision route's per-caller limiter (spent when
    /// the shared counter is off) and its one-row-per-window record of
    /// defective reply profiles. One per process. See
    /// [`crate::network_decide_guard`].
    pub network_decide: Arc<crate::network_decide_guard::NetworkDecideGuards>,
    /// B3: the token endpoint serves every grant behind one route, so a
    /// per-grant limit cannot be route middleware — the grant is not knowable
    /// until the body has been read. The exchange arm reads its ceiling from
    /// here instead.
    pub rate_limit_cfg: crate::config::rate_limit::RateLimitConfig,

    // ---------------------------------------------------------------
    // Cohesive sub-states (F3) — see `state/bundles.rs`
    // ---------------------------------------------------------------
    /// Certificate authority, X.509 issuance, PGP and device certificate auth.
    ///
    /// See [`bundles::PkiState`].
    pub pki: bundles::PkiState<C>,
    /// WebAuthn ceremonies, attestation policy and FIDO MDS metadata.
    ///
    /// See [`bundles::WebauthnState`].
    pub webauthn: bundles::WebauthnState<C>,
    /// Consent records, account deletion, data export and erasure proofs.
    ///
    /// See [`bundles::GdprState`].
    pub gdpr: bundles::GdprState<C>,
    /// Outbound mail, provider configuration and the two token-mail services.
    ///
    /// See [`bundles::MailState`].
    pub mail: bundles::MailState<C>,
    /// Reactors, webhooks and notification rules — everything AXIAM emits outward.
    ///
    /// See [`bundles::EventsState`].
    pub events: bundles::EventsState<C>,
    /// The OAuth2 authorization server and OIDC provider.
    ///
    /// See [`bundles::OAuth2State`].
    pub oauth2: bundles::OAuth2State<C>,
    /// Inbound SAML and OIDC federation.
    ///
    /// See [`bundles::FederationState`].
    pub federation: bundles::FederationState<C>,
    /// The LDAP / Active Directory identity source's management surface
    /// (G-3, T23.3.8).
    ///
    /// See [`bundles::DirectoryState`].
    pub directory: bundles::DirectoryState<C>,
    /// The SAML 2.0 identity provider (G-2, T23.2.3, T23.2.5): the registry and
    /// credential routes of contract §29 exist in every build; the issuer, and
    /// every browser route that uses it, only with `saml` (D-20, D-42).
    ///
    /// See [`bundles::SamlIdpState`].
    pub saml_idp: bundles::SamlIdpState<C>,
    /// The Shared Signals Framework transmitter (G-5, T23.5.2).
    ///
    /// See [`bundles::SsfState`].
    pub ssf: bundles::SsfState<C>,
    /// The outbound SCIM target registry (G-6, T23.6.4).
    ///
    /// See [`bundles::ScimTargetsState`].
    pub scim_targets: bundles::ScimTargetsState<C>,
}

impl<C: Connection + Clone> AppState<C> {
    /// The process-wide hash gate, for a handler that hashes itself.
    pub fn hash_gate(&self) -> axiam_auth::crypto_gate::HashGate<'_> {
        axiam_auth::crypto_gate::HashGate {
            semaphore: &self.crypto_semaphore,
            wait: std::time::Duration::from_secs(self.auth_config.hash_acquire_timeout_secs),
        }
    }

    /// Switch on X4's external token-exchange path.
    ///
    /// A method on the assembled state rather than a constructor parameter,
    /// because the collaborator it needs — the OIDC federation service — is
    /// itself conditional on `AXIAM__AUTH__FEDERATION_ENCRYPTION_KEY` and is
    /// installed after this state is built.
    ///
    /// **No federation service ⇒ no external path**, and that is the correct
    /// coupling rather than an accident of ordering: without the encryption
    /// key there is no way to read a provider's configuration, so there is
    /// nothing to trust an external issuer *with*. Returns whether it was
    /// enabled, so a caller can log the posture instead of guessing at it.
    #[must_use = "the return value says whether the external path is actually live"]
    pub fn enable_external_token_exchange(&mut self) -> bool {
        let Some(federation) = self.federation.oidc_federation_service.clone() else {
            return false;
        };
        let (resolver, authority) = crate::token_exchange::external_collaborators(
            federation,
            self.federation.external_token_replay_repo.clone(),
            self.audit_repo.clone(),
            self.role_repo.clone(),
            self.permission_repo.clone(),
        );
        // `with_external_subjects` consumes and returns, so the field is
        // rebuilt rather than mutated in place — the service is a handful of
        // cheap handles, so this costs nothing and keeps the "both or
        // neither" pairing enforced by the type.
        self.oauth2.token_exchange_service = self
            .oauth2
            .token_exchange_service
            .clone()
            .with_external_subjects(resolver, authority);
        true
    }

    /// Assemble the X2 UMA service for one request.
    ///
    /// Built per call rather than stored, because it needs the
    /// [`crate::authz::AuthzChecker`] — which arrives as its own `web::Data`
    /// so that deployments can swap the checker without rebuilding this state.
    /// The three parts it composes are all cheap handles (two repository
    /// structs wrapping a cloned connection, and an `Arc`), so this is a
    /// handful of refcount bumps, not a connection or a query.
    pub fn uma_service(
        &self,
        authz: std::sync::Arc<dyn crate::authz::AuthzChecker>,
    ) -> axiam_oauth2::uma::UmaService<
        SurrealPermissionTicketRepository<C>,
        crate::uma::EngineEvaluator,
        crate::uma::ResourceScopeCatalog<SurrealScopeRepository<C>, SurrealResourceRepository<C>>,
    > {
        axiam_oauth2::uma::UmaService::new(
            self.oauth2.permission_ticket_repo.clone(),
            crate::uma::EngineEvaluator::new(authz),
            crate::uma::ResourceScopeCatalog::new(
                self.scope_repo.clone(),
                self.resource_repo.clone(),
            ),
            self.oauth2.rpt_max_lifetime_secs,
        )
    }

    /// X1 — tell the reactor gate that this tenant's registrations changed.
    ///
    /// A no-op when no gate is composed (AMQP off, or a test harness), which is
    /// the same shape [`Self::emit_webhook`] uses and for the same reason: a
    /// side effect of an administrative write must not fail the write, and a
    /// handler must not have to know whether the subsystem is configured.
    ///
    /// This is an **optimisation on top of the TTL, not a replacement for it**.
    /// It only reaches the replica that served the mutation; every other
    /// replica picks the change up when its own routing entry expires, which is
    /// the bound the acceptance test asserts.
    pub fn invalidate_reactor_routing(&self, tenant_id: uuid::Uuid) {
        if let Some(invalidate) = &self.events.reactor_routing_invalidator {
            invalidate(tenant_id);
        }
    }

    /// Dispatch a domain event to any webhooks subscribed to `event_type` in
    /// `tenant_id` (CQ-B22). Best-effort: if no publisher is wired
    /// (`webhook_publisher` is `None`, e.g. tests) this is a no-op, and
    /// publish failures inside `emit` are logged, never propagated — a webhook
    /// side effect must not fail the originating API request. The publisher is
    /// the `OutboundPublisher` port: the AMQP one in the full profile, the
    /// in-process dispatcher in the minimal one (G-8).
    pub async fn emit_webhook(
        &self,
        tenant_id: uuid::Uuid,
        event_type: &str,
        payload: serde_json::Value,
    ) {
        if let Some(publisher) = &self.events.webhook_publisher {
            self.events
                .webhook_delivery
                .emit(
                    publisher.as_ref(),
                    tenant_id,
                    event_type.to_string(),
                    payload,
                )
                .await;
        }
    }

    /// Build a fully-populated `AppState<C>` for test harnesses from just a
    /// `db` handle and an `AuthConfig` — every field gets a working,
    /// connection-backed default (repos constructed via `::new(db.clone())`,
    /// services via their real constructors with a fresh crypto semaphore and
    /// no PKI/webhook/email encryption key configured).
    ///
    /// Fields all being `pub` means any test needing to exercise a
    /// non-default value (a real PKI encryption key, a mock
    /// `health_checker`, a `RecordingMailPublisher`, ...) can do so with a
    /// plain field-mutation after calling this:
    /// ```ignore
    /// let mut state = AppState::for_test(db.clone(), auth_config.clone());
    /// state.email_encryption_key = Some(TEST_KEY.into());
    /// ```
    pub fn for_test(db: impl Into<DbHandle<C>>, auth_config: AuthConfig) -> Self {
        let db: DbHandle<C> = db.into();
        let opaque_server = auth_config.opaque_server_keys().map(OpaqueServer::new);
        let auth_config_for_ssf = auth_config.clone();
        // B1: resolve the hash-gate permit count from config (0 = auto → min(cores, 4)).
        let crypto_semaphore =
            Arc::new(Semaphore::new(auth_config.resolved_max_concurrent_hashes()));
        // #654: the SAML verifiers' wait for that semaphore is Argon2id's. Only
        // the SAML service reads it, so the binding is gated like its consumer.
        #[cfg(feature = "saml")]
        let hash_acquire_timeout_secs = auth_config.hash_acquire_timeout_secs;
        let pki_config = axiam_pki::PkiConfig {
            encryption_key: None,
            ..Default::default()
        };

        // As the composition root attaches it, without the mails. A lock an
        // OPAQUE start sets is recorded at once.
        let user_repo = SurrealUserRepository::new(db.clone())
            .with_hash_gate(
                Arc::clone(&crypto_semaphore),
                std::time::Duration::from_secs(auth_config.hash_acquire_timeout_secs),
            )
            .with_lockout_sink(Arc::new(axiam_audit::AccountLockoutAudit::new(
                SurrealAuditLogRepository::new(db.clone()),
                SurrealUserRepository::new(db.clone()),
                std::time::Duration::ZERO,
            )));
        // G-5 (D-52): the repository reports a revocation to a sink that is bound
        // once the emitter exists (below) and that does nothing until an outbox is
        // wired, so the repository issues the queries it always did.
        let ssf_session_sink: Arc<
            axiam_core::models::ssf::Late<dyn axiam_core::models::ssf::SessionRevocationSink>,
        > = Arc::default();
        let ssf_account_sink: Arc<
            axiam_core::models::ssf::Late<dyn axiam_core::models::ssf::SsfSystemAccountSink>,
        > = Arc::default();
        let session_repo = SurrealSessionRepository::new(db.clone())
            .with_revocation_sink(ssf_session_sink.clone())
            .with_logout_sink(Arc::new(crate::backchannel_logout::LogoutDispatcher::new(
                SurrealOAuth2ClientRepository::new(db.clone()),
                auth_config.clone(),
            )));
        let federation_link_repo = SurrealFederationLinkRepository::new(db.clone());
        let refresh_token_repo = SurrealRefreshTokenRepository::new(db.clone());
        let webauthn_cred_repo = axiam_db::SurrealWebauthnCredentialRepository::new(db.clone());
        let webauthn_attestation_policy_repo =
            SurrealWebauthnAttestationPolicyRepository::new(db.clone());
        let mds_repo = SurrealMdsRepository::new(db.clone());
        let attestation_metadata_source = MdsAttestationMetadataSource::new(mds_repo.clone());
        let cert_repo = SurrealCertificateRepository::new(db.clone());
        let ca_cert_repo = axiam_db::SurrealCaCertificateRepository::new(db.clone());
        let pgp_repo = axiam_db::SurrealPgpKeyRepository::new(db.clone());
        let reactor_repo = SurrealReactorRepository::new(db.clone());
        let webhook_repo = SurrealWebhookRepository::new(db.clone());
        let oauth2_client_repo = SurrealOAuth2ClientRepository::new(db.clone());
        let auth_code_repo = SurrealAuthorizationCodeRepository::new(db.clone());
        let tenant_repo = SurrealTenantRepository::new(db.clone());
        let password_history_repo = SurrealPasswordHistoryRepository::new(db.clone());
        let password_reset_token_repo =
            axiam_db::SurrealPasswordResetTokenRepository::new(db.clone());
        let email_verification_token_repo =
            axiam_db::SurrealEmailVerificationTokenRepository::new(db.clone());
        let federation_config_repo = SurrealFederationConfigRepository::new(db.clone());
        let assertion_replay_repo = SurrealAssertionReplayRepository::new(db.clone());
        let proof_replay_repo = SurrealProofReplayRepository::new(db.clone());

        // TA-67: one repository, carrying the deployment's defaults, cloned to
        // every reader as the composition root does.
        let settings_repo = SurrealSettingsRepository::new(db.clone())
            .with_deployment_defaults(deployment_defaults(&auth_config));
        // #1166: as the composition root wires it, with no caching, so a test
        // that changes a setting sees it at once.
        let tenant_settings: SharedTenantSettings = Arc::new(CachedTenantSettings::new(
            tenant_repo.clone(),
            settings_repo.clone(),
            std::time::Duration::ZERO,
        ));
        let auth_service = AuthService::new(
            user_repo.clone(),
            session_repo.clone(),
            federation_link_repo.clone(),
            refresh_token_repo.clone(),
            auth_config.clone(),
            Arc::clone(&crypto_semaphore),
        )
        // SA-13 (N16): as the composition root attaches it.
        .with_tenant_admission(Arc::new(tenant_repo.clone()))
        .with_tenant_settings(Arc::clone(&tenant_settings))
        // U-5: audit rows for status-refused sign-ins, as the composition root
        // attaches them. No mailer: a test that wants one attaches its own.
        .with_sign_in_refusal_sink(Arc::new(
            axiam_auth::sign_in_refusal::RepositorySignInRefusalSink::new(
                SurrealAuditLogRepository::new(db.clone()),
            ),
        ));
        let webauthn_service =
            WebauthnService::new(webauthn_cred_repo.clone(), auth_config.clone())
                .expect("test WebauthnService construction")
                .with_tenant_settings(Arc::clone(&tenant_settings));
        let mfa_method_service = MfaMethodService::new(
            user_repo.clone(),
            webauthn_cred_repo.clone(),
            session_repo.clone(),
            refresh_token_repo.clone(),
        );
        // Same resolution the composition root performs, from the same
        // function: two copies of "which custodian is the default" is how a
        // test suite ends up agreeing with itself and not with production.
        //
        // The all-zero key rather than `pki_config.encryption_key`, which is
        // deliberately `None` above: CA key custody no longer reads
        // `PkiConfig`, and a custodian set with nothing in it cannot be built
        // at all. This is the same key every PKI test's own `test_pki_config`
        // uses, so a CA generated through this state opens through theirs.
        let ca_custodians = Arc::new(
            axiam_pki::custodians_from_env(Some([0u8; 32]))
                .expect("test CA key custody construction"),
        );
        // #565: the distribution point is derived from the issuer exactly as
        // the composition root derives it when no explicit base is set, so a
        // certificate issued through this state carries the URL a deployment
        // with the same issuer would write.
        let crl_distribution = axiam_pki::CrlDistribution::resolve(None, auth_config.root_issuer())
            .expect("no explicit CRL base URL to refuse");
        let ca_service = CaService::new(
            ca_cert_repo.clone(),
            pki_config.clone(),
            Arc::clone(&crypto_semaphore),
            Arc::clone(&ca_custodians),
        )
        .with_crl_distribution(crl_distribution.clone())
        .with_permit_wait(std::time::Duration::from_secs(
            auth_config.hash_acquire_timeout_secs,
        ));
        let saml_idp = bundles::SamlIdpState {
            sp_repo: axiam_db::SurrealSamlServiceProviderRepository::new(db.clone()),
            pending_repo: axiam_db::SurrealPendingSamlRequestRepository::new(db.clone()),
            participant_repo: axiam_db::SurrealSamlSpSessionRepository::new(db.clone()),
            logout_run_repo: axiam_db::SurrealSamlLogoutRunRepository::new(db.clone()),
            credential_service: axiam_pki::saml_signing::SamlIdpCredentialService::new(
                CertService::new(
                    ca_cert_repo.clone(),
                    cert_repo.clone(),
                    pki_config.clone(),
                    Arc::clone(&crypto_semaphore),
                    Arc::clone(&ca_custodians),
                ),
                Arc::clone(&ca_custodians),
                axiam_db::SurrealSamlIdpCredentialRepository::new(db.clone()),
            ),
            // No pairwise key in a test harness: a persistent `NameID` is then
            // refused (`Responder`), exactly as on a deployment without one. A
            // test that issues one replaces this field.
            #[cfg(feature = "saml")]
            issuer: Arc::new(axiam_federation::saml_idp::SamlIdpIssuer::new(
                auth_config.root_issuer(),
                None,
            )),
        };
        let cert_service = CertService::new(
            ca_cert_repo.clone(),
            cert_repo.clone(),
            pki_config.clone(),
            Arc::clone(&crypto_semaphore),
            Arc::clone(&ca_custodians),
        )
        .with_crl_distribution(crl_distribution)
        .with_permit_wait(std::time::Duration::from_secs(
            auth_config.hash_acquire_timeout_secs,
        ));
        let crl_service = axiam_pki::CrlService::new(
            ca_cert_repo.clone(),
            cert_repo.clone(),
            Arc::clone(&crypto_semaphore),
            Arc::clone(&ca_custodians),
            axiam_pki::crl::DEFAULT_CRL_NEXT_UPDATE_SECS,
        );
        let pgp_service = PgpService::new(
            pgp_repo.clone(),
            pki_config.clone(),
            Arc::clone(&crypto_semaphore),
        )
        .with_permit_wait(std::time::Duration::from_secs(
            auth_config.hash_acquire_timeout_secs,
        ));
        let device_auth_service = DeviceAuthService::new(cert_repo.clone(), ca_cert_repo.clone());
        let service_account_repo = SurrealServiceAccountRepository::new(db.clone());
        let webhook_delivery = WebhookDeliveryService::new(webhook_repo.clone(), None);
        // #613 (T-289): one tenant scope policy, shared by every service that
        // reads a client's scopes, over the same `tenant_id -> org` cache the
        // state below holds.
        let tenant_org_cache: Arc<crate::tenant_org_cache::TenantOrgCache> =
            Arc::new(Default::default());
        let settings_policy = Arc::new(crate::scope_policy::SettingsScopePolicy::new(
            tenant_repo.clone(),
            settings_repo.clone(),
            Arc::clone(&tenant_org_cache),
        ));
        let scope_policy: axiam_oauth2::scope_ceiling::SharedScopePolicy = settings_policy.clone();
        // G-C (#818): the tenant's refresh-reuse response, from the same
        // settings-backed value.
        let refresh_reuse_policy: axiam_oauth2::refresh_reuse::SharedRefreshReusePolicy =
            settings_policy;
        // SA-18 (N15): the `roles` claim's global role names, read by every
        // grant that mints an access token carrying the `roles` scope.
        let role_source: axiam_oauth2::roles_claim::SharedRoleSource =
            Arc::new(axiam_oauth2::roles_claim::RepositoryRoleSource::new(
                SurrealRoleRepository::new(db.clone()),
            ));
        let authorize_service =
            AuthorizeService::new(oauth2_client_repo.clone(), auth_code_repo.clone(), 600)
                .with_scope_policy(Arc::clone(&scope_policy));
        let token_service = TokenService::new(
            oauth2_client_repo.clone(),
            service_account_repo.clone(),
            auth_code_repo.clone(),
            tenant_repo.clone(),
            refresh_token_repo.clone(),
            user_repo.clone(),
            // W4: read on one path only — re-issuing an ID token for a client
            // on the honour lane, where OIDC Core §12.2 requires `auth_time`
            // to equal the original's.
            session_repo.clone(),
            // T-254: where a refresh-token replay is recorded. The detection
            // is at the token endpoint, so the audit row is written there too
            // rather than reported outward for the REST layer to write.
            SurrealAuditLogRepository::new(db.clone()),
            auth_config.clone(),
            2_592_000,
            // #565 (T-102): an mTLS client's certificate is looked up in the
            // same inventory device sign-in reads.
            Arc::new(axiam_oauth2::mtls::InventoryCertificateLookup::new(
                cert_repo.clone(),
                ca_cert_repo.clone(),
            )),
        )
        .with_tenant_settings(Arc::clone(&tenant_settings))
        .with_scope_policy(Arc::clone(&scope_policy))
        .with_refresh_reuse_policy(refresh_reuse_policy)
        .with_role_source(Arc::clone(&role_source))
        .with_client_consents(Arc::new(
            axiam_oauth2::grant_consent::RepositoryClientConsents(
                axiam_db::SurrealConsentRepository::new(db.clone()),
            ),
        ));
        // B2: the URI the user is told to visit. Derived from the OIDC issuer
        // rather than configured separately — a verification URI on a
        // different origin from the issuer is a phishing shape, and deriving
        // it means the two cannot drift.
        let device_grant_repo = SurrealDeviceGrantRepository::new(db.clone());
        let verification_uri = format!(
            "{}/device",
            auth_config.oauth2_issuer_url.trim_end_matches('/')
        );
        let session_client_repo = SurrealSessionClientRepository::new(db.clone());
        let par_service = ParService::new(
            oauth2_client_repo.clone(),
            SurrealPushedAuthRequestRepository::new(db.clone()),
        );
        // G-7: no sealing key in a test harness, so a ping-mode request is
        // refused as on a deployment without one; a test that needs ping
        // replaces this field.
        // D-61: signed authentication requests are verified against the
        // client's registered keys through the same JWKS cache the app's
        // federation and client-assertion paths use, and their `jti` spent in
        // the proof-replay table.
        let jwks_cache = Arc::new(JwksCache::new());
        let ciba_service = axiam_oauth2::ciba::CibaService::new(
            axiam_db::SurrealCibaRequestRepository::new(db.clone(), None),
            user_repo.clone(),
            auth_config.clone(),
            // #599: the per-(client, hint) cap counts in the shared rate-limit
            // table, keyed under a key derived from the signing key.
            axiam_oauth2::ciba::CibaHintCap::derived_from(
                Arc::new(SurrealRateLimitBucketRepository::new(db.clone())),
                auth_config.jwt_private_key_pem.as_bytes(),
            ),
        )
        .with_signed_request_verifier(Arc::new(
            axiam_oauth2::ciba_signed_request::JwksSignedRequestVerifier::new(
                (*jwks_cache).clone(),
                reqwest::Client::new(),
                proof_replay_repo.clone(),
            ),
        ));
        let device_authorization_service = DeviceAuthorizationService::new(
            device_grant_repo.clone(),
            refresh_token_repo.clone(),
            user_repo.clone(),
            SurrealAuditLogRepository::new(db.clone()),
            auth_config.clone(),
            2_592_000,
            verification_uri,
        )
        .with_tenant_settings(Arc::clone(&tenant_settings))
        .with_scope_policy(Arc::clone(&scope_policy))
        .with_role_source(Arc::clone(&role_source));
        // B3: the exchanged-token ceiling. The ordinary access-token lifetime
        // is the right default — an exchange is a narrowing, so it has no
        // business producing something longer-lived than a normal token — and
        // it is applied on top of "never outlives its subject", not instead
        // of it.
        let token_exchange_service = TokenExchangeService::new(
            tenant_repo.clone(),
            auth_config.clone(),
            auth_config.access_token_lifetime_secs as i64,
        )
        .with_tenant_settings(Arc::clone(&tenant_settings))
        .with_role_source(Arc::clone(&role_source))
        // Wave-5 review F2: a user subject must name a live session of an
        // account that may act — the session check every REST request makes.
        .with_subject_liveness(Arc::new(
            crate::token_exchange::SessionAndAccountLiveness::new(
                Arc::new(SurrealSessionRepository::new(db.clone())),
                user_repo.clone(),
                Arc::new(axiam_auth::machine::MachinePrincipals::new(
                    service_account_repo.clone(),
                    oauth2_client_repo.clone(),
                )),
            ),
        ))
        .with_sign_in_refusal_sink(Arc::new(
            axiam_auth::sign_in_refusal::RepositorySignInRefusalSink::new(
                SurrealAuditLogRepository::new(db.clone()),
            ),
        ));
        let password_reset_service = PasswordResetService::new(
            user_repo.clone(),
            password_reset_token_repo,
            federation_link_repo.clone(),
            password_history_repo.clone(),
            session_repo.clone(),
            refresh_token_repo.clone(),
            Arc::clone(&crypto_semaphore),
            auth_config.hash_acquire_timeout_secs,
        );
        let email_verification_service = EmailVerificationService::new(
            user_repo.clone(),
            email_verification_token_repo,
            federation_link_repo.clone(),
        );

        Self {
            authz_config: AuthzConfig::default(),
            auth_config,
            db: db.clone(),
            health_checker: Arc::new(crate::health::AlwaysHealthy),
            ready_cache: Arc::default(),
            revocation_feed_cache: Arc::default(),
            job_health: Arc::new(crate::health::NoJobs),
            deployment_profile: axiam_core::models::deployment::DeploymentProfile::Full,
            deployment_operators: Default::default(),
            audit_repo: SurrealAuditLogRepository::new(db.clone()),
            audit_evidence: axiam_db::repository::SurrealAuditEvidenceRepository::new(
                db.clone(),
                Default::default(),
                None,
            ),
            // Worker-local and still tracked: a test that stops a server sets
            // `NetworkWriteTasks::on` itself.
            network_writes: crate::network_gate::NetworkWriteTasks::default(),
            org_repo: SurrealOrganizationRepository::new(db.clone()),
            tenant_repo: tenant_repo.clone(),
            tenant_org_cache,
            client_managed_by_cache: Arc::new(Default::default()),
            system_audit_org_cache: Arc::new(Default::default()),
            user_repo: user_repo.clone(),
            group_repo: SurrealGroupRepository::new(db.clone()),
            role_repo: SurrealRoleRepository::new(db.clone()),
            permission_repo: SurrealPermissionRepository::new(db.clone()),
            resource_repo: SurrealResourceRepository::new(db.clone()),
            scope_repo: SurrealScopeRepository::new(db.clone()),
            scim_token_repo: SurrealScimTokenRepository::new(db.clone()),
            service_account_repo: service_account_repo.clone(),
            auth_service,
            mfa_method_service,
            session_repo,
            session_validator: Arc::new(SurrealSessionRepository::new(db.clone())),
            refresh_token_repo,
            password_history_repo,
            oauth2_client_repo,
            oauth2_registration_token_repo: SurrealOAuth2RegistrationTokenRepository::new(
                db.clone(),
            ),
            settings_repo: settings_repo.clone(),
            tenant_settings,
            opaque_credential_repo: SurrealOpaqueCredentialRepository::new(db.clone()),
            opaque_setup_repo: SurrealOpaqueServerSetupRepository::new(db.clone()),
            opaque_server,
            http_client: reqwest::Client::new(),
            jwks_cache,
            crypto_semaphore: Arc::clone(&crypto_semaphore),
            // Tests get a real, env-configured counter over the same
            // in-memory DB, so the shared-store layer behaves in tests
            // exactly as it does in production. A test that wants
            // deterministic convergence can replace this field with
            // `SharedRateLimitCounter::without_flusher(..)` and drive
            // `flush_once()` itself.
            rate_limit_cfg: crate::config::rate_limit::RateLimitConfig::default(),
            ciba_list_limiter: Arc::new(Default::default()),
            network_decide: Arc::new(Default::default()),
            shared_rate_limit: SharedRateLimitCounter::from_env(Arc::new(
                SurrealRateLimitBucketRepository::new(db.clone()),
            )),
            pki: bundles::PkiState {
                ca_service,
                cert_service,
                crl_service,
                cert_repo,
                ca_cert_repo: axiam_db::SurrealCaCertificateRepository::new(db.clone()),
                pgp_service,
                device_auth_service,
                // No listener in a test harness, so a trust-anchor toggle
                // reports that a restart is required — which is what a
                // deployment with no TLS listener genuinely gets.
                trust_anchor_reloader: None,
            },
            webauthn: bundles::WebauthnState {
                webauthn_service,
                webauthn_credential_repo: webauthn_cred_repo.clone(),
                webauthn_attestation_policy_repo,
                mds_repo,
                attestation_metadata_source,
                attestation_ca_cache: Arc::new(AttestationCaCache::new()),
                pki_config,
            },
            gdpr: bundles::GdprState {
                consent_repo: axiam_db::SurrealConsentRepository::new(db.clone()),
                account_deletion_repo: SurrealAccountDeletionRepository::new(db.clone()),
                export_job_repo: SurrealExportJobRepository::new(db.clone()),
                erasure_proof_repo: SurrealErasureProofRepository::new(db.clone()),
            },
            mail: bundles::MailState {
                mail_outbound_publisher: Arc::new(NoopMailPublisher),
                email_config_repo: None,
                email_encryption_key: None,
                // The strict rule, as a deployment with nothing configured.
                egress: axiam_email::EmailEgress::default(),
                email_verification_service,
                password_reset_service,
                account_lock_report_repo: axiam_db::SurrealAccountLockReportRepository::new(
                    db.clone(),
                ),
            },
            events: bundles::EventsState {
                reactor_repo,
                // A test harness gets the no-op gate, which is also what a
                // production deployment without AMQP gets — so a handler test
                // exercises exactly the composition an un-hooked deployment runs.
                // A test that needs a live gate overrides this field (the same
                // pattern `email_encryption_key` documents above).
                reactor_gate: axiam_core::models::reactor::noop_reactor_gate(),
                reactor_routing_invalidator: None,
                webhook_repo,
                webhook_delivery,
                webhook_publisher: None,
                notification_rule_repo: SurrealNotificationRuleRepository::new(db.clone()),
            },
            oauth2: bundles::OAuth2State {
                authorize_service,
                token_service,
                device_authorization_service,
                ciba_service,
                ciba_notifier: Arc::new(axiam_core::models::ciba::NoopCibaUserNotifier),
                token_exchange_service,
                par_service,
                permission_ticket_repo: SurrealPermissionTicketRepository::new(db.clone()),
                // X2: the protocol default is the ceiling until an operator lowers
                // it. Raising it past `DEFAULT_RPT_MAX_LIFETIME_SECS` buys nothing
                // — the effective lifetime is a minimum over all three bounds.
                rpt_max_lifetime_secs: axiam_core::models::uma::DEFAULT_RPT_MAX_LIFETIME_SECS,
                session_client_repo,
                device_grant_repo,
                proof_replay_repo,
                oauth2_jwks_cache: Arc::new(Oauth2JwksCache::new()),
                oauth2_jwks_cache_config: Oauth2JwksCacheConfig::default(),
                // T21.5 — empty; it fills only for a tenant that enables
                // client ID metadata documents.
                cimd_cache: axiam_oauth2::cimd::ClientMetadataCache::new(),
                login_hop_repo: axiam_db::SurrealLoginHopRepository::new(db.clone()),
            },
            federation: bundles::FederationState {
                federation_config_repo: federation_config_repo.clone(),
                federation_link_repo: federation_link_repo.clone(),
                federation_login_state_repo: SurrealFederationLoginStateRepository::new(db.clone()),
                sso_handoff_code_repo: SurrealSsoHandoffCodeRepository::new(db.clone()),
                assertion_replay_repo: assertion_replay_repo.clone(),
                external_token_replay_repo: axiam_db::SurrealExternalTokenReplayRepository::new(
                    db.clone(),
                ),
                provider_id_token_replay_repo: axiam_db::SurrealProviderIdTokenReplayRepository::new(
                    db.clone(),
                ),
                federation_link_invitation_repo:
                    axiam_db::SurrealFederationLinkInvitationRepository::new(db.clone()),
                federation_link_offer_repo: axiam_db::SurrealFederationLinkOfferRepository::new(
                    db.clone(),
                ),
                federation_link_step_up_repo: axiam_db::SurrealFederationLinkStepUpRepository::new(
                    db.clone(),
                ),
                oidc_federation_service: None,
                #[cfg(feature = "saml")]
                // R101W2-01: signature verification under the same gate as
                // every other CPU-heavy operation, as the composition root does.
                saml_federation_service: SamlFederationService::new(
                    federation_config_repo,
                    federation_link_repo,
                    user_repo,
                    assertion_replay_repo,
                    reqwest::Client::new(),
                )
                .with_crypto_gate(axiam_federation::saml_gate::CryptoGate::new(
                    Arc::clone(&crypto_semaphore),
                    std::time::Duration::from_secs(hash_acquire_timeout_secs),
                ))
                // #877: as the composition root attaches it.
                .with_tenant_admission(Arc::new(tenant_repo))
                .with_idp_issuer_reporter(
                    crate::handlers::federation::saml_issuer_reporter(
                        SurrealAuditLogRepository::new(db.clone()),
                    ),
                ),
            },
            // No encryption key in a test harness: the feature is then
            // unavailable, exactly as on a deployment without one, and a test
            // that writes a directory configuration installs a key (and a
            // resolver, so the address guard needs no DNS) by replacing this
            // field.
            directory: bundles::DirectoryState {
                config_repo: axiam_db::SurrealDirectoryConfigRepository::new(db.clone(), None),
                sync_state_repo: axiam_db::SurrealDirectorySyncStateRepository::new(db.clone()),
                client: Arc::new(axiam_directory::DirectoryClient::default()),
            },
            saml_idp,
            // No sealing key and no outbox: a stream with a push header cannot
            // be stored and verification answers 503, as on a deployment
            // without either; a test that needs them replaces this field.
            ssf: {
                let stream_repo = axiam_db::SurrealSsfStreamRepository::new(db.clone(), None);
                // D-55: the gate reads this harness's datastore like a
                // deployment's, and audits a change like one.
                let gate = Arc::new(axiam_oauth2::ssf::SsfIssuerGate::new(
                    auth_config_for_ssf.tenant_issuer_paths,
                    Arc::new(SurrealTenantRepository::new(db.clone())),
                ));
                gate.bind_observer(Arc::new(crate::ssf_emitter::SharedIssuerAudit::new(
                    SurrealOrganizationRepository::new(db.clone()),
                    SurrealTenantRepository::new(db.clone()),
                    settings_repo.clone(),
                    SurrealAuditLogRepository::new(db.clone()),
                )));
                let emitter = crate::ssf_emitter::SsfEmitter::new(
                    stream_repo.clone(),
                    SurrealTenantRepository::new(db.clone()),
                    settings_repo.clone(),
                    SurrealUserRepository::new(db.clone()),
                    auth_config_for_ssf,
                    gate.clone(),
                );
                ssf_session_sink.bind(Arc::new(emitter.clone()));
                ssf_account_sink.bind(Arc::new(emitter.clone()));
                bundles::SsfState {
                    stream_repo,
                    buffer_repo: axiam_db::SurrealSsfEventBufferRepository::new(db.clone()),
                    step_up_repo: axiam_db::SurrealSsfStepUpRepository::new(db.clone()),
                    outbox: None,
                    emitter,
                    session_sink: ssf_session_sink,
                    account_sink: ssf_account_sink,
                    poll_waiters: Arc::default(),
                    gate,
                }
            },
            // No sealing key and no reconciliation trigger: a target cannot be
            // stored and *reconcile now* answers 503, as on a deployment
            // without either; a test that needs them replaces this field.
            scim_targets: bundles::ScimTargetsState {
                target_repo: axiam_db::SurrealScimTargetRepository::new(db.clone(), None),
                state_repo: axiam_db::SurrealScimTargetStateRepository::new(db.clone()),
                reconcile: None,
            },
        }
    }
}
