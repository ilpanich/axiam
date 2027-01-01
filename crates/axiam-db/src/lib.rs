//! AXIAM Database — SurrealDB connection management and repository
//! implementations.
//!
//! This crate provides:
//! - Connection management ([`DbManager`], [`DbConfig`], [`DbPool`])
//! - [`DbHandle`] — the LIVE pooled-connection reference repositories bind to,
//!   so a reconnect-loop handle swap is observed on the next query rather than
//!   leaving them pinned to an evicted connection
//! - Schema initialization and migrations ([`run_migrations`])
//! - Repository implementations for `axiam-core` traits
//! - Error types ([`DbError`])
//! - The process-wide write-behind shared rate-limit counter
//!   ([`SharedRateLimitCounter`]), used by BOTH the REST and gRPC
//!   shared-store rate-limit layers

pub mod attestation_metadata_source;
mod connection;
pub mod deployment_operator;
pub mod email_backfill;
pub mod engine_attestation;
mod error;
mod handle;
pub mod helpers;
pub mod mds_ingest;
pub mod metrics;
mod pool;
pub mod rate_limit_counter;
pub mod read_preference;
pub mod record_cache;
pub mod repository;
mod schema;
pub mod seeder;
pub mod session_validation_cache;

pub use connection::{DbConfig, DbEngine, DbManager};
pub use engine_attestation::{
    ALLOW_MEMORY_ENGINE_ENV, Attestation, MemoryEngineRefused, attest_storage_engine,
    memory_engine_override_enabled,
};
pub use error::DbError;
pub use handle::DbHandle;
pub use helpers::{CountRow, parse_uuid, take_first_or_not_found};
pub use pool::{DbCheckout, DbPool};
pub use rate_limit_counter::{
    SharedRateLimitConfig, SharedRateLimitCounter, SharedRateLimitStore, StoreDecrementFuture,
    StoreIncrementFuture, StorePeekFuture, WindowMode,
};
pub use read_preference::{DEFAULT_MAX_STALENESS, QueryClass, ReadPreference, ReadReplicaConfig};
pub use record_cache::{
    DEFAULT_RECORD_CACHE_MAX_ENTRIES, DEFAULT_RECORD_CACHE_TTL_SECS, RecordCaches,
};
pub use repository::{
    CaWithSeveralCertificates, LeaseClaim, LeaseRecord, MtlsTrustAnchorRows,
    SurrealAccountDeletionRepository, SurrealAccountLockReportRepository,
    SurrealAmqpNonceRepository, SurrealAssertionReplayRepository, SurrealAuditLogRepository,
    SurrealAuthorizationCodeRepository, SurrealCaCertificateRepository,
    SurrealCertificateRepository, SurrealCibaRequestRepository, SurrealConsentRepository,
    SurrealDeviceGrantRepository, SurrealDirectoryConfigRepository,
    SurrealDirectorySyncStateRepository, SurrealEmailConfigRepository,
    SurrealEmailTemplateRepository, SurrealEmailVerificationTokenRepository,
    SurrealErasureProofRepository, SurrealExportJobRepository,
    SurrealExternalTokenReplayRepository, SurrealFederationConfigRepository,
    SurrealFederationLinkInvitationRepository, SurrealFederationLinkOfferRepository,
    SurrealFederationLinkRepository, SurrealFederationLinkStepUpRepository,
    SurrealFederationLoginStateRepository, SurrealGroupRepository, SurrealLoginHopRepository,
    SurrealMdsRepository, SurrealMinimalProfileLeaseRepository, SurrealNetworkPolicyRepository,
    SurrealNetworkSegmentRepository, SurrealNotificationRuleRepository,
    SurrealNotificationWindowRepository, SurrealOAuth2ClientRepository,
    SurrealOAuth2RegistrationTokenRepository, SurrealOpaqueCredentialRepository,
    SurrealOpaqueServerSetupRepository, SurrealOrganizationRepository,
    SurrealPasswordHistoryRepository, SurrealPasswordResetTokenRepository,
    SurrealPendingSamlRequestRepository, SurrealPermissionRepository, SurrealPgpKeyRepository,
    SurrealProofReplayRepository, SurrealProviderIdTokenReplayRepository,
    SurrealPushedAuthRequestRepository, SurrealRateLimitBucketRepository, SurrealReactorRepository,
    SurrealRefreshTokenRepository, SurrealReplyProfileRepository, SurrealResourceRepository,
    SurrealRevokedSessionRepository, SurrealRoleRepository, SurrealSamlIdpCredentialRepository,
    SurrealSamlLogoutRunRepository, SurrealSamlServiceProviderRepository,
    SurrealSamlSpSessionRepository, SurrealScimTargetLinkRepository, SurrealScimTargetRepository,
    SurrealScimTargetStateRepository, SurrealScimTokenRepository, SurrealScopeRepository,
    SurrealServiceAccountRepository, SurrealSessionClientRepository, SurrealSessionRepository,
    SurrealSettingsRepository, SurrealSsfEventBufferRepository, SurrealSsfStepUpRepository,
    SurrealSsfStreamRepository, SurrealSsoHandoffCodeRepository, SurrealTenantRepository,
    SurrealUserRepository, SurrealWebauthnAttestationPolicyRepository,
    SurrealWebauthnCredentialRepository, SurrealWebhookRepository,
};

/// Client-secret hashing (OBS-1). Re-exported at the `axiam_db` root because
/// every stored `client_secret_hash` in this crate is produced by it, and
/// because it replaces the former `axiam_db::hash_client_secret` free
/// function — which could hash without a key and is therefore gone.
pub use axiam_auth::client_secret::{self, ClientSecretHasher, ClientSecretVerdict};
pub use schema::{
    MigrationLease, PendingMigrations, installation_at_rest_format, run_migrations,
    run_migrations_under_lease, run_migrations_with_lease, schema_v1,
};
pub use seeder::{
    ReconcileOutcome, SeedRolesResult, SeederStateRow, SetupTokenRemint,
    mint_bootstrap_setup_token_if_needed, reconcile_default_role_grants,
    remint_bootstrap_setup_token, seed_default_roles, seed_permissions,
};
pub use session_validation_cache::SessionValidationCache;
/// Re-export SurrealDB connection types for use in repository type aliases.
pub use surrealdb::Connection;
/// Production SurrealDB client type — the stateless HTTP engine (see `connection.rs`
/// for why HTTP over WebSocket). Named `DbClient` (engine-neutral) since it is no
/// longer the WebSocket client.
/// The connection type of every server-side handle: the SDK's protocol-agnostic
/// engine, so `AXIAM__DB__ENGINE` picks HTTP (the default) or WebSocket at
/// start-up behind one type.
pub use surrealdb::engine::any::Any as DbClient;
