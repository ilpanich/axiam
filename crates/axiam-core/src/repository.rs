//! Repository trait definitions for data access abstraction.
//!
//! All repository operations are async. Tenant-scoped repositories
//! require a `tenant_id` parameter to enforce data isolation.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{AxiamError, AxiamResult};
use crate::models::mail::OutboundMailMessage;
use crate::models::{
    audit::{AuditLogEntry, CreateAuditLogEntry},
    certificate::{
        CaCertificate, CaVaultForwardCandidate, Certificate, RevocationStamp, RevokedCertificate,
        StoreCaCertificate, StoreCertificate, VaultForwardCandidate,
    },
    directory::{DirectoryConfig, NewDirectoryConfig},
    directory_sync::DirectorySyncState,
    email::{EmailConfig, EmailConfigOverride, SetOrgEmailConfig, SetTenantEmailOverride},
    email_template::{EmailTemplate, SetEmailTemplate, TemplateKind},
    email_verification::{
        CreateEmailVerificationToken, EmailVerificationRedemption, EmailVerificationToken,
    },
    federation::{
        CreateFederationConfig, CreateFederationLink, CreateFederationLinkInvitation,
        FederationConfig, FederationLink, FederationLinkInvitation, LinkProtocols,
        UpdateFederationConfig,
    },
    gdpr::{
        AccountDeletion, Consent, CreateAccountDeletion, CreateConsent, CreateErasureProof,
        CreateExportJob, ErasureProof, ExportJob,
    },
    group::{CreateGroup, DirectoryMembershipWrite, Group, UpdateGroup},
    mds::{MdsBlobMeta, MdsEntry},
    mfa_method::{MfaActivation, MfaFactor, MfaFactorRemoval, MfaMethodType},
    notification_rule::{
        CreateNotificationRule, NotificationRule, NotificationWindowClaim, UpdateNotificationRule,
    },
    oauth2_client::{
        AuthorizationCode, CreateAuthorizationCode, CreateDeviceGrant, CreateOAuth2Client,
        CreatePushedAuthRequest, CreateRefreshToken, CreateSessionClient,
        DcrRegistrationReplacement, DeviceApproval, DeviceGrant, ManagedBy, OAuth2Client,
        PushedAuthRequest, RefreshToken, ReplayedCode, SessionClient, UpdateOAuth2Client,
    },
    oauth2_registration_token::{
        CreateOAuth2RegistrationToken, OAuth2RegistrationToken, RegistrationTokenRevocation,
    },
    opaque::{CreateOpaqueCredential, OpaqueCredential, OpaqueServerSetup, OpaqueSuite},
    organization::{CreateOrganization, Organization, UpdateOrganization},
    password_history::{CreatePasswordHistoryEntry, PasswordHistoryEntry},
    password_reset::{CreatePasswordResetToken, PasswordResetToken},
    permission::{
        CreatePermission, Permission, PermissionEffect, PermissionGrant, UpdatePermission,
    },
    pgp_key::{PgpKey, StorePgpKey},
    reactor::{CreateReactor, Reactor, UpdateReactor},
    resource::{CreateResource, Resource, UpdateResource},
    role::{AssignmentScope, CreateRole, Role, RoleAssignment, RoleSubjectAssignment, UpdateRole},
    saml_idp_credential::{
        SamlIdpCredential, SamlIdpCredentialPromotion, SealedSamlIdpCredential,
        StoreSamlIdpCredential,
    },
    saml_sp::{SamlServiceProvider, SamlServiceProviderInput},
    scim_token::{CreateScimToken, ScimToken},
    scope::{CreateScope, Scope, UpdateScope},
    service_account::{CreateServiceAccount, ServiceAccount, UpdateServiceAccount},
    session::{CreateSession, Session, SessionLineage},
    settings::{SecuritySettings, SetOrgSettings, SetTenantOverride, TenantSettingsOverride},
    tenant::{CreateTenant, Tenant, UpdateTenant},
    uma::{CreatePermissionTicket, PermissionTicket},
    user::{
        CreateDirectoryAccount, CreateUser, IdentityCollision, ReplacedAddress, UpdateUser, User,
    },
    webauthn_credential::{CreateWebauthnCredential, WebauthnCredential, WebauthnCredentialPage},
    webauthn_policy::WebauthnAttestationPolicy,
    webhook::{CreateWebhook, UpdateWebhook, Webhook},
};
use crate::session_end::SessionEnd;

/// Clamp a pagination limit to [1, 200] at deserialization time.
///
/// Prevents resource exhaustion from unbounded page requests (SEC-010/CQ-B30).
/// Direct struct construction is unaffected — only the serde path clamps.
fn clamp_pagination_limit<'de, D>(de: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = u64::deserialize(de)?;
    Ok(raw.clamp(1, 200))
}

/// Normalise a free-text search term at deserialization time.
///
/// Trimmed, and blank becomes `None`. A UI that sends `?search=` on every
/// keystroke — including after the box is cleared — should not thereby ask for
/// "rows whose name contains the empty string", which is a different query
/// plan for the same intent.
///
/// Length-capped because the term reaches a `string::contains` over every row
/// in the tenant: an unbounded one is CPU an unauthenticated-adjacent caller
/// gets to spend. The cap is generous enough for a full UUID, which is the
/// longest thing anyone pastes in.
fn normalize_search<'de, D>(de: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    const MAX_SEARCH_LEN: usize = 128;
    let raw = Option::<String>::deserialize(de)?;
    Ok(raw
        .map(|s| s.trim().chars().take(MAX_SEARCH_LEN).collect::<String>())
        .filter(|s| !s.is_empty()))
}

/// Pagination parameters for list queries.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema, utoipa::IntoParams)]
#[serde(default)]
pub struct Pagination {
    pub offset: u64,
    #[serde(deserialize_with = "clamp_pagination_limit")]
    pub limit: u64,
    /// Free-text filter applied before paging.
    ///
    /// Matched case-insensitively against the identifying fields of whatever is
    /// being listed — a name or username, plus the record id, so an operator
    /// who has a UUID from a log line can paste it into the same box.
    /// Which fields exactly is each repository's business; the shape is shared
    /// so every list endpoint spells it the same way.
    ///
    /// **Applied before `offset`/`limit`, and `total` counts matches, not
    /// rows.** Any other order gives a pager whose page count belongs to a
    /// different result set than the page it is showing.
    ///
    /// `None` means no filter. Blank and whitespace-only values deserialize to
    /// `None` — see [`normalize_search`].
    #[serde(default, deserialize_with = "normalize_search")]
    pub search: Option<String>,
}

impl Default for Pagination {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: 50,
            search: None,
        }
    }
}

impl Pagination {
    /// The search term — trimmed, lowercased — or `None` when there is nothing
    /// to search for.
    ///
    /// Lowercasing here rather than in each repository means "case-insensitive"
    /// is decided once. A repository that compared raw would be
    /// case-*sensitive* for exactly as long as nobody noticed.
    ///
    /// Trimming here as well as in [`normalize_search`] is not redundant. That
    /// one runs on the serde path only, so it catches a query string and misses
    /// every `Pagination` built in code — a test, an internal caller, an SDK
    /// assembling the struct. `Some("   ")` reaching a repository asks for rows
    /// containing three spaces, which is not what any caller meant and returns
    /// nothing while looking like a working filter. This is the accessor every
    /// repository actually calls, so making it authoritative is what makes the
    /// rule true rather than usually true.
    pub fn search_term(&self) -> Option<String> {
        self.search
            .as_ref()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
    }
}

/// A paginated result set.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PaginatedResult<T> {
    pub items: Vec<T>,
    pub total: u64,
    pub offset: u64,
    pub limit: u64,
}

// ---------------------------------------------------------------------------
// Organization & Tenant (global scope)
// ---------------------------------------------------------------------------

pub trait OrganizationRepository: Send + Sync {
    fn create(
        &self,
        input: CreateOrganization,
    ) -> impl Future<Output = AxiamResult<Organization>> + Send;
    fn get_by_id(&self, id: Uuid) -> impl Future<Output = AxiamResult<Organization>> + Send;
    fn get_by_slug(&self, slug: &str) -> impl Future<Output = AxiamResult<Organization>> + Send;
    fn update(
        &self,
        id: Uuid,
        input: UpdateOrganization,
    ) -> impl Future<Output = AxiamResult<Organization>> + Send;
    /// Delete the organization (SB-13, N2, D-2).
    ///
    /// Refused with [`crate::error::AxiamError::Conflict`], writing nothing,
    /// while any tenant of the organization other than its own scope is live
    /// (not tombstoned). Otherwise, atomically: the organization's own scope
    /// is tombstoned as a deleted tenant is, its organization-level CA rows
    /// and configuration are removed, and the organization row last.
    /// `NotFound` when no such organization is stored.
    fn delete(&self, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
    fn list(
        &self,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<Organization>>> + Send;
}

pub trait TenantRepository: Send + Sync {
    fn create(&self, input: CreateTenant) -> impl Future<Output = AxiamResult<Tenant>> + Send;
    fn get_by_id(&self, id: Uuid) -> impl Future<Output = AxiamResult<Tenant>> + Send;

    /// [`Self::get_by_id`], possibly served from a short-TTL process cache
    /// (`axiam_db::record_cache`, 5 s by default).
    ///
    /// For **read-only** checks on a hot path — the tenant liveness a client
    /// authentication confirms — never for a read whose result is written back.
    /// A tenant suspended or deleted through this process's repository is
    /// dropped from the cache at once; one changed elsewhere is seen within the
    /// TTL. The default is the uncached read.
    fn get_by_id_cached(&self, id: Uuid) -> impl Future<Output = AxiamResult<Tenant>> + Send {
        self.get_by_id(id)
    }
    fn get_by_slug(
        &self,
        organization_id: Uuid,
        slug: &str,
    ) -> impl Future<Output = AxiamResult<Tenant>> + Send;
    fn update(
        &self,
        id: Uuid,
        input: UpdateTenant,
    ) -> impl Future<Output = AxiamResult<Tenant>> + Send;
    fn delete(&self, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
    fn list_by_organization(
        &self,
        organization_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<Tenant>>> + Send;

    /// The organization's own tenant — where organization-level principals
    /// live.
    ///
    /// A lookup rather than a convention: the scope is identified by
    /// `kind = organization`, which a unique index makes singular, so nothing
    /// depends on its slug or on it being the oldest row. An operator who
    /// renames it does not thereby detach every organization-level
    /// administrator from their grants.
    ///
    /// `NotFound` for an organization that predates the migration and has not
    /// been backfilled. Callers on the authorization path treat that as "this
    /// deployment has no organization scope yet" and fall back to
    /// tenant-scoped behaviour, which is what such a deployment had.
    fn get_organization_tenant(
        &self,
        organization_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Tenant>> + Send;
}

// ---------------------------------------------------------------------------
// Tenant-scoped repositories
// ---------------------------------------------------------------------------

pub trait UserRepository: Send + Sync {
    fn create(&self, input: CreateUser) -> impl Future<Output = AxiamResult<User>> + Send;

    /// [`Self::create`] under an id the caller generated with
    /// [`new_id`](crate::id::new_id).
    ///
    /// For the federated sign-ins that create an account, which name it to a
    /// `login.post_auth` reactor before they create it (H-153, PC-1). The default implementation refuses, so a test double that
    /// never provisions this way needs nothing new.
    fn create_with_id(
        &self,
        _id: Uuid,
        _input: CreateUser,
    ) -> impl Future<Output = AxiamResult<User>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not create an account under a given id".into(),
            ))
        }
    }

    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<User>> + Send;

    /// [`Self::get_by_id`], possibly served from a short-TTL process cache
    /// (`axiam_db::record_cache`, 5 s by default).
    ///
    /// For **read-only** checks of a principal that is already authenticated —
    /// whether its account may still act, the claims UserInfo releases — and
    /// for nothing else: a cached account never carries credential material
    /// (its `password_hash` and `mfa_secret` are blank), and its counters
    /// (failed logins, TOTP step) may be up to the TTL old, so it must never
    /// feed a credential check or a read-modify-write. An account changed
    /// through this process's repository is dropped from the cache at once;
    /// one changed elsewhere is seen within the TTL. The default is the
    /// uncached read.
    fn get_by_id_cached(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<User>> + Send {
        self.get_by_id(tenant_id, id)
    }
    fn get_by_username(
        &self,
        tenant_id: Uuid,
        username: &str,
    ) -> impl Future<Output = AxiamResult<User>> + Send;
    fn get_by_email(
        &self,
        tenant_id: Uuid,
        email: &str,
    ) -> impl Future<Output = AxiamResult<User>> + Send;
    /// Apply `input` to one user.
    ///
    /// A write that changes the stored `email` also deletes, **in the same
    /// transaction**, the user's unconsumed email-verification and
    /// password-reset tokens: both were mailed to the old address, and neither
    /// may outlive it (the atomicity audit's item A). Every writer inherits
    /// this — self-service, an administrator, SCIM — because it is decided
    /// here, against the stored value, and not by the caller.
    ///
    /// A write that sets `password_hash` also, **in the same transaction**
    /// (SA-06, N7; SR4-2):
    ///
    /// - retires the user's OPAQUE record, the verifier of the *previous*
    ///   password, which must not keep authenticating. With
    ///   [`UpdateUser::opaque_record`] set, the new record replaces it; with
    ///   none, the existing record is deleted;
    /// - stamps the user's credential epoch, `credential_changed_at`;
    /// - bumps the user's `credential_version`.
    ///
    /// A caller that has a new OPAQUE record for the new password passes it as
    /// [`UpdateUser::opaque_record`]. It must **never** write the hash here and
    /// then store the record separately (for example through
    /// [`OpaqueCredentialRepository::upsert`]): a concurrent writer's hash could
    /// commit between the two writes and end up beside this writer's record.
    /// The epoch and the version are what refuse the short-lived artefacts of
    /// the old credential — an MFA challenge or setup token, the WebAuthn state
    /// token, an in-flight OPAQUE login — issued before the change. Every
    /// writer of the hash inherits all of this (reset, self-service change,
    /// SCIM); a caller that cannot supply a record, such as SCIM, must not
    /// write a password for a tenant whose OPAQUE mode is `required`.
    ///
    /// A write that sets `password_hash` (with or without
    /// [`UpdateUser::opaque_record`]) is **refused** for a directory account,
    /// one whose [`User::directory_external_id`] is set: its password belongs
    /// to the tenant's directory (G-3), and a local hash or OPAQUE record would
    /// be a second credential the directory never sees. The refusal is a
    /// `Validation` error with the message of the auth layer's
    /// `DirectoryAccountPassword`, decided inside the write's transaction, and
    /// nothing is written (SA-06, QR6-1). Callers that refuse a directory
    /// account first keep doing so; this holds the rule for any that forgets.
    ///
    /// A credential write for a user that does not exist in `tenant_id` is
    /// `NotFound` and writes nothing — in particular no OPAQUE record (QR6-4).
    fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdateUser,
    ) -> impl Future<Output = AxiamResult<User>> + Send;

    /// [`Self::update`], and the address the write replaced: `None` when the
    /// stored `email` stayed what it was.
    ///
    /// For the writers that tell the previous address of a change (O-7,
    /// SCIM-NOTICE). The address comes from the write's own transaction. One the
    /// caller read earlier may be older than a change by somebody else, and of
    /// two writers of the same address only the first changed anything.
    ///
    /// The default implementation refuses, so a test double that never changes
    /// an address needs nothing new.
    fn update_with_replaced_address(
        &self,
        _tenant_id: Uuid,
        _id: Uuid,
        _input: UpdateUser,
    ) -> impl Future<Output = AxiamResult<(User, Option<ReplacedAddress>)>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not report a replaced address".into(),
            ))
        }
    }

    /// Redeem an email-verification token by its hash, in **one transaction**:
    /// consume the token, then mark the account's address verified (and a
    /// `PendingVerification` account `Active`) only while the account's
    /// `email` is still the address the token was minted for and is not yet
    /// verified.
    ///
    /// The binding is the point: a token mailed to one address must never
    /// verify another the account has moved to since. `NotFound` when the
    /// token is unknown, expired, already consumed, or carries no address (a
    /// token minted before schema v102).
    ///
    /// The default implementation refuses, so a test double that never redeems
    /// a token needs nothing new.
    fn redeem_email_verification(
        &self,
        _tenant_id: Uuid,
        _token_hash: &str,
    ) -> impl Future<Output = AxiamResult<EmailVerificationRedemption>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not redeem email verification tokens".into(),
            ))
        }
    }

    /// Soft-delete: sets status to Inactive.
    fn delete(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Atomically persist the last-used TOTP step after a successful
    /// verification, guarded by a compare-and-set on the stored step.
    ///
    /// Called by `AuthService` after a TOTP code is accepted to prevent replay
    /// within the same time window (SEC-008 / SECHRD-01 / REQ-14 AC-5).
    ///
    /// The advance only applies `WHERE totp_last_used_step = NONE OR
    /// totp_last_used_step < step`, so N concurrent submissions of one valid
    /// code succeed at most once: returns `Ok(true)` if this call won the
    /// CAS (the step advanced), `Ok(false)` if the guard did not match
    /// (replay, or a concurrent caller already won). Callers MUST treat
    /// `Ok(false)` as a rejected verification (e.g. `MfaInvalidCode`), not a
    /// silent no-op.
    fn update_totp_step(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        step: u64,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;
    fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<User>>> + Send;

    /// The users of a tenant whose SCIM `externalId` is `external_id`, exactly
    /// and whole, in the order of [`Self::list`]. Nothing keeps the value
    /// unique, so there may be several. Defaulted to a refusal, so a test double
    /// cannot pass "none" off as the answer.
    fn list_by_external_id(
        &self,
        _tenant_id: Uuid,
        _external_id: &str,
        _pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<User>>> + Send {
        async {
            Err(AxiamError::Internal(
                "list_by_external_id is not implemented by this repository".into(),
            ))
        }
    }

    /// Atomically increment the failed-login counter (SEC-032).
    ///
    /// Avoids read-modify-write TOCTOU by delegating the increment to the DB
    /// layer via a single `UPDATE ... SET field += 1` statement.
    ///
    /// When the new attempt count reaches `lockout_threshold`, the account is
    /// locked until `now + d`, where `d` grows exponentially with each lockout
    /// beyond the threshold (brute-force protection, design-document §Security):
    ///
    /// ```text
    /// d = min(base_lockout_secs * backoff_multiplier ^ (new_count - threshold),
    ///         max_lockout_secs)
    /// ```
    ///
    /// so the first lockout lasts `base_lockout_secs`, the next
    /// `base * multiplier`, and so on, capped at `max_lockout_secs`.
    ///
    /// An account without a password of its own (a federated sign-in created
    /// it and no credential was set since) is neither counted nor locked
    /// (S2-R1): nobody can guess a password that does not exist, and counting
    /// let a stranger keep its owner out. The row is written all the same, so
    /// the call costs what it costs for any other account.
    fn increment_failed_logins(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        lockout_threshold: u32,
        base_lockout_secs: i64,
        backoff_multiplier: f64,
        max_lockout_secs: i64,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// [`Self::increment_failed_logins`] for an attempt whose outcome is not
    /// known yet and which [`Self::refund_failed_login`] may take back. The
    /// write is the same; only the report of a lockout says so
    /// ([`crate::models::account_lockout::AccountLockout::charged_in_advance`]).
    fn increment_failed_logins_in_advance(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        lockout_threshold: u32,
        base_lockout_secs: i64,
        backoff_multiplier: f64,
        max_lockout_secs: i64,
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        self.increment_failed_logins(
            tenant_id,
            user_id,
            lockout_threshold,
            base_lockout_secs,
            backoff_multiplier,
            max_lockout_secs,
        )
    }

    /// [`Self::increment_failed_logins`] for a wrong **password**: it also
    /// counts toward [`crate::models::user::PASSWORD_FAILURE_LIMIT`], in the
    /// same write. The default does not, which is enough for a test double.
    fn increment_failed_password_logins(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        lockout_threshold: u32,
        base_lockout_secs: i64,
        backoff_multiplier: f64,
        max_lockout_secs: i64,
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        self.increment_failed_logins(
            tenant_id,
            user_id,
            lockout_threshold,
            base_lockout_secs,
            backoff_multiplier,
            max_lockout_secs,
        )
    }

    /// A password has just verified: end the run of password failures, unless
    /// the limit was reached meanwhile. `false` then, and the sign-in is
    /// refused. The default admits, which is enough for a test double.
    fn admit_password(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<bool>> + Send {
        async { Ok(true) }
    }

    /// Write the row of a locked account that was just refused, without
    /// counting the attempt or touching the lock (S2-R1).
    ///
    /// The refusal of a locked account costs what
    /// [`Self::increment_failed_logins`] costs. Otherwise the accounts that
    /// never lock would stand out, past the threshold, as the ones still
    /// written to. The default does nothing, which is enough for a test double.
    fn note_refused_login(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        async { Ok(()) }
    }

    /// Admit a sign-in whose credential has just verified — **unless** the
    /// account is serving a lockout at this moment — and, when
    /// `clear_failures`, reset the failed-login counter in the same write.
    ///
    /// Returns `Ok(true)` when the sign-in may proceed, `Ok(false)` when a
    /// lockout is in force now (the caller refuses the sign-in exactly as a
    /// wrong password is refused, and issues nothing).
    ///
    /// Item 5 of the 1.1.0 atomicity audit. A login reads the account, checks
    /// the lock, verifies the password, and only then resets the counter. K
    /// guesses sent together at threshold − 1 all pass the check; a wrong one
    /// locks the account, and a correct one landing after that used to reset
    /// the counter *and the lock* — up to K guesses per lockout cycle. The
    /// reset is therefore conditional on the lock, inside the write
    /// (`WHERE locked_until IS NONE OR locked_until <= time::now()`): a lock
    /// committed first makes it match nothing, and one committed concurrently
    /// conflicts with it on the user row, so the loser is retried and sees it.
    ///
    /// The default implementation reads and then writes — not atomic, which is
    /// acceptable only for test doubles; the SurrealDB repository overrides it
    /// with the one conditional statement.
    fn admit_unless_locked(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        clear_failures: bool,
    ) -> impl Future<Output = AxiamResult<bool>> + Send {
        async move {
            let user = self.get_by_id(tenant_id, user_id).await?;
            if user.locked_until.is_some_and(|until| until > Utc::now()) {
                return Ok(false);
            }
            if clear_failures {
                self.update(
                    tenant_id,
                    user_id,
                    UpdateUser {
                        failed_login_attempts: Some(0),
                        last_failed_login_at: Some(None),
                        locked_until: Some(None),
                        ..Default::default()
                    },
                )
                .await?;
            }
            Ok(true)
        }
    }

    /// Take back the one failed attempt an OPAQUE `login/start` charged,
    /// because the exchange it started has just proved the password (N5,
    /// SB-10).
    ///
    /// `login/start` is where an OPAQUE guess is decided — the client learns
    /// from `KE2` alone whether its password is right — so it charges every
    /// exchange against a real record as one failed attempt *before* the
    /// outcome is known, and seals the resulting count (`charged`) into the
    /// exchange. A valid `KE3` shows the exchange was not a wrong guess; this
    /// call cancels its charge, so a right password costs nothing, exactly as
    /// on `/auth/login`.
    ///
    /// The refund applies only while the failure `login/start` recorded is still
    /// the last one: the counter reads `charged` and `last_failed_login_at` is
    /// `charged_at`. It then sets the counter to `charged − 1` and lifts the
    /// lock. The count alone does not show it (H-148): after a refund or a
    /// reset, later failures bring the counter back to the same number, and an
    /// exchange sent again would take one of those back. Under both conditions
    /// a lock in force can only be the one this exchange's own charge set:
    /// `login/start` serves a real record only to an account that was not locked
    /// before it charged. Returns whether the refund applied.
    ///
    /// The default implementation reads and then writes — not atomic, which is
    /// acceptable only for test doubles; the SurrealDB repository overrides it
    /// with one conditional statement.
    fn refund_failed_login(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        charged: u32,
        charged_at: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<bool>> + Send {
        async move {
            if charged == 0 {
                return Ok(false);
            }
            let user = self.get_by_id(tenant_id, user_id).await?;
            if user.failed_login_attempts != charged
                || user.last_failed_login_at != Some(charged_at)
            {
                return Ok(false);
            }
            self.update(
                tenant_id,
                user_id,
                UpdateUser {
                    failed_login_attempts: Some(charged - 1),
                    locked_until: Some(None),
                    ..Default::default()
                },
            )
            .await?;
            Ok(true)
        }
    }

    /// Stage `encrypted_secret` as the user's **pending** TOTP secret
    /// (SA-43, h08-authn-recovery): the secret a TOTP enrolment has issued and
    /// the user has not yet confirmed with a code.
    ///
    /// It is written to its own column, never to `mfa_secret`, so starting an
    /// enrolment cannot replace a confirmed authenticator (the old secret keeps
    /// answering `verify_mfa` until the new one is confirmed) and cannot create
    /// a live TOTP factor on an account whose `mfa_enabled` flag a passkey
    /// already turned on. A second enrolment replaces the pending secret.
    ///
    /// The default implementation refuses, so a test double that never enrols
    /// TOTP needs nothing new.
    fn stage_pending_mfa_secret(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
        _encrypted_secret: String,
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not stage TOTP enrolments".into(),
            ))
        }
    }

    /// The user's pending TOTP secret ([`Self::stage_pending_mfa_secret`]),
    /// `None` when no enrolment is in progress. `NotFound` for no such user.
    ///
    /// The default implementation answers `None`: a test double has no
    /// enrolment in progress.
    fn pending_mfa_secret(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<String>>> + Send {
        async { Ok(None) }
    }

    /// Confirm a TOTP enrolment: make the pending secret the user's
    /// `mfa_secret`, clear the pending column and set `mfa_enabled`, in one
    /// write **only if** the pending secret is still `expected` — the one the
    /// caller verified the user's code against.
    ///
    /// `Ok(true)` when the swap happened; `Ok(false)` when the pending secret
    /// changed (a concurrent re-enrolment) or is gone, and the caller refuses
    /// the confirmation.
    ///
    /// The default implementation refuses, as for
    /// [`Self::stage_pending_mfa_secret`].
    fn promote_pending_mfa_secret(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
        _expected: &str,
    ) -> impl Future<Output = AxiamResult<bool>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not stage TOTP enrolments".into(),
            ))
        }
    }

    /// Drop the user's pending TOTP secret, if any (SA-43): an administrator's
    /// MFA reset leaves no enrolment behind to be confirmed later.
    ///
    /// The default implementation does nothing, consistent with
    /// [`Self::pending_mfa_secret`]'s default of no enrolment in progress.
    fn clear_pending_mfa_secret(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        async { Ok(()) }
    }

    /// Remove one second factor, unless MFA is on and it is the last (TA-27).
    ///
    /// The count and the deletion are one write, and every removal writes the
    /// user's own row, so of two that start together the second one counts
    /// what the first has left.
    ///
    /// `NotFound` for no such user. The default implementation refuses, so a
    /// test double that removes no factor needs nothing new.
    fn remove_mfa_factor(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
        _factor: MfaFactor,
    ) -> impl Future<Output = AxiamResult<MfaFactorRemoval>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not remove MFA factors".into(),
            ))
        }
    }

    /// Require a second factor, because one of `kind` was just enrolled; only
    /// if the account holds one (TA-74).
    ///
    /// The check and the switch are one write, and it writes the user's own
    /// row as [`Self::remove_mfa_factor`] does: an enrolment and the deletion
    /// of its factor end with MFA on and a factor, or with MFA off.
    ///
    /// For a passkey or security key, a secret stored while MFA was off is
    /// dropped: nobody confirmed it. For TOTP that secret is the factor, from
    /// an enrolment begun before the pending column existed.
    ///
    /// `NotFound` for no such user. The default implementation refuses.
    fn enable_mfa(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
        _kind: MfaMethodType,
    ) -> impl Future<Output = AxiamResult<MfaActivation>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not enable MFA".into(),
            ))
        }
    }

    /// Switch MFA off if the account holds no second factor: no TOTP secret, no
    /// passkey and no security key. `true` if it was on and is now off.
    ///
    /// For a caller that deletes factors as part of another act, such as
    /// linking an account to a directory. The check and the switch are one
    /// write on the user's own row, so it conflicts with an enrolment
    /// ([`Self::enable_mfa`]). The default implementation refuses.
    fn disable_mfa_without_factor(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<bool>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not disable MFA".into(),
            ))
        }
    }

    /// Spend an MFA setup token (SA-43, h08-authn-recovery): record its `jti`
    /// in the shared single-use store until `expires_at` (the token's `exp`,
    /// after which the token is refused on its own and the sweep removes the
    /// row).
    ///
    /// `Ok(())` the first time; `Err(AxiamError::ReplayDetected)` on every
    /// later attempt, decided by a UNIQUE index rather than a read, so of two
    /// completions sent together exactly one passes.
    ///
    /// The default implementation refuses, so a test double that never
    /// completes a forced enrolment needs nothing new.
    fn consume_mfa_setup_token(
        &self,
        _tenant_id: Uuid,
        _jti: &str,
        _expires_at: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not record setup tokens".into(),
            ))
        }
    }

    /// Whether an MFA setup token's `jti` has already been spent
    /// ([`Self::consume_mfa_setup_token`]) in `tenant_id`.
    ///
    /// A read, so it decides nothing on its own: a token it reports unspent
    /// may still lose the spend. It lets the TOTP setup enrolment refuse a
    /// spent token before it stages anything (SR1-2), as the spend already
    /// refuses it at confirmation.
    ///
    /// The default implementation refuses, as for
    /// [`Self::consume_mfa_setup_token`].
    fn mfa_setup_token_spent(
        &self,
        _tenant_id: Uuid,
        _jti: &str,
    ) -> impl Future<Output = AxiamResult<bool>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not record setup tokens".into(),
            ))
        }
    }

    /// Anonymize a user row in-place for GDPR Art. 17 erasure (D-05).
    ///
    /// Implementations MUST scrub every PII column (email, username,
    /// password_hash, mfa_secret, metadata, lockout state) and clear
    /// `deletion_pending`/`scheduled_purge_at` — this is the step that
    /// clears the re-selection anchor `find_due_for_purge` keys on, so a
    /// purge pipeline that fails before reaching this call leaves the user
    /// due for a retry (SECHRD-06 / D-03a).
    fn anonymize_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        email_hash: &str,
        pseudonym: &str,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// [`Self::anonymize_user`], with the erasure-record marker it sets in the
    /// same write (#689) stamped `record_stamp`, a stamp the caller chose
    /// (#737).
    ///
    /// The caller arms its guard on the marker from that stamp **before** the
    /// write, so the marker is guarded from the instant it exists, rather than
    /// from a read-back after it: every release and settle is conditional on
    /// the stamp, so a guard whose write never landed changes nothing.
    ///
    /// Unlike [`Self::anonymize_user`], it writes only an account that is
    /// still deletion-pending, with the condition in the write (#784), and
    /// answers whether it did: `false` means another unit erased the account
    /// first — one that took over the claim of a unit stalled past its lease —
    /// and nothing was written.
    ///
    /// The default is [`Self::anonymize_user`], ignores the stamp and answers
    /// `true`: it is for an implementation that keeps no record marker (every
    /// test double). One that keeps a marker overrides it — without that, a
    /// guard armed from the stamp would never match its marker, which would
    /// then wait out the record lease.
    fn anonymize_user_marked(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        email_hash: &str,
        pseudonym: &str,
        record_stamp: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<bool>> + Send {
        let _ = record_stamp;
        let anonymized = self.anonymize_user(tenant_id, user_id, email_hash, pseudonym);
        async move { anonymized.await.map(|()| true) }
    }

    /// Make `user_id` a directory account (G-3): the **only** writer of
    /// [`User::directory_external_id`].
    ///
    /// In one transaction it sets the marker to `external_id` (the entry's
    /// `entryUUID` / decoded `objectGUID`), replaces `password_hash` with an
    /// Argon2id hash of 32 fresh random bytes that nobody holds, and deletes any
    /// OPAQUE registration record — so from the moment the marker is set no
    /// local credential the account had before can authenticate it, whatever
    /// a future path might forget to check.
    ///
    /// The marker is unique per tenant (schema v71): marking a second account
    /// with an identifier already in use fails with `AlreadyExists`, so one
    /// directory entry can never back two AXIAM accounts. `NotFound` when the
    /// user does not exist in `tenant_id`.
    ///
    /// Called by the directory path only — just-in-time provisioning (T23.3.3)
    /// is its first production caller. No REST, SCIM or gRPC handler reaches
    /// it. The default implementation refuses, so a test double that never
    /// exercises directories needs nothing new.
    fn mark_directory_account(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
        _external_id: &str,
    ) -> impl Future<Output = AxiamResult<User>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not support directory accounts".into(),
            ))
        }
    }

    /// Record that `user_id` was provisioned by a federated sign-in (OIDC,
    /// OAuth2 or SAML just-in-time provisioning), or by SCIM without a
    /// password (S2-R1), and so holds no password of its own (U-bundle review
    /// L3).
    ///
    /// The marker (`user.federation_provisioned_at`, schema v128) is written
    /// only here, by the provisioning paths, and no REST, SCIM or gRPC request
    /// chooses it — unlike `metadata.provisioned_by`, which the account's owner
    /// can rewrite. "Federated-only" is the marker with no credential change
    /// since (`credential_changed_at` unset); a password that verifies removes
    /// it ([`note_own_password`](Self::note_own_password)). The default implementation
    /// refuses, so a test double that never provisions needs nothing new; the
    /// provisioning path logs a refusal and continues.
    fn mark_federation_provisioned(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not record federation provisioning".into(),
            ))
        }
    }

    /// Record that a password of `user_id` has just verified. An account
    /// marked as having none of its own
    /// ([`mark_federation_provisioned`](Self::mark_federation_provisioned),
    /// or the backfill of schema v132) has shown that it does: the marker goes,
    /// with whatever was counted while it stood, so wrong passwords count
    /// against the account from here on (S2 review N3). Any other account is
    /// left alone.
    ///
    /// Not for a sign-in through a provider, which proves no password.
    fn note_own_password(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        async { Ok(()) }
    }

    /// Replace the stored hash of a password that has just verified by a
    /// newer hash of the **same** password (CA-02), only while the account
    /// still stores `verified_hash`. `false` when it does not: somebody set
    /// another password meanwhile, and that one stays.
    ///
    /// The password did not change, so nothing else does: not the credential
    /// epoch or version (which would end the sessions, as
    /// [`update`](Self::update) does), nor the OPAQUE record, the password
    /// history, the failure counters or the mark of an account without a
    /// password of its own. The default implementation upgrades nothing.
    fn upgrade_password_hash(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
        _verified_hash: &str,
        _upgraded_hash: &str,
    ) -> impl Future<Output = AxiamResult<bool>> + Send {
        async { Ok(false) }
    }

    /// Create a directory account in **one write** (G-3, T23.3.3): `Active`,
    /// the marker set, and `password_hash` an Argon2id hash of 32 random bytes
    /// nobody holds — the row never exists in any other state, so just-in-time
    /// provisioning cannot leave a half-made account (a created-but-unmarked
    /// local account whose password nobody knows, squatting the name).
    ///
    /// This is the second, and last, place the marker is written, beside
    /// [`Self::mark_directory_account`]: that one turns an *existing* account
    /// into a directory account (an administrator's act, D-28), this one makes
    /// a *new* one. Neither is reachable from `CreateUser`, `UpdateUser`, the
    /// admin API or SCIM. `AlreadyExists` when the username, the email or the
    /// marker is taken in the tenant — which of them is not said, and the
    /// caller does not need it: it re-reads by username to tell a lost race
    /// for the same entry from a real collision.
    ///
    /// The default implementation refuses.
    fn create_directory_account(
        &self,
        _input: CreateDirectoryAccount,
    ) -> impl Future<Output = AxiamResult<User>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not support directory accounts".into(),
            ))
        }
    }

    /// The existing account, if any, that a prospective directory account
    /// would collide with: one whose username or email equals, **ignoring
    /// case**, any of `names` (G-3, T23.3.3, D-28).
    ///
    /// `names` are the prospective username, the prospective email and the
    /// login name that was typed. Both of an existing account's columns are
    /// compared with each name — a new username equal to somebody's *email* is
    /// a collision too, because the login lookup tries the username first and
    /// would hand that person's address to the new account. Every status
    /// counts, tombstones included: a name an account holds is held.
    ///
    /// The ordinary lookups (`get_by_username`, `get_by_email`) are exact; this
    /// is the one place case is folded, and it is deliberately wider than the
    /// unique indexes so that `Admin` cannot be provisioned beside `admin`.
    ///
    /// The default implementation refuses, so a double that cannot answer
    /// never reads as "no collision".
    fn find_identity_collision(
        &self,
        _tenant_id: Uuid,
        _names: &[String],
    ) -> impl Future<Output = AxiamResult<Option<IdentityCollision>>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not support directory accounts".into(),
            ))
        }
    }

    /// [`Self::find_identity_collision`] with one account left out: the sync
    /// job (T23.3.5) asks whether a directory account's **new** username or
    /// email would collide with *another* account, and the account itself
    /// holding the name — in another case, or in its other column — is not a
    /// collision. A name held by several other accounts is reported once, for
    /// any one of them.
    ///
    /// The default implementation refuses, as for the method above.
    fn find_identity_collision_excluding(
        &self,
        _tenant_id: Uuid,
        _names: &[String],
        _exclude_user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<IdentityCollision>>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not support directory accounts".into(),
            ))
        }
    }

    /// The tenant's account that carries `external_id` as its directory marker,
    /// or `None` (T23.3.5): the sync job's incremental run, which learns of a
    /// changed entry by its identifier and must find the one account it could
    /// belong to without listing them all. The marker is unique per tenant.
    ///
    /// The default implementation refuses.
    fn get_by_directory_external_id(
        &self,
        _tenant_id: Uuid,
        _external_id: &str,
    ) -> impl Future<Output = AxiamResult<Option<User>>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not support directory accounts".into(),
            ))
        }
    }

    /// One page of the tenant's **directory accounts** — those carrying
    /// [`User::directory_external_id`] — in id order, strictly after `after`
    /// (the id of the last row of the previous page; `None` for the first),
    /// for the sync job (T23.3.5). At most `limit` rows. Credential columns are
    /// never hydrated.
    ///
    /// The default implementation refuses.
    fn list_directory_accounts(
        &self,
        _tenant_id: Uuid,
        _after: Option<Uuid>,
        _limit: u32,
    ) -> impl Future<Output = AxiamResult<Vec<User>>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not support directory accounts".into(),
            ))
        }
    }

    /// Set a directory account `Inactive` — the sync job's soft-delete (D-31) —
    /// **as one compare-and-set**: the write applies only while the row still
    /// carries a directory marker and is `Active` or `PendingVerification`, or
    /// is `Locked` and not withdrawn yet. A `Locked` account keeps its status,
    /// which only an administrator changes, and is recorded as withdrawn
    /// instead: lifting the lock then makes it `Inactive`
    /// ([`restore_directory_account`](Self::restore_directory_account) takes
    /// that back). `Some(user)` is the account after the change; `None` means it
    /// did not apply (the account is already `Inactive` or withdrawn, was
    /// deleted or anonymised meanwhile, or lost its marker), which is never an
    /// error and never overwrites a state an administrator chose.
    ///
    /// This is the only status the directory path can write: there is no
    /// directory-driven way to `Deleted`, and none to re-enable.
    ///
    /// The default implementation refuses.
    fn deactivate_directory_account(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<User>>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not support directory accounts".into(),
            ))
        }
    }

    /// The directory has the account again, enabled: forget that it was
    /// withdrawn, so that lifting a lock makes it usable. No status changes.
    ///
    /// The default implementation refuses.
    fn restore_directory_account(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not support directory accounts".into(),
            ))
        }
    }

    /// The tenant's `Locked` accounts the directory has already withdrawn: the
    /// sync job has nothing left to do for them, and does not count them as
    /// deactivations to come.
    ///
    /// The default implementation refuses.
    fn list_withdrawn_locked_accounts(
        &self,
        _tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Uuid>>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not support directory accounts".into(),
            ))
        }
    }

    /// Which of `user_ids` have at least one federation link in the tenant
    /// (H-135): the sync job counts them before it deletes any.
    ///
    /// The default implementation refuses.
    fn users_with_federation_links(
        &self,
        _tenant_id: Uuid,
        _user_ids: &[Uuid],
    ) -> impl Future<Output = AxiamResult<Vec<Uuid>>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not support directory accounts".into(),
            ))
        }
    }

    /// The tenant's directory accounts whose entry a full run has found gone,
    /// with when it first did (#1121).
    ///
    /// The default implementation refuses.
    fn list_missing_directory_accounts(
        &self,
        _tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<(Uuid, DateTime<Utc>)>>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not support directory accounts".into(),
            ))
        }
    }

    /// Record that the entry `external_id` was not found at `seen_at`, unless a
    /// time is recorded already, and return the recorded one. `None` when the
    /// account no longer carries that marker.
    ///
    /// The default implementation refuses.
    fn mark_directory_account_missing(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
        _external_id: &str,
        _seen_at: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<Option<DateTime<Utc>>>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not support directory accounts".into(),
            ))
        }
    }

    /// The entry is there again: forget when it was found gone.
    ///
    /// The default implementation refuses.
    fn clear_directory_account_missing(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not support directory accounts".into(),
            ))
        }
    }

    /// Delete the federation links of a directory account whose entry has
    /// vanished (H-135), returning how many went. Decided inside the
    /// transaction that deletes: nothing goes unless the account still carries
    /// the marker `external_id` the directory was asked about, is still
    /// `Inactive` **and** still records `missing_since`, the time the caller
    /// read, so an account re-enabled or an entry seen again meanwhile keeps
    /// its links.
    ///
    /// The default implementation refuses.
    fn delete_links_of_vanished_directory_account(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
        _external_id: &str,
        _missing_since: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<usize>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not support directory accounts".into(),
            ))
        }
    }

    /// How many of the tenant's directory accounts are **live** — carry a
    /// directory marker and are `Active`, `PendingVerification` or `Locked`,
    /// i.e. the ones that a deleted or disabled directory leaves with sessions and passkeys
    /// that keep working (G-3, T23.3.8). One count, no rows hydrated: the audit
    /// row of a configuration delete or disable records it (CONTRACT §30.3
    /// rule 5).
    ///
    /// The default implementation refuses.
    fn count_live_directory_accounts(
        &self,
        _tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send {
        async {
            Err(AxiamError::Internal(
                "this user repository does not support directory accounts".into(),
            ))
        }
    }
}

/// What [`RoleRepository::authorization_inputs`] reads for one check.
///
/// Each part keeps the outcome its own read would have had, so the engine can
/// raise an error at exactly the step the three-read path would have raised it
/// — and not at all when that path would have stopped earlier (no assignment
/// reaches the tenant, no role applies) and never made the read.
#[derive(Debug)]
pub struct AuthorizationInputs {
    /// As [`RoleRepository::acting_role_assignments`] returns them: `None` for a
    /// subject whose account may not act.
    pub assignments: Option<Vec<RoleAssignment>>,
    /// As [`ResourceRepository::get_ancestors`] returns them, error included
    /// (a hierarchy deeper than the cap is refused as a possible cycle).
    pub ancestors: AxiamResult<Vec<Resource>>,
    /// The grants of every assigned role, by role. A role with no grant is
    /// absent, as from
    /// [`PermissionRepository::get_role_permission_grants_for_roles`]; a role
    /// one of whose grant rows could not be read maps to that read's error.
    pub grants_by_role: HashMap<Uuid, AxiamResult<Vec<PermissionGrant>>>,
}

pub trait RoleRepository: Send + Sync {
    fn create(&self, input: CreateRole) -> impl Future<Output = AxiamResult<Role>> + Send;
    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<Role>> + Send;
    fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdateRole,
    ) -> impl Future<Output = AxiamResult<Role>> + Send;
    fn delete(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
    fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<Role>>> + Send;

    /// Assign a role to a user, optionally scoped to a resource and to a set
    /// of tenants.
    ///
    /// [`AssignmentScope::global`] is the unscoped assignment every caller made
    /// before either axis existed.
    fn assign_to_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        role_id: Uuid,
        scope: AssignmentScope,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Remove a role assignment from a user, and answer whether this call
    /// removed the edge.
    ///
    /// `Ok(false)` means no edge matched — it was never there, or a concurrent
    /// unassignment removed it first. That is not an error: the end state is
    /// the one the caller asked for. A caller that records the removal (the
    /// erasure's `network_role.unassigned` row) writes only on `true`, so two
    /// units racing over one edge record it once.
    fn unassign_from_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        role_id: Uuid,
        resource_id: Option<Uuid>,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// Get all roles assigned to a user (direct + via group membership).
    fn get_user_roles(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Role>>> + Send;

    /// Get all role assignments for a user (direct + via group membership)
    /// including the resource scope of each assignment.
    fn get_user_role_assignments(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<RoleAssignment>>> + Send;

    /// The role assignments an authorization check may count for `subject_id`
    /// (#1113): those of [`Self::get_user_role_assignments`], if the account may
    /// act.
    ///
    /// `Ok(None)` when it may not: a user whose status [shuts it out], or a
    /// service account that is not `Active`. A subject that has no record in
    /// `tenant_id` has no assignments, whatever edges still name it. A lockout
    /// after wrong passwords is not a status, and changes nothing here.
    ///
    /// For a decision only. A caller that manages or cleans up the assignments
    /// of an account that may not act needs [`Self::get_user_role_assignments`].
    /// Required, without a default, so that no implementation can leave the
    /// status out unnoticed.
    ///
    /// [shuts it out]: crate::models::user::UserStatus::shuts_out
    fn acting_role_assignments(
        &self,
        tenant_id: Uuid,
        subject_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<Vec<RoleAssignment>>>> + Send;

    /// Everything one uncached authorization check reads, in one round trip.
    ///
    /// The same three reads the engine otherwise makes in sequence —
    /// [`Self::acting_role_assignments`] in `assignment_tenant_id`,
    /// [`ResourceRepository::get_ancestors`] of `resource_id` in `tenant_id`,
    /// and [`PermissionRepository::get_role_permission_grants_for_roles`] in
    /// `assignment_tenant_id` — answered by one request to the datastore. The
    /// grants are read for **every** role assigned to the subject, a superset
    /// of the roles that apply to the resource; the engine picks the applicable
    /// ones exactly as it does on the three-read path, so the decision cannot
    /// differ (see [`AuthorizationInputs`]).
    ///
    /// `Ok(None)` means the repository does not offer this, and the engine
    /// makes the three reads. That is the default, so a test double or a
    /// wrapper that does not forward this method keeps today's behaviour.
    fn authorization_inputs(
        &self,
        assignment_tenant_id: Uuid,
        subject_id: Uuid,
        tenant_id: Uuid,
        resource_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<AuthorizationInputs>>> + Send {
        let _ = (assignment_tenant_id, subject_id, tenant_id, resource_id);
        async { Ok(None) }
    }

    /// Assign a role to a **service account**, optionally scoped to a resource.
    ///
    /// A service account is a principal like any other. The `has_role` relation
    /// has always been documented as `User/ServiceAccount/Group -> Role`, and
    /// the authorization engine applies RBAC identically to both kinds of
    /// subject — `RequirePermission::check_subject` says so in as many words —
    /// but there was no way to create the edge, so a machine identity could hold
    /// no permissions at all. The only thing a service account could do was
    /// authenticate.
    /// Default implementation refuses, so the pre-existing test doubles of this
    /// trait keep compiling without silently *accepting* a grant they never
    /// wrote — a double that returned `Ok(())` here would let a test assert a
    /// permission was granted when nothing was. The SurrealDB-backed repository
    /// overrides it.
    fn assign_to_service_account(
        &self,
        _tenant_id: Uuid,
        _service_account_id: Uuid,
        _role_id: Uuid,
        _scope: AssignmentScope,
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        async {
            Err(AxiamError::Internal(
                "assign_to_service_account is not implemented by this repository".into(),
            ))
        }
    }

    /// Remove a role assignment from a service account.
    ///
    /// Defaulted on the same terms as [`Self::assign_to_service_account`].
    fn unassign_from_service_account(
        &self,
        _tenant_id: Uuid,
        _service_account_id: Uuid,
        _role_id: Uuid,
        _resource_id: Option<Uuid>,
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        async {
            Err(AxiamError::Internal(
                "unassign_from_service_account is not implemented by this repository".into(),
            ))
        }
    }

    /// Get all roles assigned to a service account (direct + via group
    /// membership).
    ///
    /// Defaults to empty for test doubles that never exercise machine
    /// principals. Reading "no roles" from a double is honest; the real
    /// repository overrides it.
    fn get_service_account_roles(
        &self,
        _tenant_id: Uuid,
        _service_account_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Role>>> + Send {
        async { Ok(Vec::new()) }
    }

    /// The service accounts holding `role_id`, with the scope of each grant.
    ///
    /// The machine half of [`Self::get_role_user_assignments`], and what a
    /// role's detail view needs in order to show who actually holds it.
    ///
    /// Defaults to empty, on the same terms as
    /// [`Self::get_service_account_roles`].
    fn get_role_service_account_assignments(
        &self,
        _tenant_id: Uuid,
        _role_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<RoleSubjectAssignment>>> + Send {
        async { Ok(Vec::new()) }
    }

    /// Assign a role to a group, optionally scoped to a resource and to a set
    /// of tenants.
    fn assign_to_group(
        &self,
        tenant_id: Uuid,
        group_id: Uuid,
        role_id: Uuid,
        scope: AssignmentScope,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Remove a role assignment from a group.
    fn unassign_from_group(
        &self,
        tenant_id: Uuid,
        group_id: Uuid,
        role_id: Uuid,
        resource_id: Option<Uuid>,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Get all roles assigned to a group.
    fn get_group_roles(
        &self,
        tenant_id: Uuid,
        group_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Role>>> + Send;

    /// Get a group's role assignments including the resource scope of each.
    ///
    /// The scoped counterpart of [`Self::get_group_roles`]: same edges, but
    /// carrying the `resource_id` that distinguishes a global grant from one
    /// that only applies under a resource — and that the revoke path needs in
    /// order to remove the grant the caller meant.
    fn get_group_role_assignments(
        &self,
        tenant_id: Uuid,
        group_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<RoleAssignment>>> + Send;

    /// Get the IDs of all users directly assigned this role.
    fn get_role_user_ids(
        &self,
        tenant_id: Uuid,
        role_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Uuid>>> + Send;

    /// Get the IDs of all groups directly assigned this role.
    fn get_role_group_ids(
        &self,
        tenant_id: Uuid,
        role_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Uuid>>> + Send;

    /// Get the users directly assigned this role, with the resource scope of
    /// each assignment.
    ///
    /// The scoped counterpart of [`Self::get_role_user_ids`]: the same rows,
    /// plus the `resource_id` that method throws away. A member table needs it
    /// to say whether a grant is global or applies only under one resource, and
    /// the revoke path needs it to delete the edge the caller meant — an
    /// unassign that omits it matches only `resource_id = NONE`.
    fn get_role_user_assignments(
        &self,
        tenant_id: Uuid,
        role_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<RoleSubjectAssignment>>> + Send;

    /// Get the groups directly assigned this role, with the resource scope of
    /// each assignment. The group-side counterpart of
    /// [`Self::get_role_user_assignments`].
    fn get_role_group_assignments(
        &self,
        tenant_id: Uuid,
        role_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<RoleSubjectAssignment>>> + Send;

    /// The role's two epochs (schema v101; R110W6-04), `None` when the role is
    /// not the tenant's.
    ///
    /// The network gate reads them before anything else about the role and
    /// hands them to the write as a [`crate::models::role::RoleClaim`].
    /// Defaults to `None` — "this repository keeps no epochs, so no claim is
    /// made" — for test doubles; the real repository overrides it.
    fn get_role_epochs(
        &self,
        _tenant_id: Uuid,
        _role_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<crate::models::role::RoleEpochs>>> + Send {
        async { Ok(None) }
    }
}

pub trait PermissionRepository: Send + Sync {
    fn create(
        &self,
        input: CreatePermission,
    ) -> impl Future<Output = AxiamResult<Permission>> + Send;
    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<Permission>> + Send;
    fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdatePermission,
    ) -> impl Future<Output = AxiamResult<Permission>> + Send;
    fn delete(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
    fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<Permission>>> + Send;

    /// Grant a permission to a role (creates a `grants` edge).
    fn grant_to_role(
        &self,
        tenant_id: Uuid,
        role_id: Uuid,
        permission_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Revoke a permission from a role.
    fn revoke_from_role(
        &self,
        tenant_id: Uuid,
        role_id: Uuid,
        permission_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Get all permissions granted to a role.
    fn get_role_permissions(
        &self,
        tenant_id: Uuid,
        role_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Permission>>> + Send;

    /// Grant a permission to a role with optional scope constraints.
    /// Empty `scope_ids` means the grant covers all scopes (wildcard).
    fn grant_to_role_with_scopes(
        &self,
        tenant_id: Uuid,
        role_id: Uuid,
        permission_id: Uuid,
        scope_ids: Vec<Uuid>,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Get all permission grants for a role, including scope constraints.
    /// Grant a permission to a role with an explicit [`PermissionEffect`]
    /// (B1, deny-override).
    ///
    /// `PermissionEffect::Allow` is exactly what `grant_to_role_with_scopes`
    /// does, so that method delegates here. `PermissionEffect::Deny` writes a
    /// deny rule, which the engine treats as overriding **every** allow —
    /// see `claude_dev/deny-override-design.md`.
    fn grant_to_role_with_effect(
        &self,
        tenant_id: Uuid,
        role_id: Uuid,
        permission_id: Uuid,
        scope_ids: Vec<Uuid>,
        effect: PermissionEffect,
    ) -> impl Future<Output = AxiamResult<()>> + Send;
    fn get_role_permission_grants(
        &self,
        tenant_id: Uuid,
        role_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<PermissionGrant>>> + Send;

    /// Batch variant of [`Self::get_role_permission_grants`]: fetch the permission
    /// grants for many roles in a single query, grouped by role id. Roles with no
    /// grants are simply absent from the returned map. Used on the hot authorization
    /// path to avoid an N+1 query per applicable role.
    fn get_role_permission_grants_for_roles(
        &self,
        tenant_id: Uuid,
        role_ids: &[Uuid],
    ) -> impl Future<Output = AxiamResult<HashMap<Uuid, Vec<PermissionGrant>>>> + Send;
}

pub trait ResourceRepository: Send + Sync {
    fn create(&self, input: CreateResource) -> impl Future<Output = AxiamResult<Resource>> + Send;
    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<Resource>> + Send;
    fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdateResource,
    ) -> impl Future<Output = AxiamResult<Resource>> + Send;
    fn delete(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
    fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<Resource>>> + Send;

    /// Get direct children of a resource.
    fn get_children(
        &self,
        tenant_id: Uuid,
        parent_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Resource>>> + Send;

    /// Get all ancestors of a resource (walking up the tree).
    fn get_ancestors(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Resource>>> + Send;
}

/// Storage for SCIM provisioning tokens.
///
/// See `axiam_core::models::scim_token` for what a token is and is not. The
/// lookup below is the whole authentication path for `/scim/v2/*` when the
/// caller presents a provisioning handle rather than a JWT.
pub trait ScimTokenRepository: Send + Sync {
    fn create(&self, input: CreateScimToken)
    -> impl Future<Output = AxiamResult<ScimToken>> + Send;

    /// Resolve a presented handle by its hash, **without** filtering on
    /// revocation or expiry.
    ///
    /// The caller applies [`ScimToken::is_usable`] instead, for the same
    /// reason `consume_by_token_hash` does not filter expiry: the row is
    /// needed in order to record *why* a request was refused, and a query that
    /// returned `None` for "revoked" and for "never existed" alike would make
    /// the two indistinguishable in the audit trail even though only one of
    /// them is somebody using a credential that was taken away from them.
    ///
    /// Tenant-free by construction: a presented handle is the only thing the
    /// caller knows at this point — there is no authenticated tenant yet to
    /// scope by. The row's own `tenant_id` is what establishes it, which is
    /// why the hash must be the full-entropy lookup key and not a prefix.
    fn get_by_token_hash(
        &self,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<ScimToken>>> + Send;

    fn list_for_tenant(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<ScimToken>>> + Send;

    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<ScimToken>> + Send;

    /// Mark a token revoked. Idempotent — revoking an already-revoked token
    /// keeps the original `revoked_at`, so the audit trail records when
    /// authority was actually withdrawn rather than when somebody last clicked.
    fn revoke(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Best-effort `last_used_at` stamp. Errors are the caller's to swallow:
    /// failing a provisioning request because a usage timestamp could not be
    /// written would turn an observability feature into an outage.
    fn touch_last_used(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Remove every token bound to a user. Called when the user is deleted, so
    /// a deprovisioned administrator does not leave live credentials behind.
    fn delete_for_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;
}

pub trait ScopeRepository: Send + Sync {
    fn create(&self, input: CreateScope) -> impl Future<Output = AxiamResult<Scope>> + Send;
    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<Scope>> + Send;
    fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdateScope,
    ) -> impl Future<Output = AxiamResult<Scope>> + Send;
    fn delete(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
    fn list_by_resource(
        &self,
        tenant_id: Uuid,
        resource_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Scope>>> + Send;

    /// Every scope on any of `resource_ids`, in one call.
    ///
    /// The authorization engine needs the scopes of a resource **and of its
    /// ancestors** on every scoped check, because a scope grant inherits down
    /// the resource hierarchy. Fetching them one resource at a time would put
    /// a per-level query on the hot path of the thing AXIAM does most.
    ///
    /// The default implementation fans out over [`Self::list_by_resource`], so
    /// an existing implementor keeps working unchanged and a test double needs
    /// no new code. A datastore-backed implementor should override it with a
    /// single query — `SurrealScopeRepository` does.
    ///
    /// Order is not specified across resources; callers that need "nearest
    /// ancestor wins" must impose it themselves from the resource order they
    /// already hold.
    fn list_by_resources(
        &self,
        tenant_id: Uuid,
        resource_ids: &[Uuid],
    ) -> impl Future<Output = AxiamResult<Vec<Scope>>> + Send {
        async move {
            let mut all = Vec::new();
            for id in resource_ids {
                all.extend(self.list_by_resource(tenant_id, *id).await?);
            }
            Ok(all)
        }
    }
}

pub trait ServiceAccountRepository: Send + Sync {
    fn create(
        &self,
        input: CreateServiceAccount,
    ) -> impl Future<Output = AxiamResult<(ServiceAccount, String)>> + Send;
    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<ServiceAccount>> + Send;

    /// [`Self::get_by_id`], possibly answered from a short-TTL record cache:
    /// for a status check on every request of a machine token (H-026), never
    /// for a read whose result is written back. The answer carries **no
    /// credential material**: `client_secret_hash` is blank.
    fn get_by_id_cached(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<ServiceAccount>> + Send {
        async move {
            let mut account = self.get_by_id(tenant_id, id).await?;
            account.client_secret_hash = String::new();
            Ok(account)
        }
    }

    fn get_by_client_id(
        &self,
        tenant_id: Uuid,
        client_id: &str,
    ) -> impl Future<Output = AxiamResult<ServiceAccount>> + Send;
    fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdateServiceAccount,
    ) -> impl Future<Output = AxiamResult<ServiceAccount>> + Send;
    fn delete(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
    fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<ServiceAccount>>> + Send;
    /// Regenerate client credentials; returns the new raw secret. Sets
    /// [`ServiceAccount::tokens_valid_after`], which ends the tokens issued before.
    fn rotate_secret(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<String>> + Send;

    /// Migrate a stored `client_secret_hash` to the current scheme (§13.4
    /// observation 4), after a **successful** verification.
    ///
    /// This mirrors [`OAuth2ClientRepository::upgrade_client_secret_hash`],
    /// which service accounts were missing: `create`/`rotate_secret` write the
    /// current scheme, but nothing migrated an existing row, so a legacy v1
    /// service-account hash stayed v1 forever no matter how often it
    /// authenticated. The consequence was structural rather than immediate —
    /// the v1 arm of the verifier could never be retired on the strength of "no
    /// v1 `oauth2_client` rows remain", because the service-account table was
    /// silently accumulating rows the migration never reached. The same seam now
    /// also carries pepper-rotation rewrites (§13.4 observation 3).
    ///
    /// Implementations MUST compare-and-swap on `expected_hash`, so a secret
    /// rotation racing this upgrade is not clobbered into resurrecting the
    /// previous secret. Returns `true` when a row was updated, `false` when the
    /// CAS did not match. Callers MUST NOT turn a failure here into an
    /// authentication failure: authentication has already succeeded.
    fn upgrade_client_secret_hash(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        expected_hash: &str,
        new_hash: &str,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// Count service accounts whose `client_secret_hash` is still in a **legacy
    /// (v1)** scheme (§15.2).
    ///
    /// ## Why this exists, stated plainly
    ///
    /// [`Self::upgrade_client_secret_hash`] can only fire on a *successful
    /// verification*. When this count was introduced there was **no such path**
    /// for a service account — the secret was issued at create/rotate and no
    /// flow accepted it — so these rows could not drain lazily at all.
    ///
    /// The OAuth2 **client-credentials** grant now accepts a service account's
    /// `client_id`/`client_secret`, so legacy rows *do* migrate on first use,
    /// exactly as `oauth2_client` rows do. This count remains useful for the
    /// case that migration cannot reach: a service account that never
    /// authenticates. Its backlog is what decides whether the legacy hash arm
    /// can be retired, and **rotation** clears a row that will never
    /// authenticate on its own.
    ///
    /// **This counts the hash *scheme* only.** A row already in the current
    /// scheme but keyed to a superseded pepper is indistinguishable on disk —
    /// the stored format is identical — so it is not counted. That is correct
    /// for the question this answers (can the legacy *arm* be retired?), and
    /// such rows migrate on the same first authentication.
    ///
    /// That has one concrete consequence: the v1 arm of the verifier cannot be
    /// retired on the strength of "no v1 `oauth2_client` rows remain", because
    /// this table is invisible to that reasoning. This count makes the question
    /// answerable, and the migration route is **rotation** — `rotate_secret`
    /// writes the current scheme under the current pepper.
    fn count_legacy_secret_hashes(
        &self,
        tenant_id: Option<Uuid>,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;
}

pub trait SessionRepository: Send + Sync {
    fn create(&self, input: CreateSession) -> impl Future<Output = AxiamResult<Session>> + Send;
    /// SA-06 (N7, SR10-1): [`Self::create`] for a sign-in that has just
    /// verified a credential, refused when that credential has since changed.
    ///
    /// `expected_credential_version` is the [`User::credential_version`] read
    /// together with the credential that was verified. The user's stored
    /// version (absent counts as 0) is compared with it **in the same
    /// transaction as the write**, so a password reset or change that commits
    /// between the verification and this call cannot be survived by the
    /// session: nothing is created (and a session row is also the refresh
    /// token, so no refresh token exists either).
    ///
    /// A mismatch is answered `AxiamError::AuthenticationFailed` with the
    /// reason `"invalid credentials"`, exactly what a wrong password gets, so
    /// the refusal discloses nothing new. No implementation may fall back to a
    /// check-then-create: that is the race this method exists to close.
    ///
    /// The method also **stores** `expected_credential_version` on the new row
    /// ([`Session::credential_version`]). Refresh rotation depends on it: the
    /// next rotation of the row compares that stored version with the user's.
    /// An implementation that checks but does not store breaks rotation.
    ///
    /// [`Session::credential_version`]: crate::models::session::Session::credential_version
    ///
    /// SR13-1: this guarantee is only as strong as the datastore's isolation.
    /// SurrealDB 4 transactions are SNAPSHOT: a concurrent credential write is
    /// not detected as a conflict with the transaction that read the user, so a
    /// reset that commits and revokes between that read and this commit can be
    /// followed by the row committing anyway. The check here is therefore
    /// necessary but not sufficient; the caller must re-read the user's
    /// version after this returns and, if it moved, delete the returned session
    /// (`AuthService::create_session_and_tokens` does) before issuing any token.
    ///
    /// [`User::credential_version`]: crate::models::user::User::credential_version
    fn create_if_credential_version(
        &self,
        input: CreateSession,
        expected_credential_version: i64,
    ) -> impl Future<Output = AxiamResult<Session>> + Send;
    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<Session>> + Send;
    fn get_by_token_hash(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<Session>> + Send;
    /// W3 — the live session an `axiam_op_session` cookie names, if any.
    ///
    /// `token_hash` is the SHA-256 of the 256-bit browser-session token the
    /// cookie carries. Three deliberate differences from
    /// [`Self::get_by_token_hash`]:
    ///
    /// - **`Option` rather than `NotFound`.** "This browser has no session
    ///   here" is the ordinary answer on the authorization endpoint's
    ///   anonymous path, not a failure — it means *show a login page*, and an
    ///   error type would have every caller mapping it back to that.
    /// - **Expiry is filtered here.** Unlike the refresh path, nothing is
    ///   consumed and there is no replay to prevent by returning an expired
    ///   row; a caller that had to remember the check is a caller that can
    ///   forget it.
    /// - **More than one match answers `None`.** The digest is over 256
    ///   CSPRNG bits, so two live rows sharing one cannot happen by accident;
    ///   if it ever does, the ambiguity is resolved by refusing to pick a
    ///   principal rather than by taking the first row a scan returned.
    fn get_by_browser_token_hash(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<Session>>> + Send;
    /// Invalidate a single session.
    fn invalidate(&self, tenant_id: Uuid, id: Uuid)
    -> impl Future<Output = AxiamResult<()>> + Send;
    /// [`Self::invalidate`], saying why: an end that
    /// [does not concern relying parties](SessionEnd::tells_relying_parties)
    /// sends them nothing. The default knows no relying parties.
    fn invalidate_for(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        end: SessionEnd,
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        let _ = end;
        self.invalidate(tenant_id, id)
    }
    /// Report the end of a session that a refresh consumed and did not replace.
    /// Nothing revoked it, so nothing else reports it. The default reports
    /// nothing.
    fn report_unreplaced(&self, session: &Session) -> impl Future<Output = ()> + Send {
        let _ = session;
        async {}
    }
    /// #844 — which lineage `session_id` belongs to, whether or not the
    /// session is still live.
    ///
    /// Answered by the live row when there is one, and otherwise by what a
    /// row that recorded the id says: a session participant, or a refresh
    /// token issued under it. `None` when nothing in the tenant ever recorded
    /// the id — a session that never issued a grant and has since rotated, or
    /// an id that was never a session here.
    ///
    /// The default answers from the live row alone, which is the pre-#844
    /// reach; the datastore implementation overrides it.
    fn lineage_of(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<SessionLineage>>> + Send {
        async move {
            match self.get_by_id(tenant_id, session_id).await {
                Ok(s) => Ok(Some(SessionLineage {
                    lineage_id: s.lineage_id,
                    user_id: s.user_id,
                })),
                Err(AxiamError::NotFound { .. }) => Ok(None),
                Err(e) => Err(e),
            }
        }
    }
    /// TA-07 — whether `user_id` has an unexpired session of `lineage_id`.
    ///
    /// What a grant approved in a session asks before it mints. An error is
    /// not an answer: the caller must refuse. The default knows the lineage's
    /// first session only; the datastore implementation overrides it.
    fn lineage_is_live(
        &self,
        tenant_id: Uuid,
        lineage_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<bool>> + Send {
        async move {
            match self.get_by_id(tenant_id, lineage_id).await {
                Ok(s) => Ok(s.user_id == user_id && s.expires_at > Utc::now()),
                Err(AxiamError::NotFound { .. }) => Ok(false),
                Err(e) => Err(e),
            }
        }
    }
    /// #844 — invalidate every live session of `lineage_id` that belongs to
    /// `user_id`, except `except`. Returns the number invalidated.
    ///
    /// Each is ended exactly as [`Self::invalidate`] ends one — validity
    /// cache, revocation feed and SSF sink included. In practice a lineage
    /// has one live row (rotation consumes the old row before it creates the
    /// new one), and this is how a logout handed a rotated-away id reaches
    /// it. The `user_id` filter is defence in depth: a lineage is only ever
    /// learnt from a row of that user.
    ///
    /// The default invalidates nothing, which is the pre-#844 reach.
    fn invalidate_lineage(
        &self,
        tenant_id: Uuid,
        lineage_id: Uuid,
        user_id: Uuid,
        except: Option<Uuid>,
    ) -> impl Future<Output = AxiamResult<u64>> + Send {
        let _ = (tenant_id, lineage_id, user_id, except);
        async { Ok(0) }
    }
    /// [`Self::invalidate_lineage`], saying why, as [`Self::invalidate_for`].
    fn invalidate_lineage_for(
        &self,
        tenant_id: Uuid,
        lineage_id: Uuid,
        user_id: Uuid,
        except: Option<Uuid>,
        end: SessionEnd,
    ) -> impl Future<Output = AxiamResult<u64>> + Send {
        let _ = end;
        self.invalidate_lineage(tenant_id, lineage_id, user_id, except)
    }
    /// Atomically consume (delete) a single session, returning `true` iff this
    /// call removed the row. Unlike [`Self::invalidate`] (idempotent, always
    /// `Ok(())`), this is the single-use gate for refresh-token rotation
    /// (NEW-3): two concurrent refreshes racing on the same token both pass the
    /// prior SELECT, but only one wins this delete — the loser gets `false` and
    /// must abort before minting a new session, preserving single-use rotation
    /// and stolen-token reuse detection.
    fn consume(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<bool>> + Send;
    /// Atomically look up **and** consume a session by its refresh-token hash,
    /// returning the row as it was immediately before deletion (`None` when no
    /// live session matched).
    ///
    /// This is [`Self::get_by_token_hash`] followed by [`Self::consume`],
    /// collapsed into one statement — and it is the shape refresh rotation
    /// should use, for two independent reasons.
    ///
    /// **Correctness.** The read-then-delete pair has a window between the
    /// SELECT and the DELETE. `consume`'s `RETURN BEFORE` already closes the
    /// *outcome* (only one racer sees a non-empty before-image), so the pair is
    /// safe — but it is safe by a second mechanism layered on top of a race,
    /// rather than by not having the race. One `DELETE ... WHERE token_hash =
    /// $h RETURN BEFORE` has no window at all: the row is selected and removed
    /// by the same statement, and the before-image *is* the session.
    ///
    /// **Cost.** It halves the rotation path's datastore round trips. Refresh
    /// is the one hot endpoint that is round-trip-bound rather than CPU-bound
    /// (run 5: p50 88.8 ms at 545/s, a whole distribution shifted right, i.e.
    /// added serialized work — `claude_dev/improvement-after-run5-benchmark.md`
    /// A2/J2), so a round trip removed from it is worth more than anywhere else
    /// in the codebase.
    ///
    /// Expiry is deliberately NOT filtered here. An expired token must be
    /// consumed too — leaving the row behind would let it be replayed until
    /// cleanup ran — so the caller receives the expired session and rejects it,
    /// which is what the read-then-delete path did (it invalidated on the
    /// expiry branch) with one fewer statement.
    fn consume_by_token_hash(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<Session>>> + Send;
    /// Invalidate all sessions for a user (e.g., on password change).
    fn invalidate_user_sessions(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;
    /// Invalidate all sessions for a user except one (e.g., on password
    /// change — preserve the caller's current session).
    ///
    /// The kept session is **re-stamped** with the user's current credential
    /// version ([`Session::credential_version`]) in the same transaction that
    /// deletes the other sessions, so it can still rotate after the credential
    /// change that prompted this call. An implementation that only deletes
    /// would compile and silently stop the kept session from rotating.
    ///
    /// Returns the number of sessions deleted.
    ///
    /// [`Session::credential_version`]: crate::models::session::Session::credential_version
    fn invalidate_user_sessions_except(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        current_session_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;
    /// Remove all expired sessions.
    fn cleanup_expired(&self, tenant_id: Uuid) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// List all sessions for a user, tenant-scoped.
    ///
    /// Returns complete `Session` rows (including `token_hash`) — this method
    /// is a raw metadata read; redacting the token/hash before surfacing the
    /// rows to a caller (e.g. the GDPR export) is the caller's responsibility
    /// (D-03c, SECHRD-06).
    fn list_by_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Session>>> + Send;

    /// Record that a refresh token of this session was presented after it had
    /// already been rotated (T-254).
    ///
    /// `accepted_under_grace` is the whole discriminator an operator reads: a
    /// `true` is the retry the FAPI 2.0 §5.3.2.1-9 window exists for, a
    /// `false` is a rotated token presented where no window would accept it.
    /// They are counted separately
    /// ([`Session::refresh_replay_grace_accepted`],
    /// [`Session::refresh_replay_refused`]) rather than summed, because the
    /// sum cannot be read.
    ///
    /// # Contract on the implementation
    ///
    /// One statement, incrementing in place. A read-then-write would lose
    /// increments under exactly the concurrency this records — and the T-262
    /// class is a contended write surfacing as something other than a
    /// conflict, so an implementation that can contend must route through
    /// `retry_on_write_conflict`.
    ///
    /// Never fails a request. The caller is the token endpoint, and a refresh
    /// that works today must not begin to fail because a marker could not be
    /// written; a missing session row is `Ok(())`, not `NotFound`.
    fn mark_refresh_replay(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        accepted_under_grace: bool,
    ) -> impl Future<Output = AxiamResult<()>> + Send;
}

// ---------------------------------------------------------------------------
// Groups (tenant-scoped)
// ---------------------------------------------------------------------------

pub trait GroupRepository: Send + Sync {
    fn create(&self, input: CreateGroup) -> impl Future<Output = AxiamResult<Group>> + Send;
    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<Group>> + Send;
    fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdateGroup,
    ) -> impl Future<Output = AxiamResult<Group>> + Send;
    fn delete(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
    fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<Group>>> + Send;

    /// The groups of a tenant whose SCIM `externalId` is `external_id`, exactly
    /// and whole, in the order of [`Self::list`]. Nothing keeps the value
    /// unique, so there may be several. Defaulted to a refusal, so a test double
    /// cannot pass "none" off as the answer.
    fn list_by_external_id(
        &self,
        _tenant_id: Uuid,
        _external_id: &str,
        _pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<Group>>> + Send {
        async {
            Err(AxiamError::Internal(
                "list_by_external_id is not implemented by this repository".into(),
            ))
        }
    }

    /// Add a user to a group (creates a `member_of` edge).
    fn add_member(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        group_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Remove a user from a group.
    fn remove_member(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        group_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Get all members of a group.
    fn get_members(
        &self,
        tenant_id: Uuid,
        group_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<User>>> + Send;

    /// The ids of **every** user in a group, however many there are; service
    /// accounts are left out, as in [`Self::get_members`]. For a caller that
    /// works out who has to go: a page would leave the rest in. Defaulted to a
    /// refusal, so a test double cannot pass an empty group off as the answer.
    fn get_member_ids(
        &self,
        _tenant_id: Uuid,
        _group_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Uuid>>> + Send {
        async {
            Err(AxiamError::Internal(
                "get_member_ids is not implemented by this repository".into(),
            ))
        }
    }

    /// Remove these users from a group, in bounded steps, each one statement.
    /// Users who are not in it are passed over, so an `Err`, after which the
    /// earlier steps stay done, is answered by calling again. Defaulted to a
    /// refusal.
    fn remove_members(
        &self,
        _tenant_id: Uuid,
        _group_id: Uuid,
        _user_ids: &[Uuid],
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        async {
            Err(AxiamError::Internal(
                "remove_members is not implemented by this repository".into(),
            ))
        }
    }

    /// Get all groups a user belongs to.
    fn get_user_groups(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Group>>> + Send;

    /// The ids of the roles the group holds, on whatever resource, each once and
    /// in order: what its members inherit. Groups do not nest, so there is no
    /// other source. Defaulted to a refusal, so a test double cannot pass "none"
    /// off as the answer.
    fn get_held_role_ids(
        &self,
        _tenant_id: Uuid,
        _group_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Uuid>>> + Send {
        async {
            Err(AxiamError::Internal(
                "get_held_role_ids is not implemented by this repository".into(),
            ))
        }
    }

    /// Add a user to a group on the directory mapping's behalf (G-3, T23.3.4,
    /// D-30): the `member_of` edge is written with `source = directory`.
    ///
    /// **The mapping owns only its own edges.** When an edge for the pair
    /// already exists, nothing is written: a manual one is reported as
    /// [`DirectoryMembershipWrite::AlreadyManual`] and stays manual, so the
    /// directory can never later remove it. The unique `(in, out)` index decides
    /// a race between two writers.
    ///
    /// `NotFound` when the user or the group is not in `tenant_id`.
    /// Defaulted to a refusal, like the service-account methods, so a test
    /// double cannot silently accept a membership it never wrote.
    fn add_directory_member(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
        _group_id: Uuid,
    ) -> impl Future<Output = AxiamResult<DirectoryMembershipWrite>> + Send {
        async {
            Err(AxiamError::Internal(
                "add_directory_member is not implemented by this repository".into(),
            ))
        }
    }

    /// Remove a user's **directory-sourced** membership of a group (T23.3.4).
    /// A manual edge for the same pair is left alone. Returns whether an edge
    /// was removed. Defaulted to a refusal.
    fn remove_directory_member(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
        _group_id: Uuid,
    ) -> impl Future<Output = AxiamResult<bool>> + Send {
        async {
            Err(AxiamError::Internal(
                "remove_directory_member is not implemented by this repository".into(),
            ))
        }
    }

    /// The groups of `tenant_id` the user holds a **directory-sourced**
    /// membership of — the only memberships the mapping may remove. An edge
    /// without a `source` reads as manual and is not listed. Defaulted to a
    /// refusal.
    fn get_user_directory_group_ids(
        &self,
        _tenant_id: Uuid,
        _user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Uuid>>> + Send {
        async {
            Err(AxiamError::Internal(
                "get_user_directory_group_ids is not implemented by this repository".into(),
            ))
        }
    }

    /// Add a **service account** to a group (creates a `member_of` edge from
    /// the `service_account` record).
    ///
    /// A group is a named collection of principals whose roles its members
    /// inherit, and a machine identity needs that inheritance for the same
    /// reason a person does: so a fleet of devices can be granted and revoked as
    /// one thing rather than one edge at a time. The edge table has always been
    /// untyped at the `in` end; only the write path was user-only.
    ///
    /// Defaulted to a refusal rather than a no-op, for the same reason
    /// [`RoleRepository::assign_to_service_account`] is: a double that accepted
    /// a membership it never wrote would let a test assert inherited access that
    /// does not exist.
    fn add_service_account_member(
        &self,
        _tenant_id: Uuid,
        _service_account_id: Uuid,
        _group_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        async {
            Err(AxiamError::Internal(
                "add_service_account_member is not implemented by this repository".into(),
            ))
        }
    }

    /// Remove a service account from a group.
    ///
    /// Defaulted on the same terms as [`Self::add_service_account_member`].
    fn remove_service_account_member(
        &self,
        _tenant_id: Uuid,
        _service_account_id: Uuid,
        _group_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        async {
            Err(AxiamError::Internal(
                "remove_service_account_member is not implemented by this repository".into(),
            ))
        }
    }

    /// Get the service accounts in a group.
    ///
    /// Separate from [`Self::get_members`] rather than a union with it: the two
    /// return different domain types, and a caller that wants both wants them
    /// distinguishable — a page listing "members" has to say which rows are
    /// people.
    ///
    /// Defaults to an empty page for test doubles that never exercise machine
    /// membership.
    fn get_service_account_members(
        &self,
        _tenant_id: Uuid,
        _group_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<ServiceAccount>>> + Send {
        async move {
            Ok(PaginatedResult {
                items: Vec::new(),
                total: 0,
                offset: pagination.offset,
                limit: pagination.limit,
            })
        }
    }

    /// Get all groups a service account belongs to.
    ///
    /// Defaults to empty, on the same terms as
    /// [`Self::get_service_account_members`].
    fn get_service_account_groups(
        &self,
        _tenant_id: Uuid,
        _service_account_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Group>>> + Send {
        async { Ok(Vec::new()) }
    }
}

// ---------------------------------------------------------------------------
// Audit (append-only, tenant-scoped)
// ---------------------------------------------------------------------------

/// Query filters for audit log entries.
#[derive(Debug, Clone, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct AuditLogFilter {
    pub actor_id: Option<Uuid>,
    pub action: Option<String>,
    pub outcome: Option<crate::models::audit::AuditOutcome>,
    pub resource_id: Option<Uuid>,
    pub from: Option<chrono::DateTime<chrono::Utc>>,
    pub to: Option<chrono::DateTime<chrono::Utc>>,
}

pub trait AuditLogRepository: Send + Sync {
    /// The datastore's own clock, read now.
    ///
    /// `audit_log.timestamp` is stamped by the datastore (`DEFAULT time::now()`),
    /// never by the application. Anything that compares a bound with those
    /// stamps — the tenant audit export's `exported_through`, which the purge
    /// later deletes up to (T-118) — must therefore take the bound from the
    /// same clock: an application host whose clock leads the datastore's by
    /// δ would otherwise claim rows that were never paged, and a receipt
    /// whose bound is later than its own stamp is refused by the deletion.
    ///
    /// An implementation that is not backed by a datastore returns its own
    /// process clock; a wrapper must forward to the repository it wraps.
    fn datastore_now(&self) -> impl Future<Output = AxiamResult<DateTime<Utc>>> + Send;
    /// Append a new audit log entry. No update or delete operations exist.
    fn append(
        &self,
        input: CreateAuditLogEntry,
    ) -> impl Future<Output = AxiamResult<AuditLogEntry>> + Send;
    /// Append an event that came over the queue and spend its message nonce, as
    /// one write (TA-27, N-109): a nonce is never spent without its row, and
    /// one nonce never has two rows. `Ok(true)` when this call wrote the row,
    /// `Ok(false)` when the nonce was spent before.
    ///
    /// Releases before 1.10.0 spent the nonce first and could stop there. With
    /// `redelivered`, the broker's mark, such a nonce gets its row now.
    ///
    /// The row gets its id as in [`Self::append`]: the signing of the log finds
    /// rows by the time in it.
    ///
    /// A wrapper must forward to the repository it wraps. The default
    /// implementation refuses.
    fn append_ingested(
        &self,
        _input: CreateAuditLogEntry,
        _nonce: Uuid,
        _nonce_expires_at: DateTime<Utc>,
        _redelivered: bool,
    ) -> impl Future<Output = AxiamResult<bool>> + Send {
        async {
            Err(AxiamError::Internal(
                "this audit repository does not take events from the queue".into(),
            ))
        }
    }

    /// Append several entries, in order, and report each one's outcome.
    ///
    /// The result has one element per input, in input order, so a caller can
    /// account for every row it handed over exactly as it would have with one
    /// [`Self::append`] per row: a row whose result is `Err` was not written.
    ///
    /// The default appends one row at a time, which is what every wrapper and
    /// test double gets unless it says otherwise. The SurrealDB repository
    /// writes the whole slice in one statement and one round trip, which is
    /// what lets the request-audit worker keep up with the request rate
    /// (see `claude_dev/db-query-optimization.md`).
    fn append_many(
        &self,
        inputs: Vec<CreateAuditLogEntry>,
    ) -> impl Future<Output = Vec<AxiamResult<()>>> + Send {
        async move {
            let mut results = Vec::with_capacity(inputs.len());
            for input in inputs {
                results.push(self.append(input).await.map(|_| ()));
            }
            results
        }
    }
    /// List audit logs scoped to a specific tenant.
    fn list(
        &self,
        tenant_id: Uuid,
        filter: AuditLogFilter,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<AuditLogEntry>>> + Send;
    /// List the system partition's entries (nil `tenant_id`) that record
    /// `organization_id` as their organization (SA-02, N1).
    ///
    /// A system entry whose organization was not resolved — every one written
    /// before [`AuditLogEntry::organization_id`] existed among them — is
    /// returned for no organization. The whole partition is `list(Uuid::nil(), …)`,
    /// which no handler calls.
    fn list_system(
        &self,
        organization_id: Uuid,
        filter: AuditLogFilter,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<AuditLogEntry>>> + Send;
    /// Fetch multiple audit log entries by their IDs.
    fn get_by_ids(
        &self,
        tenant_id: Uuid,
        ids: &[Uuid],
    ) -> impl Future<Output = AxiamResult<Vec<AuditLogEntry>>> + Send;

    /// Pseudonymize audit entries for a deleted user (D-03/D-04).
    ///
    /// This is the ONLY non-INSERT write permitted on `audit_log`.
    /// It runs under the `gdpr_pseudonymizer` schema permission (v15).
    ///
    /// Full D-03 scrub:
    /// - `actor_id` → nil UUID
    /// - `metadata.actor_pseudonym` → `pseudonym` string
    /// - `ip_address` → NULL
    /// - known PII metadata keys (`email`, `username`, `name`, etc.) → `[redacted]`
    /// - `resource_id` → nil UUID where it equals `user_id`
    /// - in rows that name the subject in their metadata, whoever the actor is:
    ///   its account id → nil UUID, and what other systems call it (provider
    ///   subject or address, directory entry id) removed, with the address of a
    ///   sign-in nobody was signed in for
    ///
    /// The scrub covers every tenant of the organization `tenant_id` belongs to
    /// (an organization principal's rows land in the tenant it acted in), and
    /// no other organization's. The returned count is the home tenant's.
    ///
    /// Except the erasure's own record (#784): a `gdpr.user_pseudonymized` row
    /// whose `metadata.pseudonym` is `pseudonym` names the erased account as
    /// its actor on purpose, and carries no PII. A unit stalled past its
    /// claim's lease that scrubs after another erased and recorded the account
    /// leaves that row as it is.
    ///
    /// Returns the count of updated rows.
    fn pseudonymize_actor(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        pseudonym: &str,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Delete audit entries older than `cutoff`, across every tenant.
    ///
    /// T-119: the only deletion path on `audit_log`, and the second sanctioned
    /// non-INSERT write after [`Self::pseudonymize_actor`]. It exists because
    /// an append-only table with no retention is a table that grows without
    /// bound until the datastore degrades — an availability failure reached by
    /// doing nothing at all.
    ///
    /// Deliberately **not** reachable from any HTTP handler. Retention is a
    /// deployment-wide policy applied by the background sweep on a clock, not
    /// an operation an administrator can invoke against a time range of their
    /// choosing — the whole value of an audit trail is that the people it
    /// records cannot edit it. Keeping this off the API surface is what keeps
    /// "prune old records" from becoming "delete the evidence".
    ///
    /// Callers are responsible for the cutoff being a retention boundary
    /// rather than an arbitrary instant; `0` days must be handled by the
    /// caller as "never prune", not passed here as `now`.
    ///
    /// Returns the count of deleted rows.
    fn prune_older_than(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;
}

// ---------------------------------------------------------------------------
// OAuth2 & Federation (tenant-scoped)
// ---------------------------------------------------------------------------

/// What [`OAuth2ClientRepository::get_by_client_id_with_context`] read.
#[derive(Debug)]
pub struct ClientLookup {
    /// The client.
    pub client: OAuth2Client,
    /// The client lookup's tenant, as `TenantRepository::get_by_id` answers
    /// (a tombstoned tenant is `NotFound`); `None` when it was not read.
    pub tenant: Option<AxiamResult<Tenant>>,
    /// The requested account, as `UserRepository::get_by_id` answers in the
    /// same tenant; `None` when none was asked for or it was not read.
    pub user: Option<AxiamResult<User>>,
}

pub trait OAuth2ClientRepository: Send + Sync {
    /// Create a client, returning it and the **plaintext secret** the caller
    /// must show the operator once and never again.
    ///
    /// T21.2: that string is **empty** for a client registered with
    /// `token_endpoint_auth_method: none`, because a public client is created
    /// with no secret at all — not with one nobody is told about. A caller
    /// that echoes the value back must omit it rather than return `""`, which
    /// would read as "your secret is the empty string".
    fn create(
        &self,
        input: CreateOAuth2Client,
    ) -> impl Future<Output = AxiamResult<(OAuth2Client, String)>> + Send;
    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<OAuth2Client>> + Send;
    fn get_by_client_id(
        &self,
        tenant_id: Uuid,
        client_id: &str,
    ) -> impl Future<Output = AxiamResult<OAuth2Client>> + Send;

    /// [`Self::get_by_client_id`], possibly answered from a short-TTL record
    /// cache: for checking on every request of a client's token that the
    /// client is still registered (H-026).
    fn get_by_client_id_cached(
        &self,
        tenant_id: Uuid,
        client_id: &str,
    ) -> impl Future<Output = AxiamResult<OAuth2Client>> + Send {
        self.get_by_client_id(tenant_id, client_id)
    }

    /// [`Self::get_by_client_id`], with the reads a token endpoint makes right
    /// after it — the tenant's liveness and, when the caller names one, the
    /// account behind the token — in the same round trip.
    ///
    /// The client's own outcome is the method's: an unknown client is the same
    /// `NotFound`, a datastore fault the same error. The other two ride along
    /// as [`ClientLookup::tenant`] and [`ClientLookup::user`], each with the
    /// outcome its own read would have had (`TenantRepository::get_by_id`,
    /// `UserRepository::get_by_id`), for the caller to use *after* it has
    /// authenticated the client exactly as before. Reading them first changes
    /// what a failed authentication costs the datastore — one round trip of
    /// three statements instead of one of one — never what it answers.
    ///
    /// The default reads the client alone and leaves both `None`, so a caller
    /// falls back to its own reads; every test double keeps today's behaviour.
    fn get_by_client_id_with_context(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        user_id: Option<Uuid>,
    ) -> impl Future<Output = AxiamResult<ClientLookup>> + Send {
        let _ = user_id;
        async move {
            Ok(ClientLookup {
                client: self.get_by_client_id(tenant_id, client_id).await?,
                tenant: None,
                user: None,
            })
        }
    }
    fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdateOAuth2Client,
    ) -> impl Future<Output = AxiamResult<OAuth2Client>> + Send;
    fn delete(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
    fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<OAuth2Client>>> + Send;

    /// Migrate a stored `client_secret_hash` from a legacy scheme to the
    /// current one (OBS-1), after a **successful** verification of the
    /// presented secret.
    ///
    /// Legacy hashes are unsalted SHA-256 digests and cannot be re-derived
    /// offline — the secret was never stored — so migration is necessarily
    /// lazy and happens on the authentication path.
    ///
    /// Implementations MUST compare-and-swap on `expected_hash`: a secret
    /// rotation racing this upgrade would otherwise be clobbered, silently
    /// resurrecting the previous secret. Returns `true` when a row was
    /// actually updated, `false` when the CAS did not match (a concurrent
    /// write won — nothing to do). Callers MUST NOT turn a failure here into
    /// an authentication failure: authentication has already succeeded.
    fn upgrade_client_secret_hash(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        expected_hash: &str,
        new_hash: &str,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// How many clients with the given provenance this tenant holds (T21.4).
    ///
    /// The `dcr_max_clients` ceiling, asked as a count rather than derived
    /// from a paginated list: the quota is checked on every anonymous
    /// registration, which is an unauthenticated write, and paging a table to
    /// count it is exactly the work an attacker would be choosing for us.
    fn count_by_managed_by(
        &self,
        tenant_id: Uuid,
        managed_by: ManagedBy,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// How many **confidential** clients hold any of `grant_types`, across
    /// every **live** tenant, and in how many tenants (R110W3-02).
    ///
    /// Confidential means `token_endpoint_auth_method` is anything but `none`,
    /// an absent value (a row older than the column) included: that is the
    /// client the device grant has authenticated since 1.1.0 (#635). A client
    /// of a tombstoned tenant is not counted, and neither is an orphaned row
    /// whose tenant no longer exists: the purge is about to remove both.
    ///
    /// `grant_types` lists the spellings of one grant, so a caller that
    /// accepts a URN and a bare name asks once. Deployment-wide and
    /// tenant-free for the same reason as [`Self::list_all_by_managed_by`],
    /// and answered by the datastore as two numbers: the caller never pages
    /// a table, and no row of any client leaves the database.
    fn count_confidential_with_grant(
        &self,
        grant_types: &[&str],
    ) -> impl Future<Output = AxiamResult<crate::models::oauth2_client::ConfidentialGrantCount>> + Send;

    /// Every client with the given provenance, across **all** tenants
    /// (T21.4's sweeper).
    ///
    /// Tenant-free deliberately: the sweeper runs deployment-wide, and the TTL
    /// it applies is each row's *own* tenant's, resolved per row. A
    /// per-tenant query would mean the sweeper first had to enumerate tenants
    /// to discover which of them have any such row at all — and a deployment
    /// with a thousand tenants and no self-registration would pay for a
    /// feature it has not turned on.
    ///
    /// Bounded by construction: `dcr_max_clients` caps the rows per tenant,
    /// and only `dcr` rows are ever returned to the sweeper.
    fn list_all_by_managed_by(
        &self,
        managed_by: ManagedBy,
    ) -> impl Future<Output = AxiamResult<Vec<OAuth2Client>>> + Send;

    /// Create or refresh the **shadow row** of a client whose `client_id` is
    /// the URL of its metadata document (T21.5, CIMD).
    ///
    /// # Why this is not `create`
    ///
    /// [`Self::create`] mints the `client_id`. A CIMD client's `client_id` is
    /// not AXIAM's to mint: it *is* the URL the document was fetched from,
    /// because that URL is the client's identity under
    /// `draft-ietf-oauth-client-id-metadata-document`. And the row is
    /// refreshed on every successful fetch rather than created once, so the
    /// operation is an upsert by `(tenant_id, client_id)` — the pair the
    /// table's unique index already keys on.
    ///
    /// # What an implementation MUST guarantee
    ///
    /// * **A row whose `managed_by` is not `cimd` is never modified.** An
    ///   administrator's client whose `client_id` happens to be a URL keeps
    ///   its registration, its secret and its profile, whatever any document
    ///   at that URL says. An implementation that cannot make that guarantee
    ///   must return an error rather than write.
    /// * **No secret is ever minted.** A CIMD client authenticates with
    ///   `none` or `private_key_jwt`; a shared secret cannot exist for a
    ///   client whose registration is a public document.
    /// * `created_at` survives a refresh; `updated_at` moves.
    ///
    /// * **A first appearance counts against `max_clients`** — the tenant's
    ///   `dcr_max_clients`, counted over its `cimd` rows — **inside the
    ///   create's own transaction** (item 6 of the 1.1.0 atomicity audit). A
    ///   caller's count made before the fetch is an early refusal, not the
    ///   ceiling: N first appearances sent together each read `max - 1`
    ///   there. A refresh never counts.
    ///
    /// Returns the row as stored, so the caller acts on what was written
    /// rather than on what it asked for; `None` when no row existed and the
    /// tenant already held `max_clients` of them, and nothing was written.
    fn upsert_cimd_client(
        &self,
        client_id: &str,
        input: CreateOAuth2Client,
        max_clients: u32,
    ) -> impl Future<Output = AxiamResult<Option<OAuth2Client>>> + Send;

    /// Stamp `last_authorized_at` (T21.4).
    ///
    /// Called **only** for a client whose `managed_by` is not `admin` — see
    /// [`OAuth2Client::last_authorized_at`] for why that restriction is
    /// invariant I1 rather than an optimisation. Best effort in the caller's
    /// hands: a failure here must never fail the authorization it describes,
    /// because the worst it costs is a client swept one cycle early.
    fn touch_last_authorized(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    // --- RFC 7592 client configuration (T23.4.1) -----------------------------
    //
    // The four methods below are the whole of the management token's storage.
    // Each takes the token as a **digest** (the caller hashes it with
    // `axiam_auth::token::hash_refresh_token`), and each locates its row by
    // `(tenant_id, client_id)` **and** compares the digest in the same `WHERE`,
    // with `managed_by = 'dcr'` beside them. So a token can only ever name the
    // row it was minted for, in the tenant it was minted in; a client with no
    // management token (admin, CIMD, a `dcr` row older than schema v69) matches
    // nothing; and an unknown `client_id` and a wrong token are the same
    // `None`, which is what lets the handler answer RFC 7592 §2.1's "MUST NOT
    // reveal whether the client exists" with one response.

    /// Create a `dcr` client and store the digest of its RFC 7592 management
    /// token in the same statement.
    ///
    /// [`Self::create`] plus one column, written atomically: a client that
    /// existed for an instant without its token would be a registration the
    /// caller was told about and could never manage. Implementations MUST
    /// refuse an input whose `managed_by` is not `dcr` — no other provenance
    /// is issued a management token.
    ///
    /// **`max_clients` is the ceiling, enforced in the create's transaction**
    /// (`dcr_max_clients`; item 6 of the 1.1.0 atomicity audit): the tenant's
    /// `dcr` rows are counted there, and at the ceiling nothing is written and
    /// the answer is `None`. Implementations MUST make two overlapping creates
    /// for one tenant conflict — a count alone does not, under snapshot
    /// isolation — so that N registrations sent together cannot each count
    /// `max - 1` and all land. The caller's own count, made earlier, is an
    /// early refusal and nothing more.
    fn create_with_registration_access_token(
        &self,
        input: CreateOAuth2Client,
        registration_access_token_hash: &str,
        max_clients: u32,
    ) -> impl Future<Output = AxiamResult<Option<(OAuth2Client, String)>>> + Send;

    /// The `dcr` client this management token belongs to, or `None`.
    ///
    /// `None` for an unknown `client_id`, a wrong token, another tenant's
    /// client, and a client that has no token — indistinguishably.
    fn get_by_registration_access_token(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        registration_access_token_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<OAuth2Client>>> + Send;

    /// Replace a `dcr` client's metadata and rotate its management token, as
    /// one compare-and-swap (RFC 7592 §2.2).
    ///
    /// The `WHERE` carries `expected_hash`, and the `SET` writes `new_hash`.
    /// That single statement is the rotation's single-use arbiter, in the
    /// shape `RefreshTokenRepository::revoke_rotated` uses: of two
    /// concurrent replacements presenting one token, the first rotates it away
    /// and the second finds no row and gets `None`. There is no read-then-write
    /// window for the loser to slip through, and no instant at which both the
    /// old and the new token are valid.
    ///
    /// Writes **only** the fields of [`DcrRegistrationReplacement`] plus the
    /// digest and `updated_at`. `managed_by`, the tenant, the profile, the X7
    /// flags, the secret and every other column keep their stored values.
    fn replace_dcr_registration(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        expected_hash: &str,
        new_hash: &str,
        replacement: DcrRegistrationReplacement,
    ) -> impl Future<Output = AxiamResult<Option<OAuth2Client>>> + Send;

    /// Delete a `dcr` client whose management token this is, returning the
    /// row as it was (RFC 7592 §2.3).
    ///
    /// Conditional on the digest in the same statement, so a token rotated
    /// away by a concurrent `PUT` deletes nothing, and a second `DELETE` finds
    /// no row. The management token dies with the row, and the deleted row no
    /// longer counts against `dcr_max_clients`, which is a count of rows.
    fn delete_by_registration_access_token(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        registration_access_token_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<OAuth2Client>>> + Send;
}

/// Storage for RFC 7591 initial access tokens (T21.4).
///
/// Shaped like [`ScimTokenRepository`] and differing in exactly one place:
/// [`Self::consume_by_token_hash`] is a compare-and-swap rather than a read,
/// because this credential is single-use and "read it, check it, then mark it"
/// is how two concurrent registrations both succeed on one token.
pub trait OAuth2RegistrationTokenRepository: Send + Sync {
    /// Mint a token. The caller has already hashed the handle.
    fn create(
        &self,
        input: CreateOAuth2RegistrationToken,
    ) -> impl Future<Output = AxiamResult<OAuth2RegistrationToken>> + Send;

    /// Spend a token, atomically.
    ///
    /// Returns the row **only** when this call is the one that spent it: an
    /// expired token, a revoked one, a token belonging to another tenant, and a
    /// token a concurrent request already spent all return `None`,
    /// indistinguishably.
    /// The `tenant_id` is part of the condition rather than checked
    /// afterwards, so a handle minted for one tenant cannot register a client
    /// in another even for the instant between the read and the write.
    ///
    /// The single-use guarantee lives here and nowhere else. A caller that
    /// read the row, decided, and then marked it would be two statements where
    /// the datastore offers one, and the registration endpoint is
    /// unauthenticated — which is to say the race is reachable by anybody.
    /// The row records **that** it was spent and **when**, and deliberately
    /// not which client the spending registration produced: the `client_id`
    /// does not exist yet at the moment the token has to be spent, and writing
    /// a placeholder that a later step may fail to replace would put a value
    /// in an operator-facing list that is not true. The link between a token
    /// and the client it created lives in the audit log, which records the
    /// registration with its `client_id`, its source address and its time, and
    /// is append-only.
    fn consume_by_token_hash(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> impl Future<Output = AxiamResult<Option<OAuth2RegistrationToken>>> + Send;

    /// End a token that has not been used, atomically (H-063).
    ///
    /// One conditional write, as [`Self::consume_by_token_hash`] is: of a
    /// registration and a revocation at the same moment one wins, and the other
    /// is told so. Another tenant's token is
    /// [`RegistrationTokenRevocation::NotFound`].
    fn revoke(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        revoked_by: Uuid,
        now: chrono::DateTime<chrono::Utc>,
    ) -> impl Future<Output = AxiamResult<RegistrationTokenRevocation>> + Send;

    /// The tenant's tokens, newest first, for the admin list. Never includes a
    /// handle — the row does not hold one.
    fn list_for_tenant(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<OAuth2RegistrationToken>>> + Send;

    /// Drop tokens that expired before `before`, spent or not.
    ///
    /// Swept rather than kept forever: the evidence a spent token carries is
    /// duplicated in the audit log, which is append-only and is where an
    /// operator looks a year later.
    fn prune_expired(
        &self,
        before: chrono::DateTime<chrono::Utc>,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;
}

/// Storage for RFC 8628 device-authorization grants (B2).
///
/// Every method is tenant-scoped, and the state transitions are enforced in
/// the datastore's own WHERE clauses rather than by a read-then-write in the
/// service. That is what makes them atomic: two concurrent polls of the same
/// approved grant must not both redeem it.
pub trait DeviceGrantRepository: Send + Sync {
    /// Store a newly issued grant.
    fn create(
        &self,
        input: CreateDeviceGrant,
    ) -> impl Future<Output = AxiamResult<DeviceGrant>> + Send;

    /// Look up a grant by the **user code** the human typed.
    ///
    /// `user_code` must already be normalised by the caller — the stored form
    /// is normalised, so a raw `WXYZ-1234` would simply miss.
    fn get_by_user_code(
        &self,
        tenant_id: Uuid,
        user_code: &str,
    ) -> impl Future<Output = AxiamResult<Option<DeviceGrant>>> + Send;

    /// Look up a grant by the hash of the device code the device polls with.
    fn get_by_device_code_hash(
        &self,
        tenant_id: Uuid,
        device_code_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<DeviceGrant>>> + Send;

    /// Record the user's decision.
    ///
    /// Only a `pending` grant may transition, which is checked in the same
    /// statement: approving an already-denied (or already-redeemed) grant must
    /// not succeed, and a lost race must be visible to the caller as `false`
    /// rather than silently overwriting the earlier decision.
    ///
    /// It asks for no session: a person's approval goes through
    /// [`Self::approve_in_session`].
    fn decide(
        &self,
        tenant_id: Uuid,
        user_code: &str,
        approved: bool,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// Record the approval of `session`'s user, unless that session (its
    /// lineage) has ended by then (TA-61).
    ///
    /// Whoever ends all sessions of a user ends them first and then deletes the
    /// device grants that name the user. An approval under way at that moment
    /// must not survive both steps, so an implementation names the user on the
    /// grant in a write of its own **before** it looks at the session: either it
    /// finds the session gone, or the deletion that follows finds the grant.
    fn approve_in_session(
        &self,
        tenant_id: Uuid,
        user_code: &str,
        session: &Session,
    ) -> impl Future<Output = AxiamResult<DeviceApproval>> + Send;

    /// Claim the one audit row that a redeemed grant gets when its device code
    /// is presented again (TA-61). `true` for the first caller only, and
    /// `false` for a grant that is not redeemed.
    fn claim_replay_record(
        &self,
        tenant_id: Uuid,
        device_code_hash: &str,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// Atomically redeem an **approved** grant, returning it exactly once.
    ///
    /// `None` means it was not approved, or another poll already redeemed it.
    /// The single-use guarantee lives here, in one statement, for the same
    /// reason refresh-token rotation does: a read-then-write would let two
    /// concurrent polls both mint a token set from one approval.
    fn redeem(
        &self,
        tenant_id: Uuid,
        device_code_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<DeviceGrant>>> + Send;

    /// Record a poll and return the interval the device must now honour.
    ///
    /// Polling faster than `interval_secs` raises the interval (RFC 8628 §3.5
    /// `slow_down`), which is what makes the enforcement self-correcting: a
    /// device that ignores the interval is progressively slowed rather than
    /// cut off. Returns `(interval_secs, too_fast)`.
    fn record_poll(
        &self,
        tenant_id: Uuid,
        device_code_hash: &str,
    ) -> impl Future<Output = AxiamResult<(u64, bool)>> + Send;

    /// Remove expired grants. Returns the number deleted.
    fn cleanup_expired(&self, tenant_id: Uuid) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Delete every grant issued to `client_id` in `tenant_id`, whatever its
    /// status — pending, approved, denied or redeemed (#517, #610). Returns
    /// the number deleted.
    ///
    /// Called when the client is removed: the poll did not authenticate a
    /// client before #635 (R101W3-01), so an approved grant left behind
    /// redeemed whether or not its client existed, and it still must not
    /// redeem against a row that names the `client_id` again. (A
    /// `managed_by: cimd` client cannot hold this grant, #642 (a).) Scoped by tenant **and**
    /// client id, never by client id alone — the id is unique only within its
    /// tenant. Idempotent.
    ///
    /// Against a poll in flight: [`Self::redeem`]'s guarded write needs the
    /// row to exist, so a redeem that wrote before this delete committed has already
    /// minted for the old client, and one that writes after matches nothing.
    fn delete_all_for_client(
        &self,
        tenant_id: Uuid,
        client_id: &str,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;
}

/// Storage for CIBA backchannel authentication requests (G-7).
///
/// Two parties write to one row — the user deciding on the identity pages and
/// the client asking the token endpoint — so every transition is a single
/// statement whose `WHERE` clause carries its precondition (T-406's lesson),
/// and nothing is written for a request before the request carrying it has
/// been validated (T-404's lesson): the token endpoint authenticates the
/// client and matches it to the row before [`Self::record_poll`] is called.
pub trait CibaRequestRepository: Send + Sync {
    /// Store a new request. A ping-mode request's credentials are sealed; a
    /// repository with no sealing key refuses one with
    /// `AxiamError::ServiceUnavailable`.
    fn create(
        &self,
        input: crate::models::ciba::CreateCibaRequest,
    ) -> impl Future<Output = AxiamResult<crate::models::ciba::CibaRequest>> + Send;

    /// Look a request up by the hash of its `auth_req_id`, in one tenant.
    fn get_by_hash(
        &self,
        tenant_id: Uuid,
        auth_req_id_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<crate::models::ciba::CibaRequest>>> + Send;

    /// Look a request up by record id, in one tenant.
    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<crate::models::ciba::CibaRequest>>> + Send;

    /// The `pending`, unexpired requests addressed to `user_id`, oldest first
    /// (by `created_at`, so a request keeps its place however short-lived its
    /// neighbours are), at most `limit`. A request for nobody (`user_id` unset)
    /// is never listed, whoever asks.
    fn list_pending_for_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        limit: u32,
    ) -> impl Future<Output = AxiamResult<Vec<crate::models::ciba::CibaRequest>>> + Send;

    /// How many `pending`, unexpired requests are addressed to `user_id` in
    /// `tenant_id`: those of `client_id` alone when it is given, of every
    /// client when it is `None`. The count behind the list's `total_pending`
    /// (#599). A request for nobody is never counted — which is why no answer
    /// of `bc-authorize` may depend on this count: a refusal keyed on it would
    /// tell a client which hints name users (T-422; the per-(client, hint) cap
    /// counts calls per hint instead).
    fn count_pending_for_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        client_id: Option<&str>,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// `pending → approved`, conditional on `version = expected_version`, on
    /// the row's user being `user_id`, and on the request being unexpired.
    /// `false` when any precondition fails — the caller cannot tell which.
    fn approve(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        expected_version: u64,
        user_id: Uuid,
        evidence: crate::models::ciba::CibaApprovalEvidence,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// `pending → denied`, under the same three preconditions as
    /// [`Self::approve`].
    fn deny(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        expected_version: u64,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// `pending | approved → expired` once `expires_at` has passed,
    /// conditional on `version = expected_version`.
    fn mark_expired(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        expected_version: u64,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// Record a token request against the request: compare-and-set on the
    /// `last_polled_at` the caller read, writing `polled_at` and
    /// `interval_secs`. `false` means another token request for the same
    /// request landed in between — which is itself polling too fast.
    fn record_poll(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        seen_last_polled_at: Option<chrono::DateTime<chrono::Utc>>,
        polled_at: chrono::DateTime<chrono::Utc>,
        interval_secs: u64,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// Atomically redeem an **approved**, unexpired request started by
    /// `client_id`, returning it exactly once — the X6 two-layer arbiter
    /// (`device_grant.redeem`'s). `None` means it was not approved, belongs to
    /// another client, expired, or another token request redeemed it.
    fn redeem(
        &self,
        tenant_id: Uuid,
        auth_req_id_hash: &str,
        client_id: &str,
    ) -> impl Future<Output = AxiamResult<Option<crate::models::ciba::CibaRequest>>> + Send;

    /// Open a ping-mode request's sealed credentials, for the deliverer
    /// (T23.7.2). `None` for a poll-mode request.
    fn ping_credentials(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<crate::models::ciba::CibaPingCredentials>>> + Send;

    /// The expiry sweep: every `pending`/`approved` request past `expires_at`
    /// becomes `expired`, and every request that expired more than
    /// `retention` before `now` is deleted. Returns the number deleted.
    fn sweep_expired(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        retention: chrono::Duration,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Delete every request started by `client_id` in `tenant_id`, whatever
    /// its status (#517, #610). Returns the number deleted.
    ///
    /// Called when the client is removed: a pending request would otherwise
    /// stay listed on the approval surface for a client that no longer exists,
    /// and an approved one must not outlive its client. Scoped by tenant **and**
    /// client id. Idempotent. A [`Self::redeem`] racing this delete either
    /// wrote first (and minted for the old client) or matches nothing.
    fn delete_all_for_client(
        &self,
        tenant_id: Uuid,
        client_id: &str,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;
}

/// Storage for session/client participation (B5, back-channel logout).
///
/// One AXIAM session serves many relying parties — that is what SSO is — so
/// participation is a set, not a field on the session.
pub trait SessionClientRepository: Send + Sync {
    /// Record that a client participated in a session.
    ///
    /// Idempotence is NOT promised: a client legitimately re-authorizes within
    /// one session (a second tab, a refreshed consent), and making that a
    /// constraint violation would turn a normal flow into an error. Callers
    /// deduplicate at fan-out time instead, where the cost is a small
    /// in-memory set rather than a failed write.
    fn record(
        &self,
        input: CreateSessionClient,
    ) -> impl Future<Output = AxiamResult<SessionClient>> + Send;

    /// Every participation record for a session, in insertion order.
    fn list_for_session(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<SessionClient>>> + Send;

    /// Drop a session's participation records. Returns the number deleted.
    ///
    /// Called after the logout fan-out has been dispatched, not before: the
    /// list is what the fan-out iterates.
    fn delete_for_session(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// #844 — every participation record of a session **lineage**, in
    /// insertion order: those that recorded `lineage_id`, and those written
    /// before schema v115 under the session that keys it.
    ///
    /// Each record keeps the `session_id` it was written under, which is the
    /// `sid` that client's ID token carried — and therefore the one its
    /// back-channel logout token must carry for the relying party to match it.
    fn list_for_lineage(
        &self,
        tenant_id: Uuid,
        lineage_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<SessionClient>>> + Send;

    /// #844 — drop a lineage's participation records (the set
    /// [`Self::list_for_lineage`] returns). Returns the number deleted.
    fn delete_for_lineage(
        &self,
        tenant_id: Uuid,
        lineage_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;
}

/// Storage for UMA 2.0 permission tickets (X2).
///
/// A resource server posts the `(resource, scopes)` tuples it requires to
/// `/uma2/perm` and gets back an opaque ticket; the client redeems it at the
/// token endpoint for an RPT. The ticket is a server-side row rather than a
/// signed JWT because UMA 2.0 §3.3 makes it single-use, and single-use is not
/// a property a stateless token can have — see `models::uma`.
pub trait PermissionTicketRepository: Send + Sync {
    /// Store a newly minted ticket.
    fn create(
        &self,
        input: CreatePermissionTicket,
    ) -> impl Future<Output = AxiamResult<PermissionTicket>> + Send;

    /// Atomically consume an unexpired, unconsumed ticket **belonging to
    /// `client_id`**, returning it as it was immediately before being marked
    /// consumed (`None` when nothing matched).
    ///
    /// Single-use lives here in one statement for the same reason PAR's does:
    /// a read-then-write would let two concurrent redemptions both spend one
    /// ticket, and a replayable ticket is a replayable authorization.
    ///
    /// `client_id` is part of the WHERE clause rather than a check the service
    /// makes on the returned row. If it were checked afterwards, a ticket
    /// leaked to another client would be *burned* by that client's failed
    /// attempt — a denial of service against the resource server that owns it.
    /// Matching it in the statement means a wrong-client attempt changes
    /// nothing and the rightful holder can still redeem.
    fn consume(
        &self,
        tenant_id: Uuid,
        ticket_hash: &str,
        client_id: &str,
    ) -> impl Future<Output = AxiamResult<Option<PermissionTicket>>> + Send;

    /// Read a ticket without consuming it, to classify why a redemption
    /// failed for the audit trail.
    ///
    /// Every rejection is `invalid_grant` on the wire, so this exists only so
    /// the audit record can say *which* — expired, replayed, or presented by
    /// the wrong client. It must never be used to shape the client's response.
    fn find_by_hash(
        &self,
        tenant_id: Uuid,
        ticket_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<PermissionTicket>>> + Send;

    /// Remove expired tickets. Returns the number deleted.
    fn cleanup_expired(&self, tenant_id: Uuid) -> impl Future<Output = AxiamResult<u64>> + Send;
}

/// Storage for RFC 9126 pushed authorization requests (B5).
///
/// The client POSTs its authorization parameters to `/oauth2/par` — where it
/// authenticates — and gets back an opaque `request_uri` to put in the browser
/// redirect instead. The parameters therefore never travel through the user
/// agent.
pub trait PushedAuthRequestRepository: Send + Sync {
    /// Store a newly pushed request.
    fn create(
        &self,
        input: CreatePushedAuthRequest,
    ) -> impl Future<Output = AxiamResult<PushedAuthRequest>> + Send;

    /// Atomically consume an unexpired, unconsumed request, returning it as it
    /// was immediately before being marked consumed (`None` when nothing
    /// matched).
    ///
    /// Single-use lives here, in one statement, for the same reason
    /// refresh-token rotation does: a read-then-write would let two concurrent
    /// authorize requests both spend one pushed request. RFC 9126 §2.2 makes
    /// `request_uri` one-time-use precisely because a replayable one is a
    /// replayable authorization request.
    ///
    /// Expiry is part of the same WHERE clause rather than a check in the
    /// service, so a request cannot be consumed in the window between the
    /// service reading it and writing it back.
    fn consume(
        &self,
        tenant_id: Uuid,
        request_uri_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<PushedAuthRequest>>> + Send;

    /// Resolve an unexpired, unconsumed request **without** consuming it.
    ///
    /// The same `WHERE` clause as [`consume`](Self::consume) with the write
    /// removed, so the two answer "is this handle still spendable?"
    /// identically — and nothing else about it is decided here.
    ///
    /// # Why a repository method and not a `consume` the caller ignores
    ///
    /// The authorization endpoint sends an anonymous browser to a sign-in page
    /// *before* it can consume anything: the handle is spent inside the
    /// handler, after a principal exists. So a request presenting a handle that
    /// is already gone took a person through a full sign-in for a request that
    /// was dead before they started. This is what lets that be refused first.
    ///
    /// It is a **read**, and every caller must treat it as one. The
    /// authoritative single-use decision stays in `consume`: a request that
    /// passes this check has not been authorized, has not been spent, and may
    /// still lose the race to a concurrent authorize request — which is the
    /// correct outcome and the reason this returns the row rather than a
    /// permission.
    fn find_unconsumed(
        &self,
        tenant_id: Uuid,
        request_uri_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<PushedAuthRequest>>> + Send;

    /// Remove expired requests. Returns the number deleted.
    fn cleanup_expired(&self, tenant_id: Uuid) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Delete every request pushed by `client_id` in `tenant_id`, spent or not
    /// (#517). Called when the client is deleted, so a `managed_by: cimd`
    /// client that re-materialises under the same `client_id` cannot spend a
    /// `request_uri` pushed before the delete. Returns the number deleted.
    fn delete_all_for_client(
        &self,
        tenant_id: Uuid,
        client_id: &str,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;
}

pub trait AuthorizationCodeRepository: Send + Sync {
    /// Store a new authorization code.
    fn create(
        &self,
        input: CreateAuthorizationCode,
    ) -> impl Future<Output = AxiamResult<AuthorizationCode>> + Send;

    /// Look up a valid (unused, non-expired) authorization code by hash
    /// without marking it as used.  Use this to validate PKCE before
    /// calling [`consume`].  `client_id` and `redirect_uri` are checked
    /// to prevent code-burning by unrelated clients.
    fn get_by_hash(
        &self,
        tenant_id: Uuid,
        code_hash: &str,
        client_id: &str,
        redirect_uri: &str,
    ) -> impl Future<Output = AxiamResult<AuthorizationCode>> + Send;

    /// Atomically consume a code (mark as used). Returns the code if it
    /// was valid, unused, and not expired; otherwise returns NotFound.
    /// `client_id` and `redirect_uri` are verified atomically in the
    /// WHERE clause to prevent code-burning attacks.
    fn consume(
        &self,
        tenant_id: Uuid,
        code_hash: &str,
        client_id: &str,
        redirect_uri: &str,
    ) -> impl Future<Output = AxiamResult<AuthorizationCode>> + Send;

    /// The session an **already-redeemed** code was issued from, if this hash
    /// names one.
    ///
    /// Called only after [`Self::consume`] has refused, to tell a *replay* —
    /// a code that existed and has been spent — apart from a hash that names
    /// nothing. RFC 6749 §10.5 asks an authorization server that sees a code
    /// used twice to "revoke (when possible) all tokens previously issued
    /// based on that authorization code", and the session is what AXIAM can
    /// revoke: an access token is a stateless JWT, but every resource request
    /// already checks that the session in its `sid` is still live.
    ///
    /// `Ok(None)` for an unknown hash, which is what an attacker guessing
    /// codes produces. Deliberately **not** an error: nothing to revoke is the
    /// ordinary answer here, and the token endpoint says `invalid_grant`
    /// either way, so this cannot become an oracle for which codes exist.
    ///
    /// Expiry is not filtered. A replay of a code that has since expired is
    /// still a replay, and the tokens it minted may still be live.
    fn replayed_session(
        &self,
        tenant_id: Uuid,
        code_hash: &str,
        client_id: &str,
        redirect_uri: &str,
    ) -> impl Future<Output = AxiamResult<Option<ReplayedCode>>> + Send;

    /// Delete expired and already-used codes (garbage collection).
    fn delete_expired(&self) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Delete every code issued to `client_id` in `tenant_id`, redeemed or
    /// not (#517). Called when the client is deleted, so a `managed_by: cimd`
    /// client that re-materialises under the same `client_id` cannot redeem a
    /// code issued before the delete.
    ///
    /// **Deleted, never marked `used`.** A used code presented again is a
    /// replay, and the token endpoint answers a replay by revoking the session
    /// the code came from ([`Self::replayed_session`]); a code voided because
    /// its client went away is no evidence of theft and must answer as an
    /// unknown code does. Returns the number deleted.
    fn delete_all_for_client(
        &self,
        tenant_id: Uuid,
        client_id: &str,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;
}

pub trait RefreshTokenRepository: Send + Sync {
    /// Store a new refresh token.
    fn create(
        &self,
        input: CreateRefreshToken,
    ) -> impl Future<Output = AxiamResult<RefreshToken>> + Send;

    /// Look up a non-revoked, non-expired refresh token by its hash.
    fn get_by_token_hash(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<RefreshToken>> + Send;

    /// Revoke a single refresh token by hash.
    fn revoke(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Rotate a refresh token out of use, leaving it usable until `grace_until`.
    ///
    /// # Why rotation is not revocation
    ///
    /// FAPI 2.0 Security Profile §5.3.2.1-9 requires an authorization server
    /// that rotates refresh tokens to keep accepting the previous one for a
    /// short period after the new one is issued. The case it exists for is a
    /// client that never received the rotation response — a dropped connection
    /// after the server committed the write — which under immediate revocation
    /// is locked out permanently, holding a token the server has destroyed and
    /// no way to ask for another.
    ///
    /// # Why this is expressed as an expiry and not a second flag
    ///
    /// [`Self::get_by_token_hash`] already refuses an expired token, so a
    /// shortened `expires_at` needs no new condition on the read path, no new
    /// column, and no change to the several other callers of [`Self::revoke`]
    /// — every one of which means "this grant is over" rather than "this token
    /// has been succeeded", and none of which should acquire a grace period by
    /// sharing a code path with this.
    ///
    /// Implementations MUST only ever bring `expires_at` forward. A refresh
    /// token issued with thirty days on it must not have its life *extended*
    /// to the grace instant by a rotation, and a caller passing a distant
    /// `grace_until` must not be able to resurrect one that has already run
    /// out.
    ///
    /// Returns `NotFound` when no live token matched, exactly as
    /// [`Self::revoke`] does, so that concurrent use is still detectable.
    ///
    /// # T-254: this also stamps `rotated_at`
    ///
    /// A superseded token stays redeemable, so the only thing that
    /// distinguishes the honest retry the grace exists for from a leaked token
    /// being replayed is that the row *has a successor*. Implementations MUST
    /// therefore set [`RefreshToken::rotated_at`] in the same statement that
    /// brings the expiry forward — in the same statement, because a second
    /// write could be lost and leave a rotated token that does not say so.
    ///
    /// Only ever called for a client whose registration is `profile: fapi2`.
    /// Every other client is rotated with [`Self::revoke_rotated`]; see the
    /// T-254 decision record.
    fn supersede(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        grace_until: chrono::DateTime<chrono::Utc>,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Retire a refresh token because its successor has just been issued
    /// (T-254).
    ///
    /// The rotation path for every client that is **not** on the `fapi2`
    /// profile — which is every client registered today. The token is revoked
    /// outright, exactly as it was before 065f37c: a second presentation finds
    /// no live row and is refused.
    ///
    /// # Why not just [`Self::revoke`]
    ///
    /// Because the two mean different things and T-254 needs to tell them
    /// apart. `revoke` is "this grant is over" — logout, a password reset, an
    /// RFC 7009 request — and a later presentation of such a token is an
    /// ordinary stale credential. This is "this token has been succeeded", and
    /// a later presentation of *this* is a replay. The difference is recorded
    /// by stamping [`RefreshToken::rotated_at`], which `revoke` deliberately
    /// does not touch.
    ///
    /// The guard is [`Self::supersede`]'s, not [`Self::revoke`]'s: `revoked =
    /// false AND expires_at > time::now()`. Two concurrent rotations of one
    /// token cannot both find a live row, so the loser still gets `NotFound`
    /// and the single-use race stays closed.
    fn revoke_rotated(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// The row behind a refresh token that has **already been rotated**, if
    /// this hash names one (T-254).
    ///
    /// The refresh counterpart of
    /// [`AuthorizationCodeRepository::replayed_session`], and it exists for
    /// the same reason: when a presented credential is refused, the server
    /// still has to be able to say *which session* was replayed against, and
    /// the read path that refuses it has already filtered the row away.
    ///
    /// Neither `revoked` nor `expires_at` is filtered — a replay of a token
    /// that has since expired is still a replay — but `rotated_at` must be
    /// set. A token that was revoked at logout and later presented is a stale
    /// credential, not a replay, and answering `Some` for it would file an
    /// ordinary event under a security one.
    ///
    /// `Ok(None)` for an unknown hash, deliberately not an error: the token
    /// endpoint answers `invalid_grant` either way, so this cannot become an
    /// oracle for which refresh tokens exist.
    fn find_rotated(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<RefreshToken>>> + Send;

    /// Revoke all refresh tokens for a given client within a tenant.
    /// Idempotent — already-revoked tokens are skipped and do not count
    /// toward the returned total.
    ///
    /// Returns the number of tokens newly revoked.
    fn revoke_all_for_client(
        &self,
        tenant_id: Uuid,
        client_id: &str,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Revoke all refresh tokens for a user within a tenant (e.g., on
    /// password change or reset). Idempotent — already-revoked tokens are
    /// skipped and do not count toward the returned total.
    ///
    /// TA-07 — the user's device grants (RFC 8628) are deleted first. They name
    /// no session whose end would void them, and a device that polls while this
    /// runs looks for its grant again after it wrote a refresh token.
    ///
    /// Returns the number of tokens newly revoked.
    fn revoke_all_for_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Revoke every refresh token issued under one session within a tenant
    /// (G-C, #818). Idempotent — already-revoked tokens are skipped and do not
    /// count toward the returned total.
    ///
    /// The scope a refused refresh-token replay revokes: the session the
    /// replayed token names, and nothing wider. [`Self::revoke_all_for_user`]
    /// would sign the user out of every client on every device; a token of
    /// *another* session of the same user and client is left alone.
    ///
    /// `rotated_at` is deliberately not stamped: these tokens were not
    /// succeeded, their grant was ended, and a later presentation of one is an
    /// ordinary stale credential rather than a second replay.
    ///
    /// Returns the number of tokens newly revoked.
    fn revoke_all_for_session(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// TA-08 (M-10) — revoke every refresh token of the grant that `token`
    /// belongs to, when that grant has no session. Idempotent, and like
    /// [`Self::revoke_all_for_session`] it does not stamp `rotated_at`.
    ///
    /// The scope is the client and [`RefreshToken::family_id`]; for a row from
    /// before schema v157 that is every such row of its user and client, and
    /// whatever they were rotated into since. Nothing for a token of a session.
    ///
    /// A successor that is being written meanwhile does not survive: a rotation
    /// writes it first and retires its predecessor afterwards, so this either
    /// sees the successor or takes the predecessor away, and a rotation that
    /// finds no live predecessor revokes what it wrote.
    ///
    /// Returns the number of tokens newly revoked.
    fn revoke_family(&self, token: &RefreshToken) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// #844 (D-N43) — revoke every refresh token of a session **lineage**: the
    /// tokens that recorded `lineage_id`, those of a row written before schema
    /// v115 under the session that keys the lineage, and those issued under
    /// `session_id` itself. Idempotent, and like
    /// [`Self::revoke_all_for_session`] it does not stamp `rotated_at`.
    ///
    /// This is the scope a logout ends. [`Self::revoke_all_for_session`]
    /// stopped reaching a relying party's grant at the first console refresh,
    /// because the refresh replaced the session row the grant named; the
    /// lineage is what the replacement keeps.
    ///
    /// The default is the pre-#844 scope, `session_id` alone (and the lineage
    /// key, which names the lineage's first session).
    fn revoke_all_for_lineage(
        &self,
        tenant_id: Uuid,
        lineage_id: Uuid,
        session_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send {
        async move {
            let mut total = self.revoke_all_for_session(tenant_id, session_id).await?;
            if lineage_id != session_id {
                total += self.revoke_all_for_session(tenant_id, lineage_id).await?;
            }
            Ok(total)
        }
    }

    /// Delete every refresh token of a user within a tenant, revoked or not
    /// (Art. 17 erasure). Idempotent — a user with no rows deletes none — so a
    /// re-run of the erasure is safe. The caller revokes first; this removes
    /// the rows the revocation left.
    ///
    /// Returns the number of rows deleted.
    fn delete_all_for_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Delete the refresh tokens whose `expires_at` is before `before`,
    /// revoked or not (garbage collection).
    ///
    /// A **revoked row whose expiry is still ahead is kept**: a rotated token
    /// is identified as a replay by its row (`find_rotated`, T-254), so the
    /// row must outlive the token. The caller picks `before` as now minus the
    /// replay-detection retention.
    ///
    /// Deletes **at most `limit` rows**, so a first run over a table that has
    /// never been swept (or a long outage of the sweep) is bounded; the caller
    /// repeats while a call returns `limit`.
    ///
    /// Returns the number of rows this call deleted, counted from the
    /// `DELETE` itself: a row another replica's overlapping batch removed
    /// first is not counted.
    fn delete_expired(
        &self,
        before: DateTime<Utc>,
        limit: u32,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;
}

pub trait FederationConfigRepository: Send + Sync {
    fn create(
        &self,
        input: CreateFederationConfig,
    ) -> impl Future<Output = AxiamResult<FederationConfig>> + Send;
    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<FederationConfig>> + Send;
    fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdateFederationConfig,
    ) -> impl Future<Output = AxiamResult<FederationConfig>> + Send;
    fn delete(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
    fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<FederationConfig>>> + Send;

    /// Record the SAML IdP's entity ID where none is stored yet. A stored one
    /// is never replaced here, and `updated_at` is left alone.
    fn set_idp_entity_id_if_unset(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        entity_id: &str,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Every enabled OIDC provider of this tenant that has X4 external token
    /// exchange switched on.
    ///
    /// A dedicated method rather than a filtered `list()` because it runs on
    /// the exchange path: it is index-backed
    /// (`idx_federation_config_tenant_tx`), it never hydrates the encrypted
    /// secret columns, and — the part that matters for review — the "enabled
    /// AND token-exchange-enabled" predicate lives in exactly one place
    /// instead of being restated by every caller that could get it wrong.
    fn list_token_exchange_enabled(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<FederationConfig>>> + Send;

    /// Every config of this tenant, oldest first, without the secret columns.
    ///
    /// Backs the unauthenticated providers endpoint and the org→tenant
    /// inheritance resolution. Deliberately not `list()` with a filter, and
    /// deliberately unfiltered:
    ///
    /// * **Unpaginated**, because both callers need the whole set at once — an
    ///   override is decided by comparing a tenant's configs against the
    ///   organization's, and a page boundary in the middle of that comparison
    ///   would produce a different answer per page. The set is an operator's
    ///   list of identity providers, which is a handful; if that ever stops
    ///   being true this becomes a keyset scan, not a page.
    /// * **Unfiltered by `enabled`**, because a *disabled* tenant config still
    ///   shadows an inherited organization one. A tenant administrator who
    ///   created a Google config and disabled it has said something about
    ///   Google in this tenant, and the something is "no"; falling back to the
    ///   inherited config there would make "disable" mean "re-enable the other
    ///   one". Callers filter for their own question.
    /// * **Secret-free**, like `list()`: neither caller decrypts anything.
    ///
    /// Ordering is fixed because it is the order sign-in buttons render in.
    fn list_all(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<FederationConfig>>> + Send;

    /// Return all `federation_config` rows where the legacy plaintext
    /// `client_secret` is present and the encrypted columns are absent.
    ///
    /// Used by the boot backfill task (D-12) to find rows that have not yet
    /// been encrypted with AES-256-GCM.
    fn list_with_legacy_plaintext_secret(
        &self,
    ) -> impl Future<Output = AxiamResult<Vec<FederationConfig>>> + Send;

    /// Persist the AES-256-GCM encrypted client secret split-column values
    /// (D-11) and clear the legacy plaintext column.
    ///
    /// Writes `client_secret_nonce`, `client_secret_ciphertext`,
    /// `client_secret_key_version`, and empties `client_secret`. The nonce is
    /// `None` beside an envelope.
    fn set_encrypted_secret(
        &self,
        tenant_id: Uuid,
        config_id: Uuid,
        nonce_b64: Option<String>,
        ciphertext_b64: String,
        key_version: i64,
    ) -> impl Future<Output = AxiamResult<()>> + Send;
}

pub trait FederationLinkRepository: Send + Sync {
    /// Create a new federation link binding a local user to an external subject.
    fn create(
        &self,
        input: CreateFederationLink,
    ) -> impl Future<Output = AxiamResult<FederationLink>> + Send;

    /// Find a federation link by the external subject identifier.
    fn get_by_external_subject(
        &self,
        tenant_id: Uuid,
        federation_config_id: Uuid,
        external_subject: &str,
    ) -> impl Future<Output = AxiamResult<FederationLink>> + Send;

    /// Get all federation links for a given user.
    fn get_by_user_id(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<FederationLink>>> + Send;

    /// What the user's links are, by the stored protocol of each provider
    /// (H-134), in one statement. The configuration is read by its id alone:
    /// an inherited provider belongs to another tenant than the link.
    fn link_protocols(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<LinkProtocols>> + Send;

    /// Delete a federation link.
    fn delete(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
}

/// Storage for administrators' invitations to link a provider (U-2b).
pub trait FederationLinkInvitationRepository: Send + Sync {
    /// Store a new, unused invitation, unless the invited user has already
    /// been sent `daily_cap` invitations this UTC day (U-bundle review L8).
    ///
    /// One transaction: it counts the user's invitations minted today, refuses
    /// at the cap (`Ok(None)`, nothing written), **revokes** every earlier
    /// unused invitation of the same user for the same provider (so only the
    /// newest mailed link works), and writes the new one. `NotFound` when the
    /// user is not the tenant's.
    fn create_within_daily_cap(
        &self,
        input: CreateFederationLinkInvitation,
        daily_cap: u64,
    ) -> impl Future<Output = AxiamResult<Option<FederationLinkInvitation>>> + Send;

    /// Spend an invitation: in one statement, mark the unused, unrevoked,
    /// unexpired invitation of `user_id` in `tenant_id` for `federation_config_id` whose
    /// hash is `token_hash` as used, at the datastore's clock, and return it.
    ///
    /// `NotFound` when no such invitation exists: wrong user, tenant,
    /// provider or secret, already used, or expired, alike.
    fn consume(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        federation_config_id: Uuid,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<FederationLinkInvitation>> + Send;
}

/// A proven new sign-in at a linked provider, about to be stored (H-134).
///
/// It belongs to one account, one session (by lineage) and the link it was
/// proven with. Only hashes are stored.
#[derive(Debug, Clone)]
pub struct CreateFederationLinkStepUp {
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    pub lineage_id: Uuid,
    pub federation_link_id: Uuid,
    /// Lowercase hex SHA-256 of the step-up token.
    pub token_hash: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

/// A new sign-in that a provider proved by posting its answer to this server
/// (SAML, Sign in with Apple), waiting for the browser that asked for it
/// (H-134).
///
/// That cross-site request carries no session, so nothing is handed to the
/// account there: the browser takes `state` and a short-lived code back to the
/// page, and the signed-in completion redeems them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReturnedFederationLinkStepUp {
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    pub lineage_id: Uuid,
    pub federation_link_id: Uuid,
    /// Lowercase hex SHA-256 of the code the browser takes back.
    pub return_code_hash: String,
    /// Lowercase hex SHA-256 of the `state` the attempt was started with.
    pub state_hash: String,
    /// The browser the attempt was started in, as on its login state.
    pub browser_binding_hash: Option<String>,
    /// When the code expires.
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

/// Storage for the step-up of an account without a password of its own
/// (H-134).
pub trait FederationLinkStepUpRepository: Send + Sync {
    /// Store a proof whose token was just handed out.
    fn create(
        &self,
        input: CreateFederationLinkStepUp,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Store a proof that waits for its browser.
    fn create_returned(
        &self,
        input: ReturnedFederationLinkStepUp,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Take the proof waiting under both hashes, if it has not expired. The
    /// row is removed, so it is found once; the caller judges whose it is.
    fn take_returned(
        &self,
        return_code_hash: &str,
        state_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<ReturnedFederationLinkStepUp>>> + Send;

    /// Spend a token: in one statement, mark the unspent, unexpired proof with
    /// this hash as spent, if it is this account's and this session's and the
    /// link it was proven with is still the account's.
    ///
    /// Answers whether it was; two concurrent spends of one token cannot both
    /// succeed.
    fn spend(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        lineage_id: Uuid,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// Remove proofs past their expiry. Returns how many.
    fn cleanup_expired(&self) -> impl Future<Output = AxiamResult<u64>> + Send;
}

/// An offer to link the provider of a first sign-in to the account that
/// already has the address the provider reported (LINK-AT-SIGN-IN).
///
/// It links nothing by itself: the account's owner has to sign in to the
/// account, in the browser the provider sign-in was made in.
#[derive(Clone, PartialEq, Eq)]
pub struct FederationLinkOffer {
    pub id: Uuid,
    /// Lowercase hex SHA-256 of the offer token.
    pub token_hash: String,
    /// The tenant of the sign-in and of the account, which need not be the
    /// provider configuration's.
    pub tenant_id: Uuid,
    /// The account that has the address.
    pub target_user_id: Uuid,
    pub federation_config_id: Uuid,
    pub external_subject: String,
    /// The address, as the provider reported it.
    pub external_email: String,
    /// The provider's name for the person, if it gave one.
    pub external_name: Option<String>,
    /// The browser the provider sign-in was made in.
    pub browser_binding_hash: String,
    /// A sign-in made after it is a proof, one made before it is not.
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

/// Names no person: the row holds a subject, an address and a name.
impl std::fmt::Debug for FederationLinkOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FederationLinkOffer")
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field("target_user_id", &self.target_user_id)
            .field("federation_config_id", &self.federation_config_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Storage for the offers to link a provider during a sign-in
/// (LINK-AT-SIGN-IN).
pub trait FederationLinkOfferRepository: Send + Sync {
    /// Store an offer in place of an earlier one for the same account,
    /// provider, subject and browser.
    fn replace(&self, offer: FederationLinkOffer) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Read the offer with this hash, expired or not; the caller judges it.
    fn find(
        &self,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<FederationLinkOffer>>> + Send;

    /// Remove the unexpired offer with this hash, if it is this account's.
    /// Answers whether it was there; of two concurrent calls one is told so.
    fn spend(
        &self,
        tenant_id: Uuid,
        target_user_id: Uuid,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// Remove offers past their expiry. Returns how many.
    fn cleanup_expired(&self) -> impl Future<Output = AxiamResult<u64>> + Send;
}

// ---------------------------------------------------------------------------
// Federation Login State (D-24) — first-time SSO state + nonce correlation
// ---------------------------------------------------------------------------

/// A pending first-time SSO login state row.
///
/// Created by `oidc_start_public` / `saml_login_public` and consumed atomically
/// by the corresponding callback. Rows have a 10-minute TTL enforced at
/// consume time (expires_at check) and swept by `cleanup_expired`.
#[derive(Debug, Clone)]
pub struct FederationLoginState {
    /// Random 32-byte base64url value used as CSRF state and as the DB key.
    pub state: String,
    /// Random 32-byte base64url nonce (OIDC only; empty string for SAML).
    pub nonce: String,
    pub tenant_id: uuid::Uuid,
    pub federation_config_id: uuid::Uuid,
    /// SPA post-login destination (NOT the AXIAM ACS/callback URL).
    pub redirect_uri: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    /// SAML AuthnRequest ID (SAML only; empty string for OIDC).
    ///
    /// Stored at SAML login-start time so the ACS handler can verify
    /// `Response.InResponseTo` matches the request ID (SEC-005/REQ-14 AC-5).
    pub request_id: String,
    /// PKCE code verifier, when one was sent (schema v52).
    ///
    /// Mandatory for [`crate::models::federation::FederationProtocol::OAuth2`],
    /// where it is the only replay protection left once `nonce` is gone;
    /// opt-in for OIDC. `None` on every row written before v52, which is what
    /// "no PKCE was sent" has always meant.
    pub code_verifier: Option<String>,
    /// The `redirect_uri` that was actually sent to the IdP, when it differs
    /// from `redirect_uri` (the SPA destination).
    ///
    /// They differ for `response_mode=form_post` providers: the URI registered
    /// with Apple is an AXIAM **server** endpoint, because the IdP posts the
    /// response rather than redirecting the browser to it. The token exchange
    /// must echo *that* value, byte for byte, so it is stored rather than
    /// reconstructed. They also differ for a provider with a callback URL of
    /// its own (T-65), whose id ends the sent URI. `None` means the SPA
    /// `redirect_uri` was sent, which is every row written before v52.
    pub idp_redirect_uri: Option<String>,
    /// #837 — lowercase hex SHA-256 of the browser-binding cookie the start
    /// endpoint set (or found) on the browser that began this sign-in
    /// (schema v114).
    ///
    /// The `state` value proves that *a* sign-in was started; it does not say
    /// *where*. An attacker who starts a sign-in in their own browser can hand
    /// its callback to a victim's, and without this column the victim would be
    /// signed in as the attacker (login CSRF). Every same-origin completion —
    /// the OIDC, OAuth2 and SAML JSON callbacks, and the handoff redemption a
    /// cross-site return ends in — compares the cookie its request carries
    /// with this digest and refuses on a mismatch.
    ///
    /// `None` on a row written before v114 and on a row written by the
    /// authenticated account-linking path (`/api/v1/federation/oidc/authorize`),
    /// which has no browser to bind. The public completions refuse a `None`:
    /// a row that names no browser cannot be shown to belong to this one.
    pub browser_binding_hash: Option<String>,
    /// #838 — when the sign-in was started for a re-authentication hop, the
    /// earliest upstream authentication instant the callback may accept
    /// (schema v114).
    ///
    /// Set to the start moment when the sign-in page asked for a fresh
    /// authentication (`reauthenticate: true`). The upstream request then
    /// carries `prompt=login`/`max_age=0` (OIDC), the provider's own
    /// re-authentication parameter (OAuth2, where one exists) or
    /// `ForceAuthn="true"` (SAML), and the callback refuses an assertion whose
    /// `auth_time`/`AuthnInstant` predates this instant by more than the clock
    /// skew allowance: an upstream that answered from an SSO session it
    /// already held did not re-authenticate anyone. `None` — an ordinary
    /// sign-in, and every row written before v114 — checks nothing.
    pub reauthenticate_after: Option<chrono::DateTime<chrono::Utc>>,
    /// U-2b — the signed-in account this row links a provider identity to,
    /// when it was written by an account-linking start rather than a sign-in
    /// (schema v127).
    ///
    /// `Some` marks the row as a **link**: only the linking completion may
    /// consume it, and only for a caller signed in as this user in
    /// [`Self::tenant_id`]. Every sign-in completion refuses such a row, so a
    /// link's `state` can never be spent as a sign-in, and a sign-in's can
    /// never be spent as a link. `None` — every sign-in, and every row
    /// written before v127. With a [`Self::purpose`], the account that started
    /// that flow; the datastore keeps it apart from a link's (schema v143).
    pub link_user_id: Option<uuid::Uuid>,
    /// H-134 — what a link row is for when it is not a browser link
    /// (schema v138): [`LOGIN_STATE_LINK_STEP_UP`],
    /// [`LOGIN_STATE_NATIVE_LINK`] or [`LOGIN_STATE_INVITED_LINK`].
    ///
    /// Each completion takes only rows of its own purpose, so a `state` of one
    /// flow is never spent in another. `None` — a sign-in or a browser link,
    /// and every row written before v138.
    pub purpose: Option<String>,
    /// H-134 — the existing link a step-up proves a new sign-in for
    /// (schema v138).
    pub step_up_link_id: Option<uuid::Uuid>,
    /// H-134 — the session that started a row with a [`Self::purpose`], by its
    /// lineage, so that a refresh in between changes nothing (schema v138).
    pub lineage_id: Option<uuid::Uuid>,
}

/// [`FederationLoginState::purpose`]: a new sign-in at a provider the account
/// is already linked to, which confirms a change to its links (H-134).
pub const LOGIN_STATE_LINK_STEP_UP: &str = "link_step_up";

/// [`FederationLoginState::purpose`]: an app links a provider with the ID token
/// of a sign-in the server asked for (H-136).
pub const LOGIN_STATE_NATIVE_LINK: &str = "native_link";

/// [`FederationLoginState::purpose`]: a browser link of an account that is
/// managed by its provider, started with an administrator's invitation: the one
/// link such a person completes (LINK-MANAGED).
pub const LOGIN_STATE_INVITED_LINK: &str = "invited_link";

impl FederationLoginState {
    /// The `redirect_uri` to echo at the token endpoint.
    ///
    /// One accessor rather than the same `unwrap_or` at three call sites: the
    /// authorize request and the token exchange must agree byte for byte or the
    /// IdP refuses the exchange, and a mismatch here is a bug that only shows up
    /// against a live provider.
    pub fn token_exchange_redirect_uri(&self) -> &str {
        self.idp_redirect_uri
            .as_deref()
            .unwrap_or(&self.redirect_uri)
    }
}

// ---------------------------------------------------------------------------
// SSO handoff codes
// ---------------------------------------------------------------------------

/// A one-shot code that converts a cross-site SSO return into a same-site
/// session issuance.
///
/// # Why this exists
///
/// AXIAM's session cookies are `SameSite=Strict`. SAML and Apple's
/// `response_mode=form_post` both have the IdP perform a **cross-site form
/// POST** directly to an AXIAM endpoint; setting `Strict` cookies on that
/// response is permitted, but the browser will not *send* them on the
/// navigation that follows, so the user lands back in the SPA with a session
/// they cannot use.
///
/// So the receiving endpoint mints one of these instead of setting cookies, and
/// `303`-redirects to the SPA with it. The SPA posts it back **same-origin**,
/// and that response sets the cookies. The alternative — weakening the cookies
/// to `SameSite=Lax` — would re-open the CSRF surface `Strict` closes, across
/// every endpoint, permanently, to serve two flows.
///
/// The row carries **no token material**: the access and refresh tokens are
/// created at redemption, from `user_id` and `tenant_id`, not stored here.
/// The stored value is a SHA-256 hash of the code, so a database read does not
/// yield a usable credential.
///
/// See `claude_dev/federation-sso-login-design.md` §5.2.
#[derive(Debug, Clone)]
pub struct SsoHandoffCode {
    /// Lowercase hex SHA-256 of the code. The code itself is never stored.
    pub code_hash: String,
    pub tenant_id: uuid::Uuid,
    pub user_id: uuid::Uuid,
    /// SPA destination, carried through from the login state row.
    pub redirect_uri: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    /// X7.2 — when the *upstream* identity provider authenticated the user.
    ///
    /// Carried across the handoff hop because the session is created on the
    /// next request, up to 60 seconds later, and by a handler that never saw
    /// the assertion. Stamping the clock at redemption would date a federated
    /// login by AXIAM's clock rather than the provider's, which is precisely
    /// the overstatement plan §4.3 forbids.
    ///
    /// `None` on a row written before schema v55 (at most 60 seconds old at
    /// any deploy) and whenever the assertion carried no authentication
    /// instant; redemption then falls back to its own clock.
    pub authenticated_at: Option<chrono::DateTime<chrono::Utc>>,
    /// #837 — the [`FederationLoginState::browser_binding_hash`] of the
    /// sign-in this code completes, carried across the hop (schema v114).
    ///
    /// The cross-site return that mints a code is a POST from the identity
    /// provider, on which the browser sends no `SameSite=Strict` cookie, so
    /// the binding cannot be checked there. It is checked here instead, at
    /// redemption — a same-origin request from the SPA — which is the moment
    /// the code becomes a session. `None` on a row written before v114, which
    /// redemption refuses.
    pub browser_binding_hash: Option<String>,
}

/// How long a handoff code is valid.
///
/// It exists to survive exactly one redirect. Sixty seconds is generous for
/// that and short enough that a code caught in browser history or a `Referer`
/// header is almost certainly already dead. The login state row it descends
/// from gets ten minutes because a human is reading an IdP consent screen in
/// the middle of it; nobody is reading anything during this hop.
pub const SSO_HANDOFF_TTL_SECS: i64 = 60;

/// Repository for [`SsoHandoffCode`] rows.
pub trait SsoHandoffCodeRepository: Send + Sync {
    /// Persist a new handoff code. `Err(Conflict)` if the hash already exists.
    fn insert(&self, row: &SsoHandoffCode) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Atomically consume a code by its hash: SELECT + DELETE in one statement.
    ///
    /// Returns `Ok(None)` for "not found" and for "expired" alike — the caller
    /// MUST treat both as the same failure, for the same reason
    /// [`FederationLoginStateRepository::consume_by_state`] does. The row is
    /// deleted whenever it is found, expired or not, so a second redemption
    /// cannot succeed.
    fn consume_by_hash(
        &self,
        code_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<SsoHandoffCode>>> + Send;

    /// Delete all rows where `expires_at < now()`. Returns the count deleted.
    fn cleanup_expired(&self) -> impl Future<Output = AxiamResult<u64>> + Send;
}

/// Repository for first-time SSO login state rows.
pub trait FederationLoginStateRepository: Send + Sync {
    /// Persist a new login state row. Returns `Err(Conflict)` if the same
    /// `state` value already exists (UNIQUE index violation).
    fn insert(&self, row: &FederationLoginState) -> impl Future<Output = AxiamResult<()>> + Send;

    /// The unexpired row of this `state`, left where it is.
    ///
    /// For the checks of a provider's answer that must not spend the sign-in
    /// when they fail (T-65). It authorizes nothing: a completion still has to
    /// win [`Self::consume_by_state`].
    fn find_by_state(
        &self,
        state: &str,
    ) -> impl Future<Output = AxiamResult<Option<FederationLoginState>>> + Send;

    /// Atomically consume a state row: SELECT + DELETE in one transaction.
    ///
    /// Returns `Ok(Some(row))` if the row was found and has not expired.
    /// Returns `Ok(None)` if the row was not found or was expired — the
    /// caller MUST treat both as `401 state not found or expired` to avoid
    /// distinguishing between the two cases (timing side-channel).
    ///
    /// The row is always deleted if found, regardless of expiry — this
    /// prevents a second consume from succeeding on an expired row.
    fn consume_by_state(
        &self,
        state: &str,
    ) -> impl Future<Output = AxiamResult<Option<FederationLoginState>>> + Send;

    /// Delete all rows where `expires_at < now()`. Returns the count deleted.
    fn cleanup_expired(&self) -> impl Future<Output = AxiamResult<u64>> + Send;
}

// ---------------------------------------------------------------------------
// SAML Assertion Replay (D-09)
// ---------------------------------------------------------------------------

/// Repository for tracking consumed SAML assertion IDs.
///
/// Provides insert-or-conflict semantics: inserting an assertion ID that has
/// already been recorded for the same tenant returns
/// `Err(AxiamError::ReplayDetected)`.  The replay table rows live until the
/// assertion's `NotOnOrAfter` time; `cleanup_expired` removes them.
pub trait AssertionReplayRepository: Send + Sync {
    /// Record a consumed assertion ID.
    ///
    /// Returns `Ok(())` on first insertion.  Returns
    /// `Err(AxiamError::ReplayDetected)` if an identical `(tenant_id,
    /// assertion_id)` pair already exists (UNIQUE constraint violation).
    fn insert_assertion(
        &self,
        tenant_id: Uuid,
        assertion_id: &str,
        expires_at: chrono::DateTime<chrono::Utc>,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Delete expired assertion replay rows across all tenants.
    ///
    /// Returns the number of rows deleted.
    fn cleanup_expired(&self) -> impl Future<Output = AxiamResult<u64>> + Send;
}

// ---------------------------------------------------------------------------
// AMQP Nonce Replay (NEW-4)
// ---------------------------------------------------------------------------

/// Repository for tracking consumed AMQP message nonces (NEW-4 replay
/// protection).
///
/// Provides the same insert-or-conflict semantics as
/// [`AssertionReplayRepository`]: inserting a `(tenant_id, nonce)` pair that
/// has already been recorded returns `Err(AxiamError::ReplayDetected)`. The
/// AMQP consumers call this AFTER a valid HMAC signature + a fresh `issued_at`
/// so a replayed message (same signed nonce within the freshness window) is
/// rejected. Rows live until the message's freshness window closes
/// (`issued_at + skew`); `cleanup_expired` removes them.
pub trait AmqpNonceRepository: Send + Sync {
    /// Record a consumed AMQP message nonce.
    ///
    /// Returns `Ok(())` on first insertion. Returns
    /// `Err(AxiamError::ReplayDetected)` if an identical `(tenant_id, nonce)`
    /// pair already exists (UNIQUE constraint violation) — that is a replay.
    fn insert_nonce(
        &self,
        tenant_id: Uuid,
        nonce: Uuid,
        expires_at: chrono::DateTime<chrono::Utc>,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Delete expired AMQP nonce rows across all tenants.
    ///
    /// Returns the number of rows deleted.
    fn cleanup_expired(&self) -> impl Future<Output = AxiamResult<u64>> + Send;
}

// ---------------------------------------------------------------------------
// External subject-token replay (H-092)
// ---------------------------------------------------------------------------

/// Repository recording the partner tokens an external token exchange spent on
/// a provider whose `token_exchange.single_use` is on.
///
/// Same insert-or-conflict semantics as the other replay stores: the UNIQUE
/// index on `(tenant_id, issuer, token_key)` decides, with no read in the path.
/// The rows are the tenant's and are purged with it: only that tenant's
/// providers accept the token under them.
pub trait ExternalTokenReplayRepository: Send + Sync {
    /// Spend a subject token.
    ///
    /// `issuer` is the token's verified `iss`; `token_key` identifies the token
    /// among that issuer's (a digest, never the token). Returns
    /// `Err(AxiamError::ReplayDetected)` when it is already spent, and any
    /// other error when it could not be recorded: the caller must then refuse.
    fn insert_subject_token(
        &self,
        tenant_id: Uuid,
        issuer: &str,
        token_key: &str,
        expires_at: chrono::DateTime<chrono::Utc>,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Delete the expired rows of every tenant; answers how many.
    fn cleanup_expired(&self) -> impl Future<Output = AxiamResult<u64>> + Send;
}

// ---------------------------------------------------------------------------
// Provider ID-token replay (G-A, #816, D-N10)
// ---------------------------------------------------------------------------

/// Repository recording the provider-issued ID tokens a native sign-in has
/// consumed, so each is a sign-in exactly once.
///
/// A trait and a table of its own (`federation_id_token_replay`) rather than a
/// fifth [`ProofKind`]: every replay store in AXIAM has its own trait over its
/// own table ([`AssertionReplayRepository`], [`AmqpNonceRepository`],
/// [`ProofReplayRepository`]), and widening `oauth2_proof_replay.kind` would
/// need a non-additive `DEFINE FIELD OVERWRITE` migration (#729, D-N10).
///
/// Same insert-or-conflict semantics as the others: the UNIQUE index on
/// `(issuer, token_hash)` decides, with no read in the path.
/// The caller records a token only **after** its signature verified, so a
/// forged token can neither fill the table nor spend a genuine token's hash.
///
/// **Deployment-wide** (D-N19, F4-W2-06): the key names neither a tenant nor a
/// provider configuration, so a token is spent once across every tenant and
/// every configuration that would accept it — an inherited organization
/// provider, two tenants whose providers list the same app, two providers in
/// one tenant. The rows are therefore not tenant data and the tenant purge
/// leaves them to [`Self::cleanup_expired`]: deleting a purged tenant's rows
/// early could let the same token sign in through another configuration
/// before it expires.
pub trait ProviderIdTokenReplayRepository: Send + Sync {
    /// Record a consumed ID token by its hash.
    ///
    /// `issuer` is the token's verified `iss`, exactly as the token spelled
    /// it. `token_hash` is the lowercase hex SHA-256 of the token's JWS
    /// signing input — the bytes before its second `.`, which the signature
    /// covers, so an ECDSA signature's second encoding is the same token
    /// (F4-W2-11) — never the token. `expires_at` is when the row may go: the
    /// caller passes the token's `exp` plus a margin covering the clock
    /// leeway.
    ///
    /// Returns `Err(AxiamError::ReplayDetected)` when the pair was recorded
    /// before.
    fn insert_id_token(
        &self,
        issuer: &str,
        token_hash: &str,
        expires_at: chrono::DateTime<chrono::Utc>,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Delete expired rows. Returns the number deleted.
    fn cleanup_expired(&self) -> impl Future<Output = AxiamResult<u64>> + Send;
}

// ---------------------------------------------------------------------------
// OAuth2 proof-of-possession replay (X5.1)
// ---------------------------------------------------------------------------

/// Repository for the single-use `jti` values that make RFC 7523 client
/// assertions and RFC 9449 DPoP proofs non-replayable.
///
/// Structurally the same guarantee [`AssertionReplayRepository`] and
/// [`AmqpNonceRepository`] provide, and deliberately the same mechanism: a
/// `CREATE` against a table carrying a `UNIQUE` index, where the index
/// violation **is** the "already seen" answer. Nothing here reads before it
/// writes.
///
/// That matters more here than anywhere else in the tree. A read-then-write
/// replay check has a window between the two in which a second copy of the same
/// proof passes the read — which is precisely the race #316 and #318 spent real
/// effort closing for authorization codes. A proof-of-possession credential
/// that can be replayed once concurrently is not a proof of anything.
///
/// # Two scopes, one mechanism
///
/// The two kinds are separated by their `scope` rather than by two tables,
/// because the uniqueness key differs only in what the second component means:
///
/// | Kind | Scope | Why |
/// |---|---|---|
/// | client assertion | `client_id` | RFC 7523 §3 scopes `jti` uniqueness to the issuer, and the issuer of a client assertion *is* the client. Two clients that both pick `jti: "1"` have not replayed anything. |
/// | DPoP proof | `jkt` | RFC 9449 §11.1 scopes it to the proof key. The same reasoning: the key is the issuer. |
///
/// Both are further scoped by tenant, like everything else in AXIAM.
pub trait ProofReplayRepository: Send + Sync {
    /// Record a consumed `jti`.
    ///
    /// Returns `Ok(())` the first time a `(tenant_id, kind, scope, jti)` tuple
    /// is seen and `Err(AxiamError::ReplayDetected)` on every subsequent
    /// attempt — decided by the UNIQUE index, not by a preceding read.
    fn insert_proof_jti(
        &self,
        tenant_id: Uuid,
        kind: ProofKind,
        scope: &str,
        jti: &str,
        expires_at: chrono::DateTime<chrono::Utc>,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Delete expired rows across all tenants. Returns the number deleted.
    ///
    /// A row is only useful until the credential it records could no longer be
    /// accepted anyway: past that point replaying it fails on `exp` (assertions)
    /// or `iat` freshness (DPoP proofs) without consulting this table at all.
    fn cleanup_expired_proofs(&self) -> impl Future<Output = AxiamResult<u64>> + Send;
}

/// Which proof-of-possession credential a replay row records.
///
/// An explicit discriminator rather than two tables because the two rows are
/// identical in shape and lifetime, and one table means one cleanup job and one
/// index to reason about. It is *not* merely cosmetic: without it, a client
/// whose `client_id` happened to equal some key's `jkt` would share a
/// uniqueness namespace with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofKind {
    /// RFC 7523 §2.2 `client_assertion`, scoped by `client_id`.
    ClientAssertion,
    /// RFC 9449 DPoP proof, scoped by the proof key's `jkt`.
    DpopProof,
    /// CIBA Core §7.1.1 signed authentication request (G-7, D-61), scoped by
    /// `client_id` — the request object's `iss`, for RFC 7523's reason.
    CibaRequestObject,
    /// A WebAuthn authentication ceremony's state token (item B of the 1.1.0
    /// atomicity audit), recorded when an assertion against it verifies and
    /// scoped by the ceremony (the token's `purpose`). The challenge travels in
    /// a stateless token, so without this one captured (token, assertion) pair
    /// signed in again for as long as the token lived, and two copies sent
    /// together each opened a session.
    WebauthnAssertion,
}

impl ProofKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientAssertion => "client_assertion",
            Self::DpopProof => "dpop_proof",
            Self::CibaRequestObject => "ciba_request_object",
            Self::WebauthnAssertion => "webauthn_assertion",
        }
    }
}

// ---------------------------------------------------------------------------
// PKI / Certificates
// ---------------------------------------------------------------------------

pub trait CaCertificateRepository: Send + Sync {
    fn create(
        &self,
        input: StoreCaCertificate,
    ) -> impl Future<Output = AxiamResult<CaCertificate>> + Send;
    fn get_by_id(
        &self,
        organization_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<CaCertificate>> + Send;
    fn revoke(
        &self,
        organization_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;
    fn list_by_organization(
        &self,
        organization_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<CaCertificate>>> + Send;
    /// The organization's own CAs and the signing CAs of `visible_tenants`,
    /// newest first.
    ///
    /// A row is returned when its `tenant_id` is unset (an organization CA) or
    /// is one of `visible_tenants`; `total` counts those rows, not the
    /// organization's. This is the list for a caller that may not read every
    /// tenant's signing CAs: an ordinary tenant principal passes its own
    /// tenant, an organization principal restricted to some tenants passes
    /// the ones it reaches. An empty slice yields the organization CAs alone.
    fn list_visible_to(
        &self,
        organization_id: Uuid,
        visible_tenants: &[Uuid],
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<CaCertificate>>> + Send;
    /// The signing CAs belonging to one tenant, newest first.
    ///
    /// Narrower than [`Self::list_by_organization`], which returns the
    /// organization's own CAs *and* every tenant's — the tenant view exists so
    /// a tenant page does not have to filter an organization-wide list it may
    /// not be entitled to read in full.
    fn list_by_tenant(
        &self,
        organization_id: Uuid,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<CaCertificate>>> + Send;
    /// Look up a CA certificate by its record ID without requiring the
    /// organization ID. Used internally by mTLS chain verification
    /// (SEC-024) where the issuer_ca_id is already known from the leaf cert.
    fn get_by_issuer_id(&self, id: Uuid)
    -> impl Future<Output = AxiamResult<CaCertificate>> + Send;

    /// Turn [`CaCertificate::mtls_trust_anchor`] on or off for one CA.
    ///
    /// `Conflict` when the CA is not flagged yet and the organization has
    /// [`MAX_MTLS_TRUST_ANCHORS_PER_ORGANIZATION`] flagged CAs in force. CAs
    /// that are flagged already stay flagged, however many they are.
    ///
    /// [`MAX_MTLS_TRUST_ANCHORS_PER_ORGANIZATION`]: crate::models::certificate::MAX_MTLS_TRUST_ANCHORS_PER_ORGANIZATION
    ///
    /// Takes effect at the server's next start — see the field's docs for why
    /// rustls cannot be told about a new anchor while it is listening.
    fn set_mtls_trust_anchor(
        &self,
        organization_id: Uuid,
        id: Uuid,
        enabled: bool,
    ) -> impl Future<Output = AxiamResult<CaCertificate>> + Send;

    /// Take, or extend, the lease under which a CA's key is moved to another
    /// custodian. One migration at a time: two of them work on the same copy at
    /// the target, and the one that fails would delete the other's.
    ///
    /// Answers the row as it is under the lease, or `None` when it was not
    /// taken: the CA does not exist, is not active, is not at `custody`, or
    /// another holder's lease has not expired. The database's clock decides.
    fn claim_custody_lease(
        &self,
        organization_id: Uuid,
        id: Uuid,
        custody: crate::ca_keys::CaKeyCustody,
        holder: Uuid,
        ttl: std::time::Duration,
    ) -> impl Future<Output = AxiamResult<Option<CaCertificate>>> + Send;

    /// Give a lease back. Nothing happens when `holder` does not have it.
    fn release_custody_lease(
        &self,
        organization_id: Uuid,
        id: Uuid,
        holder: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Record that a CA's signing key now lives with a different custodian.
    ///
    /// Writes only while the CA is still active, so a revocation that raced the
    /// move wins, and only while the row names `from` and `lease` holds the
    /// lease: a `Conflict` means nothing was written (H-055).
    ///
    /// The row is the authority on where a key is: the signing path asks the
    /// record, not the environment, which is what lets a deployment that adopts
    /// Vault keep issuing from the CAs it already had. Moving a key is therefore
    /// two acts — copy the material, then update this — and this is the second.
    ///
    /// `encrypted_private_key` is set to exactly what is passed, and it and
    /// `key_locator` are how a custodian says where the key went: a referencing
    /// custodian (Vault) supplies `key_locator` and no ciphertext, an inlining
    /// one (database) supplies ciphertext and no locator.
    ///
    /// Passing `None` for both is what clears a key out of the row, and is the
    /// right call when moving *into* Vault: a key copied into Vault and also
    /// left sealed in its row has not been moved out of the database at all, it
    /// has been duplicated, which is strictly worse than either state alone.
    /// But it is only right in that direction. This took an unconditional
    /// `encrypted_private_key = NONE` until a migration test drove the other
    /// one, where clearing the column is how the key gets destroyed: the
    /// database custodian has nowhere but this column to put it, so a move into
    /// database custody wrote `custody = database` with no key beside it and
    /// then released the source copy.
    fn update_key_custody(
        &self,
        organization_id: Uuid,
        id: Uuid,
        key_move: crate::models::certificate::CaKeyMove,
    ) -> impl Future<Output = AxiamResult<CaCertificate>> + Send;

    /// Every active CA flagged as an mTLS trust anchor, across all organizations.
    ///
    /// Deliberately **not** organization-scoped: there is one TLS listener per
    /// process and it presents one trust store to every client, so the question
    /// this answers is "what does this server trust", not "what does this
    /// organization trust". Read once at startup to build the client-CA bundle.
    ///
    /// Revoked and expired CAs are excluded. Trusting a revoked CA would let a
    /// certificate the operator has already disowned authenticate a client —
    /// the one outcome revocation exists to prevent.
    fn list_mtls_trust_anchors(
        &self,
    ) -> impl Future<Output = AxiamResult<Vec<CaCertificate>>> + Send;

    /// The revoked CAs `parent_ca_id` signed whose `notAfter` is later than
    /// `expiring_after` — the CA half of that CA's certificate revocation list
    /// (#565, T-102).
    ///
    /// The caller names the cut-off rather than the datastore's clock (#608):
    /// a list keeps an expired entry until a refresh epoch boundary, so that
    /// two replicas list the same entries and an entry leaves only when the
    /// list's `thisUpdate` moves forward (see `axiam_pki::crl`).
    ///
    /// Not organization-scoped: the parent is already resolved inside its
    /// organization by the caller, and a child always shares it.
    fn list_revoked_children(
        &self,
        parent_ca_id: Uuid,
        expiring_after: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<Vec<RevokedCertificate>>> + Send;

    /// The same set as [`Self::list_revoked_children`], without the
    /// certificates: what decides whether the parent's list changed (#607).
    fn list_revoked_children_stamps(
        &self,
        parent_ca_id: Uuid,
        expiring_after: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<Vec<RevocationStamp>>> + Send;

    /// Every CA record, in any organization and of any status, whose
    /// certificate has one of these SHA-256 fingerprints (R1W1-02).
    ///
    /// Not organization-scoped: it answers "whose CA is this?" for the
    /// certificates a client's TLS chain was verified through, so
    /// `tls_client_auth` can refuse a chain that runs through another
    /// organization's — or another tenant's — CA. One certificate may be
    /// recorded by more than one organization (each imported it), hence a list.
    fn list_by_fingerprints(
        &self,
        fingerprints: &[String],
    ) -> impl Future<Output = AxiamResult<Vec<CaCertificate>>> + Send;

    /// Revoked, not yet expired subordinate CAs whose revocation the parent's
    /// list in Vault does not have yet, whose turn has come at `now` (never
    /// attempted, or `vault_next_attempt_at` not after it), in the order the
    /// sweep takes them, at most `limit` (#612) — the CA rows'
    /// counterpart of [`CertificateRepository::list_due_vault_forwards`].
    ///
    /// A row qualifies when its **parent** is an active `vault_pki` CA (Vault
    /// signed it, so Vault's list for the parent must name it) and the row
    /// itself was signed there: custody `vault_pki` (generated through the
    /// parent) or `external` (a caller's CSR the parent signed). A `database`
    /// or `vault` CA under a `vault_pki` parent was signed in AXIAM before the
    /// parent's key moved into Vault, which therefore never recorded it.
    /// Across organizations: the sweep is deployment-wide.
    fn list_due_vault_forwards(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> impl Future<Output = AxiamResult<Vec<CaVaultForwardCandidate>>> + Send;

    /// Claim a pending CA revocation for one attempt (#612), on the terms of
    /// [`CertificateRepository::claim_vault_forward`]: `true` for the one
    /// caller whose conditional write of `vault_next_attempt_at` matched.
    fn claim_vault_forward(
        &self,
        organization_id: Uuid,
        id: Uuid,
        seen_next_attempt_at: Option<DateTime<Utc>>,
        lease_until: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// Record that Vault refused a claimed CA row (#612), on the terms of
    /// [`CertificateRepository::record_vault_forward_failure`]: written only
    /// while the row still holds `claimed_until`, the lease this caller's
    /// claim wrote.
    fn record_vault_forward_failure(
        &self,
        organization_id: Uuid,
        id: Uuid,
        claimed_until: DateTime<Utc>,
        attempts: u32,
        next_attempt_at: DateTime<Utc>,
        error: &str,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// How many pending CA revocations have failed at least `min_attempts`
    /// times (#612): counted with the leaves' in `vault_revocation_failing`.
    fn count_vault_forwards_failing(
        &self,
        min_attempts: u32,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Record that Vault has accepted a revoked CA's revocation onto its
    /// parent's list (`vault_revoked_at`, schema v96; #612). The first
    /// forwarding's time stands. `NotFound` for a CA that is not revoked or
    /// not the organization's.
    fn mark_revocation_forwarded(
        &self,
        organization_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;
}

pub trait CertificateRepository: Send + Sync {
    fn create(
        &self,
        input: StoreCertificate,
    ) -> impl Future<Output = AxiamResult<Certificate>> + Send;
    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<Certificate>> + Send;
    fn get_by_fingerprint(
        &self,
        tenant_id: Uuid,
        fingerprint: &str,
    ) -> impl Future<Output = AxiamResult<Certificate>> + Send;
    fn get_by_fingerprint_global(
        &self,
        fingerprint: &str,
    ) -> impl Future<Output = AxiamResult<Certificate>> + Send;
    /// Mark a certificate revoked, recording when (#565): the first revocation
    /// date stands, so revoking an already-revoked certificate changes nothing
    /// its revocation list says.
    fn revoke(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;

    /// The revoked leaves `issuer_ca_id` signed whose `notAfter` is later than
    /// `expiring_after`, in every tenant — the leaf half of that CA's
    /// certificate revocation list (#565, T-102). The caller names the cut-off
    /// (#608), as for [`CaCertificateRepository::list_revoked_children`].
    ///
    /// Across tenants on purpose: a CRL belongs to its issuer, not to a tenant,
    /// and an organization CA's leaves may be recorded under more than one.
    fn list_revoked_by_issuer(
        &self,
        issuer_ca_id: Uuid,
        expiring_after: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<Vec<RevokedCertificate>>> + Send;

    /// The same set as [`Self::list_revoked_by_issuer`], without the
    /// certificates: what decides whether the issuer's list changed (#607).
    fn list_revocation_stamps_by_issuer(
        &self,
        issuer_ca_id: Uuid,
        expiring_after: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<Vec<RevocationStamp>>> + Send;

    /// Revoked, not yet expired leaves of an **active `vault_pki` CA** whose
    /// revocation Vault has not yet been told of, in the order the sweep takes
    /// them (a row never attempted first, then by `vault_next_attempt_at`, then
    /// oldest revocation), at most `limit` (T-470) — *whether or not* a row's
    /// backoff has run out: this is "what is pending", and
    /// [`Self::list_due_vault_forwards`] is "what is due".
    ///
    /// Vault signs such a CA's list, not AXIAM, so a revocation reaches it only
    /// by being forwarded; the cleanup sweep forwards the ones a revoke request
    /// could not, and the revocations that never went through one (a directory
    /// deprovisioning revokes in bulk). Across tenants: the sweep is
    /// deployment-wide. A revoked CA's leaves are left out, since revoking the
    /// CA removed its issuer from Vault.
    fn list_unforwarded_revocations(
        &self,
        limit: u32,
    ) -> impl Future<Output = AxiamResult<Vec<Certificate>>> + Send;

    /// The rows [`Self::list_unforwarded_revocations`] names whose turn has
    /// come at `now` — never attempted, or `vault_next_attempt_at` not after
    /// `now` — in the order the sweep takes them, at most `limit` (#603).
    ///
    /// A row Vault refused is out of this list until its backoff runs out, so
    /// a hundred permanently refused rows no longer hold every later one back,
    /// and a row another replica claimed is out of it for the length of the
    /// lease.
    fn list_due_vault_forwards(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> impl Future<Output = AxiamResult<Vec<VaultForwardCandidate>>> + Send;

    /// Claim a pending revocation for one attempt (#603): a conditional write
    /// that sets `vault_next_attempt_at` to `lease_until` **only if** it still
    /// holds `seen_next_attempt_at` (the value [`Self::list_due_vault_forwards`]
    /// read, `None` for a row never attempted) and the row is still unforwarded.
    /// `true` for the one caller whose write matched; of two concurrent claims
    /// of one row exactly one gets `true`.
    ///
    /// A claimant that dies leaves the lease to run out, after which the row is
    /// due again; nothing is counted against the row for that.
    fn claim_vault_forward(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        seen_next_attempt_at: Option<DateTime<Utc>>,
        lease_until: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// Record that Vault refused a claimed row: its failed-attempt count
    /// (`attempts`, including this one), the sanitised `error` (stored
    /// truncated — a status and a short message, never a token or a response
    /// body) and when it is next due (#603). A row already forwarded is left
    /// alone.
    ///
    /// Conditional on the claim it follows (R101W1-09 (d)): written only while
    /// the row's `vault_next_attempt_at` is still `claimed_until`, the
    /// `lease_until` this caller's [`Self::claim_vault_forward`] wrote. An
    /// attempt that outlived its lease, the row since claimed by another
    /// replica, writes nothing, so it can neither move the new holder's lease
    /// nor overwrite the count and reason that holder records. `true` when the
    /// record was written.
    fn record_vault_forward_failure(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        claimed_until: DateTime<Utc>,
        attempts: u32,
        next_attempt_at: DateTime<Utc>,
        error: &str,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// How many unforwarded revocations of an active `vault_pki` CA have
    /// failed at least `min_attempts` times (#603): the rows the sweep has all
    /// but given up on, which `/health/jobs` reports as its own job.
    fn count_vault_forwards_failing(
        &self,
        min_attempts: u32,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Revoke every certificate of `tenant_id` that is not revoked and not yet
    /// expired, recording when, and return the certificates this revoked
    /// (R1W1-01).
    ///
    /// What deleting a tenant does to its certificates: a deleted tenant's
    /// leaves are disowned, so they go on their issuers' revocation lists
    /// rather than staying valid to every relying party outside AXIAM until
    /// they expire. Returned so the caller can forward the `vault_pki` ones to
    /// Vault, as [`Self::revoke`]'s caller does; the cleanup job's sweep
    /// forwards whatever it could not.
    fn revoke_all_for_tenant(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Certificate>>> + Send;

    /// Record that the custodian that signed a revoked certificate has the
    /// revocation too (`vault_revoked_at`, T-470), which takes it out of
    /// [`Self::list_unforwarded_revocations`].
    fn mark_revocation_forwarded(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Revoke every **active `User`-type certificate** that belongs to
    /// `user_id`, recording when, and return how many were revoked (G-3,
    /// T23.3.3, D-28; #533).
    ///
    /// "Belongs to" is, first, the binding: a certificate whose
    /// [`Certificate::user_id`] is `user_id` (set at issuance since schema
    /// v98). A row whose `user_id` is NONE — every certificate issued before
    /// v98, and a `User` certificate issued without one — falls back to the
    /// convention that was all there was before: its `metadata.user_id` naming
    /// the account, or its subject common name equal, ignoring case, to the
    /// account's `username` or `email`. A row bound to **another** account is
    /// never matched by the convention, whatever its common name says. Only
    /// `User`-type, still-active certificates of the tenant are considered.
    ///
    /// The common-name match is bounded twice (R101W1-01), because a folded
    /// name is evidence only when nobody else could own it — deletion and the
    /// self-service erasure revoke irreversibly, and usernames and emails are
    /// unique only case-sensitively:
    ///
    /// * only a row **created at or after** `user_created_at` (the account's
    ///   own `created_at`) matches by name: a certificate issued before the
    ///   account existed was not issued for it;
    /// * a name that **another account** of the tenant also holds, ignoring
    ///   case, in either column and in any status (the rule of
    ///   [`UserRepository::find_identity_collision`]), is dropped: an
    ///   ambiguous name matches nothing.
    ///
    /// The binding and the `metadata.user_id` match (a random id the issuer
    /// wrote, which nobody can be named after) are not bounded.
    ///
    /// What linking an account to its directory entry, an administrator's
    /// deletion and the Art. 17 erasure call. Each revoked row carries
    /// `revoked_at`, so it is on its issuer's revocation list, and
    /// `vault_revoked_at` NONE, so the cleanup job's `vault_revocation` sweep
    /// forwards it when its issuer's key is held by `vault_pki` (T-470). The
    /// caller passes the account's names as they are **before** any erasure
    /// overwrites them, and its `created_at`.
    ///
    /// Required, with no default, for the reason
    /// [`WebauthnCredentialRepository::delete_by_user`] gives: a default of
    /// "zero revoked" would make every double silently not revoke.
    fn revoke_user_certificates(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        username: &str,
        email: &str,
        user_created_at: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Clear the free-form `metadata` (set it to `{}`) of every `User`-type
    /// certificate that belongs to `user_id`, in **any** status, and return how
    /// many rows it matched (R101W1-05, #618) — the Art. 17 purge's scrub of
    /// what the revocation list does not need.
    ///
    /// Matches exactly the rows [`Self::revoke_user_certificates`] matches —
    /// the binding, then the convention with its two bounds — except that it
    /// does not require the row to be active, so a certificate an operator had
    /// revoked before the erasure is scrubbed too. Rows are kept, with their
    /// PEM, `subject`, `user_id` and `revoked_at`: the revocation list is
    /// computed from them. A row whose `metadata` is already empty is not
    /// written (and not counted), which makes a retried purge a no-op.
    ///
    /// Called **after** `revoke_user_certificates` and before the account's
    /// names are overwritten, for the same reason that is: the convention
    /// reads them, and `metadata.user_id` is one of the things it reads, which
    /// this call removes.
    ///
    /// Required, with no default, for the reason `revoke_user_certificates` is.
    fn clear_user_certificates_metadata(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        username: &str,
        email: &str,
        user_created_at: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Delete up to `limit` certificate rows of **live** tenants whose
    /// `notAfter` passed more than eight days ago, in any status, and return
    /// how many *this call* removed (R101W1-05, #618).
    ///
    /// The retention end of a certificate row. A revoked row is the evidence
    /// its issuer's revocation list is computed from, and a list keeps an
    /// expired entry for at most seven days (`axiam_pki::crl`, #608); the
    /// eighth day is the margin for the datastore's clock against the
    /// replicas'. Past it no list names the row and no relying party can need
    /// it, so the CRL is the same with the row as without. An expired
    /// certificate that was never revoked is on no list and goes with them.
    /// A row's `cert_bound_to` edge goes with it.
    ///
    /// "Live" is a tenant row without a `deleted_at`: a deleted tenant's rows
    /// belong to the tenant purge, which keeps them for the same eight days and
    /// whose orphan scan then removes them. Touches no audit row.
    ///
    /// Bounded by `limit` so one pass cannot hold a long write; the caller
    /// repeats while a full batch comes back. Safe for two replicas at once:
    /// deleting a row the other has just deleted removes nothing and counts
    /// nothing.
    fn delete_past_retention(&self, limit: u32) -> impl Future<Output = AxiamResult<u64>> + Send;
    fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<Certificate>>> + Send;
    fn bind_to_service_account(
        &self,
        tenant_id: Uuid,
        cert_id: Uuid,
        sa_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;
    /// The service account each of `cert_ids` is bound to, for those that are
    /// bound at all.
    ///
    /// The bulk form of [`Self::get_bound_service_account`], and the reason it
    /// exists is a list page: whether a certificate is bound is a graph edge,
    /// not a column, so a page of fifty certificates asking one at a time is
    /// fifty round trips. That cost is why the admin UI showed the binding
    /// nowhere at all, which in turn is why it was "almost impossible to
    /// understand if a certificate was bound to the service account or not".
    ///
    /// Certificates with no binding are simply absent from the map rather than
    /// present with a `None`, so a caller iterates what it got.
    fn bound_service_accounts(
        &self,
        cert_ids: &[Uuid],
    ) -> impl Future<Output = AxiamResult<std::collections::HashMap<Uuid, Uuid>>> + Send;

    fn get_bound_service_account(
        &self,
        cert_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<Uuid>>> + Send;
}

// ---------------------------------------------------------------------------
// Reactors (tenant-scoped) — X1
// ---------------------------------------------------------------------------

pub trait ReactorRepository: Send + Sync {
    fn create(&self, input: CreateReactor) -> impl Future<Output = AxiamResult<Reactor>> + Send;
    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<Reactor>> + Send;
    /// Apply `input` to the registration the caller read as `seen`, if nobody
    /// has changed it since.
    ///
    /// The rules for a registration ([`require_dispatched_mode`],
    /// [`validate_registration`]) hold for the merged result, so the caller
    /// checks them on `seen` and `input` together. `None` means that `seen` is
    /// out of date, or the registration is gone: read it and check again
    /// (TA-27, #1123).
    ///
    /// [`require_dispatched_mode`]: crate::models::reactor::require_dispatched_mode
    /// [`validate_registration`]: crate::models::reactor::validate_registration
    fn update(
        &self,
        seen: &Reactor,
        input: UpdateReactor,
    ) -> impl Future<Output = AxiamResult<Option<Reactor>>> + Send;
    fn delete(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
    fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<Reactor>>> + Send;

    /// Every ENABLED reactor in the tenant subscribed to `event`, ordered by
    /// `priority` ascending then `id`, which is the order interceptors run in.
    ///
    /// The secondary sort on `id` is not cosmetic: two reactors at the same
    /// priority would otherwise chain in whatever order the storage engine
    /// returned them, so the same rule set could produce different tokens on
    /// different replicas. A total order makes the chain reproducible.
    fn get_enabled_by_event(
        &self,
        tenant_id: Uuid,
        event: &str,
    ) -> impl Future<Output = AxiamResult<Vec<Reactor>>> + Send;

    /// Record that a reactor consumed from its queue.
    ///
    /// Separated from `update` because it is written on the *consumer's*
    /// heartbeat rather than by an administrator, and it must not bump
    /// `updated_at` — an operator reading "last modified" wants the last
    /// configuration change, not the last heartbeat.
    fn touch_last_seen(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// How many reactor registrations are **enabled**, counted across *all*
    /// tenants.
    ///
    /// The one deployment-wide question the minimal (broker-less) profile asks
    /// at boot (G-8, D-59): an enabled `fail_closed` reactor with no transport
    /// would deny logins in every tenant that registered one, so the server
    /// refuses to start while the answer is not zero. Deliberately not
    /// tenant-scoped, and deliberately a count rather than a listing — it is
    /// read once, by the composition root, never by a request.
    ///
    /// Required, with no provided default: a default that answered zero would
    /// compile everywhere and make every test double say "no reactors" without
    /// having been asked.
    fn count_enabled(&self) -> impl Future<Output = AxiamResult<u64>> + Send;
}

// ---------------------------------------------------------------------------
// Webhooks (tenant-scoped)
// ---------------------------------------------------------------------------

pub trait WebhookRepository: Send + Sync {
    fn create(&self, input: CreateWebhook) -> impl Future<Output = AxiamResult<Webhook>> + Send;
    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<Webhook>> + Send;
    /// Update a webhook. A new secret keeps the one it replaces as the previous
    /// secret for `secret_grace_secs`, in the one statement that writes it
    /// (CA-08). `Conflict` when `expected_secret` is given and is no longer the
    /// stored one; nothing is written then.
    fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdateWebhook,
    ) -> impl Future<Output = AxiamResult<Webhook>> + Send;
    fn delete(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
    fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<Webhook>>> + Send;
    /// Get all enabled webhooks subscribed to a given event type.
    fn get_by_event(
        &self,
        tenant_id: Uuid,
        event_type: &str,
    ) -> impl Future<Output = AxiamResult<Vec<Webhook>>> + Send;
    /// Delete the previous secrets whose grace window ended at or before `now`,
    /// in every tenant; returns how many webhooks held one. Housekeeping: a
    /// delivery reads the end of the window itself.
    fn clear_expired_previous_secrets(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;
}

// ---------------------------------------------------------------------------
// Notification Rules (tenant-scoped)
// ---------------------------------------------------------------------------

pub trait NotificationRuleRepository: Send + Sync {
    fn create(
        &self,
        input: CreateNotificationRule,
    ) -> impl Future<Output = AxiamResult<NotificationRule>> + Send;
    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<NotificationRule>> + Send;
    fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdateNotificationRule,
    ) -> impl Future<Output = AxiamResult<NotificationRule>> + Send;
    fn delete(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
    fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<NotificationRule>>> + Send;
    /// Get all enabled rules subscribed to a given event type.
    fn get_by_event(
        &self,
        tenant_id: Uuid,
        event_type: &str,
    ) -> impl Future<Output = AxiamResult<Vec<NotificationRule>>> + Send;

    /// Get all enabled rules matching any of the given event types.
    ///
    /// This is the batched variant of [`get_by_event`] — it issues a
    /// single query instead of one per event type, avoiding N+1.
    fn get_by_events(
        &self,
        tenant_id: Uuid,
        event_types: &[String],
    ) -> impl Future<Output = AxiamResult<Vec<NotificationRule>>> + Send;
}

/// The notification windows of the rules (#551, T-117): one row per
/// `(tenant, rule, event)`, so that a rule mails each recipient once per
/// window for an event an attacker can raise at will, on any replica.
pub trait NotificationWindowRepository: Send + Sync {
    /// Claim the window of `(tenant_id, rule_id, event)` at `now`, atomically.
    ///
    /// When no window is open — none yet, or the last was opened at least
    /// `window_secs` before `now` — this event opens one:
    /// [`NotificationWindowClaim::Opened`], carrying how many events the
    /// previous window counted. Otherwise the event is counted in the open
    /// window: [`NotificationWindowClaim::Counted`]. The window's start is the
    /// precondition of the write (the `claim_failure_notification` pattern,
    /// D-73), so of two concurrent claimants exactly one opens it.
    ///
    /// A claim that keeps losing a write conflict gives up after a few attempts
    /// and writes nothing: [`NotificationWindowClaim::Contended`]. It runs on
    /// the notification path of every replica, and waiting out a contended row
    /// there is what let one tenant's burst slow every replica (R1W2-01).
    fn claim(
        &self,
        tenant_id: Uuid,
        rule_id: Uuid,
        event: &str,
        now: DateTime<Utc>,
        window_secs: i64,
    ) -> impl Future<Output = AxiamResult<NotificationWindowClaim>> + Send;

    /// Add `count` events, counted by a replica in memory and not yet written,
    /// to the window of `(tenant_id, rule_id, event)` as it stands: the next
    /// claim that opens a window carries them in its `suppressed` count. A
    /// window that no longer exists (its rule was deleted) takes nothing.
    fn add_uncounted(
        &self,
        tenant_id: Uuid,
        rule_id: Uuid,
        event: &str,
        count: u64,
    ) -> impl Future<Output = AxiamResult<()>> + Send;
}

// ---------------------------------------------------------------------------
// PGP Keys (tenant-scoped)
// ---------------------------------------------------------------------------

pub trait PgpKeyRepository: Send + Sync {
    fn create(&self, input: StorePgpKey) -> impl Future<Output = AxiamResult<PgpKey>> + Send;
    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<PgpKey>> + Send;
    /// Returns the active AuditSigning key for a tenant.
    fn get_signing_key(&self, tenant_id: Uuid) -> impl Future<Output = AxiamResult<PgpKey>> + Send;
    fn revoke(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
    fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<PgpKey>>> + Send;
}

// ---------------------------------------------------------------------------
// Password History (tenant-scoped)
// ---------------------------------------------------------------------------

pub trait PasswordHistoryRepository: Send + Sync {
    /// Store a new password hash in history.
    fn create(
        &self,
        input: CreatePasswordHistoryEntry,
    ) -> impl Future<Output = AxiamResult<PasswordHistoryEntry>> + Send;

    /// Get the last N password hashes for a user (most recent first).
    fn get_recent(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        count: u32,
    ) -> impl Future<Output = AxiamResult<Vec<PasswordHistoryEntry>>> + Send;

    /// Prune old history entries, keeping only the most recent `keep_count`.
    fn prune(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        keep_count: u32,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;
}

// ---------------------------------------------------------------------------
// OPAQUE credentials (tenant scope)
// ---------------------------------------------------------------------------

/// Repository for OPAQUE (RFC 9807) registration records.
///
/// One row per user at most. A record is written only where the plaintext
/// password is legitimately in hand on the *client* (registration, an
/// authenticated password change, reset completion), so `upsert` replaces
/// rather than versions: keeping historical records would keep historical
/// passwords attackable for no operational benefit.
pub trait OpaqueCredentialRepository: Send + Sync {
    /// Create or replace the registration record for a user.
    fn upsert(
        &self,
        input: CreateOpaqueCredential,
    ) -> impl Future<Output = AxiamResult<OpaqueCredential>> + Send;

    /// Fetch a user's record. `NotFound` means the user has never set a
    /// password under an OPAQUE-enabled policy — which is a normal state, not
    /// an error, and callers must treat it as "fall back to password login"
    /// rather than as a failure.
    ///
    /// Note for callers on the login path: `NotFound` must **not** short-circuit
    /// into a distinguishable response. The protocol engine has a decoy path
    /// for exactly this case, and skipping it reintroduces the enumeration
    /// oracle the whole design avoids.
    fn get_by_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<OpaqueCredential>> + Send;

    /// Remove a user's record — used by account deletion and by an admin
    /// forcing a user back onto password login.
    fn delete_for_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// Count users in a tenant that have a record. Backs the admin-facing
    /// OPAQUE coverage figure, which is what tells an operator whether
    /// [`OpaqueMode::Required`] would strand anyone.
    ///
    /// [`OpaqueMode::Required`]: crate::models::opaque::OpaqueMode::Required
    fn count_for_tenant(&self, tenant_id: Uuid) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Count the tenant's **active** users that have no registration record.
    ///
    /// The number of people [`OpaqueMode::Required`] would lock out if it were
    /// switched on right now, and the reason it is refused while any remain.
    /// Nobody can be enrolled retroactively — a record can only be built by a
    /// client that holds the plaintext password — so the mode is a one-way door
    /// for every account on the wrong side of it, up to and including the only
    /// administrator.
    ///
    /// Counted rather than derived from [`Self::count_for_tenant`] against a
    /// user total: a record belonging to a since-deactivated user would make the
    /// two totals agree while an active user was still stranded, which is
    /// precisely the case that matters.
    ///
    /// [`OpaqueMode::Required`]: crate::models::opaque::OpaqueMode::Required
    ///
    /// Defaults to zero — "nobody is stranded" — for test doubles that never
    /// exercise the coverage gate. The gate itself only ever runs against the
    /// real repository, where the count is computed.
    fn count_active_users_without_credential(
        &self,
        _tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send {
        async { Ok(0) }
    }
}

// ---------------------------------------------------------------------------
// OPAQUE server key material (tenant scope)
// ---------------------------------------------------------------------------

/// Repository for per-tenant OPAQUE server key material.
///
/// There is no `update` and no `delete` on purpose. The stored `ServerSetup`
/// carries the OPRF seed that every one of the tenant's registration records
/// was sealed against, so replacing it invalidates all of them at once and
/// removing it locks the tenant out. Both are recoverable only by a
/// tenant-wide password reset, which is not an operation a repository method
/// should make one call away.
pub trait OpaqueServerSetupRepository: Send + Sync {
    /// Fetch a tenant's key material for a suite. `NotFound` means the tenant
    /// has never had OPAQUE enabled.
    fn get(
        &self,
        tenant_id: Uuid,
        suite: OpaqueSuite,
    ) -> impl Future<Output = AxiamResult<OpaqueServerSetup>> + Send;

    /// Fetch a tenant's key material, creating it on first use.
    ///
    /// Idempotent under concurrency: two simultaneous first logins must end up
    /// agreeing on one setup, because a tenant whose seed depended on which
    /// request won a race would have records that only sometimes open.
    fn get_or_create(
        &self,
        input: OpaqueServerSetup,
    ) -> impl Future<Output = AxiamResult<OpaqueServerSetup>> + Send;
}

// ---------------------------------------------------------------------------
// Security Settings (org/tenant scope)
// ---------------------------------------------------------------------------

pub trait SettingsRepository: Send + Sync {
    /// Get organization-level settings (returns system defaults if none set).
    fn get_org_settings(
        &self,
        org_id: Uuid,
    ) -> impl Future<Output = AxiamResult<SecuritySettings>> + Send;

    /// Set (create or replace) organization-level settings.
    fn set_org_settings(
        &self,
        org_id: Uuid,
        input: SetOrgSettings,
    ) -> impl Future<Output = AxiamResult<SecuritySettings>> + Send;

    /// Get tenant-level overrides (only fields that differ from org).
    fn get_tenant_override(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<TenantSettingsOverride>>> + Send;

    /// Set tenant-level overrides.
    fn set_tenant_override(
        &self,
        tenant_id: Uuid,
        input: SetTenantOverride,
    ) -> impl Future<Output = AxiamResult<TenantSettingsOverride>> + Send;

    /// Store a fully merged, pre-validated tenant settings row.
    ///
    /// Used by the API layer after performing inheritance validation.
    /// The caller is responsible for merging org baseline + overrides
    /// and validating constraints before calling this method.
    fn store_effective_tenant_settings(
        &self,
        tenant_id: Uuid,
        settings: SecuritySettings,
    ) -> impl Future<Output = AxiamResult<SecuritySettings>> + Send;

    /// Delete all tenant-level overrides (revert to org baseline).
    fn delete_tenant_override(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Get the effective (merged) settings for a tenant.
    fn get_effective_settings(
        &self,
        org_id: Uuid,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<SecuritySettings>> + Send;
}

// ---------------------------------------------------------------------------
// Email Configuration (org/tenant scope)
// ---------------------------------------------------------------------------

pub trait EmailConfigRepository: Send + Sync {
    /// Get org-level email config (returns None if not configured).
    fn get_org_config(
        &self,
        org_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<EmailConfig>>> + Send;

    /// Set (create or replace) org-level email config.
    fn set_org_config(
        &self,
        org_id: Uuid,
        input: SetOrgEmailConfig,
    ) -> impl Future<Output = AxiamResult<EmailConfig>> + Send;

    /// Delete the org-level email config (D-13).
    ///
    /// Note (D-13-org-delete-orphaning): this does NOT cascade-delete tenant
    /// overrides that depend on this org baseline. After deletion,
    /// `get_effective_config` returns `None` for tenants without a full
    /// override of their own, which surfaces as a clear "no email config"
    /// condition at send time rather than silently sending broken mail.
    fn delete_org_config(&self, org_id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Get tenant-level overrides.
    fn get_tenant_override(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<EmailConfigOverride>>> + Send;

    /// Set tenant-level overrides.
    fn set_tenant_override(
        &self,
        tenant_id: Uuid,
        input: SetTenantEmailOverride,
    ) -> impl Future<Output = AxiamResult<EmailConfigOverride>> + Send;

    /// Delete all tenant-level overrides (revert to org config).
    fn delete_tenant_override(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Get the effective (merged) email config for a tenant.
    fn get_effective_config(
        &self,
        org_id: Uuid,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<EmailConfig>>> + Send;
}

// ---------------------------------------------------------------------------
// Directory (LDAP / Active Directory) configuration — one per tenant (G-3)
// ---------------------------------------------------------------------------

/// Storage for a tenant's directory configuration.
///
/// The bind secret is encrypted at rest under the key the secret provider
/// holds as `directory_encryption_key` (decision D-15). That key is optional:
/// an implementation built without it **fails closed** on every method that
/// needs it (`create`, `update` and `decrypt_bind_secret`) with an error naming
/// the key, and still serves the methods that do not (`get_by_tenant`,
/// `delete`, `list_enabled`).
pub trait DirectoryConfigRepository: Send + Sync {
    /// Create the tenant's configuration, encrypting `input.bind_secret`.
    ///
    /// Fails with `Validation` when the secret is absent, with `AlreadyExists`
    /// when the tenant already has a configuration, and with `Validation`
    /// (naming the key) when no encryption key is configured. Callers validate the values first
    /// (`axiam-directory::config::validate`); the repository does not.
    fn create(
        &self,
        input: NewDirectoryConfig,
    ) -> impl Future<Output = AxiamResult<DirectoryConfig>> + Send;

    /// Replace the non-secret fields of the tenant's configuration.
    ///
    /// `input.bind_secret == None` keeps the stored secret and its nonce;
    /// `Some` encrypts the new one under a fresh nonce. `NotFound` when the
    /// tenant has no configuration.
    ///
    /// **A kept secret keeps its connection** (F4 P23W2-01): with
    /// `bind_secret == None`, an update whose `url`, `start_tls`, `bind_dn` or
    /// `trust_anchors_pem` differs from the stored value is refused with
    /// `Validation` and changes nothing, so the write-only secret can never be
    /// redirected to a server it was not entered for.
    fn update(
        &self,
        input: NewDirectoryConfig,
    ) -> impl Future<Output = AxiamResult<DirectoryConfig>> + Send;

    /// The tenant's configuration, **without** the secret, or `None`.
    fn get_by_tenant(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<DirectoryConfig>>> + Send;

    /// The only path to the plaintext bind secret, for the bind path.
    ///
    /// `NotFound` when the tenant has no configuration; `ServiceUnavailable`
    /// (naming the key) when no encryption key is configured.
    fn decrypt_bind_secret(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Zeroizing<String>>> + Send;

    /// Delete the tenant's configuration. Succeeds when there is none.
    fn delete(&self, tenant_id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Every enabled configuration across all tenants, for the sync job.
    fn list_enabled(&self) -> impl Future<Output = AxiamResult<Vec<DirectoryConfig>>> + Send;
}

/// Storage for what the directory sync job remembers about a tenant between
/// runs (G-3, T23.3.5, D-31): one row per tenant, deleted with the tenant.
pub trait DirectorySyncStateRepository: Send + Sync {
    /// The tenant's state, or `None` when it has never been synced.
    fn get(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<DirectorySyncState>>> + Send;

    /// Replace the tenant's state (creating it on the first run).
    fn save(&self, state: &DirectorySyncState) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Delete the tenant's state. Succeeds when there is none.
    fn delete(&self, tenant_id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
}

// ---------------------------------------------------------------------------
// SAML service-provider registry (tenant-scoped) (G-2)
// ---------------------------------------------------------------------------

/// Storage for the SAML service providers a tenant has registered.
///
/// Every method takes the `tenant_id` and no row of another tenant is ever
/// visible: a `get`, `update` or `delete` for an id that belongs to a different
/// tenant answers `NotFound`, exactly as for an id that does not exist.
/// `(tenant_id, entity_id)` is unique in the datastore.
///
/// The repository does **not** validate the input. The rules (ACS allow-list,
/// certificates, attribute mappings) live in
/// `axiam_federation::saml_sp::validate_saml_service_provider`, which needs URL
/// and X.509 parsing that this layer does not carry; callers run it first, as
/// they do for the directory configuration.
pub trait SamlServiceProviderRepository: Send + Sync {
    /// Register a service provider. `AlreadyExists` when the tenant already
    /// has one with this `entity_id`.
    fn create(
        &self,
        tenant_id: Uuid,
        input: SamlServiceProviderInput,
    ) -> impl Future<Output = AxiamResult<SamlServiceProvider>> + Send;

    /// One service provider by id. `NotFound` when it does not exist in this
    /// tenant.
    fn get(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<SamlServiceProvider>> + Send;

    /// The tenant's service provider with this `entity_id`, or `None`. The
    /// SSO endpoint's lookup: an `AuthnRequest` names its issuer by entity id.
    fn get_by_entity_id(
        &self,
        tenant_id: Uuid,
        entity_id: &str,
    ) -> impl Future<Output = AxiamResult<Option<SamlServiceProvider>>> + Send;

    /// Every service provider of the tenant, oldest first.
    fn list(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<SamlServiceProvider>>> + Send;

    /// One page of the tenant's service providers, oldest first, narrowed by
    /// [`Pagination::search`] over `display_name`, `entity_id` and the record id
    /// **before** `offset`/`limit` (`total` counts matches, not rows).
    fn list_page(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<SamlServiceProvider>>> + Send;

    /// Which of `groups` are **not** groups of this tenant, in the order given
    /// and without duplicates. Empty means every one is. The registry's
    /// `allowed_groups` write-time rule (D-42) asks this; the repository does
    /// not enforce it on `create`/`update`.
    fn groups_outside_tenant(
        &self,
        tenant_id: Uuid,
        groups: &[Uuid],
    ) -> impl Future<Output = AxiamResult<Vec<Uuid>>> + Send;

    /// Replace a service provider's configuration (a full replacement, not a
    /// patch). `NotFound` when it does not exist in this tenant;
    /// `AlreadyExists` when the new `entity_id` is another SP's.
    fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: SamlServiceProviderInput,
    ) -> impl Future<Output = AxiamResult<SamlServiceProvider>> + Send;

    /// Remove a service provider **and everything the datastore holds for it**,
    /// in one transaction (T-366): its pending `AuthnRequest`s and the
    /// `saml_sp_session` rows D-37 keeps per SP (T23.2.4). `NotFound` when it
    /// does not exist in this tenant.
    fn delete(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
}

// ---------------------------------------------------------------------------
// SSF streams (tenant-scoped) (G-5, T23.5.2)
// ---------------------------------------------------------------------------

/// Storage for the Shared Signals Framework stream registry; see
/// [`crate::models::ssf`].
///
/// Every method but [`Self::create`]'s audience check is tenant-scoped: a
/// stream of another tenant is not found, exactly as one that does not exist.
/// The repository does not validate values (that is `axiam_oauth2::ssf`'s);
/// it enforces only what needs the datastore — the deployment-wide audience
/// uniqueness — and it seals the push `Authorization` header.
pub trait SsfStreamRepository: Send + Sync {
    /// Register a stream. `AlreadyExists` when **any** tenant's stream already
    /// uses this audience (D-47).
    fn create(
        &self,
        input: crate::models::ssf::NewSsfStream,
    ) -> impl Future<Output = AxiamResult<crate::models::ssf::SsfStream>> + Send;

    /// One stream. `NotFound` when it does not exist in this tenant.
    fn get(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<crate::models::ssf::SsfStream>> + Send;

    /// One page of the tenant's streams, oldest first, narrowed by
    /// [`Pagination::search`] over `audience`, `receiver_client_id`,
    /// `description` and the id before `offset`/`limit`.
    fn list_page(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<crate::models::ssf::SsfStream>>> + Send;

    /// The tenant's streams bound to one receiver client, oldest first.
    fn list_for_receiver(
        &self,
        tenant_id: Uuid,
        receiver_client_id: &str,
    ) -> impl Future<Output = AxiamResult<Vec<crate::models::ssf::SsfStream>>> + Send;

    /// The tenant's streams that would carry `event` now: not `disabled`, and
    /// the event both allowed and requested. What an event source iterates
    /// (T23.5.3); a `paused` stream is included because its events are held.
    fn list_for_event(
        &self,
        tenant_id: Uuid,
        event: crate::models::ssf::SsfEventType,
    ) -> impl Future<Output = AxiamResult<Vec<crate::models::ssf::SsfStream>>> + Send;

    /// Replace a stream's configuration. `NotFound` when it does not exist in
    /// this tenant; `AlreadyExists` when the new audience is another stream's.
    fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        update: crate::models::ssf::SsfStreamUpdate,
    ) -> impl Future<Output = AxiamResult<crate::models::ssf::SsfStream>> + Send;

    /// Record a verification request at `now` **if** the last one was at least
    /// `min_interval_secs` ago, atomically. `false` means too soon (`429`).
    /// `NotFound` when the stream does not exist in this tenant.
    fn claim_verification(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        now: DateTime<Utc>,
        min_interval_secs: i64,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// The stored push `Authorization` header in plaintext, or `None` when the
    /// stream has none. **The single path to the plaintext**; only the push
    /// deliverer calls it. `NotFound` when the stream does not exist in this
    /// tenant.
    fn decrypt_authorization_header(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<Zeroizing<String>>>> + Send;

    /// Remove a stream **and its poll buffer**, in one transaction. `NotFound`
    /// when it does not exist in this tenant.
    fn delete(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
}

// ---------------------------------------------------------------------------
// SSF event buffer (tenant-scoped) (G-5, T23.5.3)
// ---------------------------------------------------------------------------

/// The per-stream bounded buffer of unsigned events (D-48, schema v77's
/// `ssf_event_buffer`): the events of an `enabled` poll stream waiting to be
/// polled, and those of **any** `paused` stream waiting to be released.
///
/// Rows hold an [`crate::models::ssf::SsfPendingEvent`] — never a signed SET;
/// the SET is signed when it is read (`axiam_oauth2::ssf::sign_set`). Every
/// method is scoped by tenant **and** stream: a row of another stream is not
/// seen, acknowledged or counted, exactly as one that does not exist.
pub trait SsfEventBufferRepository: Send + Sync {
    /// Buffer `event` for the stream at `now`: at most
    /// [`crate::models::ssf::POLL_BUFFER_MAX_EVENTS`] rows per stream — the
    /// **oldest** are dropped to admit this one — each living
    /// [`crate::models::ssf::POLL_BUFFER_RETENTION_DAYS`] days from `now`.
    /// One row per `jti`: buffering an event already buffered is `Ok` and
    /// changes nothing.
    fn push(
        &self,
        tenant_id: Uuid,
        stream_id: Uuid,
        event: &crate::models::ssf::SsfPendingEvent,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// The stream's unexpired events, **oldest first**, at most `limit`.
    fn list_oldest(
        &self,
        tenant_id: Uuid,
        stream_id: Uuid,
        limit: usize,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<Vec<crate::models::ssf::SsfPendingEvent>>> + Send;

    /// Delete exactly the rows of **this stream** named by `jtis`; a `jti` the
    /// stream does not hold (or that another stream does) is ignored. Returns
    /// how many rows went.
    fn delete_by_jti(
        &self,
        tenant_id: Uuid,
        stream_id: Uuid,
        jtis: &[String],
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// How many rows the stream holds (expired ones included until swept).
    fn count(
        &self,
        tenant_id: Uuid,
        stream_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Remove every row whose `expires_at` is at or before `now`, in every
    /// tenant; returns how many. The sweep job registered in `/health/jobs`.
    fn delete_expired(&self, now: DateTime<Utc>) -> impl Future<Output = AxiamResult<u64>> + Send;
}

// ---------------------------------------------------------------------------
// SSF step-up records (tenant-scoped) (G-5, T23.5.3, D-53 (1))
// ---------------------------------------------------------------------------

/// Where the honour lane remembers a step-up it sent a user to perform, so the
/// return leg can tell SSF receivers the `acr` changed (schema v78's
/// `ssf_step_up`; see [`crate::models::ssf::SsfStepUp`]).
///
/// At most one row per `(tenant, user)`, decided by a unique index. Every method
/// is scoped by tenant: another tenant's row is not seen, taken or counted.
pub trait SsfStepUpRepository: Send + Sync {
    /// Record `record`, replacing any earlier one for the same `(tenant, user)`;
    /// it expires [`crate::models::ssf::STEP_UP_RECORD_TTL_MINUTES`] minutes
    /// after `now`.
    fn put(
        &self,
        record: &crate::models::ssf::SsfStepUp,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Consume the user's record for a return leg made in `current_session_id`:
    /// it is deleted whether or not it is still valid, and returned only when
    /// unexpired at `now`. Atomic — two concurrent takes cannot both receive it.
    ///
    /// A record whose `previous_session_id` **is** `current_session_id` is left
    /// in place and `None` returned (F4 W4 P23W4-02, T-404): that session is the
    /// one the step-up was asked of, so a return leg made in it stepped nothing
    /// up, and spending the record there would cost the real return leg its
    /// event.
    fn take(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        current_session_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<Option<crate::models::ssf::SsfStepUp>>> + Send;

    /// How many records the tenant holds (expired ones included until swept).
    fn count_for_tenant(&self, tenant_id: Uuid) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Remove every record whose `expires_at` is at or before `now`, in every
    /// tenant; returns how many. The sweep job registered in `/health/jobs`.
    fn delete_expired(&self, now: DateTime<Utc>) -> impl Future<Output = AxiamResult<u64>> + Send;
}

// ---------------------------------------------------------------------------
// Outbound SCIM targets, links and delivery state (tenant-scoped) (G-6, T23.6.1)
// ---------------------------------------------------------------------------

/// Storage for the outbound SCIM target registry; see
/// [`crate::models::scim_target`].
///
/// Every method is tenant-scoped: a target of another tenant is not found,
/// exactly as one that does not exist. The repository does not validate URLs
/// (that is the management API's write-time policy); it enforces what needs
/// the datastore — the version check, the URL binding of the credential — and
/// it seals the credential.
pub trait ScimTargetRepository: Send + Sync {
    /// Register a target, together with its (empty) delivery state, in one
    /// transaction. The credential is sealed; without the encryption key the
    /// write is refused (`ServiceUnavailable`).
    fn create(
        &self,
        input: crate::models::scim_target::NewScimTarget,
    ) -> impl Future<Output = AxiamResult<crate::models::scim_target::ScimTarget>> + Send;

    /// One target. `NotFound` when it does not exist in this tenant.
    fn get(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<crate::models::scim_target::ScimTarget>> + Send;

    /// One page of the tenant's targets, oldest first, narrowed by
    /// [`Pagination::search`] over `name`, `base_url` and the id before
    /// `offset`/`limit`.
    fn list_page(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<crate::models::scim_target::ScimTarget>>> + Send;

    /// Every enabled target of the tenant, oldest first: what an event source
    /// fans a change out to.
    fn list_enabled(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<crate::models::scim_target::ScimTarget>>> + Send;

    /// Every enabled target of **every** tenant, oldest first: what the
    /// reconciliation job walks (the directory sync's `list_enabled` is the
    /// precedent). Not a tenant-scoped read; only the scheduler calls it.
    fn list_all_enabled(
        &self,
    ) -> impl Future<Output = AxiamResult<Vec<crate::models::scim_target::ScimTarget>>> + Send;

    /// Replace a target's configuration.
    ///
    /// * `NotFound` when it does not exist in this tenant.
    /// * `Conflict` when [`ScimTargetUpdate::expected_updated_at`] is `Some` and
    ///   the target has been written since — or is written between the
    ///   repository's read and its write.
    /// * `Validation` when the write moves the credential to another URL
    ///   (`base_url` of a bearer target, `token_url` or `base_url` of a
    ///   client-credentials target) or switches the authentication kind without
    ///   a new credential.
    /// * `ServiceUnavailable` when a new credential is supplied and the
    ///   encryption key is not configured.
    ///
    /// [`ScimTargetUpdate::expected_updated_at`]: crate::models::scim_target::ScimTargetUpdate::expected_updated_at
    fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        update: crate::models::scim_target::ScimTargetUpdate,
    ) -> impl Future<Output = AxiamResult<crate::models::scim_target::ScimTarget>> + Send;

    /// The stored credential in plaintext. **The single path to the
    /// plaintext**; only the deliverer calls it. `None` only for a row written
    /// without one. `NotFound` when the target does not exist in this tenant.
    fn decrypt_credential(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<Zeroizing<String>>>> + Send;

    /// Remove a target **and its link rows and delivery state**, in one
    /// transaction. Nothing is deprovisioned downstream. `NotFound` when it
    /// does not exist in this tenant.
    fn delete(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
}

/// Storage for the links between AXIAM resources and their downstream
/// counterparts. Every method is scoped by tenant **and** target; the two
/// UNIQUE indexes (`(target, type, axiam_id)` and `(target, type,
/// downstream_id)`) are the datastore's, not the application's.
pub trait ScimTargetLinkRepository: Send + Sync {
    /// The link for an AXIAM resource on a target, if any.
    fn get(
        &self,
        tenant_id: Uuid,
        target_id: Uuid,
        resource_type: crate::models::scim_target::ScimResourceType,
        axiam_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<crate::models::scim_target::ScimTargetLink>>> + Send;

    /// The link whose downstream id is `downstream_id`, if any.
    fn get_by_downstream_id(
        &self,
        tenant_id: Uuid,
        target_id: Uuid,
        resource_type: crate::models::scim_target::ScimResourceType,
        downstream_id: &str,
    ) -> impl Future<Output = AxiamResult<Option<crate::models::scim_target::ScimTargetLink>>> + Send;

    /// Record a new link. `AlreadyExists` when either unique index is hit (the
    /// resource is already linked on the target, or the downstream id is
    /// already linked to another resource). `NotFound` when the target does
    /// not exist in this tenant.
    fn create(
        &self,
        input: crate::models::scim_target::NewScimTargetLink,
    ) -> impl Future<Output = AxiamResult<crate::models::scim_target::ScimTargetLink>> + Send;

    /// Record a link, or — when the resource is already linked on the target —
    /// repoint it at `downstream_id`, clearing the digest and the pending
    /// erasure and making it active. `AlreadyExists` when `downstream_id` is
    /// linked to a *different* resource; `NotFound` when the target does not
    /// exist in this tenant.
    fn upsert(
        &self,
        input: crate::models::scim_target::NewScimTargetLink,
    ) -> impl Future<Output = AxiamResult<crate::models::scim_target::ScimTargetLink>> + Send;

    /// Set (or clear, with `None`) the digest of the last representation sent.
    /// `NotFound` when there is no such link.
    fn set_digest(
        &self,
        tenant_id: Uuid,
        target_id: Uuid,
        resource_type: crate::models::scim_target::ScimResourceType,
        axiam_id: Uuid,
        digest: Option<String>,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Set the link's state and its pending-erasure flag. `NotFound` when
    /// there is no such link.
    fn set_state(
        &self,
        tenant_id: Uuid,
        target_id: Uuid,
        resource_type: crate::models::scim_target::ScimResourceType,
        axiam_id: Uuid,
        state: crate::models::scim_target::ScimLinkState,
        erase_pending: bool,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Remove a link. `true` when one was removed, `false` when there was none.
    fn delete(
        &self,
        tenant_id: Uuid,
        target_id: Uuid,
        resource_type: crate::models::scim_target::ScimResourceType,
        axiam_id: Uuid,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// One page of the target's links, oldest first, optionally of one resource
    /// type. [`Pagination::search`] is not applied.
    fn list_by_target(
        &self,
        tenant_id: Uuid,
        target_id: Uuid,
        resource_type: Option<crate::models::scim_target::ScimResourceType>,
        pagination: Pagination,
    ) -> impl Future<
        Output = AxiamResult<PaginatedResult<crate::models::scim_target::ScimTargetLink>>,
    > + Send;

    /// Remove every link of the target; returns how many.
    fn delete_all_for_target(
        &self,
        tenant_id: Uuid,
        target_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;
}

/// Storage for a target's delivery state. Writes are atomic increments and
/// plain sets, never read-modify-write, so the deliverer and the
/// reconciliation job — which run on any replica — never lose each other's
/// updates, and none of them writes the target row.
///
/// The row is created with its target; a method on a target that does not
/// exist in the tenant is `NotFound`.
pub trait ScimTargetStateRepository: Send + Sync {
    /// The target's state. `NotFound` when the target does not exist in this
    /// tenant.
    fn get(
        &self,
        tenant_id: Uuid,
        target_id: Uuid,
    ) -> impl Future<Output = AxiamResult<crate::models::scim_target::ScimTargetState>> + Send;

    /// A delivery succeeded: stamp `last_success_at` and zero
    /// `consecutive_failures`.
    fn record_success(
        &self,
        tenant_id: Uuid,
        target_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// A delivery attempt failed (and will be retried): increment
    /// `consecutive_failures`, stamp `last_failure_at` and keep `reason`
    /// (fixed vocabulary; truncated to 256 characters).
    fn record_failure(
        &self,
        tenant_id: Uuid,
        target_id: Uuid,
        reason: &str,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// A delivery was dead-lettered: increment `dead_lettered_total`, stamp
    /// `last_failure_at` and keep `reason`.
    fn record_dead_letter(
        &self,
        tenant_id: Uuid,
        target_id: Uuid,
        reason: &str,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// A delivery for which **no request was made** was dead-lettered (the
    /// target's breaker was open on the message's last attempt, #550): increment
    /// `dead_lettered_total` only. `last_failure_at` and the reason stay those
    /// of the last request that failed, so that deliveries the breaker refuses
    /// cannot keep it open.
    fn count_dead_letter(
        &self,
        tenant_id: Uuid,
        target_id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Claim a reconciliation run at `now` **if** the last claim was at least
    /// `min_interval_secs` ago (or there was none), atomically: two concurrent
    /// callers cannot both succeed. `false` means too soon or already claimed.
    /// `NotFound` when the target does not exist in this tenant.
    fn claim_reconciliation(
        &self,
        tenant_id: Uuid,
        target_id: Uuid,
        now: DateTime<Utc>,
        min_interval_secs: i64,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// Claim the right to notify administrators of the target's dead letters
    /// at `now` **if** the last notification was at least `min_interval_secs`
    /// ago (or there was none), atomically: of the dead letters of one target,
    /// one per interval reaches the notification rules, on any replica (W5 F4
    /// review, T-418). `false` — too soon, or no such target in this tenant —
    /// means *do not notify*; it is never an error, so a target deleted since
    /// the dead letter simply notifies nobody.
    fn claim_failure_notification(
        &self,
        tenant_id: Uuid,
        target_id: Uuid,
        now: DateTime<Utc>,
        min_interval_secs: i64,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;
}

// ---------------------------------------------------------------------------
// Network segments, reply profiles and the tenant's session cap (tenant-scoped)
// (RADIUS Live profile, W6.1; claude_dev/radius-reply-profile-design.md §3.5, §4)
// ---------------------------------------------------------------------------

/// Storage for network segments: nodes of the reserved `/network` subtree of
/// the resource tree, with the sidecar row that holds the kind, the VLAN, the
/// `Filter-Id` envelope and the placement rank. See [`crate::models::network`].
///
/// Every method is tenant-scoped: a segment of another tenant is not found,
/// exactly as one that does not exist. Every write is conditional on the
/// `version` the writer read.
///
/// The repository decides only what the data decides: a path outside
/// `/network`, a kind that disagrees with its branch, a VLAN or a name outside
/// its bounds, a VLAN or rank already taken at the site. Who may write is the
/// authorization function's (design note §5.2), and every write method of this
/// trait and of [`ReplyProfileRepository`] takes the
/// [`crate::models::network::NetworkWriteClearance`] that function issues for
/// exactly that write: one issued for another tenant, actor or target is
/// `AuthorizationDenied` and nothing is written.
pub trait NetworkSegmentRepository: Send + Sync {
    /// Create a segment at `input.path`, making the `/network`, branch and site
    /// nodes on first use, in one transaction.
    ///
    /// * `Validation` for a path outside `/network/{zones|quarantine}/<site>/<segment>`,
    ///   a kind that disagrees with the branch, or a field outside its bounds.
    /// * `AlreadyExists` when the site already has that name, VLAN or rank.
    fn create(
        &self,
        input: crate::models::network::NewNetworkSegment,
        clearance: &crate::models::network::NetworkWriteClearance,
    ) -> impl Future<Output = AxiamResult<crate::models::network::NetworkSegment>> + Send;

    /// One segment. `NotFound` when it does not exist in this tenant.
    fn get(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<crate::models::network::NetworkSegment>> + Send;

    /// One segment by its path. `Validation` for a path outside the reserved
    /// shape, `NotFound` when no such segment exists in this tenant.
    fn get_by_path(
        &self,
        tenant_id: Uuid,
        path: &str,
    ) -> impl Future<Output = AxiamResult<crate::models::network::NetworkSegment>> + Send;

    /// One page of the tenant's segments, by site then rank then name,
    /// optionally narrowed to one site.
    fn list_page(
        &self,
        tenant_id: Uuid,
        site_key: Option<&str>,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<crate::models::network::NetworkSegment>>> + Send;

    /// Every segment of one site, in both branches (`access` and
    /// `quarantine`), ordered by kind, then rank, then name: the decision
    /// path's read (design note §4.3). Tenant-scoped like every read here. A
    /// row that does not read back is left out (logged), which makes it no
    /// candidate: fail closed.
    fn list_site(
        &self,
        tenant_id: Uuid,
        site_key: &str,
    ) -> impl Future<Output = AxiamResult<Vec<crate::models::network::NetworkSegment>>> + Send;

    /// Rewrite a segment's envelope.
    ///
    /// * `NotFound` when it does not exist in this tenant.
    /// * `Conflict` when `expected_version` is stale, or when the new
    ///   `filter_ids` would leave the segment's stored profile outside its
    ///   envelope, or when the clearance is
    ///   [frozen](crate::models::network::NetworkWriteClearance::freeze_profiled_placement)
    ///   and the write would change `vlan_id`, `rank` or `enabled` of a
    ///   segment that has a profile now (R110W6-03).
    /// * `Validation` / `AlreadyExists` as for [`Self::create`].
    fn update(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        update: crate::models::network::NetworkSegmentUpdate,
        clearance: &crate::models::network::NetworkWriteClearance,
    ) -> impl Future<Output = AxiamResult<crate::models::network::NetworkSegment>> + Send;

    /// Remove a segment **and its profile and its resource node**, in one
    /// transaction. `NotFound` when it does not exist in this tenant,
    /// `Conflict` on a stale `expected_version`, when the node has children,
    /// or when the clearance is
    /// [frozen](crate::models::network::NetworkWriteClearance::freeze_profiled_placement)
    /// and the segment has a profile now (the decision of 2026-10-16).
    fn delete(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        expected_version: u64,
        clearance: &crate::models::network::NetworkWriteClearance,
    ) -> impl Future<Output = AxiamResult<()>> + Send;
}

/// Storage for the reply profile of a segment (at most one per segment).
///
/// A read returns the **effective** profile: `Session-Timeout` clamped to the
/// tenant's current cap ([`crate::models::network::ReplyProfile`]). A write is
/// conditional on the profile's own version **and** the owning segment's, and
/// is validated against the envelope of the very segment row it is written
/// under (design note §3.5, the T-416 lesson).
pub trait ReplyProfileRepository: Send + Sync {
    /// Create the segment's profile.
    ///
    /// * `NotFound` when the segment does not exist in this tenant.
    /// * `Validation` for a value outside the dictionary, above the tenant cap,
    ///   or a `filter_id` outside the segment's envelope (§5.2 H3).
    /// * `Conflict` when `expected_segment_version` is stale.
    /// * `AlreadyExists` when the segment already has a profile.
    fn create(
        &self,
        tenant_id: Uuid,
        segment_id: Uuid,
        input: crate::models::network::NewReplyProfile,
        clearance: &crate::models::network::NetworkWriteClearance,
    ) -> impl Future<Output = AxiamResult<crate::models::network::ReplyProfile>> + Send;

    /// The segment's effective profile. `NotFound` when the segment has none
    /// in this tenant.
    fn get_by_segment(
        &self,
        tenant_id: Uuid,
        segment_id: Uuid,
    ) -> impl Future<Output = AxiamResult<crate::models::network::ReplyProfile>> + Send;

    /// One page of the tenant's effective profiles, ordered by owning segment
    /// id, optionally narrowed by [`Pagination::search`] (matched against the
    /// profile's `filter_id` and its segment id). Each carries the tenant's
    /// current cap as [`Self::get_by_segment`] does.
    fn list_page(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> impl Future<Output = AxiamResult<PaginatedResult<crate::models::network::ReplyProfile>>> + Send;

    /// The stored profiles of `segment_ids` in this tenant, **as stored**, for
    /// the decision path to re-validate (design note §3.4). A segment without a
    /// profile is absent from the result; so is a row that does not read back
    /// at all (logged). One query whatever the number of ids.
    fn list_stored(
        &self,
        tenant_id: Uuid,
        segment_ids: &[Uuid],
    ) -> impl Future<Output = AxiamResult<Vec<crate::models::network::StoredReplyProfile>>> + Send;

    /// Replace the segment's profile. Errors as for [`Self::create`], with
    /// `NotFound` for a segment without a profile and `Conflict` also for a
    /// stale profile version.
    fn replace(
        &self,
        tenant_id: Uuid,
        segment_id: Uuid,
        input: crate::models::network::ReplyProfileReplace,
        clearance: &crate::models::network::NetworkWriteClearance,
    ) -> impl Future<Output = AxiamResult<crate::models::network::ReplyProfile>> + Send;

    /// Delete the segment's profile (no profile means no candidate, which only
    /// narrows). `NotFound` when it has none, `Conflict` on a stale version.
    fn delete(
        &self,
        tenant_id: Uuid,
        segment_id: Uuid,
        expected_version: u64,
        clearance: &crate::models::network::NetworkWriteClearance,
    ) -> impl Future<Output = AxiamResult<()>> + Send;
}

/// Storage for the tenant's network policy: the cap on `Session-Timeout`
/// (`network.session_timeout_max_secs`, design note §3.4).
pub trait NetworkPolicyRepository: Send + Sync {
    /// The tenant's policy; the default (a cap of 3600, version 0) when the
    /// tenant never wrote one. A stored cap outside the settable range reads
    /// as the nearest bound, so a row edited behind the API cannot widen it.
    fn get(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<crate::models::network::NetworkPolicy>> + Send;

    /// Write the tenant's policy, conditional on the version read (0 for a
    /// tenant still on the default). `Validation` for a cap outside the
    /// settable range, `Conflict` for a stale version, `AuthorizationDenied`
    /// for a `clearance` the write gate did not issue for this tenant, this
    /// actor and a [`crate::models::network::NetworkWriteTarget::PolicyWrite`].
    fn set(
        &self,
        tenant_id: Uuid,
        input: crate::models::network::SetNetworkPolicy,
        clearance: &crate::models::network::NetworkWriteClearance,
    ) -> impl Future<Output = AxiamResult<crate::models::network::NetworkPolicy>> + Send;
}

// ---------------------------------------------------------------------------
// SAML IdP pending AuthnRequests (tenant-scoped) (G-2, T23.2.3)
// ---------------------------------------------------------------------------

/// Storage for the SAML `AuthnRequest`s waiting for their login hop; see
/// [`crate::models::saml_authn_request`].
///
/// Every method takes the `tenant_id`; a handle digest belonging to another
/// tenant is not found, exactly as one that does not exist.
pub trait PendingSamlRequestRepository: Send + Sync {
    /// Store a pending request.
    ///
    /// [`AxiamError::ReplayDetected`] when the SP already has a row with this
    /// request id in this tenant — a replayed `AuthnRequest` — decided by a
    /// unique index, so two concurrent copies of one request cannot both be
    /// stored.
    fn create(
        &self,
        input: crate::models::saml_authn_request::NewPendingSamlRequest,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// The pending, unexpired request with this handle digest, or `None`. A
    /// read: it consumes nothing.
    fn get_pending(
        &self,
        tenant_id: Uuid,
        handle_hash: &str,
    ) -> impl Future<
        Output = AxiamResult<Option<crate::models::saml_authn_request::PendingSamlRequest>>,
    > + Send;

    /// Consume the request with this handle digest: `Some` for exactly one
    /// caller, `None` for every other (consumed, expired, unknown, or lost the
    /// race). The X6 two-layer arbiter. The row is kept, marked consumed, until
    /// it expires, so its request id keeps guarding against replay.
    fn consume(
        &self,
        tenant_id: Uuid,
        handle_hash: &str,
    ) -> impl Future<
        Output = AxiamResult<Option<crate::models::saml_authn_request::PendingSamlRequest>>,
    > + Send;

    /// Remove every expired row, in every tenant; returns how many.
    fn cleanup_expired(&self) -> impl Future<Output = AxiamResult<u64>> + Send;
}

// ---------------------------------------------------------------------------
// Login-hop records (tenant-scoped) (H-009)
// ---------------------------------------------------------------------------

/// Storage for the first leg of an authorization request that demands an
/// interaction; see [`crate::models::login_hop`].
///
/// Every method takes the `tenant_id`; a handle digest belonging to another
/// tenant is not found, exactly as one that does not exist.
pub trait LoginHopRepository: Send + Sync {
    /// Store a first leg.
    fn create(
        &self,
        input: crate::models::login_hop::NewLoginHop,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// The pending, unexpired record with this handle digest, or `None`. A
    /// read: it consumes nothing.
    fn get_pending(
        &self,
        tenant_id: Uuid,
        handle_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<crate::models::login_hop::LoginHop>>> + Send;

    /// Let the pending, unexpired record that was written for the request `from`
    /// serve the request `to` instead: the same one under a new `request_uri`.
    /// `false` when no such record matched.
    fn rebind(
        &self,
        tenant_id: Uuid,
        handle_hash: &str,
        from: &str,
        to: &str,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// Consume the record with this handle digest: `true` for exactly one
    /// caller, `false` for every other (consumed, expired, unknown, or lost the
    /// race). The X6 two-layer arbiter.
    fn consume(
        &self,
        tenant_id: Uuid,
        handle_hash: &str,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// Remove every expired row, in every tenant; returns how many.
    fn cleanup_expired(&self) -> impl Future<Output = AxiamResult<u64>> + Send;
}

// ---------------------------------------------------------------------------
// SAML IdP participants and logout runs (tenant-scoped) (G-2, T23.2.4)
// ---------------------------------------------------------------------------

/// The record of which service providers hold which AXIAM session, with the
/// `NameID` and per-SP `SessionIndex` each was given (D-37); see
/// [`crate::models::saml_slo`].
///
/// Every method takes the `tenant_id`; a row of another tenant is not found,
/// exactly as one that does not exist.
pub trait SamlSpSessionRepository: Send + Sync {
    /// Record that `input.sp_id` is given `input.session_index` for
    /// `input.session_id`, or read back the row the session already has for that
    /// SP — the row whose `SessionIndex` the assertion must carry. On a read-back
    /// the `NameID` and its format are refreshed to the values now being asserted
    /// and the **original index is kept**. Never creates a second row for one
    /// (tenant, session, SP): decided by a unique index, so two concurrent
    /// sign-ons to one SP in one session agree on one index.
    fn record(
        &self,
        input: crate::models::saml_slo::NewSamlSpSession,
    ) -> impl Future<Output = AxiamResult<crate::models::saml_slo::SamlSpSession>> + Send;

    /// The row an SP holds under `session_index`, or `None`. The key SLO resolves
    /// a `LogoutRequest` by: tenant, the verified issuer's SP, the index.
    fn get_by_index(
        &self,
        tenant_id: Uuid,
        sp_id: Uuid,
        session_index: &str,
    ) -> impl Future<Output = AxiamResult<Option<crate::models::saml_slo::SamlSpSession>>> + Send;

    /// Every row an SP holds for one `NameID` value (the request that names no
    /// `SessionIndex`), at most 100, oldest first.
    fn list_for_sp_name_id(
        &self,
        tenant_id: Uuid,
        sp_id: Uuid,
        name_id: &str,
    ) -> impl Future<Output = AxiamResult<Vec<crate::models::saml_slo::SamlSpSession>>> + Send;

    /// Every row of one AXIAM session, oldest first.
    fn list_for_session(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<crate::models::saml_slo::SamlSpSession>>> + Send;

    /// One row by record id, or `None`.
    fn get(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<crate::models::saml_slo::SamlSpSession>>> + Send;

    /// Mark the rows of these sessions as belonging to a logout that is under
    /// way: the sweeper leaves them alone for one run lifetime, so a chain that
    /// has revoked its sessions still finds them. Returns how many rows.
    fn mark_ended(
        &self,
        tenant_id: Uuid,
        session_ids: &[Uuid],
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Delete the rows of these sessions (the end of a logout run). Returns how
    /// many.
    fn delete_for_sessions(
        &self,
        tenant_id: Uuid,
        session_ids: &[Uuid],
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Delete every row of one user (erasure). Returns how many.
    fn delete_for_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Remove, in every tenant, the rows whose session has expired, and those
    /// whose session row is gone (unless a logout run ended it within one run
    /// lifetime); returns how many.
    fn cleanup_expired(&self) -> impl Future<Output = AxiamResult<u64>> + Send;
}

/// Logout runs: the replay guard of a `LogoutRequest` and the state of the
/// front-channel chain (D-38, D-39); see [`crate::models::saml_slo`].
///
/// Every method takes the `tenant_id`.
pub trait SamlLogoutRunRepository: Send + Sync {
    /// Claim a run. [`AxiamError::ReplayDetected`] when the initiating SP already
    /// used this request `ID` in this tenant, decided by a unique index so two
    /// concurrent copies of one request cannot both proceed. An IdP-initiated run
    /// has nothing to replay and never collides.
    fn claim(
        &self,
        input: crate::models::saml_slo::NewSamlLogoutRun,
    ) -> impl Future<Output = AxiamResult<crate::models::saml_slo::SamlLogoutRun>> + Send;

    /// Record what the run ended and whom it must tell, after the sessions are
    /// revoked. Returns the run as stored.
    fn plan(
        &self,
        tenant_id: Uuid,
        run_id: Uuid,
        plan: crate::models::saml_slo::SamlLogoutPlan,
    ) -> impl Future<Output = AxiamResult<crate::models::saml_slo::SamlLogoutRun>> + Send;

    /// Move the chain on: the queue that remains, the SP the browser now goes to
    /// and the SHA-256 of that request's `ID`, the partial flag and the count of
    /// SPs told.
    fn progress(
        &self,
        tenant_id: Uuid,
        run_id: Uuid,
        progress: crate::models::saml_slo::SamlLogoutProgress,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Consume the outstanding request whose `ID` hashes to `request_hash`:
    /// `Some` for exactly one caller, `None` for every other (consumed, expired,
    /// unknown, addressed to another SP, or lost the race). The X6 two-layer
    /// arbiter. `sp_id` is the SP that answered: a response from any other SP
    /// consumes nothing.
    fn consume_response(
        &self,
        tenant_id: Uuid,
        request_hash: &str,
        sp_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<crate::models::saml_slo::SamlLogoutRun>>> + Send;

    /// One run, or `None`.
    fn get(
        &self,
        tenant_id: Uuid,
        run_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<crate::models::saml_slo::SamlLogoutRun>>> + Send;

    /// Mark the chain ended. The row stays, with its replay key, until it
    /// expires.
    fn finish(
        &self,
        tenant_id: Uuid,
        run_id: Uuid,
        partial: bool,
        sps_told: u32,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Delete every run of one user (erasure). Returns how many.
    fn delete_for_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Remove every expired run, in every tenant; returns how many.
    fn cleanup_expired(&self) -> impl Future<Output = AxiamResult<u64>> + Send;
}

// ---------------------------------------------------------------------------
// SAML IdP signing credential (tenant-scoped) (G-2, D-21)
// ---------------------------------------------------------------------------

/// Storage for a tenant's SAML identity-provider signing credentials.
///
/// Every method takes the `tenant_id`; an id belonging to another tenant
/// answers `NotFound`, exactly as an id that does not exist.
///
/// **At most one `active` and one `next` credential per tenant**, enforced by a
/// unique index in the datastore. A second `create` into an occupied slot is
/// `AlreadyExists`, whichever of two concurrent callers lost the race.
///
/// **Key material.** Only [`Self::get_active_sealed`] returns a key, and it
/// returns it sealed ([`SealedSamlIdpCredential`]); `create` takes it sealed.
/// Nothing in this trait ever sees a plaintext key, and none of
/// [`Self::get`], [`Self::get_active`] or [`Self::list`] can return one.
pub trait SamlIdpCredentialRepository: Send + Sync {
    /// Store a credential. `Validation` when `input.status` is `Retired`;
    /// `AlreadyExists` when the tenant already has a credential in that slot.
    fn create(
        &self,
        input: StoreSamlIdpCredential,
    ) -> impl Future<Output = AxiamResult<SamlIdpCredential>> + Send;

    /// One credential by id, without its key. `NotFound` when it does not exist
    /// in this tenant.
    fn get(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<SamlIdpCredential>> + Send;

    /// The tenant's `active` credential, without its key, or `None`.
    fn get_active(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<SamlIdpCredential>>> + Send;

    /// The tenant's `active` credential **with its sealed key**, or `None`. The
    /// signer's lookup, and the only method here that returns key material.
    fn get_active_sealed(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<SealedSamlIdpCredential>>> + Send;

    /// Every credential of the tenant, oldest first, without key material.
    fn list(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<SamlIdpCredential>>> + Send;

    /// Retire a credential: it leaves its slot, and its sealed key is
    /// destroyed in the same write. Retiring a retired credential returns it
    /// unchanged. `NotFound` when it does not exist in this tenant.
    fn retire(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<SamlIdpCredential>> + Send;

    /// Promote the tenant's `next` credential `id` to `active`, and retire the
    /// credential that was `active` (its key destroyed, as in [`Self::retire`]),
    /// **in one transaction** (D-42): no state with two signers or none is ever
    /// visible, and a promotion that cannot happen changes nothing.
    ///
    /// `Conflict` unless `id` is the tenant's current `next` credential and
    /// `now` lies inside its validity window (`not_before <= now < not_after`),
    /// so a stale page cannot promote something else. `NotFound` when `id` is not
    /// this tenant's. Of two concurrent promotions of one `next`, one wins and
    /// the other is `Conflict`.
    fn promote(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<SamlIdpCredentialPromotion>> + Send;
}

// ---------------------------------------------------------------------------
// Email Templates (org/tenant scope)
// ---------------------------------------------------------------------------

pub trait EmailTemplateRepository: Send + Sync {
    /// Get a custom template by kind at org level.
    fn get_org_template(
        &self,
        org_id: Uuid,
        kind: TemplateKind,
    ) -> impl Future<Output = AxiamResult<Option<EmailTemplate>>> + Send;

    /// Set (create or replace) an org-level custom template.
    fn set_org_template(
        &self,
        org_id: Uuid,
        input: SetEmailTemplate,
    ) -> impl Future<Output = AxiamResult<EmailTemplate>> + Send;

    /// Delete an org-level custom template (revert to built-in).
    fn delete_org_template(
        &self,
        org_id: Uuid,
        kind: TemplateKind,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// List all custom templates for an org.
    fn list_org_templates(
        &self,
        org_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<EmailTemplate>>> + Send;

    /// Get a custom template by kind at tenant level.
    fn get_tenant_template(
        &self,
        tenant_id: Uuid,
        kind: TemplateKind,
    ) -> impl Future<Output = AxiamResult<Option<EmailTemplate>>> + Send;

    /// Set (create or replace) a tenant-level custom template.
    fn set_tenant_template(
        &self,
        tenant_id: Uuid,
        input: SetEmailTemplate,
    ) -> impl Future<Output = AxiamResult<EmailTemplate>> + Send;

    /// Delete a tenant-level custom template (revert to org/built-in).
    fn delete_tenant_template(
        &self,
        tenant_id: Uuid,
        kind: TemplateKind,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// List all custom templates for a tenant.
    fn list_tenant_templates(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<EmailTemplate>>> + Send;
}

// ---------------------------------------------------------------------------
// Email Verification Tokens (tenant-scoped)
// ---------------------------------------------------------------------------

pub trait EmailVerificationTokenRepository: Send + Sync {
    /// Store a new verification token.
    fn create(
        &self,
        input: CreateEmailVerificationToken,
    ) -> impl Future<Output = AxiamResult<EmailVerificationToken>> + Send;

    /// Look up a valid (unconsumed, non-expired) token by hash.
    fn get_by_token_hash(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<EmailVerificationToken>> + Send;

    /// Atomically consume a token (set consumed_at). Returns error if
    /// already consumed or expired.
    fn consume(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<EmailVerificationToken>> + Send;

    /// Count tokens created for a user today (for resend rate limiting).
    fn count_today(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Store a new verification token unless the user already has
    /// `daily_cap` minted today, counted **inside** the store's transaction
    /// (item 7 of the 1.1.0 atomicity audit).
    ///
    /// `None` at the cap, having written nothing. Implementations MUST make
    /// two overlapping mints for one user conflict — a count alone does not,
    /// under snapshot isolation — so that N requests sent together cannot each
    /// count under the cap and all mint. `NotFound` when the user is not the
    /// tenant's. A caller's own [`Self::count_today`], made earlier, is an
    /// early refusal and nothing more.
    fn create_within_daily_cap(
        &self,
        input: CreateEmailVerificationToken,
        daily_cap: u64,
    ) -> impl Future<Output = AxiamResult<Option<EmailVerificationToken>>> + Send;

    /// Delete expired and consumed tokens (garbage collection) — except those
    /// minted since UTC midnight, which the daily cap still counts.
    fn delete_expired(&self) -> impl Future<Output = AxiamResult<u64>> + Send;
}

// ---------------------------------------------------------------------------
// Password Reset Tokens (tenant-scoped)
// ---------------------------------------------------------------------------

pub trait PasswordResetTokenRepository: Send + Sync {
    /// Store a new password reset token.
    fn create(
        &self,
        input: CreatePasswordResetToken,
    ) -> impl Future<Output = AxiamResult<PasswordResetToken>> + Send;

    /// Look up a valid (unconsumed, non-expired) token by hash.
    fn get_by_token_hash(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<PasswordResetToken>> + Send;

    /// Atomically consume a token (set consumed_at). Returns error if
    /// already consumed or expired.
    fn consume(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<PasswordResetToken>> + Send;

    /// Count tokens created for a user today (for rate limiting).
    fn count_today(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Delete expired and consumed tokens (garbage collection) — except those
    /// minted since UTC midnight, which the daily cap still counts.
    fn delete_expired(&self) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Invalidate unconsumed tokens for a user (mark as consumed so
    /// they cannot be used, while preserving rate-limit counters).
    fn delete_unconsumed_for_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Invalidate the user's unconsumed tokens and store a new one, as one
    /// transaction, unless the user already has `daily_cap` tokens minted
    /// today — counted **inside** that transaction (item 7 of the 1.1.0
    /// atomicity audit).
    ///
    /// `None` at the cap, having written nothing. Implementations MUST make
    /// two overlapping replacements for one user conflict — a count alone
    /// does not, under snapshot isolation — so that N requests sent together
    /// can neither each count under the cap and all mint, nor leave more than
    /// one link live. `NotFound` when the user is not the tenant's. A caller's
    /// own [`Self::count_today`], made earlier, is an early refusal and nothing
    /// more.
    fn replace_within_daily_cap(
        &self,
        input: CreatePasswordResetToken,
        daily_cap: u64,
    ) -> impl Future<Output = AxiamResult<Option<PasswordResetToken>>> + Send;
}

// -------------------------------------------------------------------
// WebAuthn Credentials (tenant-scoped)
// -------------------------------------------------------------------

/// Repository for WebAuthn/FIDO2 credential storage.
pub trait WebauthnCredentialRepository: Send + Sync {
    /// Store a new WebAuthn credential.
    fn create(
        &self,
        input: CreateWebauthnCredential,
    ) -> impl Future<Output = AxiamResult<WebauthnCredential>> + Send;

    /// Get a credential by ID.
    fn get_by_id(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<WebauthnCredential>> + Send;

    /// Get all WebAuthn credentials for a user.
    fn list_by_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<WebauthnCredential>>> + Send;

    /// Update the `last_used_at` timestamp after successful
    /// authentication.
    fn update_last_used(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Spend an authentication ceremony's state token (item B of the 1.1.0
    /// atomicity audit): record its `jti` under `ceremony` (the token's
    /// `purpose`) in the shared replay store, `oauth2_proof_replay`, kind
    /// [`ProofKind::WebauthnAssertion`], until `expires_at` (the token's `exp`,
    /// after which the sweep removes the row and the token is refused on its
    /// own).
    ///
    /// `Ok(())` the first time, `Err(AxiamError::ReplayDetected)` on every
    /// later attempt — decided by the UNIQUE index, not by a read, so of two
    /// copies sent together exactly one passes.
    ///
    /// The default implementation refuses, so a test double that never
    /// finishes a ceremony needs nothing new.
    fn consume_assertion(
        &self,
        _tenant_id: Uuid,
        _ceremony: &str,
        _jti: &str,
        _expires_at: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<()>> + Send {
        async {
            Err(AxiamError::Internal(
                "this credential repository does not record assertions".into(),
            ))
        }
    }

    /// Persist what a verified assertion reported — the authenticator's
    /// signature counter, and `passkey_json` re-encrypted with the credential
    /// updated from the result — and stamp `last_used_at`, **only if** the
    /// counter moves forward (W3C WebAuthn §7.2 step 21): `counter` greater
    /// than the stored one, or both zero (an authenticator that keeps no
    /// counter). Compared inside the write, so two assertions carrying one
    /// counter cannot both pass.
    ///
    /// `Ok(true)` when written; `Ok(false)` when the counter did not increase —
    /// a signal that the credential's key may exist twice — and the caller
    /// refuses the assertion.
    ///
    /// The default implementation refuses, as for [`Self::consume_assertion`].
    fn advance_sign_count(
        &self,
        _tenant_id: Uuid,
        _id: Uuid,
        _counter: u32,
        _passkey_json: String,
    ) -> impl Future<Output = AxiamResult<bool>> + Send {
        async {
            Err(AxiamError::Internal(
                "this credential repository does not record signature counters".into(),
            ))
        }
    }

    /// Delete a WebAuthn credential.
    fn delete(&self, tenant_id: Uuid, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Delete **every** WebAuthn credential a user holds, returning how many
    /// rows went.
    ///
    /// The eviction half of an administrative MFA reset (T-34). Removing the
    /// TOTP secret and clearing `mfa_enabled` leaves a registered passkey or
    /// security key a valid factor the moment the account re-enables MFA,
    /// because every reader downstream — `MfaMethodService::list_methods`,
    /// `available_method_types`, the WebAuthn authentication path — keys on
    /// the credential rows and not on the flag. An administrator who resets a
    /// user because an authenticator is suspected compromised has to see it
    /// gone, which is what the admin UI already promises.
    ///
    /// Distinct from calling [`Self::delete`] per credential because the reset
    /// must not depend on a listing the caller could race, and because the
    /// count is the evidence the audit record carries.
    ///
    /// Required, with no provided default, unlike [`Self::list_by_tenant`]
    /// above. A default returning zero would compile everywhere and would make
    /// every test double silently *not* evict: the reset test would assert an
    /// empty method list against a double that had never been asked to delete
    /// anything, and pass. For a listing that is a harmless hole; for the
    /// eviction that closes T-34 it is the whole assertion. Five doubles grew
    /// four lines each and now each says what it does.
    fn delete_by_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// Count how many WebAuthn credentials a user has registered.
    fn count_by_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;

    /// List every WebAuthn credential registered in a tenant, across all
    /// users (X3 wave 3, D9 compliance report — "for every credential in
    /// the tenant").
    ///
    /// Default implementation returns an empty list so the pre-existing
    /// test-double implementations of this trait (which never exercise
    /// tenant-wide listing) keep compiling unmodified; the real
    /// SurrealDB-backed repository overrides this.
    fn list_by_tenant(
        &self,
        _tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<WebauthnCredential>>> + Send {
        async { Ok(Vec::new()) }
    }

    /// Credentials of every tenant that record no algorithm, at most `limit` in
    /// id order, starting after `after`, the `next` of the page before (#1106).
    /// A row that cannot be decoded is counted and keeps no other from being
    /// read. For the server's one-time backfill only.
    ///
    /// The default implementation refuses.
    fn list_without_algorithm(
        &self,
        _after: Option<String>,
        _limit: u32,
    ) -> impl Future<Output = AxiamResult<WebauthnCredentialPage>> + Send {
        async {
            Err(AxiamError::Internal(
                "this credential repository does not record algorithms".into(),
            ))
        }
    }

    /// Record `algorithm` on a credential that records none. Writes that column
    /// only, so it is safe beside a sign-in and `rekey`. `false` when there was
    /// nothing to write.
    ///
    /// The default implementation refuses.
    fn set_algorithm(
        &self,
        _tenant_id: Uuid,
        _id: Uuid,
        _algorithm: &str,
    ) -> impl Future<Output = AxiamResult<bool>> + Send {
        async {
            Err(AxiamError::Internal(
                "this credential repository does not record algorithms".into(),
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// Per-tenant WebAuthn attestation policy (X3, D5)
// ---------------------------------------------------------------------------

pub trait WebauthnAttestationPolicyRepository: Send + Sync {
    /// `None` means no row exists for the tenant — callers treat that as
    /// `WebauthnAttestationPolicy::default()`, which is today's behavior
    /// unchanged (D5: "an absent row means the defaults below").
    fn get_by_tenant(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<WebauthnAttestationPolicy>>> + Send;

    /// Create or replace the tenant's policy row. Callers are responsible
    /// for running `webauthn_policy::validate_attestation_policy` first —
    /// this method stores whatever it is given.
    fn set(
        &self,
        tenant_id: Uuid,
        policy: WebauthnAttestationPolicy,
    ) -> impl Future<Output = AxiamResult<WebauthnAttestationPolicy>> + Send;

    /// Delete the tenant's policy row (revert to the default — `mode: none`).
    fn delete(&self, tenant_id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
}

// ---------------------------------------------------------------------------
// FIDO MDS3 metadata — server-global, NOT tenant-scoped (X3, D10)
// ---------------------------------------------------------------------------
//
// Trust-anchor/authenticator metadata is a platform-wide concern, not a
// per-tenant one — every tenant looks up the same AAGUID against the same
// FIDO Alliance BLOB, so there is exactly one `mds_entry` table and one
// `mds_blob_meta` row for the whole server (D10), not one per tenant.

pub trait MdsRepository: Send + Sync {
    /// Atomically replace the entire entry set with a freshly verified
    /// BLOB's entries and store its metadata.
    ///
    /// The D4-step-8 rollback/no-op-refresh decision
    /// (`axiam_pki::mds::decide_ingest_outcome`) is the **caller's**
    /// responsibility, using [`Self::get_meta`] to read the currently
    /// stored `no` first — this method assumes that decision already
    /// concluded "replace" by the time it is called.
    fn replace_entries(
        &self,
        entries: Vec<MdsEntry>,
        meta: MdsBlobMeta,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Look up a single entry by AAGUID — the registration-time policy
    /// lookup (D7/D8). `None` means FIDO Alliance has no metadata for this
    /// AAGUID (not necessarily malicious — MDS coverage is incomplete).
    fn get_by_aaguid(
        &self,
        aaguid: Uuid,
    ) -> impl Future<Output = AxiamResult<Option<MdsEntry>>> + Send;

    /// Every stored entry (X3 wave 2, added beyond the wave-1 trait — see the
    /// `axiam-auth::attestation` module docs for why: building an
    /// `AttestationCaList` that accepts *any* FIDO-certified authenticator
    /// (a tenant with `mode != none` but no `allowed_aaguids` allowlist) needs
    /// every attestation root MDS knows, not a bounded set of point lookups).
    /// Ordering is unspecified; callers that need a stable order sort it
    /// themselves.
    fn list_all(&self) -> impl Future<Output = AxiamResult<Vec<MdsEntry>>> + Send;

    /// Current BLOB metadata (`no`, `nextUpdate`, staleness, entry count).
    /// `None` before the first successful ingestion.
    fn get_meta(&self) -> impl Future<Output = AxiamResult<Option<MdsBlobMeta>>> + Send;

    /// Bump only `last_refreshed_at` on the stored metadata — the D4-step-8
    /// "equal `no` is a no-op refresh" case, where the entries themselves
    /// are already up to date and do not need replacing.
    fn touch_refreshed_at(&self, at: DateTime<Utc>)
    -> impl Future<Output = AxiamResult<()>> + Send;
}

// ---------------------------------------------------------------------------
// Attestation metadata source (X3 wave 2, W2-D4)
// ---------------------------------------------------------------------------
//
// `axiam-auth` needs three things to enforce the attestation policy: the
// effective policy (resolved by its caller from `WebauthnAttestationPolicyRepository`
// before calling into `WebauthnService`), an AAGUID -> `MdsEntry` lookup, and
// the DER attestation roots needed to build a `webauthn-rs` `AttestationCaList`.
// This trait covers the last two, deliberately returning **plain data** (no
// `webauthn-rs` or `axiam-pki` types) so `axiam-auth` can depend on it without
// pulling in `axiam-pki` (the module doc on `axiam_auth::attestation` explains
// which choice was made and why — see W2-D4). It is implemented in `axiam-db`
// over `MdsRepository`.

/// One MDS-sourced attestation root: the owning AAGUID, the root certificate's
/// raw DER bytes (as `AttestationCaListBuilder::insert_device_der` wants them),
/// and the human-readable description to record alongside it.
#[derive(Debug, Clone)]
pub struct AttestationRootMaterial {
    pub aaguid: Uuid,
    pub der: Vec<u8>,
    pub description: String,
}

pub trait AttestationMetadataSource: Send + Sync {
    /// The serial number (`no`) of the BLOB the entries come from, `None`
    /// before the first ingestion. It changes whenever the entries do, so what
    /// was built from them is current for as long as it does not.
    fn blob_no(&self) -> impl Future<Output = AxiamResult<Option<i64>>> + Send;

    /// Look up a single MDS entry by AAGUID (the registration-time policy
    /// lookup, D7/D8). `None` means FIDO Alliance has no metadata for this
    /// AAGUID.
    fn get_entry(&self, aaguid: Uuid)
    -> impl Future<Output = AxiamResult<Option<MdsEntry>>> + Send;

    /// Every attestation root certificate known to MDS, one entry per
    /// `(aaguid, root certificate)` pair — an authenticator model can be
    /// covered by more than one root, and a root can cover more than one
    /// model, so the flattened list is the right shape for
    /// `AttestationCaListBuilder::insert_device_der`, which is called once
    /// per pair.
    ///
    /// `allowed_aaguids: Some(list)` restricts the result to those AAGUIDs
    /// only (W2-D3: "the cryptographic layer and the policy layer agree").
    /// `None` returns every root for every AAGUID MDS has metadata for.
    fn attestation_roots(
        &self,
        allowed_aaguids: Option<&[Uuid]>,
    ) -> impl Future<Output = AxiamResult<Vec<AttestationRootMaterial>>> + Send;
}

// ---------------------------------------------------------------------------
// GDPR — Consent (REQ-8)
// ---------------------------------------------------------------------------

pub trait ConsentRepository: Send + Sync {
    /// Record a new consent. Never updated in place.
    fn create(&self, input: CreateConsent) -> impl Future<Output = AxiamResult<Consent>> + Send;

    /// List all consent records for a user in a tenant.
    fn list_by_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<Vec<Consent>>> + Send;

    /// Withdraw every consent of one type for a user (GDPR Art. 7(3), X7 G8).
    ///
    /// Returns how many records were removed, so a caller can tell "withdrawn"
    /// from "there was nothing to withdraw" without a second read.
    ///
    /// # Why this table gains a delete, and why that is not a hole
    ///
    /// The rest of this trait treats a consent record as write-once, and the
    /// user table's `create_with_consent` depends on it: a user must never
    /// exist without proof that they accepted the terms of service
    /// (threat T-5-consent-gap). Art. 7(3) nevertheless requires that
    /// withdrawing a consent be as easy as giving it, and X7 G8 releases a
    /// postal address and a telephone number on the strength of a record in
    /// this table — a record that must therefore be removable, immediately,
    /// by the person it describes.
    ///
    /// The two are reconciled by **scope, not by trust**: implementations MUST
    /// refuse a `consent_type` outside the
    /// [`OIDC_SCOPE_RELEASE_CONSENT_PREFIX`] namespace, so no call to this
    /// method can reach a `terms_of_service` row however it is written. The
    /// invariant registration depends on is preserved by construction rather
    /// than by every caller remembering it.
    ///
    /// The record of what happened is not lost with the row. Granting and
    /// withdrawing both emit audit events, and the audit log is the
    /// append-only, signature-chained store — which is where a history belongs.
    /// This table holds *live* consent: the question the UserInfo endpoint asks
    /// it is "may I release this now", and a table that answered with tombstones
    /// would be one where forgetting to filter them releases data the subject
    /// withdrew.
    fn withdraw(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        consent_type: &str,
    ) -> impl Future<Output = AxiamResult<usize>> + Send;
}

/// The `consent_type` namespace X7 G8's scope-release records live in.
///
/// The full type is this prefix followed by the `client_id`, so consent is per
/// relying party: consenting to release a postal address to one client says
/// nothing about any other. [`ConsentRepository::withdraw`] accepts only types
/// inside this namespace.
pub const OIDC_SCOPE_RELEASE_CONSENT_PREFIX: &str = "oidc_scope_release:";

// ---------------------------------------------------------------------------
// GDPR — Account Deletion (D-08/D-09)
// ---------------------------------------------------------------------------

pub trait AccountDeletionRepository: Send + Sync {
    /// Create a deletion request; stores only the cancel_token_hash.
    fn create(
        &self,
        input: CreateAccountDeletion,
    ) -> impl Future<Output = AxiamResult<AccountDeletion>> + Send;

    /// Find by cancel-token hash (for the cancel-link endpoint).
    fn find_by_token_hash(
        &self,
        tenant_id: Uuid,
        cancel_token_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<AccountDeletion>>> + Send;

    /// Mark as cancelled (user clicked cancel link in time).
    ///
    /// Conditional: only a request still `pending` and not yet claimed by the
    /// purge sweep is cancelled; anything else is [`AxiamError::Conflict`] and
    /// changes nothing (item 11 of the 1.1.0 atomicity audit). The cancel
    /// endpoint uses the store's one-transaction cancel, which also re-enables
    /// the account.
    ///
    /// [`AxiamError::Conflict`]: crate::error::AxiamError::Conflict
    fn mark_cancelled(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Mark as completed (purge ran successfully). Conditional on the request
    /// still being `pending`: a cancelled request is never rewritten.
    fn mark_completed(
        &self,
        tenant_id: Uuid,
        id: Uuid,
    ) -> impl Future<Output = AxiamResult<()>> + Send;
}

// ---------------------------------------------------------------------------
// GDPR — Export Job (D-12/D-13)
// ---------------------------------------------------------------------------

pub trait ExportJobRepository: Send + Sync {
    /// Create a new queued export job.
    fn create(&self, input: CreateExportJob)
    -> impl Future<Output = AxiamResult<ExportJob>> + Send;

    /// Find queued jobs (for the export worker).
    fn find_queued(&self) -> impl Future<Output = AxiamResult<Vec<ExportJob>>> + Send;

    /// Mark job as ready with encrypted blob and single-use download token hash.
    fn set_ready(
        &self,
        id: Uuid,
        download_token_hash: String,
        encrypted_blob: Option<String>,
        file_path: Option<String>,
        blob_nonce: Option<String>,
        expires_at: chrono::DateTime<chrono::Utc>,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Find a ready job by its download token hash (single-use).
    fn find_by_download_token_hash(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<Option<ExportJob>>> + Send;

    /// Mark a job as downloaded (single-use consumed).
    fn mark_downloaded(&self, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Atomically consume a Ready export job: update status to 'downloaded'
    /// only if the current status is 'ready', then delete the row.
    ///
    /// Returns `true` if the job was successfully consumed (status was 'ready'),
    /// `false` if it was already consumed or in a different state (TOCTTOU-safe,
    /// CQ-B38 / REQ-14 AC-5).
    fn consume_ready_and_delete(&self, id: Uuid) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// Mark a job as failed (processing error; may be retried — CQ-B38/REQ-14 AC-5).
    fn mark_failed(&self, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Delete an expired or downloaded job and its file.
    fn delete(&self, id: Uuid) -> impl Future<Output = AxiamResult<()>> + Send;
}

// ---------------------------------------------------------------------------
// GDPR — Erasure Proof (D-06)
// ---------------------------------------------------------------------------

pub trait ErasureProofRepository: Send + Sync {
    /// Append a PII-free erasure proof record (INSERT-only).
    fn create(
        &self,
        input: CreateErasureProof,
    ) -> impl Future<Output = AxiamResult<ErasureProof>> + Send;
}

// ---------------------------------------------------------------------------
// Email-change notices and account-lock reports (O-7)
// ---------------------------------------------------------------------------

/// Storage of the email-change notices mailed to an account's previous address
/// and of the reports their "this wasn't me" link files. Every method is
/// tenant-scoped.
pub trait AccountLockReportRepository: Send + Sync {
    /// Record a notice: the change, its previous and new address, and the hash
    /// of the link's secret. Returns the notice; its `id` is the change id.
    fn create_notice(
        &self,
        input: crate::models::account_lock_report::CreateEmailChangeNotice,
    ) -> impl Future<Output = AxiamResult<crate::models::account_lock_report::EmailChangeNotice>> + Send;

    /// The notice `change_id` of `tenant_id`, used or not, expired or not.
    fn get_notice(
        &self,
        tenant_id: Uuid,
        change_id: Uuid,
    ) -> impl Future<
        Output = AxiamResult<Option<crate::models::account_lock_report::EmailChangeNotice>>,
    > + Send;

    /// Spend the notice `change_id` of `tenant_id`, lock its account and file
    /// its report, in one transaction (O-7b, L2). Only a notice that is
    /// unused, unexpired at the datastore's clock, whose stored hash is
    /// `token_hash`, and whose account has no open report is spent; anything
    /// else is `NotRedeemed` and writes nothing.
    ///
    /// In the same transaction: every other unused notice of the account is
    /// voided (H2a); the account becomes `Locked`; its previous address is put
    /// back, verified, unless another account of the tenant holds it, in which
    /// case the current address is marked unverified instead (H2b); every
    /// unconsumed reset and verification token of the account is deleted; a
    /// pending erasure request records `Locked` as its prior status; and the
    /// report is filed with `lock_incomplete` set. The credential wipe and
    /// the session revocation are the caller's, after this returns.
    fn redeem_notice(
        &self,
        tenant_id: Uuid,
        change_id: Uuid,
        token_hash: &str,
    ) -> impl Future<Output = AxiamResult<crate::models::account_lock_report::NoticeRedemption>> + Send;

    /// The tenant's reports, newest first, optionally only those in `status`.
    fn list_reports(
        &self,
        tenant_id: Uuid,
        status: Option<crate::models::account_lock_report::AccountLockReportStatus>,
        pagination: Pagination,
    ) -> impl Future<
        Output = AxiamResult<
            PaginatedResult<crate::models::account_lock_report::AccountLockReport>,
        >,
    > + Send;

    /// One report of the tenant. `NotFound` when the tenant has no such report.
    fn get_report(
        &self,
        tenant_id: Uuid,
        report_id: Uuid,
    ) -> impl Future<Output = AxiamResult<crate::models::account_lock_report::AccountLockReport>> + Send;

    /// Resolve an OPEN report with the reviewer's `outcome`: `Some(report)`
    /// when this call moved it to `resolved`, `None` when it was already
    /// resolved. `NotFound` when the tenant has no such report.
    fn resolve_report(
        &self,
        tenant_id: Uuid,
        report_id: Uuid,
        resolved_by: Uuid,
        resolution_note: Option<String>,
        outcome: crate::models::account_lock_report::UnlockOutcome,
    ) -> impl Future<
        Output = AxiamResult<Option<crate::models::account_lock_report::AccountLockReport>>,
    > + Send;

    /// Whether `user_id` of `tenant_id` has an OPEN report (O-7b, D-a): while
    /// it does, only the report's own unlock reactivates the account.
    fn has_open_report(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// Take the `account-enabled` owed for `user_id` (#1111): the report of an
    /// account that was already `Locked` announced `account-disabled`, and its
    /// unlock left the lock. Stamps every such report of the account that has no
    /// stamp yet, in one write, and answers whether there was one. Of two
    /// concurrent callers one gets `true`.
    fn claim_enabled_signal(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> impl Future<Output = AxiamResult<bool>> + Send;

    /// Set or clear the report's `lock_incomplete` flag (O-7b, L2).
    fn set_lock_incomplete(
        &self,
        tenant_id: Uuid,
        report_id: Uuid,
        incomplete: bool,
    ) -> impl Future<Output = AxiamResult<()>> + Send;

    /// Delete, across every tenant, the notices that were used before
    /// `dead_before` or expired before it (O-7b, L5): notices dead for longer
    /// than the retention. Returns how many went.
    fn sweep_notices(
        &self,
        dead_before: DateTime<Utc>,
    ) -> impl Future<Output = AxiamResult<u64>> + Send;
}

// ---------------------------------------------------------------------------
// Mail Publisher (D-14 — thin trait for async mail enqueue)
// ---------------------------------------------------------------------------

/// Trait for publishing outbound mail messages to the async delivery queue.
///
/// Implemented by `axiam-amqp`'s `MailOutboundPublisher`.  The thin trait
/// lives in `axiam-core` so that `axiam-audit` (which must not depend on
/// `axiam-amqp` due to the circular-dep constraint) can accept a generic
/// publisher without coupling to the AMQP infrastructure layer.
pub trait MailPublisher: Send + Sync {
    /// Enqueue a single outbound mail message.
    ///
    /// Implementations MUST be fire-and-forget at the call site: callers
    /// log a warning on error but do **not** propagate it to the client.
    fn publish(
        &self,
        msg: OutboundMailMessage,
    ) -> impl Future<Output = crate::error::AxiamResult<()>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;

    // -----------------------------------------------------------------------
    // Pagination (SEC-010 / CQ-B30)
    //
    // `clamp_pagination_limit` is a resource-exhaustion control, not a
    // convenience: it is the only thing standing between `?limit=100000000`
    // and a query that tries to materialise the whole table. It runs on the
    // SERDE path only — direct struct construction is deliberately unaffected,
    // because internal callers that ask for a large page have already been
    // reasoned about, while a query string has not.
    //
    // Both halves of that split are asserted below. A refactor that moved the
    // clamp into the struct would break internal callers silently; one that
    // dropped it from serde would reopen the DoS with no visible change.
    // -----------------------------------------------------------------------

    fn from_query(json: &str) -> Pagination {
        serde_json::from_str(json).expect("deserialises")
    }

    #[test]
    fn a_deserialised_limit_is_clamped_to_the_documented_bounds() {
        assert_eq!(from_query(r#"{"offset":0,"limit":100000000}"#).limit, 200);
        assert_eq!(from_query(r#"{"offset":0,"limit":201}"#).limit, 200);
        assert_eq!(from_query(r#"{"offset":0,"limit":200}"#).limit, 200);
        // A zero-size page is not a page; it would loop forever in any caller
        // that pages until it sees fewer rows than it asked for.
        assert_eq!(from_query(r#"{"offset":0,"limit":0}"#).limit, 1);
        assert_eq!(from_query(r#"{"offset":0,"limit":1}"#).limit, 1);
        // Anything already inside the range passes through untouched.
        assert_eq!(from_query(r#"{"offset":0,"limit":50}"#).limit, 50);
        assert_eq!(from_query(r#"{"offset":0,"limit":199}"#).limit, 199);
        // u64::MAX is the value an attacker actually sends.
        let max = format!(r#"{{"offset":0,"limit":{}}}"#, u64::MAX);
        assert_eq!(from_query(&max).limit, 200);
    }

    #[test]
    fn the_offset_is_not_clamped_because_it_bounds_no_work() {
        // Only `limit` decides how many rows come back, so only `limit` is a
        // DoS lever. A huge offset returns an empty page cheaply, and clamping
        // it would silently hand back page 1 to a caller that asked for page
        // 10 000 — a correctness bug in service of no security gain.
        assert_eq!(
            from_query(r#"{"offset":100000000,"limit":10}"#).offset,
            100_000_000
        );
    }

    #[test]
    fn direct_construction_bypasses_the_clamp_on_purpose() {
        // The doc comment says "direct struct construction is unaffected".
        // Internal callers rely on it — an export or a reconciliation job asks
        // for a big page knowingly, and it has not come from a query string.
        let p = Pagination {
            offset: 0,
            limit: 100_000,
            search: None,
        };
        assert_eq!(p.limit, 100_000);
    }

    // -----------------------------------------------------------------------
    // `search` — normalised on the serde path, and again in `search_term`.
    //
    // The two are not redundant. `normalize_search` sees a query string;
    // `search_term` is what every repository actually calls, and it also sees
    // every `Pagination` built in code — a test, an internal caller, an SDK
    // assembling the struct. A term that only the serde path cleaned would be
    // clean "usually", which for a filter that decides what rows a caller sees
    // is not a property worth having.
    // -----------------------------------------------------------------------

    #[test]
    fn a_blank_search_deserialises_to_no_search() {
        // A UI sends `?search=` on every keystroke, including after the box is
        // cleared. That must mean "no filter", not "rows containing the empty
        // string" — a different query plan for the same intent.
        assert_eq!(from_query(r#"{"search":""}"#).search, None);
        assert_eq!(from_query(r#"{"search":"   "}"#).search, None);
        assert_eq!(from_query(r#"{"search":"\t\n"}"#).search, None);
        assert_eq!(from_query("{}").search, None);
    }

    #[test]
    fn a_deserialised_search_is_trimmed() {
        assert_eq!(
            from_query(r#"{"search":"  admin  "}"#).search.as_deref(),
            Some("admin")
        );
    }

    #[test]
    fn a_search_term_is_length_capped() {
        // The term reaches a substring scan over every row in the tenant, so an
        // unbounded one is CPU a caller gets to spend. The cap is generous
        // enough for a full UUID, which is the longest thing anyone pastes.
        let long = "a".repeat(10_000);
        let p = from_query(&format!(r#"{{"search":"{long}"}}"#));
        assert_eq!(p.search.as_deref().map(str::len), Some(128));
    }

    #[test]
    fn search_term_lowercases_and_trims_however_the_struct_was_built() {
        // Direct construction bypasses serde — deliberately, for `limit`. It
        // must NOT bypass this: `Some("   ")` reaching a repository asks for
        // rows containing three spaces, returns nothing, and looks like a
        // working filter that found no matches.
        let built = Pagination {
            offset: 0,
            limit: 50,
            search: Some("  AdMiN \n".into()),
        };
        assert_eq!(built.search_term().as_deref(), Some("admin"));

        let blank = Pagination {
            offset: 0,
            limit: 50,
            search: Some("   ".into()),
        };
        assert_eq!(blank.search_term(), None);
    }

    #[test]
    fn no_search_stays_no_search() {
        assert_eq!(Pagination::default().search_term(), None);
    }

    #[test]
    fn the_default_page_is_the_documented_one() {
        let p = Pagination::default();
        assert_eq!(p.offset, 0);
        assert_eq!(p.limit, 50);
        // `#[serde(default)]` on the struct means an absent field falls back
        // here rather than to u64's zero — and a zero limit would be the
        // infinite-loop page described above.
        let empty = from_query("{}");
        assert_eq!(empty.offset, 0);
        assert_eq!(empty.limit, 50);
        // One field present, the other defaulted.
        assert_eq!(from_query(r#"{"offset":20}"#).limit, 50);
        assert_eq!(from_query(r#"{"limit":10}"#).offset, 0);
    }

    // -----------------------------------------------------------------------
    // ProofKind
    // -----------------------------------------------------------------------

    #[test]
    fn proof_kind_wire_names_are_stable() {
        // These strings are a storage format: the replay table is keyed on
        // them, so renaming one would silently split the namespace and let a
        // proof that was already spent be replayed once more under its new
        // name.
        assert_eq!(ProofKind::ClientAssertion.as_str(), "client_assertion");
        assert_eq!(ProofKind::DpopProof.as_str(), "dpop_proof");
        assert_eq!(ProofKind::WebauthnAssertion.as_str(), "webauthn_assertion");
        assert_ne!(
            ProofKind::ClientAssertion.as_str(),
            ProofKind::DpopProof.as_str()
        );
    }

    // -----------------------------------------------------------------------
    // The provided `list_by_tenant` default
    // -----------------------------------------------------------------------

    #[test]
    fn list_by_tenant_defaults_to_empty_so_test_doubles_keep_compiling() {
        // The default exists so pre-existing test doubles did not all have to
        // grow a method when D9 added tenant-wide listing. Its contract is
        // "empty", and that must stay true: a double that silently returned
        // something would make a compliance report look complete when the
        // repository behind it had never been asked.
        struct Double;
        impl WebauthnCredentialRepository for Double {
            async fn create(
                &self,
                _input: CreateWebauthnCredential,
            ) -> AxiamResult<WebauthnCredential> {
                unreachable!("not exercised by this test")
            }
            async fn get_by_id(&self, _t: Uuid, _i: Uuid) -> AxiamResult<WebauthnCredential> {
                unreachable!("not exercised by this test")
            }
            async fn list_by_user(
                &self,
                _t: Uuid,
                _u: Uuid,
            ) -> AxiamResult<Vec<WebauthnCredential>> {
                unreachable!("not exercised by this test")
            }
            async fn update_last_used(&self, _t: Uuid, _i: Uuid) -> AxiamResult<()> {
                unreachable!("not exercised by this test")
            }
            async fn delete(&self, _t: Uuid, _i: Uuid) -> AxiamResult<()> {
                unreachable!("not exercised by this test")
            }
            async fn count_by_user(&self, _t: Uuid, _u: Uuid) -> AxiamResult<u64> {
                unreachable!("not exercised by this test")
            }
            async fn delete_by_user(&self, _t: Uuid, _u: Uuid) -> AxiamResult<u64> {
                unreachable!("not exercised by this test")
            }
            // list_by_tenant deliberately NOT overridden — the default is
            // what is under test.
        }

        // Polled by hand rather than through an executor: axiam-core is
        // layer 0 and depends on no runtime, and a dev-dependency on one just
        // to drive a future that never yields would be a dependency the
        // layering check has to reason about forever.
        let mut fut = std::pin::pin!(Double.list_by_tenant(Uuid::new_v4()));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let got = match fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(r) => r.expect("the default never fails"),
            std::task::Poll::Pending => panic!("the default must not yield"),
        };
        assert!(got.is_empty());
    }

    // -----------------------------------------------------------------------
    // Provided defaults on the scope and OPAQUE repositories
    // -----------------------------------------------------------------------

    /// Drive a future that never yields, without pulling a runtime into
    /// layer 0 — the same reasoning as
    /// [`list_by_tenant_defaults_to_empty_so_test_doubles_keep_compiling`].
    fn now<F: Future>(future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match future.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(output) => output,
            std::task::Poll::Pending => panic!("a provided default must not yield"),
        }
    }

    fn a_scope(tenant_id: Uuid, resource_id: Uuid, name: &str) -> Scope {
        let now = chrono::Utc::now();
        Scope {
            id: Uuid::new_v4(),
            tenant_id,
            resource_id,
            name: name.to_string(),
            description: String::new(),
            created_at: now,
            updated_at: now,
        }
    }

    /// One scope per resource, named after it, so the order the default
    /// assembles them in is visible in the result.
    struct ScopePerResource;

    impl ScopeRepository for ScopePerResource {
        async fn create(&self, _input: CreateScope) -> AxiamResult<Scope> {
            unreachable!("not exercised by this test")
        }
        async fn get_by_id(&self, _t: Uuid, _i: Uuid) -> AxiamResult<Scope> {
            unreachable!("not exercised by this test")
        }
        async fn update(&self, _t: Uuid, _i: Uuid, _input: UpdateScope) -> AxiamResult<Scope> {
            unreachable!("not exercised by this test")
        }
        async fn delete(&self, _t: Uuid, _i: Uuid) -> AxiamResult<()> {
            unreachable!("not exercised by this test")
        }
        async fn list_by_resource(
            &self,
            tenant_id: Uuid,
            resource_id: Uuid,
        ) -> AxiamResult<Vec<Scope>> {
            Ok(vec![a_scope(tenant_id, resource_id, "read")])
        }
        // list_by_resources deliberately NOT overridden.
    }

    #[test]
    fn the_batched_scope_lookup_preserves_the_order_it_was_given() {
        // The default concatenates per-resource results in argument order, and
        // its doc tells callers that "nearest ancestor wins" is *their* job,
        // imposed from the resource order they already hold. That instruction
        // is only followable if this order is the one they passed in — a
        // default that sorted or deduplicated would silently invert precedence
        // in a hierarchy.
        let tenant_id = Uuid::new_v4();
        let resources: Vec<Uuid> = (0..3).map(|_| Uuid::new_v4()).collect();

        let scopes = now(ScopePerResource.list_by_resources(tenant_id, &resources))
            .expect("the default propagates the per-resource results");

        assert_eq!(
            scopes.iter().map(|s| s.resource_id).collect::<Vec<_>>(),
            resources
        );
    }

    #[test]
    fn the_batched_scope_lookup_asks_nothing_for_an_empty_resource_list() {
        // An empty hierarchy is the common case for a root resource, and the
        // caller should get an empty page rather than an error.
        let scopes = now(ScopePerResource.list_by_resources(Uuid::new_v4(), &[]))
            .expect("no resources is not a failure");

        assert!(scopes.is_empty());
    }

    /// A repository that never grew the coverage-gate query.
    struct WithoutTheCoverageGate;

    impl OpaqueCredentialRepository for WithoutTheCoverageGate {
        async fn upsert(&self, _input: CreateOpaqueCredential) -> AxiamResult<OpaqueCredential> {
            unreachable!("not exercised by this test")
        }
        async fn get_by_user(&self, _t: Uuid, _u: Uuid) -> AxiamResult<OpaqueCredential> {
            unreachable!("not exercised by this test")
        }
        async fn delete_for_user(&self, _t: Uuid, _u: Uuid) -> AxiamResult<bool> {
            unreachable!("not exercised by this test")
        }
        async fn count_for_tenant(&self, _t: Uuid) -> AxiamResult<u64> {
            unreachable!("not exercised by this test")
        }
        // count_active_users_without_credential deliberately NOT overridden.
    }

    #[test]
    fn the_stranded_user_count_defaults_to_nobody_rather_than_to_everybody() {
        // The gate reads "how many active users would lose their way in if
        // OPAQUE became mandatory". Zero means nobody is stranded, so the
        // default is permissive by construction — which is right for a double
        // that never models credentials, and would be wrong in the other
        // direction: a default of "all of them" would block the switch for a
        // caller whose repository simply predates the query.
        let stranded =
            now(WithoutTheCoverageGate.count_active_users_without_credential(Uuid::new_v4()))
                .expect("the default never fails");

        assert_eq!(stranded, 0);
    }

    // -----------------------------------------------------------------------
    // `anonymize_user_marked` default (#784)
    //
    // An implementation that keeps no record marker inherits the default: it
    // must write through `anonymize_user` with the same identifiers and answer
    // `true`, and a failure of that write must reach the caller unchanged.
    // -----------------------------------------------------------------------

    struct RecordingUsers {
        calls: std::sync::Mutex<Vec<(Uuid, Uuid, String, String)>>,
        fail: bool,
    }

    /// The methods the default under test never calls.
    macro_rules! never_called {
        ($($name:ident($($arg:ty),*) -> $ret:ty;)*) => {
            $(async fn $name(&self, $(_: $arg),*) -> $ret { unreachable!() })*
        };
    }

    impl UserRepository for RecordingUsers {
        never_called! {
            create(CreateUser) -> AxiamResult<User>;
            get_by_id(Uuid, Uuid) -> AxiamResult<User>;
            get_by_username(Uuid, &str) -> AxiamResult<User>;
            get_by_email(Uuid, &str) -> AxiamResult<User>;
            update(Uuid, Uuid, UpdateUser) -> AxiamResult<User>;
            delete(Uuid, Uuid) -> AxiamResult<()>;
            update_totp_step(Uuid, Uuid, u64) -> AxiamResult<bool>;
            list(Uuid, Pagination) -> AxiamResult<PaginatedResult<User>>;
            increment_failed_logins(Uuid, Uuid, u32, i64, f64, i64) -> AxiamResult<()>;
        }
        async fn anonymize_user(
            &self,
            tenant_id: Uuid,
            user_id: Uuid,
            email_hash: &str,
            pseudonym: &str,
        ) -> AxiamResult<()> {
            self.calls.lock().unwrap().push((
                tenant_id,
                user_id,
                email_hash.to_owned(),
                pseudonym.to_owned(),
            ));
            if self.fail {
                Err(AxiamError::Internal("write refused".into()))
            } else {
                Ok(())
            }
        }
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
            .block_on(f)
    }

    #[test]
    fn the_default_marked_anonymisation_delegates_and_answers_true() {
        let repo = RecordingUsers {
            calls: Default::default(),
            fail: false,
        };
        let (tenant, user) = (Uuid::new_v4(), Uuid::new_v4());
        let wrote = block_on(repo.anonymize_user_marked(tenant, user, "h", "p", Utc::now()))
            .expect("the default does not fail");
        assert!(
            wrote,
            "the default has no marker to lose, so it always wrote"
        );
        assert_eq!(
            *repo.calls.lock().unwrap(),
            vec![(tenant, user, "h".to_owned(), "p".to_owned())]
        );
    }

    #[test]
    fn the_default_marked_anonymisation_surfaces_a_failed_write() {
        let repo = RecordingUsers {
            calls: Default::default(),
            fail: true,
        };
        let outcome = block_on(repo.anonymize_user_marked(
            Uuid::new_v4(),
            Uuid::new_v4(),
            "h",
            "p",
            Utc::now(),
        ));
        assert!(matches!(outcome, Err(AxiamError::Internal(_))));
        assert_eq!(repo.calls.lock().unwrap().len(), 1);
    }
}
