//! Authentication service — login, logout, token refresh, and MFA.

use axiam_core::at_rest::{AtRestKeyring, Location};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::directory::{
    DirectoryAuthError, SharedDirectoryAuditSink, SharedDirectoryAuthenticator,
    SharedDirectoryGroupMapper, same_directory_entry,
};
use axiam_core::models::mfa_method::{MfaActivation, MfaMethodType};
use axiam_core::models::password_history::CreatePasswordHistoryEntry;
use axiam_core::models::reactor::{
    ReactorGate, ReactorOutcome, SharedReactorGate, events as reactor_events, noop_reactor_gate,
};
use axiam_core::models::session::{Amr, AuthenticationEvidence, CreateSession, Session};
use axiam_core::models::settings::{LockoutPolicy, MfaPolicy, PasswordPolicy};
use axiam_core::models::tenant_settings::SharedTenantSettings;
use axiam_core::models::user::{UpdateUser, User, UserStatus};
use axiam_core::models::webauthn_credential::WebauthnCredentialType;
use axiam_core::repository::{
    FederationLinkRepository, PasswordHistoryRepository, RefreshTokenRepository, SessionRepository,
    UserRepository, WebauthnCredentialRepository,
};
use axiam_core::session_end::SessionEnd;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use std::borrow::Cow;
use std::sync::Arc;
use tokio::sync::Semaphore;

use crate::config::AuthConfig;
use crate::crypto_gate::HashGate;
use crate::error::AuthError;
use crate::open_questions::{OpenQuestions, Place, Purpose, TokenPlace, Turn};
use crate::password::PasswordVerdict;
use crate::pre_issue::{
    ExtClaims, FIRST_PARTY_CLIENT_ID, FirstPartyDoor, console_ext, pre_issue_verdict,
};
use crate::tenant_config::{config_for_tenant, tenant_settings};
use crate::token::AUD_USER;
use crate::webauthn::WebauthnService;
use crate::{password, token, totp};
use webauthn_rs::prelude::PublicKeyCredential;

mod directory;
pub use directory::{
    AUDIT_ACCOUNT_LINKED, AUDIT_GROUP_MAPPING_REFUSED, AUDIT_GROUPS_MAPPED, AUDIT_GROUPS_REFUSED,
    AUDIT_JIT_PROVISIONED, AUDIT_JIT_REFUSED, DirectoryLinkOutcome, RepositoryDirectoryAuditSink,
};

// -----------------------------------------------------------------------
// Input / output types
// -----------------------------------------------------------------------

/// Input for the login flow.
pub struct LoginInput {
    pub tenant_id: Uuid,
    pub org_id: Uuid,
    pub username_or_email: String,
    pub password: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    /// Tenant-effective MFA policy — when present and `mfa_enforced` is
    /// true, users without MFA will be asked to set it up before
    /// completing login.
    pub mfa_policy: Option<MfaPolicy>,
    /// Tenant-effective lockout policy — the `max_failed_login_attempts` and
    /// backoff an administrator set on the organization (optionally narrowed by
    /// the tenant).
    ///
    /// `None` falls back to the deployment-wide [`AuthConfig`] defaults, which
    /// is right only where no tenant policy can be resolved. Leaving this `None`
    /// on the ordinary login path is how the organization's configured threshold
    /// stops being the one that applies — the exact bug this field exists to
    /// close.
    pub lockout_policy: Option<LockoutPolicy>,
}
axiam_core::redacted_debug!(LoginInput);

/// Successful login result (no MFA required).
///
/// Three of its five fields are credentials, so [`Debug`] is implemented by
/// hand and redacts all of them. The derive would have printed an access
/// token, a refresh token and now an OP browser-session token into any
/// `{:?}` — a log line, an `assert!` message, a panic — which is exactly the
/// cleartext-logging defect CodeQL caught in W2 on this type's enclosing
/// [`LoginResult`].
pub struct LoginOutput {
    pub access_token: String,
    pub refresh_token: String,
    pub session_id: Uuid,
    /// The access token's lifetime, as it applies to this tenant.
    pub expires_in: u64,
    /// The session's and refresh token's, likewise: the cookies' `Max-Age`.
    pub refresh_expires_in: u64,
    /// W3 — the raw `axiam_op_session` value for this login.
    ///
    /// Returned exactly once, the way the refresh token is: only its SHA-256
    /// reaches the database. The REST layer turns it into the path-scoped,
    /// `SameSite=Lax` cookie that lets `/oauth2/authorize` recognise this
    /// browser on a cross-site navigation from a relying party.
    pub browser_session_token: String,
}

impl std::fmt::Debug for LoginOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginOutput")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("session_id", &self.session_id)
            .field("expires_in", &self.expires_in)
            .field("refresh_expires_in", &self.refresh_expires_in)
            .field("browser_session_token", &"<redacted>")
            .finish()
    }
}

/// How long a refresh waits for others with the same token (B1): as long as the
/// reactors may take to answer one, and a second for its reads and writes.
const MAX_WAIT_FOR_ANOTHER_REFRESH: std::time::Duration =
    std::time::Duration::from_millis(axiam_core::models::reactor::MAX_TIMEOUT_MS as u64 + 1_000);

/// Login result — full success, MFA challenge, or MFA setup required.
#[derive(Debug)]
pub enum LoginResult {
    /// Credentials valid, no MFA — tokens issued.
    Success(LoginOutput),
    /// Credentials valid, MFA required — client must call `verify_mfa`.
    MfaRequired(MfaChallengeOutput),
    /// Credentials valid, MFA enforced by policy but not yet configured
    /// — client must complete MFA enrollment using the setup token.
    MfaSetupRequired(MfaSetupOutput),
}

/// Output returned when MFA enforcement requires initial setup.
///
/// [`Debug`] is implemented by hand and redacts the setup token, for the same
/// reason as [`LoginOutput`]: the enclosing [`LoginResult`] derives `Debug`.
pub struct MfaSetupOutput {
    /// Short-lived JWT the client must present to `enroll_mfa_with_setup_token`
    /// and `confirm_mfa_with_setup_token`.
    pub setup_token: String,
}

/// MFA challenge token returned when login detects MFA is enabled.
///
/// [`Debug`] is implemented by hand and redacts the challenge token, for the
/// same reason as [`LoginOutput`].
pub struct MfaChallengeOutput {
    /// Short-lived JWT encoding user_id + tenant_id + org_id.
    pub challenge_token: String,
    /// Available MFA method types (e.g. `["totp", "webauthn"]`).
    ///
    /// Populated by the REST handler layer (not `AuthService`) because
    /// `AuthService` does not have visibility into WebAuthn credentials.
    pub available_methods: Vec<String>,
}

impl std::fmt::Debug for MfaSetupOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaSetupOutput")
            .field("setup_token", &"<redacted>")
            .finish()
    }
}

impl std::fmt::Debug for MfaChallengeOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaChallengeOutput")
            .field("challenge_token", &"<redacted>")
            .field("available_methods", &self.available_methods)
            .finish()
    }
}

/// Input for the refresh token rotation flow.
pub struct RefreshInput {
    pub tenant_id: Uuid,
    pub org_id: Uuid,
    pub raw_refresh_token: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}
axiam_core::redacted_debug!(RefreshInput);

/// Successful refresh result (new token pair).
pub struct RefreshOutput {
    pub access_token: String,
    pub refresh_token: String,
    pub session_id: Uuid,
    pub expires_in: u64,
    /// The new session's and refresh token's lifetime.
    pub refresh_expires_in: u64,
}
axiam_core::redacted_debug!(RefreshOutput);

/// Result of MFA enrollment (step 1).
pub struct EnrollMfaOutput {
    /// Base32-encoded TOTP secret (for manual entry).
    pub secret_base32: String,
    /// `otpauth://` URI for QR code generation.
    pub totp_uri: String,
}
axiam_core::redacted_debug!(EnrollMfaOutput);

/// Input for MFA verification after login challenge.
pub struct VerifyMfaInput {
    pub challenge_token: String,
    pub totp_code: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    /// Tenant-effective lockout policy, as on [`LoginInput::lockout_policy`]
    /// (SA-43): a wrong TOTP code accrues toward the same per-account lockout
    /// a wrong password does. `None` meters against the deployment default.
    pub lockout_policy: Option<LockoutPolicy>,
}
axiam_core::redacted_debug!(VerifyMfaInput);

// -----------------------------------------------------------------------
// MFA challenge token claims (internal JWT)
// -----------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct MfaChallengeClaims {
    sub: String,
    tenant_id: String,
    org_id: String,
    purpose: String,
    iss: String,
    iat: i64,
    /// The issue time in nanoseconds since the Unix epoch. `iat` is whole
    /// seconds, which cannot tell a token minted just after a credential change
    /// from one minted just before it in the same second (SA-06, QR2-6). Both
    /// token kinds are server-internal, so the claim is ours to add. Absent on a
    /// token minted before it existed; the comparison then uses `iat`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    iat_ns: Option<i64>,
    /// The user's credential version when this token was issued, read in the
    /// same row as the password hash the login verified (SA-06, SR3-1). Refused
    /// once the user's version differs, which no ordering of two clocks can
    /// defeat. Absent on a token minted before the claim existed; the
    /// timestamp check alone then applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cv: Option<i64>,
    /// A setup token's single-use id (SA-43): the token is spent, once, when
    /// the sign-in it interrupted completes
    /// ([`AuthService::spend_setup_token`]). Absent on challenge
    /// tokens, and on a setup token minted before the claim existed, which
    /// therefore cannot complete a sign-in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jti: Option<String>,
    exp: i64,
}

/// A setup token that has been spent (SA-43): proof, obtainable only from
/// [`AuthService::spend_setup_token`], that this token's single use was
/// claimed by the caller holding it. [`AuthService::complete_setup_token_login`]
/// takes one, so a session can only be issued for a token spent exactly once,
/// and the WebAuthn setup finish spends it *before* it stores a credential.
#[derive(Debug)]
pub struct SpentSetupToken {
    user_id: Uuid,
    tenant_id: Uuid,
    org_id: Uuid,
    credential_version: i64,
}

impl SpentSetupToken {
    /// The account the token was issued to.
    pub fn user_id(&self) -> Uuid {
        self.user_id
    }
    /// The tenant the token was issued in.
    pub fn tenant_id(&self) -> Uuid {
        self.tenant_id
    }
    /// The organization of that tenant.
    pub fn org_id(&self) -> Uuid {
        self.org_id
    }
}

/// What a verified setup token names (SA-43): the account, the credential
/// version read while it was checked, and what spends it.
struct SetupTokenIds {
    user_id: Uuid,
    tenant_id: Uuid,
    org_id: Uuid,
    credential_version: i64,
    jti: Option<String>,
    exp: i64,
}

/// A TOTP enrolment code that verified and has not yet been recorded (SR1-2):
/// the pending secret it was checked against (`None` for an enrolment started
/// before the pending column existed), what that opens to, and the time step
/// the code used.
pub struct VerifiedEnrolment {
    pending: Option<String>,
    secret: Zeroizing<Vec<u8>>,
    used_step: u64,
}

/// The reason every refusal of an MFA challenge gives for a token that is not
/// (or is no longer) a valid challenge: a forged or mistyped one, one that
/// predates a credential change, and one for a user that is gone. A single
/// text, so the client-visible answer reveals nothing about *why* (SR3-2).
const NOT_AN_MFA_CHALLENGE: &str = "not an MFA challenge token";

// -----------------------------------------------------------------------
// AuthService
// -----------------------------------------------------------------------

/// Authentication service.
///
/// Generic over repository implementations so that the auth layer
/// has no dependency on the database crate.
///
/// `T` is the OAuth2 refresh-token repository. It is used by
/// `revoke_all_sessions` and `revoke_all_sessions_except` to ensure that
/// both session-flow and OAuth2-flow refresh tokens are revoked whenever
/// a credential change occurs (RESEARCH §4 — "two chokepoints").
#[derive(Clone)]
pub struct AuthService<
    U: UserRepository,
    S: SessionRepository,
    F: FederationLinkRepository,
    T: RefreshTokenRepository,
> {
    user_repo: U,
    session_repo: S,
    federation_repo: F,
    refresh_token_repo: T,
    /// Encrypts TOTP secrets; `None` without an MFA key.
    mfa_keyring: Option<AtRestKeyring>,
    config: AuthConfig,
    /// Bounding semaphore (CQ-B02): limits concurrent Argon2 operations to prevent
    /// CPU-bound crypto from starving the Tokio async runtime under login bursts.
    crypto_semaphore: Arc<Semaphore>,
    /// X1 — the `login.post_auth` interceptor chain.
    ///
    /// A field rather than a type parameter, and never an `Option`. `AuthService`
    /// is already generic over four repositories and is named explicitly in
    /// `AppState<C>`; a fifth parameter would push the broker choice into the
    /// signature of a crate whose whole design is not to know a broker exists.
    /// A deployment without reactors holds
    /// [`axiam_core::models::reactor::NoopReactorGate`] here, so there is one
    /// login path in every build rather than two that can drift.
    reactor_gate: SharedReactorGate,
    /// The questions the reactors are being asked about an account (B1).
    open_questions: OpenQuestions,
    /// G-3 (T23.3.2) — how a directory account's password is checked.
    ///
    /// An `Option`, unlike the reactor gate, because absence has a meaning the
    /// login path must act on: with no authenticator, **no tenant can use a
    /// directory**, and a directory account (one whose
    /// [`User::directory_external_id`] is set) fails sign-in closed with the
    /// generic failure — it is never checked against its local hash. The
    /// composition root always attaches one; test harnesses that do not
    /// exercise directories leave it out.
    directory_authenticator: Option<SharedDirectoryAuthenticator>,
    /// G-3 (T23.3.3) — where just-in-time provisioning, its refusals and the
    /// linking of an account write their audit rows. Optional for the reason
    /// the authenticator is: a harness that does not exercise directories
    /// leaves it out, and the rows are simply not written.
    directory_audit: Option<SharedDirectoryAuditSink>,
    /// G-3 (T23.3.4, D-30) — applies the tenant's directory group mapping on
    /// every successful directory sign-in, before a session or an MFA challenge
    /// is issued. Optional for the reason the authenticator is: a harness that
    /// does not exercise directories leaves it out and no mapping is applied.
    /// With one attached, a mapping that cannot be applied **refuses the
    /// sign-in** (fail closed); see [`Self::apply_directory_group_mapping`].
    directory_group_mapper: Option<SharedDirectoryGroupMapper>,
    /// F4 P23W3-02 (T-332) — the failed-attempt counter for login names AXIAM
    /// holds no account for, which with just-in-time provisioning on reach the
    /// directory. Shared by every clone of the service (one per process), and
    /// consulted before the directory is asked; see
    /// [`crate::unknown_name_lockout`].
    unknown_name_lockout: Arc<crate::unknown_name_lockout::UnknownNameLockout>,
    /// SA-13 (N16, D-3) — whether the tenant still admits its principals,
    /// asked where every browser sign-in ends ([`Self::create_session_and_tokens`]:
    /// password, OPAQUE, WebAuthn, federation and social login, the MFA and
    /// setup-token completions, directory accounts) and on every refresh.
    ///
    /// Optional for the reason the directory authenticator is: a harness that
    /// does not exercise tenant lifecycle leaves it out. The composition root
    /// and `AppState` always attach the tenant repository, and with it a
    /// suspended tenant's sign-in or refresh is refused `tenant_suspended`
    /// with nothing issued. One tenant read per sign-in or refresh, uncached.
    tenant_admission: Option<axiam_core::models::tenant::SharedTenantAdmission>,
    /// U-5 — where a sign-in refused for the account's *status* is recorded
    /// (audit row, and a fresh verification mail for a pending account). The
    /// caller is answered `invalid credentials` whether or not one is attached.
    sign_in_refusal: Option<axiam_core::models::sign_in_refusal::SharedSignInRefusalSink>,
    /// #1166 — the tenant's effective lifetimes and email verification rule.
    /// Without one (a harness) the deployment's values apply.
    tenant_settings: Option<SharedTenantSettings>,
}

impl<
    U: UserRepository,
    S: SessionRepository,
    F: FederationLinkRepository,
    T: RefreshTokenRepository,
> AuthService<U, S, F, T>
{
    pub fn new(
        user_repo: U,
        session_repo: S,
        federation_repo: F,
        refresh_token_repo: T,
        config: AuthConfig,
        crypto_semaphore: Arc<Semaphore>,
    ) -> Self {
        Self {
            user_repo,
            session_repo,
            federation_repo,
            refresh_token_repo,
            mfa_keyring: config.mfa_keyring(),
            config,
            crypto_semaphore,
            reactor_gate: noop_reactor_gate(),
            open_questions: OpenQuestions::default(),
            directory_authenticator: None,
            directory_audit: None,
            directory_group_mapper: None,
            unknown_name_lockout: Arc::default(),
            tenant_admission: None,
            sign_in_refusal: None,
            tenant_settings: None,
        }
    }

    /// Enforce each tenant's own lifetimes and email verification rule (#1166).
    pub fn with_tenant_settings(mut self, source: SharedTenantSettings) -> Self {
        self.tenant_settings = Some(source);
        self
    }

    /// The configuration that applies to `tenant_id`.
    async fn config_for(&self, tenant_id: Uuid) -> Cow<'_, AuthConfig> {
        config_for_tenant(self.tenant_settings.as_ref(), &self.config, tenant_id).await
    }

    /// May `status` sign in to this tenant with a credential AXIAM checks? A
    /// pending account may for the tenant's grace period, never longer than the
    /// deployment's, and for good where the tenant does not require
    /// verification.
    async fn check_user_status(
        &self,
        tenant_id: Uuid,
        status: &UserStatus,
        created_at: chrono::DateTime<Utc>,
    ) -> Result<(), AuthError> {
        let mut grace = self.config.email_verification_grace_period_hours;
        // Only a pending account depends on the tenant: spare the read.
        if matches!(status, UserStatus::PendingVerification)
            && let Some(settings) = tenant_settings(self.tenant_settings.as_ref(), tenant_id).await
        {
            if !settings.email.email_verification_required {
                return Ok(());
            }
            grace = grace.min(settings.email.email_verification_grace_period_hours);
        }
        account_status_permits(status, created_at, grace)
    }

    /// Attach the record of status-refused sign-ins (U-5). Without one the
    /// refusal is still generic on the wire and still logged; nothing is
    /// audited and no verification mail is sent.
    pub fn with_sign_in_refusal_sink(
        mut self,
        sink: axiam_core::models::sign_in_refusal::SharedSignInRefusalSink,
    ) -> Self {
        self.sign_in_refusal = Some(sink);
        self
    }

    /// Answer a sign-in whose credential verified for an account whose status
    /// refuses it (U-5).
    ///
    /// The answer is `generic`, the one a wrong credential gets on this path:
    /// which status the account is in is a fact about the account that a
    /// stolen-credential run must not learn (ASVS 5.0 V6.3.8). The real reason
    /// is recorded here instead — a `tracing` event, and the attached
    /// [`axiam_core::models::sign_in_refusal::SignInRefusalSink`]'s audit row
    /// (and, for a pending account, its mail). Nothing about the credential is
    /// recorded.
    ///
    /// Returns the error to send. The caller must not clear the failed-attempt
    /// counter on this path: a right password on a refused account is not a
    /// successful sign-in.
    async fn refuse_account_status(
        &self,
        user: &User,
        path: &'static str,
        ip_address: Option<&str>,
        generic: AuthError,
    ) -> AxiamError {
        let refusal = crate::sign_in_refusal::refusal_of(user, path, ip_address);
        tracing::warn!(
            target: "axiam::auth",
            tenant_id = %user.tenant_id,
            user_id = %user.id,
            status = ?refusal.status,
            path,
            "sign-in refused: the credential verified but the account's status refuses it              (answered as invalid credentials)"
        );
        if let Some(sink) = &self.sign_in_refusal {
            sink.refused(refusal).await;
        }
        generic.into()
    }

    /// [`Self::ensure_can_sign_in`] for a caller that has just verified a
    /// credential or an assertion (U-5): a refusal is recorded and answered as
    /// `invalid credentials`, never with the account's status.
    pub async fn admit_account_to_sign_in(
        &self,
        user: &User,
        path: &'static str,
        ip_address: Option<&str>,
    ) -> AxiamResult<()> {
        match self.ensure_can_sign_in(user).await {
            Ok(()) => Ok(()),
            Err(
                AuthError::AccountLocked
                | AuthError::AccountInactive
                | AuthError::AccountPendingVerification,
            ) => Err(self
                .refuse_account_status(user, path, ip_address, AuthError::InvalidCredentials)
                .await),
            Err(other) => Err(other.into()),
        }
    }

    /// [`account_may_be_issued_a_token`] for a federated sign-in (U-5): the
    /// identity provider has authenticated the person, and a status or a
    /// failed-login lockout that refuses the account is answered `invalid
    /// credentials` and recorded, never named. Nothing is written to the
    /// account: the lock and the failure counter stay as they are.
    pub async fn admit_federated_account(
        &self,
        user: &User,
        path: &'static str,
        ip_address: Option<&str>,
    ) -> AxiamResult<()> {
        match account_may_be_issued_a_token(user) {
            Ok(()) => Ok(()),
            Err(_) => Err(self
                .refuse_account_status(user, path, ip_address, AuthError::InvalidCredentials)
                .await),
        }
    }

    /// Attach the tenant lifecycle check (SA-13, N16, D-3): a sign-in or a
    /// refresh for a tenant that does not admit its principals
    /// ([`axiam_core::models::tenant::tenant_accepts_principals`]) is refused
    /// `tenant_suspended`, before any session or token is written.
    pub fn with_tenant_admission(
        mut self,
        admission: axiam_core::models::tenant::SharedTenantAdmission,
    ) -> Self {
        self.tenant_admission = Some(admission);
        self
    }

    /// The tenant lifecycle check, when one is attached (SA-13).
    async fn admit_tenant(&self, tenant_id: Uuid) -> AxiamResult<()> {
        match &self.tenant_admission {
            Some(admission) => admission.admit(tenant_id).await,
            None => Ok(()),
        }
    }

    /// QR5-1 / SR5-2: the read-only lock re-check that runs **before**
    /// [`Self::admit_tenant`] once a credential has verified.
    ///
    /// On a suspended tenant the admission answers `tenant_suspended`, which
    /// is only safe to say to a guess that was *wrong*-looking until now. A
    /// lock committed by a concurrent wrong guess while this one verified
    /// would otherwise lose the race to the admission and let the correct
    /// password be told apart from a wrong one. So the lock is consulted
    /// first, without writing (`clear_failures = false`: a refused sign-in on
    /// a suspended tenant must not reset the counter), and a lock in force is
    /// the uniform wrong-password answer. The writing check stays at step 4 of
    /// [`Self::complete_authenticated_login`], after the admission.
    async fn refuse_if_locked_now(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<()> {
        if self.tenant_admission.is_none() {
            // No admission to precede: step 4 is the only lock check needed.
            return Ok(());
        }
        if self
            .user_repo
            .admit_unless_locked(tenant_id, user_id, false)
            .await?
        {
            Ok(())
        } else {
            Err(AuthError::InvalidCredentials.into())
        }
    }

    /// Attach the directory authenticator (G-3, T23.3.2) — the
    /// [`axiam_core::models::directory::DirectoryAuthenticator`] port, which
    /// `axiam-directory` implements and the composition root injects, so this
    /// layer-1 crate never depends on the layer-3 LDAP client.
    ///
    /// Builder-style for the reason [`Self::with_reactor_gate`] is: every
    /// existing construction site keeps compiling and keeps its behaviour.
    #[must_use]
    pub fn with_directory_authenticator(
        mut self,
        authenticator: SharedDirectoryAuthenticator,
    ) -> Self {
        self.directory_authenticator = Some(authenticator);
        self
    }

    /// Attach the audit sink for the directory path (G-3, T23.3.3):
    /// `directory.jit_provisioned`, `directory.jit_refused` and
    /// `directory.account_linked`. The composition root attaches one over the
    /// append-only audit repository ([`RepositoryDirectoryAuditSink`]).
    #[must_use]
    pub fn with_directory_audit(mut self, sink: SharedDirectoryAuditSink) -> Self {
        self.directory_audit = Some(sink);
        self
    }

    /// Attach the directory group mapper (G-3, T23.3.4, D-30): the
    /// [`axiam_core::models::directory::DirectoryGroupMapper`] port, which
    /// `axiam-directory` implements and the composition root injects. It runs on
    /// every successful directory sign-in — a just-provisioned account and an
    /// existing one alike — after the directory has vouched for the password and
    /// before anything is issued.
    #[must_use]
    pub fn with_directory_group_mapper(mut self, mapper: SharedDirectoryGroupMapper) -> Self {
        self.directory_group_mapper = Some(mapper);
        self
    }

    /// Attach the reactor gate (X1).
    ///
    /// Builder-style rather than a seventh `new` parameter, for the same reason
    /// `TokenService::with_assertion_verifier` is: every existing construction
    /// site — including every test harness — keeps compiling and keeps its
    /// current behaviour, and the feature is invisible to a deployment that
    /// does not ask for it.
    #[must_use]
    pub fn with_reactor_gate(mut self, gate: SharedReactorGate) -> Self {
        self.reactor_gate = gate;
        self
    }

    /// Authenticate a user with username/email + password.
    ///
    /// Returns `LoginResult::Success` if no MFA, or
    /// `LoginResult::MfaRequired` with a challenge token if MFA is
    /// enabled.
    pub async fn login(&self, input: LoginInput) -> AxiamResult<LoginResult> {
        // 1. Look up user — try username first, then email.
        let user = match self
            .user_repo
            .get_by_username(input.tenant_id, &input.username_or_email)
            .await
        {
            Ok(u) => u,
            Err(AxiamError::NotFound { .. }) => {
                match self
                    .user_repo
                    .get_by_email(input.tenant_id, &input.username_or_email)
                    .await
                {
                    Ok(u) => u,
                    Err(AxiamError::NotFound { .. }) => {
                        return self.login_unknown_user(&input).await;
                    }
                    // CQ-B12: propagate real DB errors instead of swallowing them.
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        };

        // 2. Check temporary lockout (brute force protection).
        //
        //    Before the directory branch below, deliberately: a locked account
        //    is refused without the directory hearing anything, so AXIAM cannot
        //    be used to run up the failed-bind count that locks the account in
        //    Active Directory (T-302).
        //
        //    It still costs one verify under the hash permit, against the dummy
        //    hash and never the real one (T-469, SEC-026): a lockout the
        //    attacker's own failures triggered must not answer faster than an
        //    unknown name — an enumeration oracle — nor `401` where every
        //    hashing branch answers `503` under saturation. A correct password
        //    during the lockout neither succeeds nor shows. And it costs the one
        //    write a wrong password costs (S2-R1), so that an account that is
        //    never locked, because it has no password of its own, is not the one
        //    whose answer stays slow past the threshold.
        // A password disabled by consecutive failures (TA-31) is refused the
        // same way.
        if user.password_disabled() || crate::lockout::is_locked_out(&user) {
            self.equalising_dummy_verify().await?;
            crate::lockout::note_refused_login(&self.user_repo, input.tenant_id, &user).await?;
            return Err(AuthError::InvalidCredentials.into());
        }

        // 2b. A directory account (G-3) is authenticated by its directory and
        //     by nothing else — never by the local hash, which is an unusable
        //     random one in any case.
        if user.is_directory_account() {
            return self.login_directory_account(user, input).await;
        }

        // 3. Verify password — CPU-bound Argon2id on the blocking pool under a
        //    hash permit (CQ-B02). B1: bounded wait, 503 on timeout. F-06: the
        //    permit ends with the hash, never held across the datastore or a
        //    tenant's reactor.
        let pw_owned = input.password.clone();
        let hash_owned = user.password_hash.clone();
        let peppers = self.config.peppers();
        let verdict = self
            .hash_gate()
            .run(move || peppers.verify(&pw_owned, &hash_owned))
            .await?
            .map_err(|e| AxiamError::Crypto(e.to_string()))?;

        if !verdict.is_match() {
            self.record_failed_password(input.tenant_id, &user, input.lockout_policy.as_ref())
                .await?;
            return Err(AuthError::InvalidCredentials.into());
        }

        let (user_id, verified_hash) = (user.id, user.password_hash.clone());
        let result = self
            .complete_authenticated_login(
                user,
                input.tenant_id,
                input.org_id,
                input.ip_address,
                input.user_agent,
                input.mfa_policy,
            )
            .await?;
        // CA-02: after everything that may refuse the sign-in, see
        // `upgrade_after_sign_in`.
        if verdict == PasswordVerdict::MatchNeedsUpgrade {
            password::upgrade_after_sign_in(
                &self.user_repo,
                &self.crypto_semaphore,
                self.config.peppers(),
                input.tenant_id,
                user_id,
                input.password,
                &verified_hash,
            )
            .await;
        }
        Ok(result)
    }

    /// The answer to a login name that matches no local account.
    ///
    /// SEC-026: run one dummy Argon2id verify so "no such user" costs what
    /// "wrong password" costs, then refuse with the generic failure.
    ///
    /// # The just-in-time provisioning seam (G-3, T23.3.3)
    ///
    /// This is the one place a directory account that does not exist locally
    /// yet is created. When the tenant has an enabled directory with
    /// `jit_provisioning`, the typed name and password are authenticated
    /// against it — through the same `directory_authenticator` that
    /// [`Self::login_directory_account`] uses, timed beside the same dummy
    /// verify and under the same hash permit — and on success the account is
    /// created `Active` and marked in one write, and the login continues
    /// through [`Self::complete_authenticated_login`] (MFA policy as for any
    /// user, `amr = [pwd]`). A second first login for the same entry finds the
    /// first one's account.
    ///
    /// **Every other outcome is exactly the unknown-user answer**, with the
    /// same error and the same dummy-verify cost: no directory, a tenant
    /// without `jit_provisioning`, a disabled directory, a wrong password, an
    /// entry not found, a directory that is down, and — D-28 — an entry that
    /// would collide with a local account (which also writes an audit row).
    /// A tenant without a directory observes nothing new. The one thing that
    /// differs is the directory's own latency on a tenant that has one,
    /// recorded in T-301.
    async fn login_unknown_user(&self, input: &LoginInput) -> AxiamResult<LoginResult> {
        match self
            .authenticate_unknown_name_against_directory(input)
            .await?
        {
            Some(identity) => self.provision_directory_account(input, identity).await,
            None => Err(AuthError::InvalidCredentials.into()),
        }
    }

    /// One Argon2id verify against the process-wide dummy hash ([`password::equalising_dummy_verify`]), to make a branch
    /// that verifies no real hash cost what one that does costs (SEC-026).
    ///
    /// B1: the crypto permit is waited for with the SAME timeout the real
    /// verify uses, so the branches stay indistinguishable in both regimes
    /// — under normal load both run exactly one verify and answer `401`; under
    /// saturation both hit the same timeout and answer the same `503`
    /// backpressure error *before* hashing. Making only the real path shed
    /// load would make "existing account, wrong password → 503" distinguishable
    /// from "no such account → 401" under load — the oracle SEC-026 closes —
    /// and it also subjects these branches to the memory bound, so an attacker
    /// spamming unknown names is throttled too.
    async fn equalising_dummy_verify(&self) -> AxiamResult<()> {
        // A verify that did not complete changes no answer.
        let _ = self.start_dummy_verify().await?.await;
        Ok(())
    }

    /// The dummy verify, under way once this returns: the permit is then held
    /// and ends with the verify.
    async fn start_dummy_verify(
        &self,
    ) -> AxiamResult<impl Future<Output = AxiamResult<()>> + Send> {
        let peppers = self.config.peppers();
        self.hash_gate()
            .start(move || {
                password::equalising_dummy_verify(&peppers);
            })
            .await
    }

    /// The process-wide hash gate, with the configured wait.
    fn hash_gate(&self) -> HashGate<'_> {
        HashGate {
            semaphore: &self.crypto_semaphore,
            wait: std::time::Duration::from_secs(self.config.hash_acquire_timeout_secs),
        }
    }

    /// Sign-in for a directory account (G-3, T23.3.2).
    ///
    /// The directory decides: the presented password is checked by binding to
    /// the tenant's directory as the account's entry, through the
    /// [`DirectoryAuthenticator`](axiam_core::models::directory::DirectoryAuthenticator)
    /// the composition root injected. Everything AXIAM puts in front of a
    /// password still applies, in the same order as for a local account:
    ///
    /// * the temporary lockout was checked by the caller, **before** the
    ///   directory is contacted, so a locked account cannot be used to lock the
    ///   account in Active Directory (T-302);
    /// * an account whose status refuses sign-in, an empty password (an
    ///   RFC 4513 unauthenticated bind), and a deployment with no authenticator
    ///   are all refused **without** contacting the directory;
    /// * a failed bind increments the same counter a wrong local password does,
    ///   and a success resets it (in [`Self::complete_authenticated_login`]);
    /// * an unavailable, misconfigured or disabled directory fails closed with
    ///   the generic failure and **never** falls back to the local hash, and it
    ///   does not count against the account — the user did nothing wrong.
    ///
    /// The directory's answer must be **the entry this account is bound to**:
    /// the identifier it returns is compared with the account's
    /// `directory_external_id`, so a login name that resolves to another entry
    /// in the directory (a renamed account, a colliding `uid`) cannot sign in as
    /// this one even with that other entry's correct password.
    ///
    /// # Enumeration
    ///
    /// Every refusal here is `InvalidCredentials`, the answer an unknown name
    /// and a wrong local password get, and every branch runs the same
    /// equalising dummy Argon2id verify the unknown-name branch runs — on the
    /// bind path concurrently with the bind, under the same permit and the same
    /// `503` backpressure rule. What remains is the directory's own latency:
    /// when a bind takes longer than one Argon2id verify (two TLS handshakes and
    /// three round trips usually do), a directory account answers measurably
    /// later than a local or unknown one. That is recorded, open to tuning and
    /// bounded by the login rate limits, in T-301.
    async fn login_directory_account(
        &self,
        user: User,
        input: LoginInput,
    ) -> AxiamResult<LoginResult> {
        let status_permits = self
            .check_user_status(user.tenant_id, &user.status, user.created_at)
            .await
            .is_ok();
        let authenticator = match (&self.directory_authenticator, status_permits) {
            (Some(authenticator), true) if !input.password.is_empty() => Arc::clone(authenticator),
            (authenticator, _) => {
                // Refused before the directory hears anything.
                self.equalising_dummy_verify().await?;
                if authenticator.is_none() {
                    tracing::warn!(
                        target: "axiam::directory",
                        tenant_id = %input.tenant_id,
                        user_id = %user.id,
                        "directory account sign-in refused: no directory authenticator is \
                         configured in this deployment"
                    );
                } else if status_permits {
                    // An empty password is a wrong password, and counts as one.
                    self.record_failed_login(input.tenant_id, &user, input.lockout_policy.as_ref())
                        .await?;
                }
                return Err(AuthError::InvalidCredentials.into());
            }
        };

        // The equalising verify runs beside the bind, holding a hash permit
        // acquired first — so saturation answers `503` exactly where the local
        // path would, and before the directory is contacted.
        let verify = self.start_dummy_verify().await?;
        let (_, outcome) = tokio::join!(
            verify,
            authenticator.authenticate(input.tenant_id, &user.username, &input.password),
        );

        let marker = user.directory_external_id.as_deref().unwrap_or_default();
        match outcome {
            Ok(identity) if same_directory_entry(marker, &identity.external_id) => {
                // QR3-1 (SA-13, N16): the credential has verified; a suspended
                // tenant is refused now, before its memberships are rewritten.
                //
                // Deliberately repeated by `complete_authenticated_login`
                // below: this pair must run before `apply_directory_group_mapping`
                // writes, which that later call cannot guard. The cost is one
                // lock read and one tenant read per directory sign-in.
                self.refuse_if_locked_now(input.tenant_id, user.id).await?;
                self.admit_tenant(input.tenant_id).await?;
                // G-3 (T23.3.4): the directory's groups become AXIAM memberships
                // *before* anything is issued — so a removal in the directory
                // takes effect at this sign-in, and a mapping that cannot be
                // applied is a refused sign-in, never a stale session.
                self.apply_directory_group_mapping(&input, &user, &identity.dn)
                    .await?;
                self.complete_authenticated_login_on(
                    "directory",
                    user,
                    input.tenant_id,
                    input.org_id,
                    input.ip_address,
                    input.user_agent,
                    input.mfa_policy,
                )
                .await
            }
            Ok(_) => {
                tracing::warn!(
                    target: "axiam::directory",
                    tenant_id = %input.tenant_id,
                    user_id = %user.id,
                    "directory sign-in refused: the entry that answered is not the one \
                     this account is bound to"
                );
                self.record_failed_login(input.tenant_id, &user, input.lockout_policy.as_ref())
                    .await?;
                Err(AuthError::InvalidCredentials.into())
            }
            Err(DirectoryAuthError::InvalidCredentials) => {
                self.record_failed_login(input.tenant_id, &user, input.lockout_policy.as_ref())
                    .await?;
                Err(AuthError::InvalidCredentials.into())
            }
            Err(other) => {
                tracing::info!(
                    target: "axiam::directory",
                    tenant_id = %input.tenant_id,
                    user_id = %user.id,
                    outcome = ?other,
                    "directory sign-in refused without counting against the account"
                );
                Err(AuthError::InvalidCredentials.into())
            }
        }
    }

    /// Everything a login does **after** the credential itself has been
    /// checked: reset the failed-attempt counter, gate on account status, fire
    /// the `login.post_auth` reactor hook, apply MFA policy, and either issue
    /// tokens or return the appropriate challenge.
    ///
    /// This is a method rather than the tail of [`Self::login`] because there
    /// is now more than one way to prove a password. OPAQUE
    /// ([`crate::opaque::OpaqueServer::login_finish`]) establishes exactly the
    /// same fact — "this principal knows the password" — by a different route,
    /// and it must land in exactly the same place afterwards. Duplicating this
    /// sequence for the OPAQUE path is how a deployment ends up with lockout
    /// counters that only move on one of the two paths, or an MFA policy that
    /// one of them quietly skips.
    ///
    /// `mfa_policy` is the tenant-effective policy, or `None` to skip
    /// enforcement (the caller could not resolve settings).
    pub async fn complete_authenticated_login(
        &self,
        user: User,
        tenant_id: Uuid,
        org_id: Uuid,
        ip_address: Option<String>,
        user_agent: Option<String>,
        mfa_policy: Option<MfaPolicy>,
    ) -> AxiamResult<LoginResult> {
        self.complete_authenticated_login_on(
            "password", user, tenant_id, org_id, ip_address, user_agent, mfa_policy,
        )
        .await
    }

    /// [`Self::complete_authenticated_login`] for a named sign-in path
    /// (`opaque`, `directory`, ...), which is what a status refusal's audit row
    /// records as `metadata.path` (U-5).
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_authenticated_login_on(
        &self,
        path: &'static str,
        user: User,
        tenant_id: Uuid,
        org_id: Uuid,
        ip_address: Option<String>,
        user_agent: Option<String>,
        mfa_policy: Option<MfaPolicy>,
    ) -> AxiamResult<LoginResult> {
        self.complete_judged_login_on(
            path, user, tenant_id, org_id, ip_address, user_agent, mfa_policy, None,
        )
        .await
    }

    /// [`Self::complete_authenticated_login_on`] with the `login.post_auth`
    /// answer already in hand: `judged` is `Some` for the account a directory
    /// sign-in has just created, about which the reactors were asked before it
    /// existed (PC-1) and are not asked twice.
    #[allow(clippy::too_many_arguments)]
    async fn complete_judged_login_on(
        &self,
        path: &'static str,
        user: User,
        tenant_id: Uuid,
        org_id: Uuid,
        ip_address: Option<String>,
        user_agent: Option<String>,
        mfa_policy: Option<MfaPolicy>,
        judged: Option<bool>,
    ) -> AxiamResult<LoginResult> {
        // 3b. QR3-1 (SA-13, N16, D-3): a tenant that does not admit its
        //     principals is refused here, once the credential has verified
        //     and before anything below writes or calls out — the lockout
        //     bookkeeping, the `login.post_auth` reactor, a challenge or a
        //     session. After the credential, so a wrong password on a
        //     suspended tenant still answers as a wrong password (no oracle);
        //     before the side effects, because a suspended tenant admits no
        //     writes from its principals. The directory paths run the same
        //     check before their own writes (JIT provisioning, group mapping).
        self.refuse_if_locked_now(tenant_id, user.id).await?;
        self.admit_tenant(tenant_id).await?;

        // 4. Admit the sign-in unless a lockout is in force *now*, resetting
        //    the failed-login counter in the same conditional write (item 5 of
        //    the 1.1.0 atomicity audit). The lock was checked when the account
        //    was read, before the credential was verified; guesses sent
        //    together at threshold − 1 all pass that check, and a wrong one
        //    may lock the account while this one verifies. The reset used to
        //    clear that lock and issue a session. Now a lock committed first
        //    stands, and the sign-in is refused as a wrong password is — the
        //    same answer `login` gives a locked account (no oracle) — with no
        //    session, challenge or token issued. Every path that proves a
        //    credential lands here: password, OPAQUE, directory bind, JIT.
        //
        //    SA-43 (owner decision 2026-11-24): for an account with MFA on, the
        //    password is only the first of two factors and does NOT reset the
        //    counter — the completed second factor does (`verify_mfa`, the
        //    WebAuthn second-factor finish). Otherwise whoever knows the
        //    password could zero the counter between rounds of TOTP guesses.
        //    The lock check itself is unchanged; accounts without MFA are
        //    reset here exactly as before.
        //
        //    U-5: the account's status is judged FIRST, and a refusal neither
        //    resets the counter nor says why. A right password on a locked,
        //    inactive, deleted, anonymised or still-pending account is not a
        //    successful sign-in — clearing its failure counter here let that
        //    password buy back lockout progress — and the answer is the one a
        //    wrong password gets, so the refusal is no oracle for "this
        //    password is valid" (ASVS 5.0 V6.3.8). The real status goes to the
        //    audit trail and the log, and a pending account is quietly sent a
        //    fresh verification mail.
        if self
            .check_user_status(user.tenant_id, &user.status, user.created_at)
            .await
            .is_err()
        {
            return Err(self
                .refuse_account_status(
                    &user,
                    path,
                    ip_address.as_deref(),
                    // A refused status answers as the wrong credential does.
                    AuthError::InvalidCredentials,
                )
                .await);
        }
        let clear_failures =
            !user.mfa_enabled && (user.failed_login_attempts > 0 || user.locked_until.is_some());
        if !self
            .user_repo
            .admit_unless_locked(tenant_id, user.id, clear_failures)
            .await?
        {
            return Err(AuthError::InvalidCredentials.into());
        }
        // TA-31: a password that verified ends its run of failures, and one
        // disabled meanwhile is refused.
        if matches!(path, "password" | "opaque")
            && !self.user_repo.admit_password(tenant_id, user.id).await?
        {
            return Err(AuthError::InvalidCredentials.into());
        }
        // A changed credential already says the account has one; the read is
        // spared.
        if user.credential_changed_at.is_none() {
            self.user_repo.note_own_password(tenant_id, user.id).await?;
        }

        // 5c. X1 `login.post_auth` — after the credentials verify, before any
        //     session or challenge is issued.
        //
        //     This is the placement the event name promises and the only one
        //     that is safe. Earlier, and a reactor would be consulted about
        //     credentials that have not been checked, which turns the hook into
        //     a credential-probing oracle for whoever wrote the extension.
        //     Later — after `create_session_and_tokens` — and a veto would be
        //     refusing a session that already exists.
        let reactor_requires_mfa = match judged {
            Some(requires_mfa) => requires_mfa,
            None => {
                self.intercept_login_post_auth(
                    tenant_id,
                    org_id,
                    &user,
                    ip_address.as_deref(),
                    user_agent.as_deref(),
                )
                .await?
            }
        };

        // 5b. MFA enforcement — if policy requires MFA but user hasn't set it up,
        //     return a setup token.
        //
        //     A reactor's `require_mfa` composes with the tenant policy by
        //     joining it, never by replacing it: it can only *add* a step-up
        //     demand, which is why it is OR-ed in below rather than consulted
        //     as an alternative.
        let policy_enforces_mfa = mfa_policy
            .as_ref()
            .is_some_and(|policy| policy.mfa_enforced);
        if (policy_enforces_mfa || reactor_requires_mfa) && !user.mfa_enabled {
            // SB-09 (N4, D-5): no federation carve-out here. Every caller of
            // this function is a *local* credential sign-in (password, OPAQUE,
            // directory bind); the identity provider's own second factor was
            // never part of it, so a federation link on the account says
            // nothing about this sign-in. A linked account holding a local
            // password (SCIM PATCH can set one) is held at MFA setup like any
            // other local account. Federated sign-ins (OIDC/SAML callbacks)
            // issue their session elsewhere and never reach this function, so
            // they keep skipping the setup token.
            let setup_token = self.issue_mfa_setup_token(
                user.id,
                tenant_id,
                org_id,
                user.credential_version,
                self.config_for(tenant_id).await.mfa_challenge_lifetime_secs,
            )?;
            return Ok(LoginResult::MfaSetupRequired(MfaSetupOutput {
                setup_token,
            }));
        }

        // 6. Check MFA — trigger for any user with mfa_enabled, regardless
        //    of whether they use TOTP or WebAuthn.
        if user.mfa_enabled {
            let challenge_token = self.issue_mfa_challenge(
                user.id,
                tenant_id,
                org_id,
                user.credential_version,
                self.config_for(tenant_id).await.mfa_challenge_lifetime_secs,
            )?;
            return Ok(LoginResult::MfaRequired(MfaChallengeOutput {
                challenge_token,
                available_methods: Vec::new(), // populated by REST handler
            }));
        }

        // 7. No MFA — issue tokens directly.
        let output = self
            .create_session_and_tokens(
                user.id,
                tenant_id,
                org_id,
                ip_address,
                user_agent,
                // A password and nothing else: this branch is reached only
                // when no second factor was required (RFC 8176 `pwd`).
                AuthenticationEvidence::now(vec![Amr::Pwd]),
                // SR10-1: the version read with the credential that was just
                // verified (the `user` snapshot), checked by the session write.
                Some(user.credential_version),
            )
            .await?;

        Ok(LoginResult::Success(output))
    }

    /// Refuse a sign-in by a principal whose account is not in a state that
    /// permits one — temporary lockout, then account status.
    ///
    /// Every other sign-in path reaches the status check through a
    /// step that owns a `User` already: [`Self::login`] after the password
    /// verifies, [`Self::verify_mfa`] after it re-fetches the user, `refresh`
    /// after it loads the session's owner. A ceremony that authenticates
    /// *without* any of those steps — usernameless passkey sign-in, where a
    /// credential alone both names the user and proves them — has no such
    /// moment, so it needs this one.
    ///
    /// Possession of a valid passkey is not the same question as whether the
    /// account may sign in. Deactivating a user, locking one out for repeated
    /// failures, or anonymising one under a GDPR erasure must all take effect
    /// on every path, and a credential enrolled while the account was healthy
    /// keeps verifying perfectly well afterwards.
    ///
    /// The lockout check is deliberately first and deliberately returns
    /// `InvalidCredentials` rather than `AccountLocked`, matching
    /// [`Self::login`]: which of the two a caller sees is otherwise a fact
    /// about the account disclosed to whoever asks.
    pub async fn ensure_can_sign_in(&self, user: &User) -> Result<(), AuthError> {
        if crate::lockout::is_locked_out(user) {
            return Err(AuthError::InvalidCredentials);
        }
        self.check_user_status(user.tenant_id, &user.status, user.created_at)
            .await
    }

    /// Fire `login.post_auth` for a principal whose authentication has just
    /// succeeded, and apply the verdict (X1 / R2.2, SEC-095).
    ///
    /// Returns `Ok(true)` when a reactor demanded step-up MFA, which the
    /// caller must honour; `Err(ReactorDenied)` when the login is vetoed.
    ///
    /// # Why this is a method rather than an inline block in [`Self::login`]
    ///
    /// It used to be inline, and that is exactly how SEC-095 happened: the
    /// event fired on the password path and nowhere else, so a federated
    /// sign-in — SAML ACS, OIDC callback — created a full session plus
    /// access/refresh tokens without the gate ever being consulted. Nothing
    /// scoped the event to passwords; the registry says "After credentials
    /// verify, before session issuance: veto or require step-up MFA", and
    /// `sdks/CONTRACT.md` §22.5 repeats that with no carve-out. An operator
    /// who registered the feature's own worked example — an embargoed-region
    /// login veto — got a control that was bypassed by clicking "Sign in with
    /// Okta".
    ///
    /// Having ONE payload builder and ONE verdict `match` is the property that
    /// keeps the federated paths honest: a third sign-in path cannot get a
    /// subtly different payload, and a new [`ReactorOutcome`] variant is a
    /// compile error at one site instead of a silent no-op at three.
    ///
    /// Placement at every call site is the same and is load-bearing: **after**
    /// the credentials verify — earlier turns the hook into a
    /// credential-probing oracle for whoever wrote the extension — and
    /// **before** any session or challenge is issued, because a veto that
    /// arrives after `create_session_and_tokens` is refusing a session that
    /// already exists.
    pub async fn intercept_login_post_auth(
        &self,
        tenant_id: Uuid,
        org_id: Uuid,
        user: &User,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
    ) -> AxiamResult<bool> {
        let _place = self
            .place_for_question(
                tenant_id,
                user.id,
                reactor_events::LOGIN_POST_AUTH,
                Purpose::SignIn,
            )
            .await?;
        login_post_auth_verdict(
            &self.reactor_gate,
            tenant_id,
            org_id,
            user.id,
            &user.username,
            user.mfa_enabled,
            ip_address,
            user_agent,
            &LoginPostAuthExtra::default(),
        )
        .await
    }

    /// [`Self::intercept_login_post_auth`] for a sign-in path that has **no**
    /// step-up branch to route a `require_mfa` into — the SAML ACS and OIDC
    /// callback handlers (SEC-095).
    ///
    /// A federated sign-in completes in one round trip: there is no
    /// `MfaRequired` / `MfaSetupRequired` result for the caller to act on, so
    /// a reactor's step-up demand cannot be honoured. It is **refused**, not
    /// dropped — the same rule `reactor_hooks::impossible` applies on the REST
    /// side. Silently ignoring it would mean a reactor that asked for a second
    /// factor got a session with one, which is worse than an outage for the
    /// operator who configured it: they would never learn their control did
    /// nothing.
    pub async fn intercept_federated_login_post_auth(
        &self,
        tenant_id: Uuid,
        org_id: Uuid,
        user: &User,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
    ) -> AxiamResult<()> {
        let _place = self
            .place_for_question(
                tenant_id,
                user.id,
                reactor_events::LOGIN_POST_AUTH,
                Purpose::SignIn,
            )
            .await?;
        federated_login_post_auth_verdict(
            &self.reactor_gate,
            tenant_id,
            org_id,
            user.id,
            &user.username,
            user.mfa_enabled,
            ip_address,
            user_agent,
            &LoginPostAuthExtra::default(),
        )
        .await
    }

    /// Ask both reactor events about a certificate sign-in
    /// (`POST /auth/device`, H-152): `login.post_auth`, then
    /// `token.pre_issue`. The caller has verified the certificate and admitted
    /// the tenant and the account; it reads both again when
    /// [`DeviceSignInVerdict::asked`] says that time was spent waiting.
    ///
    /// # Errors
    ///
    /// The refusal of every reactor-refused sign-in
    /// ([`AuthError::ReactorDenied`]). A step-up demand is one too: a device has
    /// no second factor.
    pub async fn intercept_device_sign_in(
        &self,
        tenant_id: Uuid,
        org_id: Uuid,
        service_account_id: Uuid,
        name: &str,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
    ) -> AxiamResult<DeviceSignInVerdict> {
        const SUB_KIND: &str = "service_account";
        let asked = self.asks_a_sign_in_event(tenant_id).await;
        federated_login_post_auth_verdict(
            &self.reactor_gate,
            tenant_id,
            org_id,
            service_account_id,
            name,
            false,
            ip_address,
            user_agent,
            &LoginPostAuthExtra {
                sub_kind: Some(SUB_KIND),
                door: Some(FirstPartyDoor::DeviceCertificate),
                client_ip_unverified: None,
            },
        )
        .await?;
        let ext = pre_issue_verdict(
            &self.reactor_gate,
            tenant_id,
            &service_account_id.to_string(),
            SUB_KIND,
            FIRST_PARTY_CLIENT_ID,
            &[],
            FirstPartyDoor::DeviceCertificate.into(),
        )
        .await?;
        Ok(DeviceSignInVerdict { ext, asked })
    }

    /// Whether a reactor of this tenant is asked during a sign-in, by either
    /// event.
    async fn asks_a_sign_in_event(&self, tenant_id: Uuid) -> bool {
        self.reactor_gate
            .has_interceptors(tenant_id, reactor_events::LOGIN_POST_AUTH)
            .await
            || self.asks_pre_issue(tenant_id).await
    }

    /// Whether a reactor of this tenant is asked before a token is minted.
    async fn asks_pre_issue(&self, tenant_id: Uuid) -> bool {
        self.reactor_gate
            .has_interceptors(tenant_id, reactor_events::TOKEN_PRE_ISSUE)
            .await
    }

    /// The place of a question about `event` for a console account, held until
    /// the answer; `None` when nobody is asked (B1).
    ///
    /// # Errors
    ///
    /// [`AuthError::ReactorDenied`] when the account has as many questions open
    /// as it may.
    async fn place_for_question(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        event: &'static str,
        purpose: Purpose,
    ) -> Result<Option<Place>, AuthError> {
        if !self.reactor_gate.has_interceptors(tenant_id, event).await {
            return Ok(None);
        }
        match self.open_questions.for_account(tenant_id, user_id, purpose) {
            Some(place) => Ok(Some(place)),
            None => Err(AuthError::ReactorDenied {
                reason: "too many open questions about this account".into(),
            }),
        }
    }

    /// `token.pre_issue` for a console access token of `user_id` (H-152).
    async fn console_pre_issue(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        door: FirstPartyDoor,
    ) -> Result<Option<ExtClaims>, AuthError> {
        let purpose = match door {
            FirstPartyDoor::Refresh => Purpose::Refresh,
            _ => Purpose::SignIn,
        };
        let _place = self
            .place_for_question(tenant_id, user_id, reactor_events::TOKEN_PRE_ISSUE, purpose)
            .await?;
        let ext = pre_issue_verdict(
            &self.reactor_gate,
            tenant_id,
            &user_id.to_string(),
            "user",
            FIRST_PARTY_CLIENT_ID,
            &[],
            door.into(),
        )
        .await?;
        Ok(console_ext(tenant_id, ext))
    }

    /// The questions the reactors are asked before a federated sign-in creates
    /// its account (PC-1), over this service's gate.
    #[must_use]
    pub fn new_account_gate(
        &self,
        org_id: Uuid,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> crate::new_account::NewAccountGate {
        crate::new_account::NewAccountGate::new(
            Arc::clone(&self.reactor_gate),
            org_id,
            ip_address,
            user_agent,
        )
    }

    /// Complete MFA verification after a login challenge.
    pub async fn verify_mfa(&self, input: VerifyMfaInput) -> AxiamResult<LoginOutput> {
        // 1. Decode the challenge token.
        let claims = self.decode_mfa_challenge(&input.challenge_token)?;
        let user_id: Uuid = claims
            .sub
            .parse()
            .map_err(|_| AuthError::TokenInvalid("bad sub".into()))?;
        let tenant_id: Uuid = claims
            .tenant_id
            .parse()
            .map_err(|_| AuthError::TokenInvalid("bad tenant_id".into()))?;
        let org_id: Uuid = claims
            .org_id
            .parse()
            .map_err(|_| AuthError::TokenInvalid("bad org_id".into()))?;

        // 2. Fetch user and verify TOTP.
        let user = self
            .user_repo
            .get_by_id(tenant_id, user_id)
            .await
            .map_err(|_| {
                // The same answer as a forged challenge: a gone account must
                // not be told apart from one that never existed (SR3-2).
                tracing::debug!(target: "axiam::auth", "MFA challenge for an unreadable user");
                AuthError::TokenInvalid(NOT_AN_MFA_CHALLENGE.into())
            })?;
        // SA-06 (S-6): a challenge minted before the credential last changed
        // answers to the old password. Refused as any invalid challenge is.
        if user.credential_superseded(claims.iat, claims.iat_ns, claims.cv) {
            tracing::debug!(
                target: "axiam::auth",
                user_id = %user_id,
                "MFA challenge predates a credential change"
            );
            return Err(AuthError::TokenInvalid(NOT_AN_MFA_CHALLENGE.into()).into());
        }
        // U-5: a status that refuses the account is answered as a wrong code
        // is (the answer the lockout check below gives), and recorded.
        if self
            .check_user_status(user.tenant_id, &user.status, user.created_at)
            .await
            .is_err()
        {
            return Err(self
                .refuse_account_status(
                    &user,
                    "mfa_verify",
                    input.ip_address.as_deref(),
                    AuthError::MfaInvalidCode,
                )
                .await);
        }
        // The reset of the failed-attempt counter belongs here: the sign-in is
        // complete, and the password step no longer resets it for an account
        // with MFA on.
        self.claim_totp_code(&user, &input.totp_code, input.lockout_policy.as_ref(), true)
            .await?;

        // 3. Create session and issue tokens.
        self.create_session_and_tokens(
            user_id,
            tenant_id,
            org_id,
            input.ip_address,
            input.user_agent,
            // A password *and* a one-time code: this path is only reachable
            // with an MFA challenge token, which only the password step mints.
            // `mfa` is recorded alongside the two factors, as RFC 8176 §2
            // intends, rather than instead of them.
            AuthenticationEvidence::now(vec![Amr::Pwd, Amr::Otp, Amr::Mfa]),
            // SR10-1: the version of the user row read above, which the
            // challenge was just checked against.
            Some(user.credential_version),
        )
        .await
    }

    /// Decode an MFA challenge token and return the embedded IDs.
    ///
    /// This is used by the WebAuthn REST handler to extract
    /// `(user_id, tenant_id, org_id)` from an MFA challenge token
    /// so it can start a WebAuthn authentication ceremony.
    ///
    /// Async because a challenge minted before the user's credential last
    /// changed is refused (SA-06, S-6), which needs the user's credential
    /// epoch; the refusal is the one an invalid token gets.
    pub async fn decode_mfa_challenge_ids(
        &self,
        token: &str,
    ) -> Result<(Uuid, Uuid, Uuid), AuthError> {
        self.decode_mfa_challenge_ids_at(token)
            .await
            .map(|(user_id, tenant_id, org_id, _, _)| (user_id, tenant_id, org_id))
    }

    /// As [`Self::decode_mfa_challenge_ids`], and also the challenge's issue
    /// time, which the WebAuthn second-factor ceremony carries in its state
    /// token so that its finish can be refused when the credential changed
    /// after the challenge was issued (SA-06, SR2-1). A challenge minted before
    /// the sub-second claim existed reports its whole-second `iat`.
    pub async fn decode_mfa_challenge_ids_at(
        &self,
        token: &str,
    ) -> Result<(Uuid, Uuid, Uuid, DateTime<Utc>, Option<i64>), AuthError> {
        let claims = self.decode_mfa_challenge(token)?;
        let user_id: Uuid = claims
            .sub
            .parse()
            .map_err(|_| AuthError::TokenInvalid("bad sub".into()))?;
        let tenant_id: Uuid = claims
            .tenant_id
            .parse()
            .map_err(|_| AuthError::TokenInvalid("bad tenant_id".into()))?;
        let org_id: Uuid = claims
            .org_id
            .parse()
            .map_err(|_| AuthError::TokenInvalid("bad org_id".into()))?;
        let user = self
            .user_repo
            .get_by_id(tenant_id, user_id)
            .await
            .map_err(|_| {
                tracing::debug!(target: "axiam::auth", "MFA challenge for an unreadable user");
                AuthError::TokenInvalid(NOT_AN_MFA_CHALLENGE.into())
            })?;
        if user.credential_superseded(claims.iat, claims.iat_ns, claims.cv) {
            tracing::debug!(
                target: "axiam::auth",
                user_id = %user_id,
                "MFA challenge predates a credential change"
            );
            return Err(AuthError::TokenInvalid(NOT_AN_MFA_CHALLENGE.into()));
        }
        let issued_at = match claims.iat_ns {
            Some(ns) => DateTime::from_timestamp_nanos(ns),
            None => DateTime::from_timestamp(claims.iat, 0)
                .ok_or_else(|| AuthError::TokenInvalid("bad iat".into()))?,
        };
        Ok((user_id, tenant_id, org_id, issued_at, claims.cv))
    }

    /// The whole WebAuthn second-factor completion: the ceremony's finish
    /// ([`Self::finish_webauthn_authentication`]) and, only if it succeeded,
    /// the session ([`Self::create_session_and_tokens`]) carrying the
    /// credential version the finish checked the ceremony under (SR10-1).
    ///
    /// One method so the pair cannot drift apart: a handler that re-read the
    /// user between the two would make the session-write check vacuous
    /// (QR12-1). `POST /auth/webauthn/authenticate/finish` calls this.
    pub async fn complete_webauthn_second_factor<W: WebauthnCredentialRepository>(
        &self,
        webauthn: &WebauthnService<W>,
        tenant_id: Uuid,
        state_token: &str,
        response: &PublicKeyCredential,
        mut evidence: AuthenticationEvidence,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> AxiamResult<LoginOutput> {
        let (user_id, org_id, credential_version, kind) = self
            .finish_webauthn_authentication(webauthn, tenant_id, state_token, response)
            .await?;
        // H-006: the caller cannot know which credential will sign, so a synced
        // passkey's possession method is corrected here.
        if kind == WebauthnCredentialType::Passkey {
            for method in &mut evidence.amr {
                if *method == Amr::Hwk {
                    *method = Amr::Swk;
                }
            }
        }
        self.create_session_and_tokens(
            user_id,
            tenant_id,
            org_id,
            ip_address,
            user_agent,
            evidence,
            Some(credential_version),
        )
        .await
    }

    /// Accept one code of the account's confirmed authenticator and spend its
    /// time step: the one way a code proves the factor, at sign-in and for a
    /// change of the account's factors (TA-30). Returns the step.
    async fn claim_totp_code(
        &self,
        user: &User,
        code: &str,
        lockout_policy: Option<&LockoutPolicy>,
        clear_failures: bool,
    ) -> AxiamResult<u64> {
        // SA-43: an account serving a lockout is refused before the code is
        // looked at — a correct code during the lockout neither succeeds nor
        // shows — with the answer a wrong code gets.
        if crate::lockout::is_locked_out(user) {
            return Err(AuthError::MfaInvalidCode.into());
        }

        let encrypted_secret = user
            .mfa_secret
            .as_deref()
            .ok_or(AuthError::MfaNotEnrolled)?;
        let keyring = self.mfa_keyring()?;

        let secret_bytes = keyring
            .open(
                &Location::mfa_secret(user.tenant_id, user.id),
                encrypted_secret,
            )
            .map_err(AuthError::from)?;
        let (valid, used_step) = totp::verify_code_with_replay_check(
            &secret_bytes,
            code,
            &self.config.totp_issuer,
            &user.email,
            user.totp_last_used_step,
        )?;

        if !valid {
            // SA-43: a wrong code accrues on the account, toward the same
            // lockout a wrong password does, so guessing one account's TOTP is
            // bounded per account and not only per source IP.
            self.record_failed_login(user.tenant_id, user, lockout_policy)
                .await?;
            return Err(AuthError::MfaInvalidCode.into());
        }

        // Persist the used step to prevent replay within this window
        // (SEC-008/SECHRD-01). `update_totp_step` is an atomic
        // compare-and-set: `Ok(false)` means the CAS was lost — either this
        // exact step was already consumed (replay) or a concurrent
        // submission of the same code already won. Either way, surface the
        // SAME rejection as an invalid code so a replay/CAS-miss is
        // indistinguishable from a wrong code.
        let advanced = self
            .user_repo
            .update_totp_step(user.tenant_id, user.id, used_step)
            .await?;
        if !advanced {
            return Err(AuthError::MfaInvalidCode.into());
        }

        // SA-43: a wrong code sent alongside this one may have locked the
        // account after the check above; a lock committed first stands. The
        // reset is conditional on the lock, inside the write, as `login`'s is.
        if !self
            .user_repo
            .admit_unless_locked(user.tenant_id, user.id, clear_failures)
            .await?
        {
            return Err(AuthError::MfaInvalidCode.into());
        }

        Ok(used_step)
    }

    /// Prove the account's authenticator app with a code, to confirm a change
    /// of how the account is signed into (TA-30). The code counts, locks and is
    /// spent as at sign-in; as with the password of a step-up, a right one does
    /// not reset the failed attempts. Returns the step it spent, for
    /// [`Self::confirm_enrolment`].
    pub async fn verify_totp_factor(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        code: &str,
        lockout_policy: Option<&LockoutPolicy>,
    ) -> AxiamResult<u64> {
        let user = self.user_repo.get_by_id(tenant_id, user_id).await?;
        // A secret under a false flag was never confirmed: it is no factor.
        if !user.mfa_enabled || user.mfa_secret.is_none() {
            return Err(AuthError::MfaInvalidCode.into());
        }
        self.claim_totp_code(&user, code, lockout_policy, false)
            .await
    }

    /// Prove one of the account's passkeys or security keys, to confirm a
    /// change of how the account is signed into (TA-30), with the ceremony
    /// [`WebauthnService::start_step_up`] began. The ceremony must be this
    /// account's and not predate a change of its credential, and it is accepted
    /// once.
    pub async fn verify_webauthn_factor<W: WebauthnCredentialRepository>(
        &self,
        webauthn: &WebauthnService<W>,
        tenant_id: Uuid,
        user_id: Uuid,
        state_token: &str,
        response: &PublicKeyCredential,
    ) -> AxiamResult<()> {
        let (state_user, state_tenant, issued) = webauthn.step_up_state_issue(state_token)?;
        if state_user != user_id || state_tenant != tenant_id {
            return Err(AuthError::WebauthnStateInvalid.into());
        }
        let user = self.user_repo.get_by_id(tenant_id, user_id).await?;
        if user.credential_superseded(issued.iat, issued.iat_ns, issued.credential_version) {
            return Err(AuthError::WebauthnStateInvalid.into());
        }
        if crate::lockout::is_locked_out(&user) {
            return Err(AuthError::InvalidCredentials.into());
        }
        webauthn
            .finish_step_up(tenant_id, state_token, response)
            .await?;
        if !self
            .user_repo
            .admit_unless_locked(tenant_id, user_id, false)
            .await?
        {
            return Err(AuthError::InvalidCredentials.into());
        }
        Ok(())
    }

    /// The WebAuthn second-factor finish: refuse a ceremony whose challenge
    /// predates the user's last credential change, then verify the assertion
    /// ([`WebauthnService::finish_authentication`]). Returns the
    /// authenticated `(user_id, org_id, credential_version, kind)`, the kind
    /// being the signing credential's; the version is
    /// the one [`Self::create_session_and_tokens`] must be given (SR10-1).
    ///
    /// `start_authentication` checks the credential epoch when the ceremony
    /// starts; the state token it mints lives
    /// `mfa_challenge_lifetime_secs`, and a password reset or change between
    /// start and finish must not be survived by it (SA-06, SR2-1). The state
    /// token carries the issue time of the MFA challenge it descends from,
    /// compared here at full precision. The refusal comes before the assertion
    /// is looked at and is the answer an invalid state token gets, as is an
    /// unreadable user (fail closed).
    pub async fn finish_webauthn_authentication<W: WebauthnCredentialRepository>(
        &self,
        webauthn: &WebauthnService<W>,
        tenant_id: Uuid,
        state_token: &str,
        response: &PublicKeyCredential,
    ) -> AxiamResult<(Uuid, Uuid, i64, WebauthnCredentialType)> {
        let (user_id, state_tenant_id, issued) =
            webauthn.authentication_state_issue(state_token)?;
        if state_tenant_id != tenant_id {
            return Err(AuthError::WebauthnStateInvalid.into());
        }
        let user = self
            .user_repo
            .get_by_id(tenant_id, user_id)
            .await
            .map_err(|_| AuthError::WebauthnStateInvalid)?;
        if user.credential_superseded(issued.iat, issued.iat_ns, issued.credential_version) {
            return Err(AuthError::WebauthnStateInvalid.into());
        }
        // SR10-1: the version the ceremony was bound to when the state token
        // carries one, else the one just read (equal when both exist: the
        // check above refused any other). Handed to the session write.
        let credential_version = issued.credential_version.unwrap_or(user.credential_version);
        let (user_id, org_id, kind) = webauthn
            .finish_authentication(tenant_id, state_token, response)
            .await?;
        // SA-43: the assertion proves possession; whether the account may sign
        // in is a separate question, asked here as the discoverable path and
        // `verify_mfa` ask it. An account deactivated, locked out or
        // anonymised between the password step and the assertion gets no
        // session.
        self.admit_account_to_sign_in(&user, "webauthn_second_factor", None)
            .await?;
        // SA-43: the second factor completed the sign-in, so the
        // failed-attempt counter resets here (the password step no longer
        // resets it for an account with MFA on) — unless a lock committed in
        // the meantime, which stands and refuses the sign-in.
        if !self
            .user_repo
            .admit_unless_locked(tenant_id, user_id, true)
            .await?
        {
            return Err(AuthError::InvalidCredentials.into());
        }
        Ok((user_id, org_id, credential_version, kind))
    }

    fn mfa_keyring(&self) -> Result<&AtRestKeyring, AuthError> {
        self.mfa_keyring
            .as_ref()
            .ok_or_else(|| AuthError::Crypto("MFA encryption key not configured".into()))
    }

    /// Start MFA enrollment for a user (step 1 of 2).
    ///
    /// Generates a TOTP secret, encrypts it, and stages it as the user's
    /// **pending** secret — not `mfa_secret` (SA-43). Nothing about the
    /// account's live factors changes until `confirm_mfa` verifies a code
    /// against it: a confirmed authenticator keeps working while a
    /// re-enrolment is in progress (or abandoned), and a passkey-only account
    /// does not acquire a TOTP factor nobody confirmed.
    pub async fn enroll_mfa(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<EnrollMfaOutput> {
        let keyring = self.mfa_keyring()?;

        let user = self.user_repo.get_by_id(tenant_id, user_id).await?;

        let (base32_secret, totp_uri) =
            totp::generate_enrollment(&self.config.totp_issuer, &user.email)?;

        // Parse the base32 secret to raw bytes for encryption. Under totp-rs
        // 6.0 the fallible step is the *parse* rather than the byte extraction:
        // `try_from_base32` rejects a malformed encoding, and `as_bytes` on the
        // result cannot fail.
        let secret = totp_rs::Secret::try_from_base32(&base32_secret)
            .map_err(|e| AuthError::Crypto(format!("secret decode: {e}")))?;
        let encrypted = keyring
            .seal_text(&Location::mfa_secret(tenant_id, user_id), secret.as_bytes())
            .map_err(AuthError::from)?;

        // SA-43: the pending column only; `mfa_secret` and `mfa_enabled` are
        // swapped in by `confirm_mfa`.
        self.user_repo
            .stage_pending_mfa_secret(tenant_id, user_id, encrypted)
            .await?;

        Ok(EnrollMfaOutput {
            secret_base32: base32_secret,
            totp_uri,
        })
    }

    /// Confirm MFA enrollment (step 2 of 2).
    ///
    /// The user provides a TOTP code to prove they saved the secret.
    /// On success, `mfa_enabled` is set to `true`.
    pub async fn confirm_mfa(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        totp_code: &str,
    ) -> AxiamResult<()> {
        let verified = self
            .verify_enrolment_code(tenant_id, user_id, totp_code)
            .await?;
        self.confirm_enrolment(tenant_id, user_id, verified, None)
            .await
    }

    /// The read-only half of [`Self::confirm_mfa`] (SR1-2): check `totp_code`
    /// against the enrolment in progress and write nothing.
    ///
    /// Split out so the setup-token confirmation can spend its token between
    /// this check and [`Self::confirm_enrolment`]: a mistyped code still does
    /// not cost the token, and a token that cannot be spent stores nothing. A
    /// session's confirmation proves the old factor at the same place (TA-30).
    pub async fn verify_enrolment_code(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        totp_code: &str,
    ) -> AxiamResult<VerifiedEnrolment> {
        let keyring = self.mfa_keyring()?;

        let user = self.user_repo.get_by_id(tenant_id, user_id).await?;
        // SA-43: the secret being confirmed is the pending one. An enrolment
        // started before the pending column existed left its secret in
        // `mfa_secret` under `mfa_enabled = false`; that one is still
        // confirmable in place (a secret under a true flag is a confirmed
        // factor, never an enrolment to confirm).
        let pending = self
            .user_repo
            .pending_mfa_secret(tenant_id, user_id)
            .await?;
        let encrypted_secret = match (&pending, &user.mfa_secret) {
            (Some(pending), _) => pending.as_str(),
            (None, Some(legacy)) if !user.mfa_enabled => legacy.as_str(),
            _ => return Err(AuthError::MfaNotEnrolled.into()),
        };

        let secret_bytes = keyring
            .open(&Location::mfa_secret(tenant_id, user_id), encrypted_secret)
            .map_err(AuthError::from)?;
        // SECHRD-01/T-24-03: reuse the same matched-step verification and
        // atomic CAS as `verify_mfa` so replay tracking begins at
        // enrollment-confirm time rather than at first login. A
        // freshly-enrolled user always has `totp_last_used_step = NONE`, so
        // this always succeeds on first use — it only closes the gap where
        // the enrollment code itself could otherwise be replayed before the
        // user's first full login.
        let (valid, used_step) = totp::verify_code_with_replay_check(
            &secret_bytes,
            totp_code,
            &self.config.totp_issuer,
            &user.email,
            user.totp_last_used_step,
        )?;

        if !valid {
            return Err(AuthError::MfaInvalidCode.into());
        }

        Ok(VerifiedEnrolment {
            pending,
            secret: secret_bytes,
            used_step,
        })
    }

    /// The writing half of [`Self::confirm_mfa`]: record the step the code
    /// used and promote the secret it was verified against.
    ///
    /// `proven_step` is the step a code of the old authenticator spent for this
    /// change ([`Self::verify_totp_factor`]). The account has one step counter,
    /// so a new code of that step, or of the one before, finds its step spent:
    /// it was checked before the old code was, and cannot be used again.
    pub async fn confirm_enrolment(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        verified: VerifiedEnrolment,
        proven_step: Option<u64>,
    ) -> AxiamResult<()> {
        let VerifiedEnrolment {
            pending,
            secret,
            used_step,
        } = verified;

        // Seed totp_last_used_step atomically. A lost CAS here means the
        // enrollment code was already consumed (e.g. a concurrent duplicate
        // submission) — reject with the same enrollment-failure error rather
        // than introduce a new response shape.
        if proven_step.is_none_or(|proven| used_step > proven)
            && !self
                .user_repo
                .update_totp_step(tenant_id, user_id, used_step)
                .await?
        {
            return Err(AuthError::MfaInvalidCode.into());
        }

        // Activate MFA. SA-43: the pending secret becomes `mfa_secret` in the
        // same conditional write that sets the flag, and only if it is still
        // the one the code was just verified against — a re-enrolment racing
        // this confirmation refuses it rather than promoting a secret nobody
        // proved.
        match pending {
            Some(pending) => {
                self.promote_enrolment(tenant_id, user_id, pending, &secret)
                    .await?;
            }
            // TA-74: nor here, if the secret was removed since the code was
            // checked.
            None => {
                let activation = self
                    .user_repo
                    .enable_mfa(tenant_id, user_id, MfaMethodType::Totp)
                    .await?;
                if activation == MfaActivation::NoFactor {
                    return Err(AuthError::MfaNotEnrolled.into());
                }
            }
        }

        Ok(())
    }

    /// Make `pending`, which opened to `secret`, the user's `mfa_secret`.
    ///
    /// `axiam-server rekey` seals the pending secret anew while the servers
    /// run. The code is spent by then, so the same secret in another
    /// ciphertext is promoted as well; any other one is refused.
    async fn promote_enrolment(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        mut pending: String,
        secret: &[u8],
    ) -> AxiamResult<()> {
        const ATTEMPTS: usize = 4;
        let keyring = self.mfa_keyring()?;
        let at = Location::mfa_secret(tenant_id, user_id);
        for _ in 0..ATTEMPTS {
            if self
                .user_repo
                .promote_pending_mfa_secret(tenant_id, user_id, &pending)
                .await?
            {
                return Ok(());
            }
            let stored = self
                .user_repo
                .pending_mfa_secret(tenant_id, user_id)
                .await?;
            match stored {
                Some(stored)
                    if keyring
                        .open(&at, stored.as_str())
                        .is_ok_and(|opened| opened.as_slice() == secret) =>
                {
                    pending = stored;
                }
                _ => break,
            }
        }
        Err(AuthError::MfaInvalidCode.into())
    }

    /// The session that replaces the consumed `session` in a refresh, for an
    /// account and a tenant that may still act, with its user, its refresh token,
    /// the microseconds the checks took and when the creation started.
    async fn succeed(
        &self,
        session: &Session,
        ip_address: Option<String>,
        user_agent: Option<String>,
        config: &AuthConfig,
    ) -> AxiamResult<(User, Session, String, u64, std::time::Instant)> {
        // 3. Verify the account may still act (#519, P23W1-07). Not the
        //    password login's rule: the email-verification grace period is
        //    about signing in with a password, and every federated account is
        //    `PendingVerification` for life, so applying it here ended every
        //    federated user's session a day after the account was provisioned.
        let t_user = std::time::Instant::now();
        let user = self
            .user_repo
            // A status check on rotation: through the record cache, ≤ TTL old
            // (`axiam_db::record_cache`); the new session is built from the
            // consumed one, never from credential material.
            .get_by_id_cached(session.tenant_id, session.user_id)
            .await?;
        account_may_act(&user)?;
        // SA-13 (N16, D-3): and its tenant still admits it. The consumed row
        // stays consumed: a suspension revoked it anyway, and un-suspending
        // restores sign-in through a new session, not this one.
        self.admit_tenant(session.tenant_id).await?;
        let user_lookup_us = t_user.elapsed().as_micros() as u64;

        // 4. Create new session with rotated refresh token.
        let t_create = std::time::Instant::now();
        let raw_refresh = token::generate_refresh_token();
        let new_hash = token::hash_refresh_token(&raw_refresh);
        let expires_at = Utc::now() + Duration::seconds(config.refresh_token_lifetime_secs as i64);

        // SR16-1: a rotation is a session mint and gets the protection a
        // sign-in has. The version the consumed row carries is the credential
        // it was minted under; the new row is written only if the user's is
        // still that, inside the write's own transaction. A row with no stored
        // version (written before schema v119, or by a path that checked no
        // credential) is trusted only if the credential has not changed since
        // it was created, and then takes the user's current version — so an
        // upgrade logs nobody out, and a legacy row that predates a reset is
        // refused like any other.
        let rotation_version = match session.credential_version {
            Some(version) => version,
            None => {
                // One tie rule (SR19-1): a change at or after the row's
                // creation refuses, as `User::credential_changed_since` does
                // everywhere else.
                if user.credential_changed_since(session.created_at) {
                    // The uniform refusal: a distinct reason would tell a holder
                    // of a stale token that it was genuine and the credential
                    // has since changed (QR17-2).
                    return Err(AuthError::TokenInvalid(
                        "refresh token not found or already used".into(),
                    )
                    .into());
                }
                user.credential_version
            }
        };

        let new_session = CreateSession {
            tenant_id: session.tenant_id,
            user_id: user.id,
            token_hash: new_hash,
            ip_address,
            user_agent,
            expires_at,
            // X7.2 (plan §4.3): **copied**, never re-stamped. A refresh is
            // not an authentication event — nobody proved anything to
            // AXIAM here — and a session whose `authenticated_at` reset on
            // every refresh would report a freshness that grows younger
            // the longer the user stays signed in. OIDC Core §12.2 says
            // the same thing about the `auth_time` of a refreshed ID
            // token: it must equal the original.
            authenticated_at: session.authenticated_at,
            amr: session.amr.clone(),
            // W3: **copied**, for a reason adjacent to the one above. A
            // refresh response never reaches `/oauth2/authorize`'s cookie
            // path, so the `axiam_op_session` value in the browser is not
            // reissued here and cannot be. A rotation that dropped the
            // digest would leave a live cookie pointing at a row that no
            // longer exists, and the user would be signed out of the
            // authorization endpoint alone — invisibly, at a moment nothing
            // in the interface corresponds to.
            browser_token_hash: session.browser_token_hash.clone(),
            // #844 (D-N43): **copied**, and for the reason this whole
            // field exists. The new row has a new id; every OAuth2 grant
            // and session participant recorded under the old one still
            // names that id, and the lineage is how a logout of this row
            // reaches them. A rotation that started a new lineage would be
            // exactly the bug it fixes.
            lineage_id: Some(session.lineage_id),
        };
        let new_session = match self
            .session_repo
            .create_if_credential_version(new_session, rotation_version)
            .await
        {
            Ok(created) => created,
            // The version-checked write's refusal is a wrong-password answer;
            // for a rotation the uniform refusal is the one a consumed or
            // unknown token gets.
            Err(AxiamError::AuthenticationFailed { .. }) => {
                return Err(AuthError::TokenInvalid(
                    "refresh token not found or already used".into(),
                )
                .into());
            }
            Err(e) => return Err(e),
        };
        Ok((user, new_session, raw_refresh, user_lookup_us, t_create))
    }

    /// Rotate a refresh token: consume the old one, verify the user
    /// is still active, and issue a new token pair.
    ///
    /// # Per-stage timing (A2/J2)
    ///
    /// Run 5 measured this endpoint at 545/s and p50 88.8 ms, down from 839/s
    /// and 47.5 ms in run 4 — the whole distribution shifted right with tight
    /// medians in both runs, which is the signature of *added serialized work*
    /// rather than of contention or of a slow tail. Refresh is the one hot
    /// endpoint that is round-trip-bound rather than CPU-bound, so it carries
    /// a stage breakdown (`consume_us`, `user_lookup_us`, `session_create_us`,
    /// `token_mint_us`, `handler_total_us`) on the `auth.refresh` span and as
    /// one DEBUG event on `target: "axiam::perf"` — the same shape
    /// `oauth2.client_credentials` uses, and for the same reason: the next
    /// time this number moves, the stage that moved should be readable off a
    /// log line instead of bisected for.
    ///
    /// Cost is four `Instant::now()` reads and four `Span::record` calls that
    /// are no-ops when nothing is subscribed — immaterial against a path whose
    /// cheapest stage is a datastore round trip.
    ///
    /// # Datastore round trips: four, not five
    ///
    /// The rotation used to issue five sequential statements (session read,
    /// expiry check, consume, user read, session create) plus a tenant read in
    /// the REST handler above it. Two are now gone:
    ///
    /// - the session read and the consume are one atomic
    ///   `consume_by_token_hash` (see that method's docs — it also removes the
    ///   read-then-delete window rather than tolerating it);
    /// - the handler's per-refresh tenant read is served from a TTL cache.
    ///
    /// That left three (consume, user read, session create). SR16-1 added a
    /// fourth, the post-commit re-read of the user's credential version, which
    /// the owner mandated. It is a *user* round trip, so it lies outside the
    /// session-repository budget that `refresh_roundtrip_budget_test.rs`
    /// counts (two calls: consume and create), as the user read always has.
    ///
    /// **No security semantics were weakened to get there.** Single-use
    /// rotation is still enforced by `RETURN BEFORE` (and now with no window
    /// at all), the user-status check still happens before a new session is
    /// minted, and an expired token is still consumed rather than left
    /// replayable.
    #[tracing::instrument(
        name = "auth.refresh",
        skip(self, input),
        fields(
            consume_us = tracing::field::Empty,
            user_lookup_us = tracing::field::Empty,
            session_create_us = tracing::field::Empty,
            token_mint_us = tracing::field::Empty,
            handler_total_us = tracing::field::Empty,
        )
    )]
    pub async fn refresh(&self, input: RefreshInput) -> AxiamResult<RefreshOutput> {
        let started = std::time::Instant::now();
        let token_hash = token::hash_refresh_token(&input.raw_refresh_token);

        // 0. H-152: `token.pre_issue`, before the token is used up. `_asked`
        //    lets other requests with this token wait until the new session is
        //    stored: one refused earlier would try again, and fail again, before
        //    its browser has the new cookies.
        let (ext, _asked) = self.refresh_pre_issue(input.tenant_id, &token_hash).await?;

        // 1. Atomically find AND consume the session named by this token
        //    (single-use guarantee, NEW-3). A `None` means no live session
        //    matched — either the token was never valid, or a concurrent
        //    refresh already consumed it. Both are the same answer to the
        //    caller, and both abort BEFORE any new session is minted, so one
        //    refresh token can never yield two live session lineages.
        let t_consume = std::time::Instant::now();
        let session = self
            .session_repo
            .consume_by_token_hash(input.tenant_id, &token_hash)
            .await?
            .ok_or_else(|| -> AxiamError {
                AuthError::TokenInvalid("refresh token not found or already used".into()).into()
            })?;
        let consume_us = t_consume.elapsed().as_micros() as u64;

        // 2. Reject an expired session. It has already been consumed by the
        //    statement above, which is deliberate: an expired refresh token
        //    must not be left behind to be replayed until the cleanup job
        //    happens to run.
        if session.expires_at <= Utc::now() {
            return Err(AuthError::TokenExpired.into());
        }

        // 3. and 4. Check the account and create the successor. A refusal leaves
        //    the sign-in without a session although no revocation ended one: a
        //    disable that ran meanwhile found none to end. So it is reported here.
        let (ip_address, user_agent) = (input.ip_address, input.user_agent);
        let config = self.config_for(session.tenant_id).await;
        let (user, new_session, raw_refresh, user_lookup_us, t_create) = match self
            .succeed(&session, ip_address, user_agent, &config)
            .await
        {
            Ok(successor) => successor,
            Err(e) => {
                self.session_repo.report_unreplaced(&session).await;
                return Err(e);
            }
        };

        // SR13-1 for rotation (SR16-1): the in-transaction check is not
        // sufficient under snapshot isolation. A reset commits its credential
        // BEFORE it revokes, so a rotation row committed before the revocation
        // is removed by it, and one committed after is caught by this re-read.
        // A disable or a lock has the same order, so its status is asked here
        // too (S1 gate A). Removed through the logout path, like the sign-in
        // re-check, so the row's id reaches the revocation feed for a session
        // no client held.
        let stands = self
            .user_repo
            .get_by_id(input.tenant_id, session.user_id)
            .await
            .is_ok_and(|u| {
                account_may_act(&u).is_ok()
                    && Some(u.credential_version) == new_session.credential_version
            });
        if !stands {
            if let Err(e) = self
                .session_repo
                .invalidate(input.tenant_id, new_session.id)
                .await
            {
                tracing::error!(
                    session_id = %new_session.id,
                    error = %e,
                    "could not delete a rotated session refused by the post-commit account re-check"
                );
            }
            return Err(
                AuthError::TokenInvalid("refresh token not found or already used".into()).into(),
            );
        }
        let session_create_us = t_create.elapsed().as_micros() as u64;

        // 5. Issue new access token (jti = new session.id per D-15).
        let t_mint = std::time::Instant::now();
        let access_token = token::issue_access_token_enriched(
            user.id,
            input.tenant_id,
            input.org_id,
            &[],
            &config,
            new_session.id.to_string(),
            AUD_USER,
            None,
            ext,
        )?;
        let token_mint_us = t_mint.elapsed().as_micros() as u64;

        let handler_total_us = started.elapsed().as_micros() as u64;
        let span = tracing::Span::current();
        span.record("consume_us", consume_us);
        span.record("user_lookup_us", user_lookup_us);
        span.record("session_create_us", session_create_us);
        span.record("token_mint_us", token_mint_us);
        span.record("handler_total_us", handler_total_us);
        tracing::debug!(
            target: "axiam::perf",
            stage = "auth.refresh",
            consume_us,
            user_lookup_us,
            session_create_us,
            token_mint_us,
            handler_total_us,
            "refresh stage timings (A2/J2)"
        );

        Ok(RefreshOutput {
            access_token,
            refresh_token: raw_refresh,
            session_id: new_session.id,
            expires_in: config.access_token_lifetime_secs,
            refresh_expires_in: config.refresh_token_lifetime_secs,
        })
    }

    /// `token.pre_issue` for a refresh (H-152), and the `ext` claims it answers.
    ///
    /// Asked before the refresh token is consumed, as the OAuth2 refresh grant
    /// asks: a veto, or a `fail_closed` reactor that is down, leaves the session
    /// row and the refresh token as they were. It is answered with the uniform
    /// refusal of an unknown token. `login.post_auth` is not asked, because a
    /// refresh is not a sign-in.
    ///
    /// Without an interceptor nothing is read here. With one, the checks that
    /// [`Self::refresh`] makes after consuming are made here first, so nobody is
    /// asked about a refresh that is refused anyway; they are all made again
    /// there, after the wait.
    ///
    /// One request at a time asks about a refresh token (B1). A few others with
    /// the same token (two tabs of a browser) wait for it and hold no place of
    /// the account or the tenant meanwhile; more are refused at once. When the
    /// first one was refused, so are they. When it ended in any other way they
    /// begin again: the token is normally used up then and the consuming
    /// statement refuses them, and if the first one was given up they ask
    /// themselves, one after another. The place is answered with the claims, so
    /// that it is held until the refresh is over.
    async fn refresh_pre_issue(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> AxiamResult<(Option<ExtClaims>, Option<TokenPlace>)> {
        if !self.asks_pre_issue(tenant_id).await {
            return Ok((None, None));
        }
        let refused =
            || AuthError::TokenInvalid("refresh token not found or already used".to_owned());
        // One bound for all the waiting, so that nobody waits for each of
        // several requests that were given up.
        let wait_until = tokio::time::Instant::now() + MAX_WAIT_FOR_ANOTHER_REFRESH;
        let place = loop {
            match self.open_questions.for_refresh_token(tenant_id, token_hash) {
                Turn::Asks(place) => break place,
                Turn::Waits(other) => {
                    match tokio::time::timeout_at(wait_until, other.other_was_refused()).await {
                        Ok(false) => {}
                        Ok(true) | Err(_) => return Err(refused().into()),
                    }
                }
                Turn::Full => return Err(refused().into()),
            }
        };
        let session = match self
            .session_repo
            .get_by_token_hash(tenant_id, token_hash)
            .await
        {
            Ok(session) if session.expires_at > Utc::now() => session,
            // Neither becomes usable later, so the consuming read refuses it.
            Ok(_) | Err(AxiamError::NotFound { .. }) => return Ok((None, None)),
            Err(e) => return Err(e),
        };
        let user = self
            .user_repo
            .get_by_id_cached(tenant_id, session.user_id)
            .await?;
        account_may_act(&user)?;
        self.admit_tenant(tenant_id).await?;
        match self
            .console_pre_issue(tenant_id, user.id, FirstPartyDoor::Refresh)
            .await
        {
            Ok(ext) => Ok((ext, Some(place))),
            Err(_) => {
                place.refuse_waiting();
                Err(refused().into())
            }
        }
    }

    /// End a single session (logout) **and the OAuth2 refresh tokens issued
    /// under it** (D-N39, #839).
    ///
    /// Every single-session ending goes through here: `POST /auth/logout`,
    /// RP-initiated logout (`/oauth2/end_session` and its cookie hop) and SAML
    /// single logout. Deleting the session row alone ended its access tokens
    /// at the session check but left every refresh token naming it live — the
    /// refresh grant does not ask whether `session_id` still exists — so a
    /// native sign-in (whose only credential is its OAuth2 refresh token) kept
    /// minting access tokens for a session the user had ended (F4-R12-01).
    /// The scope is exactly the G-C one,
    /// [`RefreshTokenRepository::revoke_all_for_session`]: the tokens of this
    /// session, for every client and grant bound to it, and nothing wider —
    /// the user's other sessions and devices keep theirs.
    ///
    /// A token revoked here is not stamped `rotated_at`, so presenting it
    /// later is an ordinary stale credential (`invalid_grant`), never a
    /// refresh-token replay: it triggers no second revocation and no
    /// `oauth2.refresh_token_replayed` row.
    ///
    /// # Order, and what a failure leaves behind (F4-R12-07, D-N43)
    ///
    /// The refresh tokens are revoked **first**, and the session is deleted
    /// only once that has succeeded. A logout is the caller asking for exactly
    /// this effect, so answering "signed out" while the session or its refresh
    /// tokens are still live is the half-ended state this must not leave
    /// silently: a failure is logged at `error` with `failed_writes` naming the
    /// write that failed (G-C's vocabulary: `refresh_tokens_revoke`,
    /// `session_invalidate`) and returned as an error.
    ///
    /// The order is what makes that error retryable. Every failure leaves the
    /// session row in place — a failed revocation never reaches the delete, and
    /// a failed delete leaves it by definition — so the credential the caller
    /// logged out with (the bearer token, the OP-session cookie, the SAML
    /// session index) still resolves to the session, and the same request
    /// repeated completes the logout: the revocation is idempotent (a second
    /// pass revokes nothing new) and the delete then runs. The reverse order,
    /// used until D-N43, could leave the session gone and its refresh tokens
    /// live, a state the caller's own credential no longer reaches (its retry
    /// was a `401`, or a "signed out" page over a live refresh token).
    ///
    /// # The lineage, not the row (#844, D-N43)
    ///
    /// A console refresh replaces the session row, so a relying party's grant
    /// names an id that stopped being live at the first refresh after it was
    /// issued — fifteen minutes in, with the default access-token lifetime.
    /// Revoking by that id alone (D-N39 as first written) therefore missed
    /// the common case. The scope is now the session's **lineage**
    /// ([`Session::lineage_id`]): resolved from `session_id` first, whether
    /// or not that row is still live
    /// ([`SessionRepository::lineage_of`]), then
    ///
    /// - every refresh token of the lineage is revoked
    ///   ([`RefreshTokenRepository::revoke_all_for_lineage`]) — the grants
    ///   issued before the refresh as much as those issued after it;
    /// - `session_id` is deleted, and so is the lineage's live row when
    ///   `session_id` is an id it has rotated away from
    ///   ([`SessionRepository::invalidate_lineage`]) — which is what ends the
    ///   SSO session when a relying party logs out with an `id_token_hint`
    ///   minted before the refresh.
    ///
    /// The lineage's live rows are ended only when they belong to the user
    /// the lineage was learnt from, and a lineage is only ever learnt from a
    /// row the datastore wrote. An id nothing ever recorded resolves to no
    /// lineage and the logout keeps its pre-#844 scope, that id alone.
    ///
    /// The lineage read belongs to the revocation step: if it fails, nothing
    /// is revoked or deleted and the logout is reported failed
    /// (`refresh_tokens_revoke`), retryable as below.
    ///
    /// The window between the two writes is one statement long. A refresh
    /// token of this session presented in it is already revoked; a console
    /// refresh that consumes the session row in it creates a row of the same
    /// lineage, which the second write then ends too.
    ///
    /// [`Session::lineage_id`]: axiam_core::models::session::Session::lineage_id
    pub async fn logout(&self, tenant_id: Uuid, session_id: Uuid) -> AxiamResult<()> {
        self.logout_for(tenant_id, session_id, SessionEnd::Revoked)
            .await
    }

    /// [`Self::logout`], saying why the session ends: whether the relying
    /// parties that joined it are told (M-5).
    pub async fn logout_for(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        end: SessionEnd,
    ) -> AxiamResult<()> {
        let lineage = match self.session_repo.lineage_of(tenant_id, session_id).await {
            Ok(lineage) => lineage,
            // Nothing attempted: the session stays, so the caller can retry.
            Err(e) => return logout_outcome(tenant_id, session_id, Err(e), None),
        };
        let lineage_id = lineage.map_or(session_id, |l| l.lineage_id);
        let revoked = self
            .refresh_token_repo
            .revoke_all_for_lineage(tenant_id, lineage_id, session_id)
            .await;
        let invalidated = match &revoked {
            Ok(count) => {
                tracing::debug!(
                    %tenant_id, %session_id, %lineage_id, refresh_tokens_revoked = count,
                    "logout: the session lineage's OAuth2 refresh tokens are revoked"
                );
                let own = self
                    .session_repo
                    .invalidate_for(tenant_id, session_id, end)
                    .await;
                Some(match (own, lineage) {
                    (Ok(()), Some(l)) => self
                        .session_repo
                        .invalidate_lineage_for(
                            tenant_id,
                            l.lineage_id,
                            l.user_id,
                            Some(session_id),
                            end,
                        )
                        .await
                        .map(|ended| {
                            if ended > 0 {
                                tracing::debug!(
                                    %tenant_id, %session_id, %lineage_id, sessions_ended = ended,
                                    "logout: the lineage's live session was ended too"
                                );
                            }
                        }),
                    (own, _) => own,
                })
            }
            // Not attempted: the session stays, so the caller can retry.
            Err(_) => None,
        };
        logout_outcome(tenant_id, session_id, revoked, invalidated)?;
        // TA-07: a grant redeemed between the two writes found the session live
        // and wrote a refresh token that the first pass did not see. From here
        // on a redemption finds no session (`axiam_oauth2::grant_session`).
        self.refresh_token_repo
            .revoke_all_for_lineage(tenant_id, lineage_id, session_id)
            .await
            .inspect_err(|e| {
                tracing::error!(
                    %tenant_id, %session_id, error = %e,
                    "logout: the session is ended, but a refresh token written while the \
                     logout ran could not be looked for; the logout is reported as failed"
                );
            })?;
        Ok(())
    }

    /// Revoke all sessions for a user AND all OAuth2 refresh tokens.
    ///
    /// Used by password reset confirm and MFA reset — caller is unauthenticated
    /// so there is no current session to preserve (D-16).
    ///
    /// Revokes both the session-flow refresh tokens (via `session_repo`) AND
    /// the OAuth2-flow refresh tokens (via `refresh_token_repo`). RESEARCH §4
    /// confirmed these are two separate tables; both must be hit.
    pub async fn revoke_all_sessions(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<()> {
        let sessions = self
            .session_repo
            .invalidate_user_sessions(tenant_id, user_id)
            .await;

        // Also revoke OAuth2 refresh tokens for this user (the second
        // chokepoint identified in RESEARCH §4). Tolerate 0 revocations —
        // user may not have any OAuth2 tokens. Attempted even when the session
        // delete failed (QR12-3): one failure must not leave the other
        // chokepoint's tokens live. The first error is reported.
        let oauth2 = self
            .refresh_token_repo
            .revoke_all_for_user(tenant_id, user_id)
            .await;
        sessions?;
        let oauth2_revoked = oauth2?;
        tracing::debug!(
            %tenant_id, %user_id, %oauth2_revoked,
            "revoke_all_sessions: session-flow and OAuth2 refresh tokens revoked"
        );

        Ok(())
    }

    /// Revoke all sessions for a user EXCEPT the current one, AND revoke all
    /// OAuth2 refresh tokens.
    ///
    /// Used on password change, and when a factor is added or removed or a
    /// provider unlinked (TA-30) — the caller's current session (identified by
    /// `current_session_id` = JWT `jti` = `session.id`) is preserved so the
    /// caller can continue using the application after changing their password
    /// (D-14, D-15).
    ///
    /// Audit-log entry: `event_type = "sessions_revoked_except_current"`.
    pub async fn revoke_all_sessions_except(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        current_session_id: Uuid,
    ) -> AxiamResult<()> {
        let sessions = self
            .session_repo
            .invalidate_user_sessions_except(tenant_id, user_id, current_session_id)
            .await;

        // Revoke all OAuth2 refresh tokens for the user. OAuth2 tokens are not
        // session-scoped, so we must revoke all of them even on a "keep current
        // session" path — the caller's browser session continues but any OAuth2
        // app must re-authenticate. Tolerate 0 revocations. Attempted even when
        // the session delete failed (QR12-3); the first error is reported.
        let oauth2 = self
            .refresh_token_repo
            .revoke_all_for_user(tenant_id, user_id)
            .await;
        let sessions_deleted = sessions?;
        let oauth2_revoked = oauth2?;
        tracing::debug!(
            %tenant_id, %user_id, %sessions_deleted, %oauth2_revoked,
            event_type = "sessions_revoked_except_current",
            "other sessions and all OAuth2 tokens revoked; current session preserved"
        );

        Ok(())
    }

    /// Change a user's password with current-password verification.
    ///
    /// Security protocol (D-14, D-21):
    /// 1. Verify `current_password` against the stored Argon2id hash.
    ///    Mismatch → `AuthenticationFailed` (maps to 401 in the REST layer).
    /// 2. Evaluate `new_password` against the tenant password policy.
    ///    Failure → `Validation` (maps to 422 in the REST layer).
    /// 3. Hash and store the new password.
    /// 4. Store old hash in password history.
    /// 5. Revoke all sessions except the caller's current session.
    /// 6. Emit audit log entry.
    #[allow(clippy::too_many_arguments)] // CQ-B35: http_client param added for HIBP check
    pub async fn change_password<H: PasswordHistoryRepository>(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        current_session_id: Uuid,
        current_password: &str,
        new_password: &str,
        policy: &PasswordPolicy,
        history_repo: &H,
        http_client: Option<&reqwest::Client>, // CQ-B35: pass through to HIBP check
    ) -> AxiamResult<()> {
        self.change_password_with_opaque(
            tenant_id,
            user_id,
            current_session_id,
            current_password,
            new_password,
            policy,
            history_repo,
            http_client,
            None,
        )
        .await
    }

    /// [`change_password`](Self::change_password) carrying the OPAQUE record
    /// for the new password.
    ///
    /// SA-06 / N7 (SR4-2): the record is written in the same transaction as
    /// the hash, the credential epoch and the credential version, so no other
    /// credential write can commit between them. `None` keeps the behaviour of
    /// a plain change: the hash write retires any existing record.
    #[allow(clippy::too_many_arguments)]
    pub async fn change_password_with_opaque<H: PasswordHistoryRepository>(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        current_session_id: Uuid,
        current_password: &str,
        new_password: &str,
        policy: &PasswordPolicy,
        history_repo: &H,
        http_client: Option<&reqwest::Client>,
        opaque: Option<crate::opaque::OpaqueEnrolled>,
    ) -> AxiamResult<()> {
        match self
            .change_password_reporting_revocation(
                tenant_id,
                user_id,
                current_session_id,
                current_password,
                new_password,
                policy,
                history_repo,
                http_client,
                opaque,
                None,
            )
            .await?
        {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// [`change_password_with_opaque`](Self::change_password_with_opaque), but
    /// a failure to revoke the other sessions AFTER the new credential was
    /// stored is returned beside success instead of replacing it (QR13-2, as
    /// [`PasswordResetService::confirm_reset_reporting_revocation`] does for a
    /// reset). `Err` means the credential was NOT written; `Ok(Some(error))`
    /// means it was, and the caller must still report the credential change
    /// before answering the error.
    ///
    /// H-003: a wrong `current_password` counts as a failed sign-in under
    /// `lockout_policy` (the deployment default when `None`), and while the
    /// account is locked out the password is not checked and the answer is the
    /// same refusal, both as in [`Self::verify_current_password`].
    ///
    /// [`PasswordResetService::confirm_reset_reporting_revocation`]:
    ///     crate::password_reset::PasswordResetService::confirm_reset_reporting_revocation
    #[allow(clippy::too_many_arguments)]
    pub async fn change_password_reporting_revocation<H: PasswordHistoryRepository>(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        current_session_id: Uuid,
        current_password: &str,
        new_password: &str,
        policy: &PasswordPolicy,
        history_repo: &H,
        http_client: Option<&reqwest::Client>,
        opaque: Option<crate::opaque::OpaqueEnrolled>,
        lockout_policy: Option<&LockoutPolicy>,
    ) -> AxiamResult<Option<AxiamError>> {
        let user = self.user_repo.get_by_id(tenant_id, user_id).await?;

        // 0. G-3 (T23.3.2): a directory account's password belongs to its
        //    directory. Refused before anything is verified or written — the
        //    caller is authenticated as this account, so naming the reason
        //    discloses nothing — and never by verifying the unusable local hash.
        if user.is_directory_account() {
            return Err(AuthError::DirectoryAccountPassword.into());
        }

        if user.password_disabled() || crate::lockout::is_locked_out(&user) {
            self.equalising_dummy_verify().await?;
            return Err(AuthError::InvalidCredentials.into());
        }

        // 1. Verify current password — CPU-bound, on the blocking pool (CQ-B02).
        //    B1: bounded wait. F-06: each permit here ends with its hash work.
        let gate = self.hash_gate();
        let pw_owned = current_password.to_string();
        let hash_owned = user.password_hash.clone();
        let peppers = self.config.peppers();
        let verdict = gate
            .run(move || peppers.verify(&pw_owned, &hash_owned))
            .await?
            .map_err(|e| AxiamError::Crypto(e.to_string()))?;

        if !verdict.is_match() {
            self.record_failed_password(tenant_id, &user, lockout_policy)
                .await?;
            return Err(AuthError::InvalidCredentials.into());
        }
        // Guesses sent together were all read before the first of them locked
        // the account; the right one among them is refused like the rest.
        if !self.admit_verified_password(tenant_id, user_id).await? {
            return Err(AuthError::InvalidCredentials.into());
        }
        if user.credential_changed_at.is_none() {
            self.user_repo.note_own_password(tenant_id, user_id).await?;
        }

        // 1b. SEC-028: Block reset to current password — reject if new password
        //     matches the stored hash. Runs on the blocking pool (CPU-bound Argon2).
        //     After the admission above, so that a refused right guess costs no
        //     more hashing than a wrong one.
        let new_pw_owned = new_password.to_string();
        let current_hash_owned = user.password_hash.clone();
        let peppers = self.config.peppers();
        let same = gate
            .run(move || peppers.verify(&new_pw_owned, &current_hash_owned))
            .await?
            .map_err(|e| AxiamError::Crypto(e.to_string()))?;
        if same.is_match() {
            return Err(AuthError::PasswordReusedCurrent.into());
        }

        // 2. Evaluate new password against policy.
        let check = crate::policy::evaluate_password(
            new_password,
            &self.config.peppers(),
            policy,
            tenant_id,
            user_id,
            history_repo,
            http_client,
            gate,
        )
        .await?;

        if !check.is_ok() {
            return Err(AxiamError::PasswordPolicy {
                message: check.error_message(),
            });
        }

        // 3. Hash new password.
        let new_hash = gate.hash(self.config.peppers(), new_password).await?;

        // 4. Store old password in history before overwriting.
        history_repo
            .create(CreatePasswordHistoryEntry {
                tenant_id,
                user_id,
                password_hash: user.password_hash.clone(),
            })
            .await?;

        // 5. Update user with new password hash.
        self.user_repo
            .update(
                tenant_id,
                user_id,
                UpdateUser {
                    password_hash: Some(new_hash),
                    opaque_record: opaque.map(|e| e.into_credential(user_id)),
                    ..Default::default()
                },
            )
            .await?;

        // 6. Revoke all other sessions + OAuth2 tokens; preserve current session.
        //    The new credential is already stored, so a failure here is
        //    reported beside success (QR13-2), after the log line below.
        let revocation = self
            .revoke_all_sessions_except(tenant_id, user_id, current_session_id)
            .await
            .err();

        tracing::info!(
            %tenant_id,
            actor = %user_id,
            target = %user_id,
            mode = "self_service",
            event_type = "password_changed",
            revocation_failed = revocation.is_some(),
            "user changed their password"
        );

        Ok(revocation)
    }

    /// Re-verify the signed-in account's current password before a
    /// self-service change to how the account is recovered or signed into
    /// (SB-08, audit lead N1; maintainer decision D-1).
    ///
    /// The check [`Self::change_password_reporting_revocation`] makes before it
    /// writes a new password (T-04-21: a hijacked session must not become a
    /// durable credential), applied to the paths beside it: changing the
    /// account's email (the address a password reset is mailed to), enrolling
    /// a second factor, and deleting or resetting a factor. The same Argon2id
    /// verify, under the same bounded hash permit; a directory account is
    /// refused exactly as a password change refuses it, because its password
    /// belongs to its directory.
    ///
    /// As there (H-003):
    ///
    /// * a wrong password counts as a failed sign-in attempt under the
    ///   tenant's lockout policy (`lockout_policy`; the deployment default when
    ///   `None`), so a stolen session cannot guess the password without bound;
    /// * while the account is temporarily locked the password is not checked
    ///   at all, and the answer is the same refusal (after the same equalising
    ///   verify), as a sign-in during the lockout is answered;
    /// * a lock that lands while the password is being verified refuses it too.
    ///
    /// `Err(InvalidCredentials)` means "not re-verified": nothing may be
    /// changed.
    pub async fn verify_current_password(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        current_password: &str,
        lockout_policy: Option<&LockoutPolicy>,
    ) -> AxiamResult<()> {
        let user = self.user_repo.get_by_id(tenant_id, user_id).await?;

        if user.is_directory_account() {
            return Err(AuthError::DirectoryAccountPassword.into());
        }

        if user.password_disabled() || crate::lockout::is_locked_out(&user) {
            self.equalising_dummy_verify().await?;
            return Err(AuthError::InvalidCredentials.into());
        }

        let pw_owned = current_password.to_string();
        let hash_owned = user.password_hash.clone();
        let peppers = self.config.peppers();
        let verdict = self
            .hash_gate()
            .run(move || peppers.verify(&pw_owned, &hash_owned))
            .await?
            .map_err(|e| AxiamError::Crypto(e.to_string()))?;

        if !verdict.is_match() {
            self.record_failed_password(tenant_id, &user, lockout_policy)
                .await?;
            return Err(AuthError::InvalidCredentials.into());
        }
        // Asked again after the verify, as there: guesses sent together were
        // all read before the first of them locked the account.
        if !self.admit_verified_password(tenant_id, user_id).await? {
            return Err(AuthError::InvalidCredentials.into());
        }
        if user.credential_changed_at.is_none() {
            self.user_repo.note_own_password(tenant_id, user_id).await?;
        }
        // Some accounts never verify a password elsewhere: they sign in with
        // OPAQUE, a passkey or a provider.
        if verdict == PasswordVerdict::MatchNeedsUpgrade {
            password::upgrade_after_sign_in(
                &self.user_repo,
                &self.crypto_semaphore,
                self.config.peppers(),
                tenant_id,
                user_id,
                current_password.to_string(),
                &user.password_hash,
            )
            .await;
        }
        Ok(())
    }

    /// Re-verify a **directory** account's password by a bind to its
    /// directory, for a step-up (U-bundle review H1).
    ///
    /// [`Self::verify_current_password`] refuses a directory account outright
    /// (its local hash is an unusable random one), so a signed-in directory
    /// account used to be waved through the link step-up instead. This is the
    /// same proof directory sign-in takes ([`Self::login_directory_account`]):
    /// a bind as the account's login name through the injected
    /// [`DirectoryAuthenticator`](axiam_core::models::directory::DirectoryAuthenticator),
    /// accepted only when the entry that answered is the one the account is
    /// bound to. A lock in force, an account whose status refuses sign-in, an
    /// empty password and a deployment without a directory authenticator are
    /// refused before the directory is contacted; a refused bind (or one that
    /// answers as another entry) counts against the account as a wrong
    /// password does; an unreachable or misconfigured directory fails closed
    /// without counting. Every refusal is `InvalidCredentials`.
    ///
    /// For a non-directory account this is a refusal too, never a fallback to
    /// the local hash: the caller chooses the verifier by the account's kind.
    pub async fn verify_directory_password(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        password: &str,
        lockout_policy: Option<&LockoutPolicy>,
    ) -> AxiamResult<()> {
        let user = self.user_repo.get_by_id(tenant_id, user_id).await?;
        let Some(marker) = user.directory_external_id.clone() else {
            return Err(AuthError::InvalidCredentials.into());
        };
        if let Some(locked_until) = user.locked_until
            && locked_until > Utc::now()
        {
            return Err(AuthError::InvalidCredentials.into());
        }
        let status_permits = self
            .check_user_status(user.tenant_id, &user.status, user.created_at)
            .await
            .is_ok();
        if !status_permits {
            return Err(AuthError::InvalidCredentials.into());
        }
        let Some(authenticator) = self.directory_authenticator.as_ref().map(Arc::clone) else {
            tracing::warn!(
                target: "axiam::directory",
                %tenant_id,
                %user_id,
                "directory step-up refused: no directory authenticator is configured in this \
                 deployment"
            );
            return Err(AuthError::InvalidCredentials.into());
        };
        if password.is_empty() {
            self.record_failed_login(tenant_id, &user, lockout_policy)
                .await?;
            return Err(AuthError::InvalidCredentials.into());
        }
        match authenticator
            .authenticate(tenant_id, &user.username, password)
            .await
        {
            Ok(identity) if same_directory_entry(&marker, &identity.external_id) => {
                // Asked again after the bind, as in `verify_current_password`.
                if self
                    .user_repo
                    .admit_unless_locked(tenant_id, user_id, false)
                    .await?
                {
                    Ok(())
                } else {
                    Err(AuthError::InvalidCredentials.into())
                }
            }
            Ok(_) | Err(DirectoryAuthError::InvalidCredentials) => {
                self.record_failed_login(tenant_id, &user, lockout_policy)
                    .await?;
                Err(AuthError::InvalidCredentials.into())
            }
            Err(other) => {
                tracing::info!(
                    target: "axiam::directory",
                    %tenant_id,
                    %user_id,
                    outcome = ?other,
                    "directory step-up refused without counting against the account"
                );
                Err(AuthError::InvalidCredentials.into())
            }
        }
    }

    /// Start MFA enrollment using an MFA setup token (enforcement flow).
    ///
    /// This is the same as `enroll_mfa` but authenticates via the
    /// setup token instead of requiring a pre-existing session.
    pub async fn enroll_mfa_with_setup_token(
        &self,
        setup_token: &str,
    ) -> AxiamResult<EnrollMfaOutput> {
        let ids = self.decode_mfa_setup_token(setup_token).await?;
        let (user_id, tenant_id) = (ids.user_id, ids.tenant_id);

        // SR1-2: a token that cannot complete the sign-in stages nothing. One
        // without a `jti` (minted before the claim existed) can never be
        // spent; one already spent — by a WebAuthn setup finish whose ceremony
        // then failed — has had its single use. The read decides nothing
        // alone: `confirm_mfa_with_setup_token` spends before it stores.
        let jti = ids.jti.as_deref().ok_or(AuthError::MfaSetupTokenInvalid)?;
        if self.user_repo.mfa_setup_token_spent(tenant_id, jti).await? {
            return Err(AuthError::MfaSetupTokenInvalid.into());
        }

        // Guard: a setup token adds the account's FIRST factor, never a second
        // (SA-43). `mfa_enabled` is the account-has-a-factor flag — set by a
        // confirmed TOTP secret and by an enrolled passkey or security key
        // alike (`MfaMethodService::enable_after_enrollment`) — so it refuses a
        // passkey-only account too, which the old `mfa_enabled &&
        // mfa_secret.is_some()` let through. The REST endpoints additionally
        // ask `MfaMethodService::available_method_types`, which also sees
        // WebAuthn rows whose flag was never turned on, exactly as the WebAuthn
        // setup twins do.
        let user = self.user_repo.get_by_id(tenant_id, user_id).await?;
        // The token outlives the sign-in that issued it: the status is asked
        // again, as when the token is spent (S1 gate N).
        self.admit_account_to_sign_in(&user, "mfa_setup", None)
            .await?;
        if user.mfa_enabled {
            return Err(AuthError::MfaAlreadyConfigured.into());
        }

        self.enroll_mfa(tenant_id, user_id).await
    }

    /// Confirm MFA enrollment and complete login using a setup token.
    ///
    /// Decodes the setup token, verifies the TOTP code, enables MFA,
    /// then creates a session and issues tokens — same end state as
    /// `verify_mfa`.
    pub async fn confirm_mfa_with_setup_token(
        &self,
        setup_token: &str,
        totp_code: &str,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> AxiamResult<LoginOutput> {
        let spent = self
            .store_totp_with_setup_token(setup_token, totp_code)
            .await?;
        self.complete_totp_setup_login(spent, ip_address, user_agent)
            .await
    }

    /// The first half of [`Self::confirm_mfa_with_setup_token`]: verify the
    /// code, spend the token and store the factor.
    ///
    /// Apart from the sign-in so that a caller can announce the stored factor
    /// whatever the sign-in then does (#1122).
    pub async fn store_totp_with_setup_token(
        &self,
        setup_token: &str,
        totp_code: &str,
    ) -> AxiamResult<SpentSetupToken> {
        let ids = self.decode_mfa_setup_token(setup_token).await?;
        let (tenant_id, user_id) = (ids.tenant_id, ids.user_id);
        // SR1-2: a token with no `jti` can never be spent, so it is refused
        // before anything is read or stored.
        if ids.jti.is_none() {
            return Err(AuthError::MfaSetupTokenInvalid.into());
        }

        // SA-43 / SR1-2: verify the code, THEN spend the token, THEN store the
        // factor — the order the WebAuthn setup finish uses (spend before
        // store). A mistyped code fails the read-only check and leaves the
        // token unspent. A spent token, or one that loses the spend to a
        // concurrent WebAuthn finish or TOTP confirm, is refused before it
        // promotes anything, so one setup token stores one factor. The cost,
        // as on the WebAuthn path: a promotion that fails after the spend
        // (a re-enrolment raced it) has used the token.
        let verified = self
            .verify_enrolment_code(tenant_id, user_id, totp_code)
            .await?;
        let spent = self.spend_decoded_setup_token(ids).await?;
        self.confirm_enrolment(tenant_id, user_id, verified, None)
            .await?;
        Ok(spent)
    }

    /// The second half of [`Self::confirm_mfa_with_setup_token`]: the sign-in,
    /// with the token [`Self::store_totp_with_setup_token`] spent.
    pub async fn complete_totp_setup_login(
        &self,
        spent: SpentSetupToken,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> AxiamResult<LoginOutput> {
        self.complete_setup_token_login(
            spent,
            // Same evidence as `verify_mfa`: the setup token descends from a
            // verified password, and the TOTP code was just checked by
            // `verify_enrolment_code` above.
            AuthenticationEvidence::now(vec![Amr::Pwd, Amr::Otp, Amr::Mfa]),
            ip_address,
            user_agent,
        )
        .await
    }

    /// Complete the login a setup token interrupted, whatever factor was just
    /// enrolled.
    ///
    /// The shared tail of every forced first-login enrolment: TOTP through
    /// [`Self::confirm_mfa_with_setup_token`], and a passkey or security key
    /// through `POST /auth/webauthn/setup/register/finish`. The caller has
    /// already enrolled and verified a factor; this issues the session.
    ///
    /// Factored out rather than copied because session issuance is a choke
    /// point, not a convenience: `basic-op-gap-plan.md` §4 lists every path
    /// that funnels through [`Self::create_session_and_tokens`], and that list
    /// is what makes "the OP session cookie is minted on every browser login"
    /// checkable. A second copy of this tail would be a place for the next
    /// thing minted there to be forgotten, and it would be discovered by a
    /// relying party rather than by the compiler.
    ///
    /// It takes a [`SpentSetupToken`] rather than three `Uuid`s: a signature
    /// taking `(user_id, tenant_id, org_id)` accepts values from anywhere —
    /// including a request body — and this function issues a session. A
    /// `SpentSetupToken` is only made by [`Self::spend_setup_token`], from a
    /// verified token whose single use it has just claimed (SA-43), so the
    /// identity granted stays tied to something signed, and one token issues
    /// at most one session.
    ///
    /// `evidence` is the caller's, because only the caller knows what was
    /// actually proved: the TOTP path records `otp`, the WebAuthn path records
    /// the possession factor it just registered. Both record `pwd`, because a
    /// setup token is only ever minted by a login that verified one, and both
    /// record `mfa`, because two distinct factors were verified.
    pub async fn complete_setup_token_login(
        &self,
        spent: SpentSetupToken,
        evidence: AuthenticationEvidence,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> AxiamResult<LoginOutput> {
        // SR10-1: the version of the user row read while the setup token was
        // checked, so a credential change after that read refuses the session.
        self.create_session_and_tokens(
            spent.user_id,
            spent.tenant_id,
            spent.org_id,
            ip_address,
            user_agent,
            evidence,
            Some(spent.credential_version),
        )
        .await
    }

    /// Verify a setup token and claim its single use (SA-43).
    ///
    /// A setup token completes ONE sign-in. Its `jti` is recorded in the
    /// single-use store; a second spend — a replay within the token's
    /// lifetime, or a copy sent alongside — is refused as an invalid setup
    /// token, decided by a UNIQUE index so that of two spends sent together
    /// exactly one wins. A token with no `jti` (minted before the claim
    /// existed) cannot be spent; its holder signs in again.
    ///
    /// Callers spend before the step that must happen once: the WebAuthn setup
    /// finish before it stores the credential (two finishes sent together
    /// would otherwise both pass the factor-presence guard and both register
    /// one), the TOTP setup confirm once its code has verified and before it
    /// promotes the secret (SR1-2).
    pub async fn spend_setup_token(&self, setup_token: &str) -> AxiamResult<SpentSetupToken> {
        let ids = self.decode_mfa_setup_token(setup_token).await?;
        self.spend_decoded_setup_token(ids).await
    }

    /// [`Self::spend_setup_token`] for a token the caller has already decoded.
    async fn spend_decoded_setup_token(&self, ids: SetupTokenIds) -> AxiamResult<SpentSetupToken> {
        let jti = ids.jti.as_deref().ok_or(AuthError::MfaSetupTokenInvalid)?;
        let expires_at =
            DateTime::from_timestamp(ids.exp, 0).ok_or(AuthError::MfaSetupTokenInvalid)?;
        // H-001: the account may have been disabled or locked out since the
        // password step that issued the token. Asked here, the one door both
        // setup completions pass, before anything is stored or issued.
        let user = self
            .user_repo
            .get_by_id(ids.tenant_id, ids.user_id)
            .await
            .map_err(|_| AuthError::MfaSetupTokenInvalid)?;
        self.admit_account_to_sign_in(&user, "mfa_setup", None)
            .await?;
        self.user_repo
            .consume_mfa_setup_token(ids.tenant_id, jti, expires_at)
            .await
            .map_err(|e| match e {
                AxiamError::ReplayDetected => AxiamError::from(AuthError::MfaSetupTokenInvalid),
                other => other,
            })?;
        Ok(SpentSetupToken {
            user_id: ids.user_id,
            tenant_id: ids.tenant_id,
            org_id: ids.org_id,
            credential_version: ids.credential_version,
        })
    }

    /// Decode a setup token for a caller that is about to enrol the account's
    /// **first** factor, returning `(user_id, tenant_id, org_id)`.
    ///
    /// Public because the WebAuthn setup endpoints live in `axiam-api-rest`
    /// and need exactly this: the token is their only credential, as §25.2
    /// says it is for the TOTP twins. A `mfa_challenge`-purpose token, an
    /// expired one, or a session bearer are all rejected by
    /// [`Self::decode_mfa_setup_token`], which checks the `purpose` claim.
    ///
    /// It does **not** check whether the account already has a factor: that
    /// question spans the TOTP secret and the WebAuthn credential rows, and
    /// this service holds only the first. The caller asks
    /// [`crate::mfa_methods::MfaMethodService::available_method_types`], which
    /// holds both.
    pub async fn decode_setup_token(&self, setup_token: &str) -> AxiamResult<(Uuid, Uuid, Uuid)> {
        self.decode_mfa_setup_token(setup_token)
            .await
            .map(|ids| (ids.user_id, ids.tenant_id, ids.org_id))
            .map_err(Into::into)
    }

    // `reset_mfa` used to live here. It moved to
    // [`crate::mfa_methods::MfaMethodService::reset_mfa`], which holds the
    // WebAuthn credential repository this service does not: a reset that
    // cleared the TOTP secret and left every registered passkey in place was
    // T-34's residual, and from here there was nothing to clear them with.
    // See that method for why the eviction belongs in the same call as the
    // flag and the session revocation rather than beside it.

    /// May an existing session still act for `user`? (T23.1.3)
    ///
    /// The account-status rule, exposed for a place a long-lived session
    /// credential is accepted:
    /// `/oauth2/authorize` resolving the `axiam_op_session` cookie. That cookie
    /// lives as long as the session (`refresh_token_lifetime_secs`), and an
    /// account status change — an administrator locking or deactivating the
    /// user — does not revoke sessions; it relies on this check being made
    /// wherever a session is turned back into a principal. Without it, a
    /// suspended user's browser kept buying authorization codes for the rest
    /// of the session's life.
    ///
    /// The statuses that suspend an account are refused; `PendingVerification`
    /// is not, whatever the grace period says — see [`account_may_act`], which
    /// this is, for why (F4 P23W1-03: every federated account is pending for
    /// life).
    ///
    /// # Errors
    ///
    /// The [`AuthError`] a sign-in by this user would be refused with.
    pub fn check_session_holder(&self, user: &User) -> Result<(), AuthError> {
        account_may_act(user)
    }

    // -------------------------------------------------------------------
    // Private helpers
    // -------------------------------------------------------------------

    /// Create a session and issue access + refresh tokens.
    ///
    /// Public so that `WebauthnService` callers (REST handlers) can
    /// complete the login flow after WebAuthn authentication succeeds.
    ///
    /// # The authentication event (X7.2, plan §4.3)
    ///
    /// `evidence` is what the caller actually verified, and this is the one
    /// place it is recorded — every browser sign-in funnels through here, so
    /// a path that forgets to record it is a missing argument at a call site
    /// rather than a session that silently claims to be something it is not.
    ///
    /// It is a parameter and not a clock read for the federated case: an
    /// upstream identity provider may be replaying an SSO session it
    /// established hours ago, and dating that login "now" would tell a
    /// relying party the user just authenticated when they did not.
    ///
    /// # The credential version (SA-06, SR10-1)
    ///
    /// `credential_version` is the [`User::credential_version`] read together
    /// with the credential (or second factor, or setup/challenge artefact) the
    /// caller just verified. `Some` makes the session write refuse, inside its
    /// own transaction, when the user's version has moved — answered
    /// `invalid credentials`, with no session and no refresh token created. It
    /// is `None` only where AXIAM verified no credential of its own: a
    /// federated sign-in, whose upstream assertion has no AXIAM password
    /// behind it to be reset.
    ///
    /// In every case the user is read again after the session is committed,
    /// and an account that may no longer act ([`account_may_act`]) is refused
    /// the same way (S1 gate A). `None`, a sign-in through an external
    /// provider, is also refused for a lockout that has started meanwhile, and
    /// clears the failed attempts when there is none.
    pub async fn create_session_and_tokens(
        &self,
        user_id: Uuid,
        tenant_id: Uuid,
        org_id: Uuid,
        ip_address: Option<String>,
        user_agent: Option<String>,
        evidence: AuthenticationEvidence,
        credential_version: Option<i64>,
    ) -> AxiamResult<LoginOutput> {
        // SA-13 (N16, D-3): every browser sign-in ends here, so this is where a
        // suspended tenant is refused — after the caller verified the
        // credential (no oracle for an unauthenticated caller beyond what the
        // door itself answers), before anything is written.
        self.admit_tenant(tenant_id).await?;

        // H-152: `token.pre_issue`, before the session exists, so a veto leaves
        // none. The answer can take seconds, so the tenant is admitted again
        // after it; the account is read again below, after the commit.
        let waited = self.asks_a_sign_in_event(tenant_id).await;
        let ext = if self.asks_pre_issue(tenant_id).await {
            let ext = self
                .console_pre_issue(tenant_id, user_id, FirstPartyDoor::Login)
                .await?;
            self.admit_tenant(tenant_id).await?;
            ext
        } else {
            None
        };

        // #1166: one read, so the row, the tokens, `expires_in` and the cookies
        // agree.
        let config = self.config_for(tenant_id).await;
        let raw_refresh = token::generate_refresh_token();
        let token_hash = token::hash_refresh_token(&raw_refresh);
        let expires_at = Utc::now() + Duration::seconds(config.refresh_token_lifetime_secs as i64);

        // W3 (plan §4.0). Minted here, at the choke point every browser sign-in
        // funnels through, for the same reason the authentication evidence is:
        // a login path that forgot it would be a browser that silently cannot
        // use the authorization endpoint's login hop — discovered by a relying
        // party rather than by the compiler.
        //
        // It is minted unconditionally. This layer does not know, and must not
        // need to know, whether any client in the deployment is registered
        // `browser_sso`; issuing a credential no client consults is not a
        // behaviour change, and deciding here would put a per-client policy in
        // the one place that has never seen a client.
        let raw_browser_session = token::generate_browser_session_token();
        let browser_token_hash = token::hash_browser_session_token(&raw_browser_session);

        let new_session = CreateSession {
            tenant_id,
            user_id,
            token_hash,
            ip_address,
            user_agent,
            expires_at,
            authenticated_at: evidence.authenticated_at,
            amr: evidence.amr,
            browser_token_hash: Some(browser_token_hash),
            lineage_id: None,
        };
        // SR10-1: a sign-in that verified a credential carries the version it
        // read with it, and the session row — which is also the refresh token
        // — is written only if that is still the user's, inside the same
        // transaction. A reset or change that committed in between refuses the
        // sign-in as a wrong password is, and leaves nothing behind.
        let session = match credential_version {
            Some(version) => {
                self.session_repo
                    .create_if_credential_version(new_session, version)
                    .await?
            }
            None => self.session_repo.create(new_session).await?,
        };

        // SR13-1: the in-transaction check above is not enough on its own.
        // SurrealDB transactions are SNAPSHOT isolation: the session
        // transaction (which read the user) and a credential write (which
        // wrote it) are not detected as conflicting, so a reset can commit its
        // credential AND run both revocations (finding no session yet) before
        // this row commits. Re-read the version after the commit and before
        // any token is built: a reset commits its credential before its
        // revocations, so a session committed before the revocation is removed
        // by it, and one committed after is caught here.
        //
        // S1 gate A: the same holds for a disable or a lock, which writes the
        // status and then revokes, so the status is asked on this read too, and
        // a federated sign-in, which carries no version, is read as well.
        // Uncached: the cached read may be a TTL old.
        //
        // A sign-in without a version is a provider's: AXIAM verified no
        // credential of its own, so nothing on its way asked for a lockout in
        // the write that clears the failures. It is asked here (S2 review A,
        // Q2), and the failures are cleared, as by a password sign-in (S2-R1).
        //
        // H-152: a sign-in with a version asked for a lockout before it waited
        // for a reactor. Where it may have waited, it is asked again.
        let stands = match (
            self.user_repo.get_by_id(tenant_id, user_id).await,
            credential_version,
        ) {
            (Err(_), _) => false,
            (Ok(u), Some(version)) => {
                account_may_act(&u).is_ok()
                    && u.credential_version == version
                    && !(waited && crate::lockout::is_locked_out(&u))
            }
            (Ok(u), None) => {
                account_may_be_issued_a_token(&u).is_ok()
                    && crate::lockout::clear_after_provider_sign_in(&self.user_repo, &u).await
            }
        };
        if !stands {
            // The row is also the refresh token. Whatever the cause (moved
            // version, a status that shuts out, or an unreadable user), never
            // return tokens for it. The row is removed through the logout path
            // (`session_repo.invalidate`), so its id is published on the
            // revocation feed and, with an SSF sink, emitted as
            // `session-revoked`, for a session no client ever held.
            if let Err(e) = self.session_repo.invalidate(tenant_id, session.id).await {
                // Left behind: an unreturned session row whose secret was
                // never disclosed; it expires on its own and
                // `cleanup_expired` removes it. Nothing can present it.
                tracing::error!(
                    session_id = %session.id,
                    error = %e,
                    "could not delete a session refused by the post-commit account re-check"
                );
            }
            return Err(AxiamError::AuthenticationFailed {
                reason: "invalid credentials".into(),
            });
        }

        // jti = session.id per D-15 (session-based revocation).
        let access_token = token::issue_access_token_enriched(
            user_id,
            tenant_id,
            org_id,
            &[],
            &config,
            session.id.to_string(),
            AUD_USER,
            None,
            ext,
        )?;

        Ok(LoginOutput {
            access_token,
            refresh_token: raw_refresh,
            session_id: session.id,
            expires_in: config.access_token_lifetime_secs,
            refresh_expires_in: config.refresh_token_lifetime_secs,
            browser_session_token: raw_browser_session,
        })
    }

    fn issue_mfa_challenge(
        &self,
        user_id: Uuid,
        tenant_id: Uuid,
        org_id: Uuid,
        credential_version: i64,
        lifetime_secs: u64,
    ) -> Result<String, AuthError> {
        let issued_at = Utc::now();
        let now = issued_at.timestamp();
        let claims = MfaChallengeClaims {
            sub: user_id.to_string(),
            tenant_id: tenant_id.to_string(),
            org_id: org_id.to_string(),
            purpose: "mfa_challenge".into(),
            iss: self.config.jwt_issuer.clone(),
            iat: now,
            iat_ns: issued_at.timestamp_nanos_opt(),
            cv: Some(credential_version),
            jti: None,
            exp: now + lifetime_secs as i64,
        };

        // SA-03: typed, so no access-token verifier can admit it.
        token::sign_purpose_token(&claims, token::TYP_MFA_CHALLENGE, &self.config)
    }

    fn decode_mfa_challenge(&self, token: &str) -> Result<MfaChallengeClaims, AuthError> {
        // SA-03 rule 6: an access token (or any other kind) is not a challenge.
        let claims: MfaChallengeClaims = token::verify_purpose_token(
            token,
            token::TYP_MFA_CHALLENGE,
            NOT_AN_MFA_CHALLENGE,
            &self.config,
        )?;
        if claims.purpose != "mfa_challenge" {
            return Err(AuthError::TokenInvalid(NOT_AN_MFA_CHALLENGE.into()));
        }
        Ok(claims)
    }

    /// Issue a short-lived JWT for MFA setup (enforcement flow).
    fn issue_mfa_setup_token(
        &self,
        user_id: Uuid,
        tenant_id: Uuid,
        org_id: Uuid,
        credential_version: i64,
        lifetime_secs: u64,
    ) -> Result<String, AuthError> {
        let issued_at = Utc::now();
        let now = issued_at.timestamp();
        let claims = MfaChallengeClaims {
            sub: user_id.to_string(),
            tenant_id: tenant_id.to_string(),
            org_id: org_id.to_string(),
            purpose: "mfa_setup".into(),
            iss: self.config.jwt_issuer.clone(),
            iat: now,
            iat_ns: issued_at.timestamp_nanos_opt(),
            cv: Some(credential_version),
            // SA-43: spent when the sign-in completes.
            jti: Some(Uuid::new_v4().to_string()),
            exp: now + lifetime_secs as i64,
        };

        // SA-03: typed, so no access-token verifier can admit it.
        token::sign_purpose_token(&claims, token::TYP_MFA_SETUP, &self.config)
    }

    /// Decode and validate an MFA setup token, returning (user_id,
    /// tenant_id, org_id).
    ///
    /// A token minted before the user's credential last changed is refused
    /// with the same [`AuthError::MfaSetupTokenInvalid`] an expired or forged
    /// one gets (SA-06, S-6).
    async fn decode_mfa_setup_token(&self, token: &str) -> Result<SetupTokenIds, AuthError> {
        // SA-03 rule 6: an access token (or any other kind) is not a setup token.
        let claims: MfaChallengeClaims = token::verify_purpose_token(
            token,
            token::TYP_MFA_SETUP,
            "not an MFA setup token",
            &self.config,
        )
        .map_err(|e| match e {
            AuthError::Crypto(_) => e,
            _ => AuthError::MfaSetupTokenInvalid,
        })?;
        if claims.purpose != "mfa_setup" {
            return Err(AuthError::MfaSetupTokenInvalid);
        }

        let user_id: Uuid = claims
            .sub
            .parse()
            .map_err(|_| AuthError::MfaSetupTokenInvalid)?;
        let tenant_id: Uuid = claims
            .tenant_id
            .parse()
            .map_err(|_| AuthError::MfaSetupTokenInvalid)?;
        let org_id: Uuid = claims
            .org_id
            .parse()
            .map_err(|_| AuthError::MfaSetupTokenInvalid)?;

        // SA-06 (S-6): fail closed — an unreadable user is as unusable as a
        // forged token, and one whose credential changed after `iat` is stale.
        let user = self
            .user_repo
            .get_by_id(tenant_id, user_id)
            .await
            .map_err(|_| AuthError::MfaSetupTokenInvalid)?;
        if user.credential_superseded(claims.iat, claims.iat_ns, claims.cv) {
            return Err(AuthError::MfaSetupTokenInvalid);
        }

        Ok(SetupTokenIds {
            user_id,
            tenant_id,
            org_id,
            credential_version: user.credential_version,
            jti: claims.jti,
            exp: claims.exp,
        })
    }

    /// Record one failed authentication attempt against `user_id`, for the
    /// OPAQUE path.
    ///
    /// OPAQUE proves the password without the server seeing it, but a failed
    /// `KE3` is still a wrong password and must accrue toward lockout exactly
    /// as a wrong Argon2id verify does. Without this, turning OPAQUE on would
    /// silently remove brute-force protection from the accounts that adopted
    /// it — the opposite of what enabling an extra security layer is supposed
    /// to do.
    ///
    /// This is why [`crate::opaque::OpaqueRejection`] has two variants rather
    /// than one: the caller cannot accrue an attempt it cannot attribute.
    pub async fn record_failed_opaque_attempt(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        policy: Option<&LockoutPolicy>,
    ) -> AxiamResult<()> {
        let user = self.user_repo.get_by_id(tenant_id, user_id).await?;
        self.record_failed_password(tenant_id, &user, policy).await
    }

    /// Whether a password that has just verified may be acted on: no lockout is
    /// in force and the password was not disabled meanwhile.
    async fn admit_verified_password(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<bool> {
        Ok(self
            .user_repo
            .admit_unless_locked(tenant_id, user_id, false)
            .await?
            && self.user_repo.admit_password(tenant_id, user_id).await?)
    }

    async fn record_failed_password(
        &self,
        tenant_id: Uuid,
        user: &axiam_core::models::user::User,
        policy: Option<&LockoutPolicy>,
    ) -> AxiamResult<()> {
        let fallback;
        let policy = match policy {
            Some(p) => p,
            None => {
                fallback = crate::lockout::policy_from_config(&self.config);
                &fallback
            }
        };
        crate::lockout::record_failed_password(&self.user_repo, policy, tenant_id, user).await
    }

    async fn record_failed_login(
        &self,
        tenant_id: Uuid,
        user: &axiam_core::models::user::User,
        policy: Option<&LockoutPolicy>,
    ) -> AxiamResult<()> {
        // D-06: delegate to the shared lockout helper — the single source of
        // truth for failed-attempt accrual, also called by gRPC
        // `UserService::validate_credentials` (SEC-026b).
        //
        // The tenant's own policy when the caller resolved one; the deployment
        // default only when it could not. Never no accrual at all: an
        // unresolvable policy must not be a way to switch lockout off.
        let fallback;
        let policy = match policy {
            Some(p) => p,
            None => {
                fallback = crate::lockout::policy_from_config(&self.config);
                &fallback
            }
        };
        crate::lockout::record_failed_login(&self.user_repo, policy, tenant_id, user).await
    }
}

/// May an already-issued credential still act for `user`? (F4 P23W1-01, -03)
///
/// The question every place that turns a long-lived credential back into a
/// principal asks — `/oauth2/authorize` resolving the OP cookie
/// ([`AuthService::check_session_holder`]), the session refresh
/// ([`AuthService::refresh`], #519), the OAuth2 `authorization_code`
/// and `refresh_token` grants in `axiam-oauth2`, and a federated sign-in,
/// whose identity provider vouches for the person and not for the account
/// (F4 P23W1-04). An
/// account status change revokes no credential (only deletion, SCIM
/// deprovisioning and a credential reset do), so each of them must ask; one
/// function answers, so no two of them can disagree about who may act.
///
/// **Refused:** `Locked`, `Inactive`, `Anonymized`, `Deleted` — the states
/// that mean "this account must not be used".
///
/// **Not refused: `PendingVerification`, whatever its age.** The email
/// verification grace period is a rule about *signing in with a password*,
/// which [`AuthService::login`] still applies. It is not a suspension, and it
/// cannot be one here: `UserRepository::create` writes `PendingVerification`
/// for every new row and federation provisioning never moves a federated user
/// off it, so every federated account is pending for life. Refusing it here
/// ended browser sign-on and every OAuth2 grant for the whole federated
/// population a day after each account was provisioned. This is the rule T-160
/// already applies to the token-exchange path, for the same reason.
///
/// # Errors
///
/// The [`AuthError`] a sign-in by this user would be refused with.
pub fn account_may_act(user: &User) -> Result<(), AuthError> {
    match user.status {
        UserStatus::PendingVerification => Ok(()),
        ref status => account_status_permits(status, user.created_at, 0),
    }
}

/// [`account_may_act`] for whoever AXIAM did not just check a credential of its
/// own for — a browser sign-in through an external provider, the token exchange,
/// the native ID-token grant and CIBA: also refused while a failed-login
/// lockout runs, as [`AuthService::ensure_can_sign_in`] refuses it (H-091).
///
/// The email verification grace period is left to password sign-in, for the
/// reason [`account_may_act`] gives.
///
/// # Errors
///
/// The [`AuthError`] the refusal is recorded as.
pub fn account_may_be_issued_a_token(user: &User) -> Result<(), AuthError> {
    if crate::lockout::is_locked_out(user) {
        return Err(AuthError::AccountLocked);
    }
    account_may_act(user)
}

/// The status rule itself; see `AuthService::check_user_status`.
fn account_status_permits(
    status: &UserStatus,
    created_at: chrono::DateTime<Utc>,
    grace_period_hours: u32,
) -> Result<(), AuthError> {
    match status {
        UserStatus::Active => Ok(()),
        UserStatus::Locked => Err(AuthError::AccountLocked),
        UserStatus::Inactive => Err(AuthError::AccountInactive),
        // Anonymized users cannot log in — treat as inactive.
        UserStatus::Anonymized => Err(AuthError::AccountInactive),
        // Administratively deleted. Deliberately the same error as
        // `Inactive`: whether an account was suspended or removed is not
        // something an unauthenticated caller gets to learn.
        UserStatus::Deleted => Err(AuthError::AccountInactive),
        UserStatus::PendingVerification => {
            if grace_period_hours > 0 {
                let grace_end = created_at + Duration::hours(grace_period_hours as i64);
                if Utc::now() <= grace_end {
                    return Ok(());
                }
            }
            Err(AuthError::AccountPendingVerification)
        }
    }
}

/// The answer of [`AuthService::logout`] from its two independent writes
/// (D-N39, #839).
///
/// `Ok` only when both succeeded. Otherwise the failure is logged at `error`
/// with `failed_writes` naming which of `session_invalidate` and
/// `refresh_tokens_revoke` failed — the names G-C's `revocation_failed` audit
/// row uses — and the first error is returned, so no caller can answer
/// "signed out" over a session or a refresh token that is still live.
fn logout_outcome(
    tenant_id: Uuid,
    session_id: Uuid,
    revoked: AxiamResult<u64>,
    invalidated: Option<AxiamResult<()>>,
) -> AxiamResult<()> {
    let failed_writes = logout_failed_writes(&revoked, invalidated.as_ref());
    if failed_writes.is_empty() {
        return Ok(());
    }
    tracing::error!(
        %tenant_id,
        %session_id,
        ?failed_writes,
        refresh_tokens_error = revoked.as_ref().err().map(ToString::to_string),
        session_error = invalidated
            .as_ref()
            .and_then(|r| r.as_ref().err())
            .map(ToString::to_string),
        "logout: the session could not be fully ended and is still live; the logout \
         is reported as failed, and repeating it with the same credential completes it"
    );
    revoked?;
    invalidated.unwrap_or(Ok(()))
}

/// Which of the logout's two writes failed, in G-C's vocabulary. The session
/// write is `None` when it was not attempted (the revocation failed first).
fn logout_failed_writes(
    revoked: &AxiamResult<u64>,
    invalidated: Option<&AxiamResult<()>>,
) -> Vec<&'static str> {
    [
        revoked.is_err().then_some("refresh_tokens_revoke"),
        invalidated
            .is_some_and(Result::is_err)
            .then_some("session_invalidate"),
    ]
    .into_iter()
    .flatten()
    .collect()
}

#[cfg(test)]
mod logout_tests {
    use super::*;

    fn db_error() -> AxiamError {
        AxiamError::Database("unavailable".into())
    }

    /// D-N39: both writes succeeding is the only "signed out".
    #[test]
    fn a_logout_succeeds_only_when_both_writes_do() {
        let (tenant, session) = (Uuid::new_v4(), Uuid::new_v4());
        assert!(logout_outcome(tenant, session, Ok(0), Some(Ok(()))).is_ok());
        assert!(logout_outcome(tenant, session, Ok(3), Some(Ok(()))).is_ok());
        assert!(
            logout_outcome(tenant, session, Err(db_error()), None).is_err(),
            "a failed revocation is a failed logout, the session write not attempted"
        );
        assert!(
            logout_outcome(tenant, session, Ok(1), Some(Err(db_error()))).is_err(),
            "revoked tokens over a live session is not a logout either"
        );
    }

    /// The failed writes are named as G-C's `failed_writes` names them.
    #[test]
    fn the_failed_writes_use_the_g_c_names() {
        assert!(logout_failed_writes(&Ok(2), Some(&Ok(()))).is_empty());
        assert_eq!(
            logout_failed_writes(&Err(db_error()), None),
            ["refresh_tokens_revoke"]
        );
        assert_eq!(
            logout_failed_writes(&Ok(2), Some(&Err(db_error()))),
            ["session_invalidate"]
        );
    }
}

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;

    /// No `{:?}` of a [`LoginResult`] may print a token, whichever variant it is.
    #[test]
    fn login_result_debug_never_prints_a_token() {
        let marker = "tok-must-not-appear";
        let results = [
            LoginResult::MfaRequired(MfaChallengeOutput {
                challenge_token: marker.into(),
                available_methods: vec!["totp".into()],
            }),
            LoginResult::MfaSetupRequired(MfaSetupOutput {
                setup_token: marker.into(),
            }),
        ];
        for result in &results {
            let text = format!("{result:?}");
            assert!(!text.contains(marker), "token leaked through Debug");
            assert!(text.contains("<redacted>"));
        }
    }
}

/// What the reactors answered about a certificate sign-in; see
/// [`AuthService::intercept_device_sign_in`].
#[derive(Debug)]
pub struct DeviceSignInVerdict {
    /// The `ext` claims to mint the token with. No size limit: it travels in no
    /// cookie.
    pub ext: Option<ExtClaims>,
    /// Whether a reactor may have been waited for.
    pub asked: bool,
}

/// The members only some doors add to the `login.post_auth` payload. An absent
/// one is not sent.
#[derive(Debug, Default)]
pub struct LoginPostAuthExtra {
    /// What `user_id` names when it is not a user.
    pub sub_kind: Option<&'static str>,
    /// The door, for a first-party one that is not the console.
    pub door: Option<FirstPartyDoor>,
    /// The end user's address as the calling backend of a token exchange named
    /// it (H-149). Nobody checked it; `ip_address` stays the backend's own.
    pub client_ip_unverified: Option<String>,
}

/// The `login.post_auth` verdict for a principal whose authentication has just
/// succeeded, as a function of the gate rather than of an [`AuthService`]
/// (X1 / R2.2, SEC-095, SB-18).
///
/// [`AuthService::intercept_login_post_auth`] is a thin wrapper over this. The
/// function exists because a sign-in door can live in a service that holds the
/// gate but not an `AuthService` — the external token exchange in
/// `axiam-oauth2` is one — and a second copy of the payload and of the verdict
/// `match` is exactly how SEC-095 and N17 happened: one payload builder, one
/// verdict `match`, however many doors.
///
/// Returns `Ok(true)` when a reactor demanded step-up MFA, `Err(ReactorDenied)`
/// when the login is vetoed. `extra` holds what only some doors tell.
#[allow(clippy::too_many_arguments)]
pub async fn login_post_auth_verdict(
    gate: &SharedReactorGate,
    tenant_id: Uuid,
    org_id: Uuid,
    user_id: Uuid,
    username: &str,
    mfa_enabled: bool,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
    extra: &LoginPostAuthExtra,
) -> AxiamResult<bool> {
    // What is being decided, never the means to act on it elsewhere (§22.3): no
    // password, no token, no session id — the session does not exist yet.
    let mut payload = serde_json::json!({
        "user_id": user_id,
        "username": username,
        "tenant_id": tenant_id,
        "org_id": org_id,
        "ip_address": ip_address,
        "user_agent": user_agent,
        "mfa_enabled": mfa_enabled,
    });
    if let Some(sub_kind) = extra.sub_kind {
        payload["sub_kind"] = sub_kind.into();
    }
    if let Some(door) = extra.door {
        payload["door"] = door.as_str().into();
    }
    if let Some(ip) = &extra.client_ip_unverified {
        payload["client_ip_unverified"] = ip.as_str().into();
    }
    match gate
        .intercept(tenant_id, reactor_events::LOGIN_POST_AUTH, payload)
        .await
    {
        ReactorOutcome::Allow => Ok(false),
        ReactorOutcome::Deny { reason } => {
            // The gate has already audited this with the reactor's id; the
            // reason travels in the typed error for the caller's own audit
            // record and never reaches the HTTP response body.
            tracing::info!(
                target: "axiam::reactor",
                tenant_id = %tenant_id,
                user_id = %user_id,
                "login vetoed by a reactor on login.post_auth"
            );
            Err(AuthError::ReactorDenied { reason }.into())
        }
        ReactorOutcome::RequireMfa => Ok(true),
        // `login.post_auth` is veto-only: the registry marks it
        // `mutable: false`, the reply validator refuses a `mutate` on it,
        // and the gate re-checks. Reaching this arm would mean all three
        // failed, so it is treated as a refusal rather than ignored.
        ReactorOutcome::Mutate { .. } => {
            tracing::error!(
                target: "axiam::reactor",
                tenant_id = %tenant_id,
                "a mutation reached the login.post_auth call site, which is a \
                 veto-only event — refusing the login"
            );
            Err(AuthError::ReactorDenied {
                reason: "reactor attempted to mutate a veto-only event".into(),
            }
            .into())
        }
    }
}

/// [`login_post_auth_verdict`] for a sign-in path with no step-up branch (SAML
/// ACS, OIDC callback, usernameless passkey, native provider ID token, and —
/// since SB-18 — the external token exchange): a `require_mfa` answer is
/// **refused**, never dropped. See
/// [`AuthService::intercept_federated_login_post_auth`].
#[allow(clippy::too_many_arguments)]
pub async fn federated_login_post_auth_verdict(
    gate: &SharedReactorGate,
    tenant_id: Uuid,
    org_id: Uuid,
    user_id: Uuid,
    username: &str,
    mfa_enabled: bool,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
    extra: &LoginPostAuthExtra,
) -> AxiamResult<()> {
    let requires_mfa = login_post_auth_verdict(
        gate,
        tenant_id,
        org_id,
        user_id,
        username,
        mfa_enabled,
        ip_address,
        user_agent,
        extra,
    )
    .await?;
    if requires_mfa {
        tracing::error!(
            target: "axiam::reactor",
            tenant_id = %tenant_id,
            user_id = %user_id,
            "a reactor demanded step-up MFA on a federated login.post_auth, which \
             this sign-in path cannot honour — refusing the login rather than \
             issuing a session the reactor did not authorise"
        );
        return Err(AuthError::ReactorDenied {
            reason: "reactor required step-up MFA on a sign-in path that cannot \
                     perform it"
                .into(),
        }
        .into());
    }
    Ok(())
}
