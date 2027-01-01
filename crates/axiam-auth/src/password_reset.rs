//! Password reset service — token generation, consumption, password
//! update with policy enforcement and fail2ban counter reset.

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::federation::LinkProtocols;
use axiam_core::models::password_history::CreatePasswordHistoryEntry;
use axiam_core::models::password_reset::CreatePasswordResetToken;
use axiam_core::models::settings::PasswordPolicy;
use axiam_core::models::user::{UpdateUser, User};
use axiam_core::repository::{
    FederationLinkRepository, PasswordHistoryRepository, PasswordResetTokenRepository,
    RefreshTokenRepository, SessionRepository, UserRepository,
};
use chrono::{Duration, Utc};
use std::sync::Arc;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::crypto_gate::{HashGate, acquire_hash_permit};
use crate::error::AuthError;
use crate::password::{self, Peppers};
use crate::policy::{PolicyCheckResult, evaluate_password};
use crate::token;

/// Maximum password reset requests per user per day.
const MAX_RESETS_PER_DAY: u64 = 3;

/// Whether a password may be set by reset mail (H-134, decided 2026-12-25).
///
/// - A status that shuts the account out refuses: a link minted now would wait
///   for the account to be reactivated. A failed-login lockout is
///   `locked_until` on an `Active` account, so the reset stays its way back in.
/// - A directory account's password belongs to its directory (G-3).
/// - Every provider link must be to a plain OAuth2 provider. An OpenID Connect
///   or SAML provider is typically an organization's own, and a person removed
///   there must not keep access with a password. Whether the account already
///   has a password makes no difference.
/// - The address must have been verified by AXIAM's own mail (SB-08): neither a
///   mailbox a stolen session typed in, nor what a provider reports, is the
///   account's recovery address.
#[must_use]
pub fn may_reset(user: &User, links: LinkProtocols) -> bool {
    !user.status.shuts_out()
        && !user.is_directory_account()
        && links != LinkProtocols::Other
        && !user.has_placeholder_email()
        && user.email_verified_at.is_some()
}

/// What a reset that reached the credential write reports (QR12-2).
///
/// Once the new password is stored the reset has happened, whatever the
/// revocation that follows does. A caller that must act on the change (the SSF
/// `credential-change` event) needs `user_id` even when `revocation` failed,
/// so the failure travels beside it instead of replacing it.
#[derive(Debug)]
pub struct ConfirmedReset {
    /// The account whose password was just written.
    pub user_id: Uuid,
    /// The first error of revoking the account's sessions and OAuth2 refresh
    /// tokens (both are attempted), or `None` when both succeeded.
    pub revocation: Option<AxiamError>,
}

/// Password reset service.
///
/// Handles reset token generation with rate limiting and prior-token
/// invalidation, plus reset confirmation with password policy
/// enforcement, fail2ban counter reset, and password history storage.
///
/// `S` is the session repository — used by `confirm_reset` to invalidate ALL
/// active sessions after a successful password reset (D-16 — caller is
/// unauthenticated so there is no current session to preserve).
///
/// `T` is the OAuth2 refresh-token repository — used by `confirm_reset` to
/// also revoke OAuth2-flow refresh tokens (RESEARCH §4 "two chokepoints").
///
/// `Clone` (QUAL-07): this service is now a hoisted `AppState<C>` singleton
/// constructed once at startup and cloned per Actix worker, rather than
/// rebuilt per-request.
#[derive(Clone)]
pub struct PasswordResetService<U, R, F, H, S, T>
where
    U: UserRepository,
    R: PasswordResetTokenRepository,
    F: FederationLinkRepository,
    H: PasswordHistoryRepository,
    S: SessionRepository,
    T: RefreshTokenRepository,
{
    user_repo: U,
    token_repo: R,
    federation_repo: F,
    history_repo: H,
    session_repo: S,
    refresh_token_repo: T,
    /// Bounding semaphore (CQ-B02, mirrors `AuthService`): limits concurrent
    /// Argon2 operations (including the T-24-91 dummy-hash timing
    /// equalization below and the T-24-92 current-password check) to
    /// prevent CPU-bound crypto from starving the Tokio async runtime.
    crypto_semaphore: Arc<Semaphore>,
    /// B1: Seconds to wait for a `crypto_semaphore` permit before returning a
    /// 503 backpressure error. Threaded from `AuthConfig::hash_acquire_timeout_secs`.
    hash_acquire_timeout_secs: u64,
    /// Test-only: how many times `dummy_hash_wait` ran, so a test can assert
    /// every `find_resettable` outcome pays the same Argon2id cost (N24).
    #[cfg(test)]
    dummy_verify_count: Arc<std::sync::atomic::AtomicUsize>,
}

impl<U, R, F, H, S, T> PasswordResetService<U, R, F, H, S, T>
where
    U: UserRepository,
    R: PasswordResetTokenRepository,
    F: FederationLinkRepository,
    H: PasswordHistoryRepository,
    S: SessionRepository,
    T: RefreshTokenRepository,
{
    pub fn new(
        user_repo: U,
        token_repo: R,
        federation_repo: F,
        history_repo: H,
        session_repo: S,
        refresh_token_repo: T,
        crypto_semaphore: Arc<Semaphore>,
        hash_acquire_timeout_secs: u64,
    ) -> Self {
        Self {
            user_repo,
            token_repo,
            federation_repo,
            history_repo,
            session_repo,
            refresh_token_repo,
            crypto_semaphore,
            hash_acquire_timeout_secs,
            #[cfg(test)]
            dummy_verify_count: Arc::default(),
        }
    }

    /// Constant-time dummy Argon2 verify (T-24-91).
    ///
    /// Mirrors the SEC-026 pattern already live in `AuthService::login`
    /// exactly: acquire the shared `crypto_semaphore`, run a dummy
    /// Argon2id verify against the process-wide dummy hash (`password::equalising_dummy_verify`) inside
    /// `spawn_blocking`, and discard the result. Called once, up front, on EVERY
    /// `find_resettable` outcome (N24) — including the one that finds an account —
    /// so no outcome is distinguishable by the presence of the Argon2id cost.
    /// No hand-tuned fixed-duration sleep.
    async fn dummy_hash_wait(&self, peppers: &Peppers) {
        #[cfg(test)]
        self.dummy_verify_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // B1: bound this enumeration-defence dummy hash by the crypto
        // semaphore (and its timeout) so it counts against the same
        // concurrency budget as real verifies and cannot itself become an
        // un-throttled arena allocator.
        //
        // Unlike the login not-found branch, we deliberately do NOT surface a
        // backpressure error here: if saturation answered 503 for some
        // outcomes and `Ok(None)` or a minted token for others, that
        // difference would itself be a user-enumeration oracle (D-15). Instead we bound the wait by the same timeout and, if it
        // elapses, simply skip the dummy hash and return normally — the
        // observable result is unaffected by load. Memory stays bounded because the permit *count*
        // still caps concurrent arenas even when this path skips hashing.
        let acquired = tokio::time::timeout(
            std::time::Duration::from_secs(self.hash_acquire_timeout_secs),
            self.crypto_semaphore.acquire(),
        )
        .await;
        if let Ok(Ok(_permit)) = acquired {
            let peppers = peppers.clone();
            let _ =
                tokio::task::spawn_blocking(move || password::equalising_dummy_verify(&peppers))
                    .await;
        }
    }

    /// The account a reset mail may go to for `email` ([`may_reset`]), or
    /// `None`: unknown address, and every account the rule excludes, alike.
    ///
    /// Every request does the same work before it is decided, so that neither
    /// the answer nor its cost tells an account from an unknown address or one
    /// kind of account from another: one Argon2id verify (N24 / T-24-91), one
    /// user lookup, one read of the provider links (H-134).
    ///
    /// `peppers` gives the dummy verify the cost of a real one.
    pub async fn find_resettable(
        &self,
        tenant_id: Uuid,
        email: &str,
        peppers: &Peppers,
    ) -> AxiamResult<Option<User>> {
        self.dummy_hash_wait(peppers).await;

        let user = match self.user_repo.get_by_email(tenant_id, email).await {
            Ok(user) => Some(user),
            Err(AxiamError::NotFound { .. }) => None,
            Err(e) => return Err(e),
        };
        let user_id = user.as_ref().map_or(Uuid::nil(), |u| u.id);
        let links = self
            .federation_repo
            .link_protocols(tenant_id, user_id)
            .await?;

        Ok(user.filter(|u| may_reset(u, links)))
    }

    /// Mint the reset link of an account [`Self::find_resettable`] found.
    ///
    /// Returns the raw token, the user id and the expiry; `Ok(None)` if the
    /// account went since; `Err(RateLimited)` past the daily cap. This does
    /// work only an account that qualifies causes, so a public caller does not
    /// let its own answer wait for it.
    pub async fn mint_reset(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        expiry_hours: u32,
    ) -> AxiamResult<Option<(String, Uuid, chrono::DateTime<chrono::Utc>)>> {
        // Rate limit: max resets per day. This count is the early refusal; the
        // cap itself is counted again inside the mint below (item 7 of the
        // 1.1.0 atomicity audit), because requests sent together each read a
        // count under the cap here.
        let count = self.token_repo.count_today(tenant_id, user_id).await?;
        if count >= MAX_RESETS_PER_DAY {
            return Err(AxiamError::RateLimited);
        }

        let raw_token = token::generate_refresh_token();
        let token_hash = token::hash_refresh_token(&raw_token);
        let expires_at = Utc::now() + Duration::hours(expiry_hours as i64);

        // One transaction: the cap, the invalidation of every prior unconsumed
        // token for this user (so intercepted older emails cannot be used after
        // a newer reset request), and the new token. Concurrent requests for
        // one account conflict on the user row, so at most the cap's remainder
        // mint and exactly one link is left live.
        match self
            .token_repo
            .replace_within_daily_cap(
                CreatePasswordResetToken {
                    tenant_id,
                    user_id,
                    token_hash,
                    expires_at,
                },
                MAX_RESETS_PER_DAY,
            )
            .await
        {
            Ok(Some(_)) => Ok(Some((raw_token, user_id, expires_at))),
            Ok(None) => Err(AxiamError::RateLimited),
            // The account went between the lookup and the mint.
            Err(AxiamError::NotFound { .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// [`Self::find_resettable`] and [`Self::mint_reset`] in one, for a caller
    /// whose answer may depend on the account (a reviewer's unlock).
    pub async fn initiate_reset(
        &self,
        tenant_id: Uuid,
        email: &str,
        expiry_hours: u32,
        peppers: &Peppers,
    ) -> AxiamResult<Option<(String, Uuid, chrono::DateTime<chrono::Utc>)>> {
        match self.find_resettable(tenant_id, email, peppers).await? {
            Some(user) => self.mint_reset(tenant_id, user.id, expiry_hours).await,
            None => Ok(None),
        }
    }

    /// Confirm a password reset using the raw token and a new password.
    ///
    /// Validates the token, enforces password policy, hashes the new
    /// password, updates the user (including resetting fail2ban
    /// counters), and stores the old password in history.
    pub async fn confirm_reset(
        &self,
        tenant_id: Uuid,
        raw_token: &str,
        new_password: &str,
        policy: &PasswordPolicy,
        peppers: &Peppers,
        http_client: Option<&reqwest::Client>,
    ) -> AxiamResult<Uuid> {
        self.confirm_reset_with_opaque(
            tenant_id,
            raw_token,
            new_password,
            policy,
            peppers,
            http_client,
            None,
        )
        .await
    }

    /// [`confirm_reset`](Self::confirm_reset) carrying the OPAQUE record for
    /// the new password.
    ///
    /// SA-06 / N7 (SR4-2): the record is written in the same transaction as the
    /// hash, the credential epoch and the credential version. `None` keeps the
    /// behaviour of a plain reset: the hash write retires any existing record.
    #[allow(clippy::too_many_arguments)]
    pub async fn confirm_reset_with_opaque(
        &self,
        tenant_id: Uuid,
        raw_token: &str,
        new_password: &str,
        policy: &PasswordPolicy,
        peppers: &Peppers,
        http_client: Option<&reqwest::Client>,
        opaque: Option<crate::opaque::OpaqueEnrolled>,
    ) -> AxiamResult<Uuid> {
        let confirmed = self
            .confirm_reset_reporting_revocation(
                tenant_id,
                raw_token,
                new_password,
                policy,
                peppers,
                http_client,
                opaque,
            )
            .await?;
        match confirmed.revocation {
            Some(error) => Err(error),
            None => Ok(confirmed.user_id),
        }
    }

    /// [`confirm_reset_with_opaque`](Self::confirm_reset_with_opaque), but a
    /// revocation failure AFTER the credential write is reported beside the
    /// user id ([`ConfirmedReset::revocation`]) instead of replacing it
    /// (QR12-2). `Err` means the credential was NOT written.
    #[allow(clippy::too_many_arguments)]
    pub async fn confirm_reset_reporting_revocation(
        &self,
        tenant_id: Uuid,
        raw_token: &str,
        new_password: &str,
        policy: &PasswordPolicy,
        peppers: &Peppers,
        http_client: Option<&reqwest::Client>,
        opaque: Option<crate::opaque::OpaqueEnrolled>,
    ) -> AxiamResult<ConfirmedReset> {
        let token_hash = token::hash_refresh_token(raw_token);
        let invalid_link = |e| match e {
            AxiamError::NotFound { .. } => AxiamError::from(AuthError::ResetTokenInvalid),
            other => other,
        };
        let gate = HashGate {
            semaphore: &self.crypto_semaphore,
            wait: std::time::Duration::from_secs(self.hash_acquire_timeout_secs),
        };

        // R-01: hashed before the link is spent, so that a busy gate (503)
        // leaves it usable; and only for a live link, so that a caller without
        // one buys no hash work.
        self.token_repo
            .get_by_token_hash(tenant_id, &token_hash)
            .await
            .map_err(invalid_link)?;
        let new_hash = gate.hash(peppers.clone(), new_password).await?;

        // Atomically consume the token.
        let consumed = self
            .token_repo
            .consume(tenant_id, &token_hash)
            .await
            .map_err(invalid_link)?;

        // Look up the user.
        let user = self
            .user_repo
            .get_by_id(tenant_id, consumed.user_id)
            .await?;

        // Wave-4 review of SB-14 (M2 d): a link mailed before the account was
        // deleted or anonymized writes nothing onto the tombstone (no hash, no
        // OPAQUE record, no history row), and is answered as an invalid link,
        // before anything is written.
        //
        // H-147: nor on an account a status shuts out. A failed-login lockout
        // is `locked_until` on an `Active` account, so the reset stays its way
        // back in.
        if user.status.shuts_out() {
            return Err(AuthError::ResetTokenInvalid.into());
        }

        // G-3 (T23.3.2): a token for a directory account can only predate the
        // account becoming one (the request path issues none). It is spent,
        // and nothing is written: no hash, no history row, no OPAQUE record.
        if user.is_directory_account() {
            return Err(AuthError::DirectoryAccountPassword.into());
        }

        // H-134: the rule of the request, judged again: a provider linked, or a
        // verification lost, since the mail was sent counts. An account without
        // a link is not asked for its verification here. The link is spent, and
        // whoever holds the mail does not learn why it is refused.
        let links = self
            .federation_repo
            .link_protocols(tenant_id, user.id)
            .await?;
        if links != LinkProtocols::None && !may_reset(&user, links) {
            return Err(AuthError::ResetTokenInvalid.into());
        }

        // T-24-92 / RESEARCH Pitfall 4: explicit current-password-reuse
        // rejection, independent of and in addition to the
        // password_history_count-based check below. The history check
        // alone is insufficient because the pre-reset hash is not yet in
        // `password_history` at check time (it's written further down),
        // so a user with zero prior history rows could otherwise reset
        // straight back to their own current password. CPU-bound Argon2,
        // run under the crypto_semaphore-gated spawn_blocking path (A3)
        // consistent with every other Argon2 call site in this codebase.
        {
            // B1: bounded acquire — 503 backpressure on timeout. Enumeration is
            // not a concern here (the caller already holds a valid reset token),
            // so surfacing the error is safe and correct.
            let _permit = acquire_hash_permit(
                &self.crypto_semaphore,
                std::time::Duration::from_secs(self.hash_acquire_timeout_secs),
            )
            .await?;
            let new_pw_owned = new_password.to_string();
            let current_hash_owned = user.password_hash.clone();
            let peppers = peppers.clone();
            let same = tokio::task::spawn_blocking(move || {
                peppers.verify(&new_pw_owned, &current_hash_owned)
            })
            .await
            .map_err(|e| AxiamError::Internal(format!("spawn_blocking join error: {e}")))?
            .map_err(|e| AxiamError::Crypto(e.to_string()))?;
            if same.is_match() {
                return Err(AuthError::PasswordReusedCurrent.into());
            }
        }

        // Evaluate password policy, including the password_history_count
        // check and the HIBP breach check when the policy has it enabled and a
        // client is provided. The evaluation takes a hash permit for the
        // history verifies alone (F-06).
        let check: PolicyCheckResult = evaluate_password(
            new_password,
            peppers,
            policy,
            tenant_id,
            user.id,
            &self.history_repo,
            http_client,
            gate,
        )
        .await?;

        if !check.is_ok() {
            return Err(AxiamError::Validation {
                message: check.error_message(),
            });
        }

        // Store the old password in history.
        self.history_repo
            .create(CreatePasswordHistoryEntry {
                tenant_id,
                user_id: user.id,
                password_hash: user.password_hash.clone(),
            })
            .await?;

        // Update user: new password hash + reset fail2ban counters.
        self.user_repo
            .update(
                tenant_id,
                user.id,
                UpdateUser {
                    password_hash: Some(new_hash),
                    opaque_record: opaque.map(|e| e.into_credential(user.id)),
                    failed_login_attempts: Some(0),
                    locked_until: Some(None),
                    last_failed_login_at: Some(None),
                    // The status was read before the Argon2 work above: asked
                    // again by the write itself, in its transaction.
                    refuse_if_shut_out: true,
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| match e {
                AxiamError::AuthenticationFailed { .. } => AuthError::ResetTokenInvalid.into(),
                other => other,
            })?;

        // Invalidate all active sessions for the user (D-16: password reset
        // caller is unauthenticated, so there is no current session to preserve —
        // ALL sessions die).  Both the session-flow tokens AND the OAuth2-flow
        // refresh tokens must be revoked (RESEARCH §4 — D-18 "two chokepoints").
        //
        // SA-06 (N7, SR11-1): AFTER the credential write above, never before.
        // The write bumps `credential_version`, and the session write refuses a
        // sign-in that carries the old one; a sign-in that verified the old
        // password and reached its session write between a revoke-first and
        // the credential write would pass that check and nothing would remove
        // it afterwards. `change_password` and SCIM use this order too. A
        // revocation failure surfaces as an error with the password already
        // changed (any sign-in that could still land is refused by the
        // version check); both revocations are attempted either way, and the
        // failure is returned beside the user id so the caller can still
        // announce the credential change (QR12-2).
        let sessions = self
            .session_repo
            .invalidate_user_sessions(tenant_id, user.id)
            .await;
        let refresh_tokens = self
            .refresh_token_repo
            .revoke_all_for_user(tenant_id, user.id)
            .await;
        let revocation = sessions.err().or(refresh_tokens.err());

        // The caller needs the id for the SSF credential-change event; the
        // reset body carries a token, never a user id.
        Ok(ConfirmedReset {
            user_id: user.id,
            revocation,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axiam_core::models::federation::{
        CreateFederationConfig, CreateFederationLink, FederationProtocol,
    };
    use axiam_core::models::password_history::CreatePasswordHistoryEntry;
    use axiam_core::models::settings::PasswordPolicy;
    use axiam_core::models::user::CreateUser;
    use axiam_core::repository::{
        FederationConfigRepository, FederationLinkRepository, PasswordHistoryRepository,
        PasswordResetTokenRepository, UserRepository,
    };
    use axiam_db::{
        SurrealFederationConfigRepository, SurrealFederationLinkRepository,
        SurrealPasswordHistoryRepository, SurrealPasswordResetTokenRepository,
        SurrealRefreshTokenRepository, SurrealSessionRepository, SurrealUserRepository,
        run_migrations,
    };
    use surrealdb::engine::local::Db;

    /// The password `create_test_user` sets: the same value on every call.
    fn old_password() -> &'static str {
        static VALUE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        VALUE.get_or_init(axiam_test_support::test_password)
    }

    fn relaxed_policy() -> PasswordPolicy {
        PasswordPolicy {
            min_length: 8,
            require_uppercase: true,
            require_lowercase: true,
            require_digits: true,
            require_symbols: false,
            password_history_count: 5,
            hibp_check_enabled: false,
        }
    }

    /// A user whose address is verified: a reset is mailed only to a
    /// verified address (SB-08).
    async fn create_test_user(
        user_repo: &SurrealUserRepository<Db>,
        tenant_id: Uuid,
    ) -> axiam_core::models::user::User {
        let user = user_repo
            .create(CreateUser {
                tenant_id,
                username: "testuser".into(),
                email: "test@example.com".into(),
                password: old_password().into(),
                metadata: None,
            })
            .await
            .unwrap();
        mark_email_verified(user_repo, tenant_id, user.id).await
    }

    async fn mark_email_verified(
        user_repo: &SurrealUserRepository<Db>,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> axiam_core::models::user::User {
        user_repo
            .update(
                tenant_id,
                user_id,
                UpdateUser {
                    email_verified_at: Some(Some(Utc::now())),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
    }

    /// Helper: create an org + tenant and return their IDs.
    async fn create_org_tenant(db: &surrealdb::Surreal<Db>) -> (Uuid, Uuid) {
        use axiam_core::models::organization::CreateOrganization;
        use axiam_core::models::tenant::{CreateTenant, TenantKind};
        use axiam_core::repository::{OrganizationRepository, TenantRepository};
        use axiam_db::{SurrealOrganizationRepository, SurrealTenantRepository};

        let org_repo = SurrealOrganizationRepository::new(db.clone());
        let org = org_repo
            .create(CreateOrganization {
                name: "Test Org".into(),
                slug: "test-org".into(),
                metadata: None,
            })
            .await
            .unwrap();

        let tenant_repo = SurrealTenantRepository::new(db.clone());
        let tenant = tenant_repo
            .create(CreateTenant {
                organization_id: org.id,
                kind: TenantKind::Standard,
                name: "Test Tenant".into(),
                slug: "test-tenant".into(),
                metadata: None,
            })
            .await
            .unwrap();

        (org.id, tenant.id)
    }

    /// Full setup: DB + org + tenant + user.
    async fn full_setup() -> (
        SurrealUserRepository<Db>,
        SurrealPasswordResetTokenRepository<Db>,
        SurrealFederationLinkRepository<Db>,
        SurrealPasswordHistoryRepository<Db>,
        SurrealSessionRepository<Db>,
        SurrealRefreshTokenRepository<Db>,
        Uuid, // tenant_id
        axiam_core::models::user::User,
    ) {
        let db = surrealdb::Surreal::new::<surrealdb::engine::local::Mem>(())
            .await
            .unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        run_migrations(&db).await.unwrap();

        let (_org_id, tenant_id) = create_org_tenant(&db).await;

        let user_repo = SurrealUserRepository::new(db.clone());
        let token_repo = SurrealPasswordResetTokenRepository::new(db.clone());
        let fed_repo = SurrealFederationLinkRepository::new(db.clone());
        let hist_repo = SurrealPasswordHistoryRepository::new(db.clone());
        let session_repo = SurrealSessionRepository::new(db.clone());
        let refresh_token_repo = SurrealRefreshTokenRepository::new(db.clone());

        let user = create_test_user(&user_repo, tenant_id).await;

        (
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            tenant_id,
            user,
        )
    }

    #[tokio::test]
    async fn initiate_reset_generates_token() {
        let (
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            tid,
            user,
        ) = full_setup().await;
        let svc = PasswordResetService::new(
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );

        let result = svc
            .initiate_reset(tid, &user.email, 1, &Peppers::default())
            .await
            .unwrap();

        assert!(result.is_some());
        let (raw_token, user_id, expires_at) = result.unwrap();
        assert_eq!(user_id, user.id);
        assert!(!raw_token.is_empty());
        assert!(expires_at > Utc::now());
    }

    #[tokio::test]
    async fn initiate_reset_returns_none_for_unknown_email() {
        let (
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            tid,
            _user,
        ) = full_setup().await;
        let svc = PasswordResetService::new(
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );

        let result = svc
            .initiate_reset(tid, "nonexistent@example.com", 1, &Peppers::default())
            .await
            .unwrap();

        assert!(result.is_none());
    }

    /// SB-08 (audit lead N1): no reset link for an address the account has
    /// not verified — a self-service email change leaves the new address
    /// unverified until its verification link is followed.
    #[tokio::test]
    async fn initiate_reset_returns_none_for_unverified_address() {
        let (
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            tid,
            user,
        ) = full_setup().await;
        user_repo
            .update(
                tid,
                user.id,
                UpdateUser {
                    email_verified_at: Some(None),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let svc = PasswordResetService::new(
            user_repo,
            token_repo.clone(),
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );

        let result = svc
            .initiate_reset(tid, &user.email, 1, &Peppers::default())
            .await
            .unwrap();
        assert!(result.is_none(), "no token for an unverified address");
        assert_eq!(
            token_repo.count_today(tid, user.id).await.unwrap(),
            0,
            "nothing was minted"
        );
    }

    #[tokio::test]
    async fn initiate_reset_returns_none_for_an_oidc_linked_user() {
        let db = surrealdb::Surreal::new::<surrealdb::engine::local::Mem>(())
            .await
            .unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        run_migrations(&db).await.unwrap();

        let (_org_id, tid) = create_org_tenant(&db).await;

        let user_repo = SurrealUserRepository::new(db.clone());
        let token_repo = SurrealPasswordResetTokenRepository::new(db.clone());
        let fed_repo = SurrealFederationLinkRepository::new(db.clone());
        let hist_repo = SurrealPasswordHistoryRepository::new(db.clone());
        let session_repo = SurrealSessionRepository::new(db.clone());
        let refresh_token_repo = SurrealRefreshTokenRepository::new(db.clone());

        let user = create_test_user(&user_repo, tid).await;

        // Create a federation config, then link the user.
        let fed_config_repo = SurrealFederationConfigRepository::new(db.clone());
        let fed_config = fed_config_repo
            .create(CreateFederationConfig {
                id: None,
                encrypted_client_secret: None,
                tenant_id: tid,
                provider: "google".into(),
                protocol: FederationProtocol::OidcConnect,
                metadata_url: None,
                client_id: "google-client-id".into(),
                client_secret: "google-secret".into(),
                attribute_map: None,
                idp_signing_cert_pem: None,
                allowed_algorithms: None,
                native_login: None,
                token_exchange: None,
                provider_kind: None,
                provider_slug: None,
                allow_tenant_inheritance: None,
                scopes: None,
                authorization_endpoint: None,
                token_endpoint: None,
                userinfo_endpoint: None,
                allowed_issuer_tenants: None,
                apple_team_id: None,
                apple_key_id: None,
                require_pkce: None,
                button_icon: None,
                allow_sha1_signatures: None,
                manages_accounts: None,
                idp_metadata_signing_cert_pem: None,
                idp_entity_id: None,
                extra_acs_urls: None,
            })
            .await
            .unwrap();

        fed_repo
            .create(CreateFederationLink {
                tenant_id: tid,
                user_id: user.id,
                federation_config_id: fed_config.id,
                external_subject: "ext-123".into(),
                external_email: Some("test@example.com".into()),
            })
            .await
            .unwrap();

        let svc = PasswordResetService::new(
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );

        let result = svc
            .initiate_reset(tid, &user.email, 1, &Peppers::default())
            .await
            .unwrap();

        assert!(result.is_none());
    }

    #[tokio::test]
    async fn initiate_reset_rate_limited() {
        let (
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            tid,
            user,
        ) = full_setup().await;
        let svc = PasswordResetService::new(
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );

        // First 3 requests should succeed.
        for _ in 0..3 {
            let result = svc
                .initiate_reset(tid, &user.email, 1, &Peppers::default())
                .await
                .unwrap();
            assert!(result.is_some());
        }

        // 4th request should be rate limited.
        let result = svc
            .initiate_reset(tid, &user.email, 1, &Peppers::default())
            .await;
        assert!(
            matches!(result, Err(AxiamError::RateLimited)),
            "expected RateLimited, got: {result:?}"
        );
    }

    #[tokio::test]
    async fn initiate_reset_invalidates_prior_tokens() {
        let (
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            tid,
            user,
        ) = full_setup().await;
        let svc = PasswordResetService::new(
            user_repo,
            token_repo.clone(),
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );

        // Generate first token.
        let first = svc
            .initiate_reset(tid, &user.email, 1, &Peppers::default())
            .await
            .unwrap()
            .unwrap();

        // Generate second token — should invalidate the first.
        let second = svc
            .initiate_reset(tid, &user.email, 1, &Peppers::default())
            .await
            .unwrap()
            .unwrap();

        assert_ne!(first.0, second.0);

        // First token should now be invalidated (deleted).
        let first_hash = token::hash_refresh_token(&first.0);
        let consume_result = token_repo.consume(tid, &first_hash).await;
        assert!(
            consume_result.is_err(),
            "first token should be invalidated after new request"
        );

        // Second token should still be consumable.
        let second_hash = token::hash_refresh_token(&second.0);
        let consume_result = token_repo.consume(tid, &second_hash).await;
        assert!(consume_result.is_ok(), "latest token should be consumable");
    }

    /// A `UserRepository` whose `get_by_email` always fails with a
    /// non-`NotFound` error, used to prove `initiate_reset` propagates a
    /// genuine DB outage rather than treating it as "unknown email"
    /// (which would incorrectly return `Ok(None)`).
    #[derive(Clone)]
    struct ErroringUserRepo;

    #[allow(clippy::type_complexity)]
    impl UserRepository for ErroringUserRepo {
        async fn create(
            &self,
            _i: axiam_core::models::user::CreateUser,
        ) -> AxiamResult<axiam_core::models::user::User> {
            unimplemented!()
        }
        async fn get_by_id(
            &self,
            _t: Uuid,
            _i: Uuid,
        ) -> AxiamResult<axiam_core::models::user::User> {
            unimplemented!()
        }
        async fn get_by_username(
            &self,
            _t: Uuid,
            _u: &str,
        ) -> AxiamResult<axiam_core::models::user::User> {
            unimplemented!()
        }
        async fn get_by_email(
            &self,
            _t: Uuid,
            _e: &str,
        ) -> AxiamResult<axiam_core::models::user::User> {
            Err(AxiamError::Database("simulated outage".into()))
        }
        async fn update(
            &self,
            _t: Uuid,
            _i: Uuid,
            _u: UpdateUser,
        ) -> AxiamResult<axiam_core::models::user::User> {
            unimplemented!()
        }
        async fn delete(&self, _t: Uuid, _i: Uuid) -> AxiamResult<()> {
            unimplemented!()
        }
        async fn update_totp_step(&self, _t: Uuid, _i: Uuid, _s: u64) -> AxiamResult<bool> {
            unimplemented!()
        }
        async fn list(
            &self,
            _t: Uuid,
            _p: axiam_core::repository::Pagination,
        ) -> AxiamResult<axiam_core::repository::PaginatedResult<axiam_core::models::user::User>>
        {
            unimplemented!()
        }
        async fn increment_failed_logins(
            &self,
            _t: Uuid,
            _u: Uuid,
            _lt: u32,
            _b: i64,
            _bm: f64,
            _m: i64,
        ) -> AxiamResult<()> {
            unimplemented!()
        }
        async fn anonymize_user(&self, _t: Uuid, _u: Uuid, _e: &str, _p: &str) -> AxiamResult<()> {
            unimplemented!()
        }
    }

    #[tokio::test]
    async fn initiate_reset_propagates_non_not_found_user_repo_error() {
        let db = surrealdb::Surreal::new::<surrealdb::engine::local::Mem>(())
            .await
            .unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        run_migrations(&db).await.unwrap();
        let (_org_id, tid) = create_org_tenant(&db).await;

        let token_repo = SurrealPasswordResetTokenRepository::new(db.clone());
        let fed_repo = SurrealFederationLinkRepository::new(db.clone());
        let hist_repo = SurrealPasswordHistoryRepository::new(db.clone());
        let session_repo = SurrealSessionRepository::new(db.clone());
        let refresh_token_repo = SurrealRefreshTokenRepository::new(db.clone());

        let svc = PasswordResetService::new(
            ErroringUserRepo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );

        let result = svc
            .initiate_reset(tid, "whoever@example.com", 1, &Peppers::default())
            .await;
        assert!(
            matches!(result, Err(AxiamError::Database(_))),
            "a genuine DB outage must propagate, not be swallowed as unknown-email, got: {result:?}"
        );
    }

    #[tokio::test]
    async fn confirm_reset_succeeds_and_clears_lockout() {
        let (
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            tid,
            user,
        ) = full_setup().await;

        // Lock the user out first.
        user_repo
            .update(
                tid,
                user.id,
                UpdateUser {
                    failed_login_attempts: Some(5),
                    locked_until: Some(Some(Utc::now() + Duration::hours(1))),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let svc = PasswordResetService::new(
            user_repo.clone(),
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );

        let (raw_token, _uid, _exp) = svc
            .initiate_reset(tid, &user.email, 1, &Peppers::default())
            .await
            .unwrap()
            .unwrap();

        let policy = relaxed_policy();
        svc.confirm_reset(
            tid,
            &raw_token,
            &axiam_test_support::other_password(),
            &policy,
            &Peppers::default(),
            None,
        )
        .await
        .unwrap();

        // Verify lockout was fully cleared.
        let updated = user_repo.get_by_id(tid, user.id).await.unwrap();
        assert_eq!(updated.failed_login_attempts, 0);
        assert!(updated.locked_until.is_none());
        assert!(updated.last_failed_login_at.is_none());
    }

    /// A live reset link written past [`PasswordResetService::initiate_reset`],
    /// which mints none for an account a status shuts out.
    async fn plant_link(
        tokens: &SurrealPasswordResetTokenRepository<Db>,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> String {
        let raw = token::generate_refresh_token();
        tokens
            .create(CreatePasswordResetToken {
                tenant_id,
                user_id,
                token_hash: token::hash_refresh_token(&raw),
                expires_at: Utc::now() + Duration::hours(1),
            })
            .await
            .unwrap();
        raw
    }

    /// S1 gate E: a status that shuts the account out is answered as an unknown
    /// address is — the same dummy verify, no token, nothing off the daily
    /// allowance — so no link waits for the account to be reactivated.
    #[tokio::test]
    async fn initiate_reset_answers_a_shut_out_account_as_an_unknown_address() {
        use axiam_core::models::user::UserStatus;
        use std::sync::atomic::Ordering;

        for status in [
            UserStatus::Locked,
            UserStatus::Inactive,
            UserStatus::Deleted,
            UserStatus::Anonymized,
        ] {
            let (users, tokens, fed, hist, sessions, refresh, tid, user) = full_setup().await;
            users
                .update(
                    tid,
                    user.id,
                    UpdateUser {
                        status: Some(status.clone()),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let svc = PasswordResetService::new(
                users,
                tokens.clone(),
                fed,
                hist,
                sessions,
                refresh,
                Arc::new(Semaphore::new(4)),
                5,
            );
            for _ in 0..=MAX_RESETS_PER_DAY {
                let answer = svc
                    .initiate_reset(tid, &user.email, 1, &Peppers::default())
                    .await;
                assert!(matches!(answer, Ok(None)), "{status:?}: {answer:?}");
            }
            assert_eq!(
                svc.dummy_verify_count.load(Ordering::SeqCst) as u64,
                MAX_RESETS_PER_DAY + 1,
                "{status:?}: the same timing work as for an unknown address"
            );
            assert_eq!(
                tokens.count_today(tid, user.id).await.unwrap(),
                0,
                "{status:?}: the request used up the daily allowance"
            );
        }
    }

    /// Control: a failed-login lockout is `locked_until` on an `Active`
    /// account, and the reset is its way back in.
    #[tokio::test]
    async fn an_account_locked_out_by_failed_attempts_still_resets() {
        let (users, tokens, fed, hist, sessions, refresh, tid, user) = full_setup().await;
        users
            .update(
                tid,
                user.id,
                UpdateUser {
                    status: Some(axiam_core::models::user::UserStatus::Active),
                    failed_login_attempts: Some(9),
                    locked_until: Some(Some(Utc::now() + Duration::hours(1))),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let svc = PasswordResetService::new(
            users.clone(),
            tokens,
            fed,
            hist,
            sessions,
            refresh,
            Arc::new(Semaphore::new(4)),
            5,
        );
        let (raw, _, _) = svc
            .initiate_reset(tid, &user.email, 1, &Peppers::default())
            .await
            .unwrap()
            .expect("a link");
        svc.confirm_reset(
            tid,
            &raw,
            &axiam_test_support::other_password(),
            &relaxed_policy(),
            &Peppers::default(),
            None,
        )
        .await
        .expect("the link works");
        let after = users.get_by_id(tid, user.id).await.unwrap();
        assert!(after.locked_until.is_none());
    }

    /// A password history whose write lets an administrator's status change
    /// land first: `confirm_reset` stores the old hash right before the new.
    #[derive(Clone)]
    struct SuspendingHistory {
        inner: SurrealPasswordHistoryRepository<Db>,
        users: SurrealUserRepository<Db>,
        status: axiam_core::models::user::UserStatus,
    }

    impl PasswordHistoryRepository for SuspendingHistory {
        async fn create(
            &self,
            input: CreatePasswordHistoryEntry,
        ) -> AxiamResult<axiam_core::models::password_history::PasswordHistoryEntry> {
            self.users
                .update(
                    input.tenant_id,
                    input.user_id,
                    UpdateUser {
                        status: Some(self.status.clone()),
                        ..Default::default()
                    },
                )
                .await?;
            self.inner.create(input).await
        }
        async fn get_recent(
            &self,
            tenant_id: Uuid,
            user_id: Uuid,
            count: u32,
        ) -> AxiamResult<Vec<axiam_core::models::password_history::PasswordHistoryEntry>> {
            self.inner.get_recent(tenant_id, user_id, count).await
        }
        async fn prune(&self, tenant_id: Uuid, user_id: Uuid, keep: u32) -> AxiamResult<u64> {
            self.inner.prune(tenant_id, user_id, keep).await
        }
    }

    /// S1 gate D: a status written between the reset's check and its hash write
    /// refuses the write.
    #[tokio::test]
    async fn confirm_reset_refuses_a_status_written_after_its_check() {
        use axiam_core::models::user::UserStatus;

        for status in [
            UserStatus::Locked,
            UserStatus::Inactive,
            UserStatus::Deleted,
            UserStatus::Anonymized,
        ] {
            let (users, tokens, fed, hist, sessions, refresh, tid, user) = full_setup().await;
            let svc = PasswordResetService::new(
                users.clone(),
                tokens,
                fed,
                SuspendingHistory {
                    inner: hist,
                    users: users.clone(),
                    status: status.clone(),
                },
                sessions,
                refresh,
                Arc::new(Semaphore::new(4)),
                5,
            );
            let (raw, _, _) = svc
                .initiate_reset(tid, &user.email, 1, &Peppers::default())
                .await
                .unwrap()
                .unwrap();
            let result = svc
                .confirm_reset(
                    tid,
                    &raw,
                    &axiam_test_support::other_password(),
                    &relaxed_policy(),
                    &Peppers::default(),
                    None,
                )
                .await;
            assert_eq!(
                result.map_err(|e| e.to_string()),
                Err(AxiamError::from(AuthError::ResetTokenInvalid).to_string()),
                "{status:?}: answered as an invalid link"
            );
            let after = users.get_by_id(tid, user.id).await.unwrap();
            assert_eq!(after.password_hash, user.password_hash, "{status:?}");
        }
    }

    /// H-147: a link does not set a password on an account that is disabled or
    /// locked by status, even one stored after the status was written.
    #[tokio::test]
    async fn confirm_reset_refuses_a_locked_or_inactive_account() {
        for status in [
            axiam_core::models::user::UserStatus::Locked,
            axiam_core::models::user::UserStatus::Inactive,
        ] {
            let (
                user_repo,
                token_repo,
                fed_repo,
                hist_repo,
                session_repo,
                refresh_token_repo,
                tid,
                user,
            ) = full_setup().await;
            user_repo
                .update(
                    tid,
                    user.id,
                    UpdateUser {
                        status: Some(status.clone()),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let before = user_repo.get_by_id(tid, user.id).await.unwrap();
            let raw_token = plant_link(&token_repo, tid, user.id).await;
            let svc = PasswordResetService::new(
                user_repo.clone(),
                token_repo,
                fed_repo,
                hist_repo,
                session_repo,
                refresh_token_repo,
                Arc::new(Semaphore::new(4)),
                5,
            );

            let result = svc
                .confirm_reset(
                    tid,
                    &raw_token,
                    &axiam_test_support::other_password(),
                    &relaxed_policy(),
                    &Peppers::default(),
                    None,
                )
                .await;
            assert!(result.is_err(), "{status:?} account accepted a reset");
            let after = user_repo.get_by_id(tid, user.id).await.unwrap();
            assert_eq!(after.password_hash, before.password_hash);
        }
    }

    #[tokio::test]
    async fn confirm_reset_invalid_token() {
        let (
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            tid,
            _user,
        ) = full_setup().await;
        let svc = PasswordResetService::new(
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );
        let policy = relaxed_policy();

        let result = svc
            .confirm_reset(
                tid,
                &Uuid::new_v4().to_string(),
                &axiam_test_support::other_password(),
                &policy,
                &Peppers::default(),
                None,
            )
            .await;

        assert!(result.is_err());
        assert!(
            matches!(result, Err(AxiamError::Validation { .. })),
            "expected Validation error, got: {result:?}"
        );
    }

    /// A `PasswordResetTokenRepository` whose `consume` always fails with a
    /// non-`NotFound` error, used to prove `confirm_reset` propagates a
    /// genuine DB outage rather than mapping every consume failure to
    /// `AuthError::ResetTokenInvalid`.
    #[derive(Clone)]
    struct ErroringTokenRepo;

    impl PasswordResetTokenRepository for ErroringTokenRepo {
        async fn create(
            &self,
            _i: CreatePasswordResetToken,
        ) -> AxiamResult<axiam_core::models::password_reset::PasswordResetToken> {
            unimplemented!()
        }
        /// A live link: the reset looks it up before it consumes it.
        async fn get_by_token_hash(
            &self,
            tenant_id: Uuid,
            token_hash: &str,
        ) -> AxiamResult<axiam_core::models::password_reset::PasswordResetToken> {
            Ok(axiam_core::models::password_reset::PasswordResetToken {
                id: Uuid::new_v4(),
                tenant_id,
                user_id: Uuid::new_v4(),
                token_hash: token_hash.to_owned(),
                expires_at: Utc::now() + chrono::Duration::hours(1),
                consumed_at: None,
                created_at: Utc::now(),
            })
        }
        async fn consume(
            &self,
            _t: Uuid,
            _h: &str,
        ) -> AxiamResult<axiam_core::models::password_reset::PasswordResetToken> {
            Err(AxiamError::Database("simulated outage".into()))
        }
        async fn count_today(&self, _t: Uuid, _u: Uuid) -> AxiamResult<u64> {
            unimplemented!()
        }
        async fn delete_expired(&self) -> AxiamResult<u64> {
            unimplemented!()
        }
        async fn delete_unconsumed_for_user(&self, _t: Uuid, _u: Uuid) -> AxiamResult<u64> {
            unimplemented!()
        }
        async fn replace_within_daily_cap(
            &self,
            _i: CreatePasswordResetToken,
            _c: u64,
        ) -> AxiamResult<Option<axiam_core::models::password_reset::PasswordResetToken>> {
            unimplemented!()
        }
    }

    #[tokio::test]
    async fn confirm_reset_propagates_non_not_found_consume_error() {
        let (
            user_repo,
            _token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            tid,
            _user,
        ) = full_setup().await;
        let svc = PasswordResetService::new(
            user_repo,
            ErroringTokenRepo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );
        let policy = relaxed_policy();

        let result = svc
            .confirm_reset(
                tid,
                "whatever-raw-token",
                &axiam_test_support::other_password(),
                &policy,
                &Peppers::default(),
                None,
            )
            .await;

        assert!(
            matches!(result, Err(AxiamError::Database(_))),
            "a genuine DB outage during consume must propagate, not be mapped to \
             ResetTokenInvalid, got: {result:?}"
        );
    }

    #[tokio::test]
    async fn confirm_reset_expired_token() {
        let (
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            tid,
            user,
        ) = full_setup().await;

        // Create a token that is already expired.
        let raw_token = token::generate_refresh_token();
        let token_hash = token::hash_refresh_token(&raw_token);
        token_repo
            .create(CreatePasswordResetToken {
                tenant_id: tid,
                user_id: user.id,
                token_hash,
                expires_at: Utc::now() - Duration::hours(1),
            })
            .await
            .unwrap();

        let svc = PasswordResetService::new(
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );
        let policy = relaxed_policy();

        let result = svc
            .confirm_reset(
                tid,
                &raw_token,
                &axiam_test_support::other_password(),
                &policy,
                &Peppers::default(),
                None,
            )
            .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn confirm_reset_rejects_weak_password() {
        let (
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            tid,
            user,
        ) = full_setup().await;
        let svc = PasswordResetService::new(
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );

        let (raw_token, _uid, _exp) = svc
            .initiate_reset(tid, &user.email, 1, &Peppers::default())
            .await
            .unwrap()
            .unwrap();

        let policy = relaxed_policy();
        // Four lowercase letters: too short for any policy.
        let too_weak: String = Uuid::new_v4().as_bytes()[..4]
            .iter()
            .map(|b| char::from(b'a' + b % 26))
            .collect();
        let result = svc
            .confirm_reset(
                tid,
                &raw_token,
                &too_weak,
                &policy,
                &Peppers::default(),
                None,
            )
            .await;

        assert!(
            matches!(result, Err(AxiamError::Validation { .. })),
            "expected Validation error, got: {result:?}"
        );
    }

    #[tokio::test]
    async fn confirm_reset_rejects_reused_password() {
        let (
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            tid,
            user,
        ) = full_setup().await;

        // Store the old password in history.
        let reused = axiam_test_support::other_password();
        let old_hash = crate::password::hash_password(&reused, None).unwrap();
        hist_repo
            .create(CreatePasswordHistoryEntry {
                tenant_id: tid,
                user_id: user.id,
                password_hash: old_hash,
            })
            .await
            .unwrap();

        let svc = PasswordResetService::new(
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );

        let (raw_token, _uid, _exp) = svc
            .initiate_reset(tid, &user.email, 1, &Peppers::default())
            .await
            .unwrap()
            .unwrap();

        let policy = relaxed_policy();
        let result = svc
            .confirm_reset(tid, &raw_token, &reused, &policy, &Peppers::default(), None)
            .await;

        assert!(
            matches!(result, Err(AxiamError::Validation { .. })),
            "expected Validation error, got: {result:?}"
        );
    }

    /// T-24-92 / RESEARCH Pitfall 4: a user who has NEVER reset before
    /// (zero `password_history` rows — the fresh-signup password from
    /// `create_test_user`) must be rejected when resetting to that SAME
    /// current password. The history-count check alone cannot catch this
    /// (the pre-reset hash isn't in history yet), so this proves the
    /// explicit `verify_password(new, current_hash)` comparison added to
    /// `confirm_reset` is truly independent of history depth.
    #[tokio::test]
    async fn confirm_reset_rejects_current_password() {
        let (
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            tid,
            user,
        ) = full_setup().await;

        // Sanity: zero history rows for this freshly-created user.
        let history = hist_repo.get_recent(tid, user.id, 5).await.unwrap();
        assert!(
            history.is_empty(),
            "expected zero prior password_history rows for a fresh signup"
        );

        let svc = PasswordResetService::new(
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );

        let (raw_token, _uid, _exp) = svc
            .initiate_reset(tid, &user.email, 1, &Peppers::default())
            .await
            .unwrap()
            .unwrap();

        let policy = relaxed_policy();
        // `create_test_user` sets the current password to `old_password()`.
        let result = svc
            .confirm_reset(
                tid,
                &raw_token,
                old_password(),
                &policy,
                &Peppers::default(),
                None,
            )
            .await;

        assert!(
            matches!(result, Err(AxiamError::Validation { .. })),
            "expected current-password reuse to be rejected as Validation, got: {result:?}"
        );

        // A genuinely NEW password must still succeed with the same
        // (still-unconsumed... no — the token above was already atomically
        // consumed on the failed attempt) — issue a fresh token to prove
        // the rejection above wasn't a false-positive that also blocks
        // legitimate resets.
        let (raw_token2, _uid, _exp) = svc
            .initiate_reset(tid, &user.email, 1, &Peppers::default())
            .await
            .unwrap()
            .unwrap();
        let ok_result = svc
            .confirm_reset(
                tid,
                &raw_token2,
                &axiam_test_support::other_password(),
                &policy,
                &Peppers::default(),
                None,
            )
            .await;
        assert!(
            ok_result.is_ok(),
            "resetting to a genuinely new password must still succeed: {ok_result:?}"
        );
    }

    /// A token of a user who has since been linked to an OpenID Connect
    /// provider is refused by `confirm_reset`, although the token itself is
    /// valid and unexpired, and as an invalid link: the holder of the mail does
    /// not learn why. The `confirm_reset` side of
    /// `initiate_reset_returns_none_for_an_oidc_linked_user` above; the full
    /// table of links is in `link_tests`.
    #[tokio::test]
    async fn confirm_reset_rejects_federated_user() {
        let db = surrealdb::Surreal::new::<surrealdb::engine::local::Mem>(())
            .await
            .unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        run_migrations(&db).await.unwrap();

        let (_org_id, tid) = create_org_tenant(&db).await;

        let user_repo = SurrealUserRepository::new(db.clone());
        let token_repo = SurrealPasswordResetTokenRepository::new(db.clone());
        let fed_repo = SurrealFederationLinkRepository::new(db.clone());
        let hist_repo = SurrealPasswordHistoryRepository::new(db.clone());
        let session_repo = SurrealSessionRepository::new(db.clone());
        let refresh_token_repo = SurrealRefreshTokenRepository::new(db.clone());

        let user = create_test_user(&user_repo, tid).await;

        // Issue a reset token BEFORE the user is linked to federation, so
        // the token exists and is valid when confirm_reset runs.
        let svc = PasswordResetService::new(
            user_repo,
            token_repo,
            fed_repo.clone(),
            hist_repo,
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );
        let (raw_token, _uid, _exp) = svc
            .initiate_reset(tid, &user.email, 1, &Peppers::default())
            .await
            .unwrap()
            .unwrap();

        // Now link the user to a federation provider.
        let fed_config_repo = SurrealFederationConfigRepository::new(db.clone());
        let fed_config = fed_config_repo
            .create(CreateFederationConfig {
                id: None,
                encrypted_client_secret: None,
                tenant_id: tid,
                provider: "google".into(),
                protocol: FederationProtocol::OidcConnect,
                metadata_url: None,
                client_id: "google-client-id".into(),
                client_secret: "google-secret".into(),
                attribute_map: None,
                idp_signing_cert_pem: None,
                allowed_algorithms: None,
                native_login: None,
                token_exchange: None,
                provider_kind: None,
                provider_slug: None,
                allow_tenant_inheritance: None,
                scopes: None,
                authorization_endpoint: None,
                token_endpoint: None,
                userinfo_endpoint: None,
                allowed_issuer_tenants: None,
                apple_team_id: None,
                apple_key_id: None,
                require_pkce: None,
                button_icon: None,
                allow_sha1_signatures: None,
                manages_accounts: None,
                idp_metadata_signing_cert_pem: None,
                idp_entity_id: None,
                extra_acs_urls: None,
            })
            .await
            .unwrap();
        fed_repo
            .create(CreateFederationLink {
                tenant_id: tid,
                user_id: user.id,
                federation_config_id: fed_config.id,
                external_subject: "ext-456".into(),
                external_email: Some(user.email.clone()),
            })
            .await
            .unwrap();

        let policy = relaxed_policy();
        // Runtime-generated new password: its value is irrelevant here (the test
        // asserts the federated-user rejection, which precedes any password use)
        // and deriving it avoids a hard-coded credential in the password argument.
        let new_password = format!("Nn1!{}", uuid::Uuid::new_v4().simple());
        let result = svc
            .confirm_reset(
                tid,
                &raw_token,
                &new_password,
                &policy,
                &Peppers::default(),
                None,
            )
            .await;

        assert!(
            matches!(
                &result,
                Err(AxiamError::Validation { message })
                    if *message == AuthError::ResetTokenInvalid.to_string()
            ),
            "answered as an invalid link: {result:?}"
        );
    }

    /// N24 (SB-12): every `initiate_reset` outcome pays exactly one Argon2id
    /// verify, so the three branches (unknown address, known-but-unverified
    /// address, verified address that gets a token) cannot be told apart by
    /// the presence of that cost. Structural, not wall-clock: counts the
    /// dummy verifies per branch.
    #[tokio::test]
    async fn initiate_reset_runs_one_dummy_verify_on_every_branch() {
        use std::sync::atomic::Ordering;

        let (
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            tid,
            verified,
        ) = full_setup().await;
        let unverified = user_repo
            .create(CreateUser {
                tenant_id: tid,
                username: "unverified-n24".into(),
                email: "unverified-n24@example.com".into(),
                password: old_password().into(),
                metadata: None,
            })
            .await
            .unwrap();
        user_repo
            .update(
                tid,
                unverified.id,
                UpdateUser {
                    email_verified_at: Some(None),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let svc = PasswordResetService::new(
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );

        let mut per_branch = Vec::new();
        for (label, email, expect_token) in [
            ("unknown", "nobody-n24@example.com", false),
            ("unverified", unverified.email.as_str(), false),
            ("verified", verified.email.as_str(), true),
        ] {
            let before = svc.dummy_verify_count.load(Ordering::SeqCst);
            let out = svc
                .initiate_reset(tid, email, 1, &Peppers::default())
                .await
                .unwrap();
            assert_eq!(out.is_some(), expect_token, "{label}: outcome");
            per_branch.push((
                label,
                svc.dummy_verify_count.load(Ordering::SeqCst) - before,
            ));
        }
        assert_eq!(
            per_branch,
            vec![("unknown", 1), ("unverified", 1), ("verified", 1)],
            "every branch must pay exactly one dummy Argon2id verify"
        );
    }

    /// T-24-91 statistical timing test: sample the ineligible/unknown and
    /// federated `Ok(None)` branches (every branch runs the constant-time
    /// `dummy_hash_wait` since N24) alongside the valid-account branch, and assert
    /// the ineligible branches are never anomalously fast relative to the
    /// valid branch — the exact enumeration side-channel this task closes
    /// (an attacker timing responses to distinguish "unknown email" from
    /// "valid email" by an near-instant vs. slower response).
    ///
    /// `#[ignore]`d because timing tests are inherently sensitive to host
    /// scheduling noise; run explicitly with `-- --ignored` (24-RESEARCH
    /// "Sampling Rate" / Wave 0 Gaps).
    #[tokio::test]
    #[ignore = "statistical timing test — run explicitly with `cargo test -- --ignored`"]
    async fn reset_timing_indistinguishable() {
        use std::time::{Duration as StdDuration, Instant};

        const N: usize = 15;

        let db = surrealdb::Surreal::new::<surrealdb::engine::local::Mem>(())
            .await
            .unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        run_migrations(&db).await.unwrap();
        let (_org_id, tid) = create_org_tenant(&db).await;

        let user_repo = SurrealUserRepository::new(db.clone());
        let token_repo = SurrealPasswordResetTokenRepository::new(db.clone());
        let fed_repo = SurrealFederationLinkRepository::new(db.clone());
        let hist_repo = SurrealPasswordHistoryRepository::new(db.clone());
        let session_repo = SurrealSessionRepository::new(db.clone());
        let refresh_token_repo = SurrealRefreshTokenRepository::new(db.clone());

        let svc = PasswordResetService::new(
            user_repo.clone(),
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );

        fn mean(samples: &[StdDuration]) -> StdDuration {
            let total: StdDuration = samples.iter().sum();
            total / (samples.len() as u32)
        }

        // Sample 1: unknown-email branch (Ok(None), dummy_hash_wait).
        let mut unknown_samples = Vec::with_capacity(N);
        for i in 0..N {
            let email = format!("nonexistent-{i}@example.com");
            let start = Instant::now();
            let result = svc
                .initiate_reset(tid, &email, 1, &Peppers::default())
                .await
                .unwrap();
            unknown_samples.push(start.elapsed());
            assert!(result.is_none());
        }

        // Sample 2: valid-account branch — a fresh user per iteration so
        // the per-user MAX_RESETS_PER_DAY limit never trips.
        let mut valid_samples = Vec::with_capacity(N);
        for i in 0..N {
            let user = user_repo
                .create(CreateUser {
                    tenant_id: tid,
                    username: format!("timing-user-{i}"),
                    email: format!("timing-user-{i}@example.com"),
                    password: old_password().into(),
                    metadata: None,
                })
                .await
                .unwrap();
            let user = mark_email_verified(&user_repo, tid, user.id).await;
            let start = Instant::now();
            let result = svc
                .initiate_reset(tid, &user.email, 1, &Peppers::default())
                .await
                .unwrap();
            valid_samples.push(start.elapsed());
            assert!(result.is_some());
        }

        let mean_unknown = mean(&unknown_samples);
        let mean_valid = mean(&valid_samples);

        tracing::info!(
            ?mean_unknown,
            ?mean_valid,
            "reset_timing_indistinguishable: sampled means"
        );

        // T-24-91's regression target: BEFORE this fix, the unknown-email
        // branch returned `Ok(None)` almost immediately (no Argon2 work at
        // all) while the valid branch did real DB work — an attacker could
        // trivially distinguish "unknown" from "valid" by response time
        // alone. Now BOTH branches perform comparable dominant-cost work
        // (the valid branch's DB round-trips vs. the unknown branch's
        // dummy Argon2 verify), so the unknown branch must never resolve
        // in a small fraction of the valid branch's time. A generous
        // bound (rather than a tight one) is used deliberately — per
        // 24-RESEARCH Anti-Patterns, this must never regress into a
        // hand-tuned fixed-duration assertion; it only guards against the
        // original "near-instant" enumeration signal.
        let floor = mean_valid / 4;
        assert!(
            mean_unknown >= floor,
            "unknown-email branch resolved suspiciously fast \
             (mean_unknown={mean_unknown:?} vs mean_valid={mean_valid:?}, \
             expected mean_unknown >= {floor:?}) — dummy_hash_wait may not \
             be running"
        );

        // The two Ok(None) branches (unknown + federated) execute the
        // identical dummy_hash_wait code path, so they should be tightly
        // overlapping with each other. Sample the federated branch too.
        let fed_user = user_repo
            .create(CreateUser {
                tenant_id: tid,
                username: "fed-timing-user".into(),
                email: "fed-timing-user@example.com".into(),
                password: old_password().into(),
                metadata: None,
            })
            .await
            .unwrap();
        let fed_config_repo = SurrealFederationConfigRepository::new(db.clone());
        let fed_config = fed_config_repo
            .create(CreateFederationConfig {
                id: None,
                encrypted_client_secret: None,
                tenant_id: tid,
                provider: "google".into(),
                protocol: FederationProtocol::OidcConnect,
                metadata_url: None,
                client_id: "google-client-id".into(),
                client_secret: "google-secret".into(),
                attribute_map: None,
                idp_signing_cert_pem: None,
                allowed_algorithms: None,
                native_login: None,
                token_exchange: None,
                provider_kind: None,
                provider_slug: None,
                allow_tenant_inheritance: None,
                scopes: None,
                authorization_endpoint: None,
                token_endpoint: None,
                userinfo_endpoint: None,
                allowed_issuer_tenants: None,
                apple_team_id: None,
                apple_key_id: None,
                require_pkce: None,
                button_icon: None,
                allow_sha1_signatures: None,
                manages_accounts: None,
                idp_metadata_signing_cert_pem: None,
                idp_entity_id: None,
                extra_acs_urls: None,
            })
            .await
            .unwrap();
        let fed_link_repo = SurrealFederationLinkRepository::new(db.clone());
        fed_link_repo
            .create(CreateFederationLink {
                tenant_id: tid,
                user_id: fed_user.id,
                federation_config_id: fed_config.id,
                external_subject: "ext-timing".into(),
                external_email: Some(fed_user.email.clone()),
            })
            .await
            .unwrap();

        let mut fed_samples = Vec::with_capacity(N);
        for _ in 0..N {
            let start = Instant::now();
            let result = svc
                .initiate_reset(tid, &fed_user.email, 1, &Peppers::default())
                .await
                .unwrap();
            fed_samples.push(start.elapsed());
            assert!(result.is_none());
        }
        let mean_fed = mean(&fed_samples);

        tracing::info!(?mean_fed, "reset_timing_indistinguishable: federated mean");

        // Overlap check between the two structurally-identical dummy-hash
        // branches: neither should be more than 5x the other. This is a
        // loose bound tolerant of scheduler jitter while still catching a
        // gross asymmetry (e.g. dummy_hash_wait accidentally skipped on
        // one of the two Ok(None) branches).
        let (lo, hi) = if mean_unknown <= mean_fed {
            (mean_unknown, mean_fed)
        } else {
            (mean_fed, mean_unknown)
        };
        assert!(
            hi <= lo * 5,
            "unknown-email and federated-user branches diverged too far: \
             mean_unknown={mean_unknown:?}, mean_fed={mean_fed:?}"
        );
    }

    /// Wave-4 review of SB-14 (M2 d): a reset link minted before the account
    /// was deleted (here: one the tombstone's own token deletion missed, as a
    /// mint racing it would) writes nothing onto the tombstone — no password,
    /// no history row, no OPAQUE record — and is answered as an invalid link.
    #[tokio::test]
    async fn m2d_a_reset_confirmed_after_the_delete_writes_nothing() {
        let (
            user_repo,
            token_repo,
            fed_repo,
            hist_repo,
            session_repo,
            refresh_token_repo,
            tid,
            user,
        ) = full_setup().await;
        user_repo.delete(tid, user.id).await.unwrap();
        let tombstone = user_repo.get_by_id(tid, user.id).await.unwrap();
        let raw = "m2d-raw-reset-token";
        token_repo
            .create(CreatePasswordResetToken {
                tenant_id: tid,
                user_id: user.id,
                token_hash: token::hash_refresh_token(raw),
                expires_at: Utc::now() + Duration::hours(1),
            })
            .await
            .unwrap();
        let history_before = hist_repo.get_recent(tid, user.id, 50).await.unwrap().len();
        let svc = PasswordResetService::new(
            user_repo.clone(),
            token_repo,
            fed_repo,
            hist_repo.clone(),
            session_repo,
            refresh_token_repo,
            Arc::new(Semaphore::new(4)),
            5,
        );

        let result = svc
            .confirm_reset(
                tid,
                raw,
                &axiam_test_support::other_password(),
                &relaxed_policy(),
                &Peppers::default(),
                None,
            )
            .await;
        let after = user_repo.get_by_id(tid, user.id).await.unwrap();
        let history_after = hist_repo.get_recent(tid, user.id, 50).await.unwrap().len();
        eprintln!(
            "m2d observed: {result:?}; hash changed {}, history {history_before} -> \
             {history_after}, status {:?}",
            after.password_hash != tombstone.password_hash,
            after.status
        );
        assert!(
            matches!(
                &result,
                Err(AxiamError::Validation { message })
                    if *message == AuthError::ResetTokenInvalid.to_string()
            ),
            "answered as an invalid link: {result:?}"
        );
        assert_eq!(after.password_hash, tombstone.password_hash, "no password");
        assert_eq!(history_after, history_before, "no history row");
        assert_eq!(after.status, axiam_core::models::user::UserStatus::Deleted);
    }
}

#[cfg(test)]
#[path = "password_reset/link_rule/tests.rs"]
mod link_tests;
