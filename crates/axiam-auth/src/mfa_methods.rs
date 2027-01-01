//! MFA method listing and deletion service.
//!
//! Provides a unified view of all MFA methods (TOTP + WebAuthn)
//! and enforces the invariant that the last method cannot be removed
//! while MFA is enabled.

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::mfa_method::{
    MfaActivation, MfaFactor, MfaFactorRemoval, MfaMethod, MfaMethodType,
};
use axiam_core::models::user::UpdateUser;
use axiam_core::models::webauthn_credential::WebauthnCredentialType;
use axiam_core::repository::{
    RefreshTokenRepository, SessionRepository, UserRepository, WebauthnCredentialRepository,
};
use uuid::Uuid;

use crate::error::AuthError;

/// Service for listing and managing a user's MFA methods.
///
/// `S` is the session repository, held for [`Self::reset_mfa`] alone. The
/// reset used to live on `AuthService`, which holds sessions but not
/// credentials, and that split was the defect T-34's residual describes: the
/// reset cleared the TOTP secret and revoked the sessions and left every
/// registered passkey in place, because from where it stood there was nothing
/// to clear them with. Putting it here — where both halves of "this account
/// has a second factor" already live, and where `delete_method` already owns
/// "the last method goes" — makes the eviction and the revocation one call
/// that no caller can half-perform.
///
/// `R` is the OAuth2 refresh-token repository, held for the same call (D-N40,
/// #841): ending the sessions ends every access token at its next request but
/// not an OAuth2 refresh token, which the refresh grant does not check against
/// a live session, so the reset revokes the user's refresh tokens as a
/// password reset does.
#[derive(Clone)]
pub struct MfaMethodService<
    U: UserRepository,
    W: WebauthnCredentialRepository,
    S: SessionRepository,
    R: RefreshTokenRepository,
> {
    user_repo: U,
    credential_repo: W,
    session_repo: S,
    refresh_token_repo: R,
}

impl<
    U: UserRepository,
    W: WebauthnCredentialRepository,
    S: SessionRepository,
    R: RefreshTokenRepository,
> MfaMethodService<U, W, S, R>
{
    pub fn new(user_repo: U, credential_repo: W, session_repo: S, refresh_token_repo: R) -> Self {
        Self {
            user_repo,
            credential_repo,
            session_repo,
            refresh_token_repo,
        }
    }

    /// List all MFA methods registered for a user.
    ///
    /// Returns TOTP (if configured) and all WebAuthn credentials,
    /// without exposing any secrets.
    pub async fn list_methods(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> AxiamResult<Vec<MfaMethod>> {
        let user = self.user_repo.get_by_id(tenant_id, user_id).await?;
        let mut methods = Vec::new();

        // TOTP method (if enrolled and enabled).
        if user.mfa_enabled && user.mfa_secret.is_some() {
            methods.push(MfaMethod {
                method_id: "totp".into(),
                method_type: MfaMethodType::Totp,
                name: "TOTP Authenticator".into(),
                created_at: user.created_at,
                last_used_at: None,
                algorithm: None,
            });
        }

        // WebAuthn credentials.
        let credentials = self
            .credential_repo
            .list_by_user(tenant_id, user_id)
            .await?;
        for cred in credentials {
            let method_type = match cred.credential_type {
                WebauthnCredentialType::Passkey => MfaMethodType::Passkey,
                WebauthnCredentialType::SecurityKey => MfaMethodType::SecurityKey,
            };
            methods.push(MfaMethod {
                method_id: cred.id.to_string(),
                method_type,
                name: cred.name,
                created_at: cred.created_at,
                last_used_at: cred.last_used_at,
                algorithm: cred.algorithm,
            });
        }

        Ok(methods)
    }

    /// Return deduplicated method type strings for available methods.
    pub async fn available_method_types(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> AxiamResult<Vec<String>> {
        let user = self.user_repo.get_by_id(tenant_id, user_id).await?;
        let mut types = Vec::new();

        // `mfa_enabled` is half of this condition, not decoration. Since
        // SA-43 [`AuthService::enroll_mfa`] stages its secret in a separate
        // pending column and [`AuthService::confirm_mfa`] moves it here, but a
        // secret written by an older release sits here under a false flag —
        // an enrollment the user never completed, and offering `totp` for it
        // would list a factor the user never proved they hold. Same condition
        // [`Self::list_methods`] uses.
        if user.mfa_enabled && user.mfa_secret.is_some() {
            types.push("totp".into());
        }

        let count = self
            .credential_repo
            .count_by_user(tenant_id, user_id)
            .await?;
        if count > 0 {
            types.push("webauthn".into());
        }

        Ok(types)
    }

    /// Make MFA active because a factor was just enrolled.
    ///
    /// The counterpart of [`Self::delete_method`]: that one keeps the last
    /// method while `mfa_enabled` is on, this one turns it on when the first
    /// one arrives. Between them the flag means what it says —
    /// *this account has a second factor* — rather than *this account has a
    /// confirmed TOTP secret*, which is all it meant while `confirm_mfa` was
    /// the only writer.
    ///
    /// That gap was the defect: `AuthService::login` gates the MFA challenge on
    /// `mfa_enabled` alone, so a user who enrolled a passkey or a security key
    /// and no TOTP signed in with a password and nothing else. The factor was
    /// listed on the profile page, accepted at `/auth/webauthn/authenticate`,
    /// and never asked for.
    ///
    /// # Why an abandoned TOTP enrollment is cleared rather than adopted
    ///
    /// [`AuthService::enroll_mfa`] writes `mfa_secret` and deliberately leaves
    /// `mfa_enabled` false; [`AuthService::confirm_mfa`] verifies a code and
    /// only then sets the flag. A secret sitting under a false flag is
    /// therefore an enrollment nobody finished — the user scanned nothing, or
    /// scanned it and could not produce a code.
    ///
    /// Turning the flag on for a *different* factor would promote that secret
    /// to a live second factor in the same write, because every reader
    /// downstream ([`Self::list_methods`], [`Self::available_method_types`],
    /// `AuthService::verify_mfa`) reads the pair and not a separate
    /// "confirmed" bit. The account would then accept codes from an
    /// authenticator the user may never have successfully registered.
    ///
    /// So the pending secret is dropped. The cost is that a half-finished TOTP
    /// enrollment has to be restarted; the alternative is a second factor that
    /// was never confirmed, and re-running enrollment is two clicks.
    ///
    /// Idempotent: enrolling a second credential on an account that already has
    /// MFA on writes nothing and returns `false`.
    ///
    /// # When the key is gone already (TA-74)
    ///
    /// The user can delete the key between its registration and this call. The
    /// account has no factor then, so MFA stays off and the answer is
    /// `AuthenticationFailed`. A forced enrolment ends in that `401`, without a
    /// session. An enrolment from the profile still answers that the key was
    /// registered, which it was.
    pub async fn enable_after_enrollment(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> AxiamResult<bool> {
        // Either kind of key: they are counted together.
        match self
            .user_repo
            .enable_mfa(tenant_id, user_id, MfaMethodType::Passkey)
            .await?
        {
            MfaActivation::Enabled => Ok(true),
            MfaActivation::AlreadyOn => Ok(false),
            MfaActivation::NoFactor => Err(AxiamError::AuthenticationFailed {
                reason: "the enrolled factor was deleted meanwhile".into(),
            }),
        }
    }

    /// Delete an MFA method by ID.
    ///
    /// - `"totp"` removes the TOTP secret.
    /// - A UUID string removes the corresponding WebAuthn credential.
    ///
    /// Refuses to remove the last method when `mfa_enabled` is true. The
    /// repository decides that in the transaction that removes the method
    /// (TA-27, H-021), so MFA is never switched off as a side effect of two
    /// deletions; only [`Self::reset_mfa`] does that.
    pub async fn delete_method(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        method_id: &str,
    ) -> AxiamResult<()> {
        let factor = if method_id == "totp" {
            MfaFactor::Totp
        } else {
            // No record has the nil id: a malformed one is an unknown one.
            MfaFactor::Webauthn(method_id.parse().unwrap_or_default())
        };
        match self
            .user_repo
            .remove_mfa_factor(tenant_id, user_id, factor)
            .await?
        {
            MfaFactorRemoval::Removed => Ok(()),
            MfaFactorRemoval::LastFactor => Err(AuthError::MfaCannotRemoveLastMethod.into()),
            MfaFactorRemoval::NotFound => Err(AxiamError::NotFound {
                entity: "mfa_method".into(),
                id: method_id.into(),
            }),
        }
    }

    /// Reset every MFA factor a user holds and revoke their sessions and OAuth2
    /// refresh tokens — the administrative unlock behind
    /// `POST /api/v1/users/{id}/reset-mfa`.
    ///
    /// Returns how many WebAuthn credentials were evicted, which is the part a
    /// caller could not otherwise observe and the part the audit record wants.
    ///
    /// # Why the credentials go, and not just the flag
    ///
    /// Clearing `mfa_enabled` and the TOTP secret does not remove a factor; it
    /// removes the *challenge*. The credential rows survive, and every reader
    /// downstream keys on them rather than on the flag: at the next login the
    /// gate sees `mfa_enabled == false` and hands out a setup token, the user
    /// enrols TOTP, `enable_after_enrollment` flips the flag back on, and
    /// [`Self::available_method_types`] lists `webauthn` again because
    /// `count_by_user` was never zero. A passkey an administrator reset the
    /// account *because of* is a live second factor once more, with nobody
    /// having re-registered it. That is T-34's residual, and the eviction is
    /// what closes it.
    ///
    /// # Order
    ///
    /// Credentials first, then the user row, then the sessions, then the
    /// OAuth2 refresh tokens, then a pending TOTP enrolment. Each step narrows
    /// what an attacker holding the old state can do, so a failure part-way
    /// leaves the account *more* locked down rather than less: credentials gone
    /// but sessions alive is a user who must re-enrol; sessions gone but
    /// credentials alive would be the hole this closes.
    ///
    /// # The refresh tokens (D-N40, #841)
    ///
    /// The session revocation stops every access token at its next request,
    /// but an OAuth2 refresh token is not checked against a live session, so
    /// one minted before the reset — by a code grant or a native sign-in —
    /// would keep minting access tokens for the account the administrator
    /// just locked down. They are revoked with
    /// [`RefreshTokenRepository::revoke_all_for_user`], exactly as a password
    /// reset revokes them, and with the password reset's failure handling: an
    /// error fails the reset (the handler answers `500`) rather than
    /// reporting an unlock that left a grant live. Every step is idempotent,
    /// so the administrator may simply retry.
    pub async fn reset_mfa(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<u64> {
        let evicted = self
            .credential_repo
            .delete_by_user(tenant_id, user_id)
            .await?;

        self.user_repo
            .update(
                tenant_id,
                user_id,
                UpdateUser {
                    mfa_enabled: Some(false),
                    mfa_secret: Some(None),
                    ..Default::default()
                },
            )
            .await?;

        self.session_repo
            .invalidate_user_sessions(tenant_id, user_id)
            .await?;

        let oauth2_revoked = self
            .refresh_token_repo
            .revoke_all_for_user(tenant_id, user_id)
            .await?;

        // SA-43: and a TOTP enrolment in progress, which `confirm_mfa` would
        // otherwise still accept after the reset. Last (QR1-7): it is a
        // separate write, and a failure of it must not return before the
        // sessions and refresh tokens above are revoked. Confirming that
        // enrolment needs a session or a setup token. The reset has just ended
        // every session, but a pending secret that survived a failed clear is
        // NOT refused later: the account has no factor now, so its next
        // password sign-in is
        // handed a fresh setup token, and `confirm_mfa_with_setup_token`
        // checks the code against that pending secret (`verify_enrolment_code`).
        // That costs nothing: such a sign-in already needs the password and
        // could enrol a TOTP of its own. A retry of the reset clears it.
        self.user_repo
            .clear_pending_mfa_secret(tenant_id, user_id)
            .await?;

        tracing::debug!(
            %tenant_id, %user_id, %oauth2_revoked,
            "reset_mfa: factors evicted, sessions and OAuth2 refresh tokens revoked"
        );

        Ok(evicted)
    }
}
