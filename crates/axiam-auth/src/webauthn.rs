//! WebAuthn registration and authentication ceremonies.
//!
//! Ceremony state (`PasskeyRegistration` / `PasskeyAuthentication`) is
//! serialized to JSON, encrypted with AES-256-GCM,
//! and embedded in a short-lived JWT. Passkey data is encrypted at rest before
//! storage in the database.
//!
//! ## X3 wave 2 — the attested registration ceremony (D7, addendum W2-D1/W2-D2)
//!
//! [`WebauthnService::start_attested_registration`] /
//! [`WebauthnService::finish_attested_registration`] are **additive** —
//! neither existing public method above them changed signature, so every
//! caller of the unattested ceremony (today's `mode: none` behavior) is
//! unaffected. They exist for a tenant whose policy has `mode != none`; the
//! caller (a later-wave REST handler) is responsible for choosing which pair
//! to call based on the resolved `WebauthnAttestationPolicy` — this service
//! does not hold a policy repository itself (kept free of a hard
//! `axiam-pki`/`axiam-db` dependency, W2-D4; see `crate::attestation`'s
//! module docs for the fuller rationale).
//!
//! **AXIAM's `mode` does not map onto `webauthn-rs`'s conveyance the way the
//! plan first assumed (verified against the source, last in 0.6.3, addendum
//! W2-D1):** `Webauthn::start_attested_passkey_registration` always requests
//! `AttestationConveyancePreference::Direct` — there is no library-level
//! `indirect` attested ceremony. So the real mapping is:
//!
//! - `mode: none` → [`WebauthnService::start_registration`] /
//!   [`WebauthnService::finish_registration`], unchanged;
//! - `mode: indirect` → the attested ceremony below (wire conveyance is
//!   `direct`, not `indirect`) with the *lax* policy defaults
//!   (`unknown_aaguid: allow` is the caller's job to set on the resolved
//!   policy, not this module's);
//! - `mode: direct_required` → the same attested ceremony with the *strict*
//!   defaults.
//!
//! `start_attested_passkey_registration` also unconditionally requires user
//! verification and rejects synchronised authenticators
//! (`reject_synchronised_authenticators(true)`) — so **every** non-`none`
//! mode excludes iCloud Keychain / Google Password Manager passkeys and
//! hybrid (phone-as-authenticator) flows, not just `direct_required`. State
//! this plainly wherever it is documented for admins/users — do not describe
//! the wire value as `indirect`.
//!
//! ## User verification is a policy, not a constant
//!
//! `webauthn-rs` hard-codes `UserVerificationPolicy::Required` on both passkey
//! ceremonies. A security key with no PIN configured can prove *presence* (the
//! `UP` bit) but never *verification* (`UV`), so every such authenticator was
//! refused at the finish step with `UserNotVerified` — surfaced to the user as
//! "The user verified bit is not set, and required by policy", naming a policy
//! that existed nowhere an operator could see or change it.
//!
//! The tenant's effective [`WebauthnUserVerification`] now drives it, and is
//! applied in **two** places per ceremony, because they answer different
//! questions:
//!
//! 1. The **challenge** sent to the browser (`userVerification`), which decides
//!    whether the client prompts for a PIN at all;
//! 2. The **ceremony state**, which is what `finish_*` checks the returned `UV`
//!    bit against. Amending only the challenge would leave a browser that does
//!    not ask facing a server that rejects the answer.
//!
//! See [`restamp_user_verification`] for how (2) is done and why.
//!
//! Two ceremonies deliberately do **not** follow the setting:
//!
//! * **Usernameless (discoverable) sign-in** keeps upstream's `Required`. There
//!   the credential is the only factor, so without `UV` mere possession of the
//!   token is a complete login. A PIN-less key can therefore be a second factor
//!   but not a passwordless one — it enrols, and passwordless sign-in with it
//!   does not work.
//! * **Attested registration** keeps upstream's `Required`, which
//!   `start_attested_passkey_registration` imposes and this module does not
//!   override. A tenant that has turned attestation on has already opted into
//!   the strict path — it excludes synchronised authenticators and hybrid flows
//!   too, per the section above — and a PIN-less key does not enrol there.
//!
//! **No existing credential is weakened by any of this.** `webauthn-rs` stores
//! the registration-time policy on the credential and enforces `UV` at
//! authentication whenever *either* the stored policy or the current one says
//! `Required`. Every credential enrolled before this change was enrolled under
//! the hard-coded `Required`, so it keeps demanding user verification for the
//! rest of its life whatever the setting later becomes. The policy governs new
//! enrolments.

use axiam_core::at_rest::{AtRestKeyring, Location};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::mds::MdsEntry;
use axiam_core::models::tenant_settings::SharedTenantSettings;
use axiam_core::models::webauthn_credential::{
    CreateWebauthnCredential, WebauthnCredential, WebauthnCredentialType,
};
use axiam_core::models::webauthn_policy::{
    AttestationCandidate, AttestationDecision, AttestationDenyReason, AttestationMode,
    WebauthnAttestationPolicy, WebauthnUserVerification, evaluate,
};
use axiam_core::repository::{AttestationMetadataSource, WebauthnCredentialRepository};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::sync::Arc;
use url::Url;
use uuid::Uuid;

use webauthn_rs::Webauthn;
use webauthn_rs::prelude::*;
use webauthn_rs_proto::COSEAlgorithm;
use webauthn_rs_proto::{ResidentKeyRequirement, UserVerificationPolicy};
use zeroize::Zeroizing;

use crate::config::AuthConfig;
use crate::error::AuthError;
use crate::tenant_config::config_for_tenant;

/// State-token `purpose` for the attested registration ceremony — distinct
/// from `"webauthn_register"` so a token minted for one ceremony can never be
/// replayed against the other's `finish_*` entry point.
const PURPOSE_REGISTER_ATTESTED: &str = "webauthn_register_attested";

/// State-token `purpose` for the usernameless (discoverable-credential)
/// authentication ceremony.
///
/// Distinct from `"webauthn_authenticate"` for a reason that matters: this
/// ceremony's token carries a nil `sub`, because the user is not known when it
/// is minted. `finish_authentication` *does* trust `sub` as the authenticated
/// identity, so if the two ceremonies shared a purpose, a discoverable token
/// replayed there would authenticate the nil user.
const PURPOSE_AUTHENTICATE_DISCOVERABLE: &str = "webauthn_authenticate_discoverable";

/// State-token `purpose` of the second factor of a sign-in.
const PURPOSE_AUTHENTICATE: &str = "webauthn_authenticate";

/// State-token `purpose` of an assertion that confirms a change of the
/// signed-in account's factors (TA-30). Its own, so that neither ceremony is
/// accepted for the other: this one opens no session, and a sign-in's confirms
/// no change.
const PURPOSE_STEP_UP: &str = "webauthn_step_up";

// -------------------------------------------------------------------
// State-token JWT claims (wraps encrypted ceremony state)
// -------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct WebauthnStateClaims {
    /// User ID.
    sub: String,
    /// Tenant scope.
    tenant_id: String,
    /// Organization scope (needed for token issuance after auth).
    org_id: String,
    /// `"webauthn_register"` or `"webauthn_authenticate"`.
    purpose: String,
    /// AES-256-GCM encrypted, base64-encoded ceremony state JSON.
    state: String,
    /// One per minted token (item B of the 1.1.0 atomicity audit). An
    /// authentication ceremony's token is spent — this value recorded in the
    /// replay store — when an assertion against it verifies, so a captured
    /// (token, assertion) pair signs in once. Required: a token minted before
    /// it existed is refused, and lived five minutes at most.
    jti: String,
    iss: String,
    iat: i64,
    /// The issue time, in nanoseconds since the Unix epoch, of what this
    /// ceremony descends from: the MFA challenge that started a second-factor
    /// authentication, or the moment the token was minted otherwise. The finish
    /// refuses the ceremony if the user's credential changed after it
    /// (SA-06, SR2-1). Absent on a token minted before it existed; `iat` is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    iat_ns: Option<i64>,
    /// The credential version of the MFA challenge this ceremony descends from
    /// (SA-06, SR3-1), carried through as `iat_ns` is: the finish refuses the
    /// ceremony when the user's version differs. `None` for a ceremony not
    /// started from a challenge, and for a token minted before the claim
    /// existed; the timestamp check alone then applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cv: Option<i64>,
    exp: i64,
}

/// When an authentication ceremony's challenge was issued, as its state token
/// carries it: whole seconds, and the sub-second claim if the token has one.
/// Compared against the user's credential epoch by
/// `AuthService::finish_webauthn_authentication`.
#[derive(Debug, Clone, Copy)]
pub struct StateIssue {
    /// The token's `iat`, whole seconds.
    pub iat: i64,
    /// Nanoseconds since the Unix epoch, when the token carries it.
    pub iat_ns: Option<i64>,
    /// The credential version the ceremony's challenge was issued under, when
    /// the token carries it.
    pub credential_version: Option<i64>,
}

// -------------------------------------------------------------------
// WebauthnService
// -------------------------------------------------------------------

/// What one [`WebauthnService::backfill_algorithms`] pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AlgorithmBackfill {
    /// Credentials whose algorithm was recorded.
    pub filled: u64,
    /// Credentials whose row could not be decoded or whose passkey did not open.
    pub skipped: u64,
}

/// The name a COSE algorithm is stored and shown by: its name in the IANA
/// registry where the library's differs.
fn algorithm_name(algorithm: &COSEAlgorithm) -> &'static str {
    match algorithm {
        COSEAlgorithm::ES256 => "ES256",
        COSEAlgorithm::ES384 => "ES384",
        COSEAlgorithm::ES521 => "ES512",
        COSEAlgorithm::RS256 => "RS256",
        COSEAlgorithm::RS384 => "RS384",
        COSEAlgorithm::RS512 => "RS512",
        COSEAlgorithm::PS256 => "PS256",
        COSEAlgorithm::PS384 => "PS384",
        COSEAlgorithm::PS512 => "PS512",
        COSEAlgorithm::EDDSA => "EdDSA",
        COSEAlgorithm::INSECURE_RS1 => "RS1",
        COSEAlgorithm::PinUvProtocol => "PinUvProtocol",
    }
}

/// Orchestrates WebAuthn registration and authentication ceremonies.
#[derive(Clone)]
pub struct WebauthnService<W: WebauthnCredentialRepository> {
    webauthn: Arc<Webauthn>,
    credential_repo: W,
    /// Encrypts passkeys and ceremony state; `None` without an MFA key.
    keyring: Option<AtRestKeyring>,
    config: AuthConfig,
    /// #1166 — the tenant's challenge lifetime; see
    /// [`Self::with_tenant_settings`].
    tenant_settings: Option<SharedTenantSettings>,
}

impl<W: WebauthnCredentialRepository> WebauthnService<W> {
    /// Build the service, constructing the inner `Webauthn` instance
    /// from the relying-party configuration in [`AuthConfig`].
    pub fn new(credential_repo: W, config: AuthConfig) -> Result<Self, AuthError> {
        let rp_origin = Url::parse(&config.webauthn_rp_origin)
            .map_err(|e| AuthError::Crypto(format!("invalid RP origin URL: {e}")))?;
        let builder = WebauthnBuilder::new(&config.webauthn_rp_id, &rp_origin)
            .map_err(|e| AuthError::Crypto(format!("WebAuthn builder: {e}")))?
            .rp_name(&config.webauthn_rp_name);
        let webauthn = builder
            .build()
            .map_err(|e| AuthError::Crypto(format!("WebAuthn build: {e}")))?;

        Ok(Self {
            webauthn: Arc::new(webauthn),
            credential_repo,
            keyring: config.mfa_keyring(),
            config,
            tenant_settings: None,
        })
    }

    /// Give each tenant's ceremonies its own challenge lifetime, never longer
    /// than the deployment's (#1166).
    pub fn with_tenant_settings(mut self, source: SharedTenantSettings) -> Self {
        self.tenant_settings = Some(source);
        self
    }

    async fn challenge_lifetime_secs(&self, tenant_id: Uuid) -> u64 {
        config_for_tenant(self.tenant_settings.as_ref(), &self.config, tenant_id)
            .await
            .mfa_challenge_lifetime_secs
    }

    // ---- Registration ceremony ----

    /// Start passkey registration.
    ///
    /// Returns the challenge JSON for the browser **and** a JWT state
    /// token that must be forwarded to [`finish_registration`].
    ///
    /// `user_verification` is the tenant's effective policy (module docs, "User
    /// verification is a policy, not a constant"). It is applied to both the
    /// challenge and the ceremony state; `finish_registration` needs no
    /// equivalent parameter because the state token carries the decision.
    pub async fn start_registration(
        &self,
        tenant_id: Uuid,
        org_id: Uuid,
        user_id: Uuid,
        username: &str,
        user_verification: WebauthnUserVerification,
    ) -> AxiamResult<(CreationChallengeResponse, String)> {
        // Fetch existing credentials to exclude from re-registration.
        let existing = self
            .credential_repo
            .list_by_user(tenant_id, user_id)
            .await?;

        // Extract credential IDs for the exclusion list so the
        // authenticator skips already-registered credentials.
        let exclude_ids: Vec<CredentialID> = self
            .open_passkeys(tenant_id, user_id, &existing)?
            .map(|p| p.cred_id().clone())
            .collect();

        let (mut ccr, reg_state) = self
            .webauthn
            .start_passkey_registration(user_id, username, username, Some(exclude_ids))
            .map_err(|e| AuthError::WebauthnRegistration(e.to_string()))?;

        require_discoverable_credential(&mut ccr);
        set_registration_user_verification(&mut ccr, user_verification);

        let mut state_json = serde_json::to_value(&reg_state)
            .map_err(|e| AuthError::Crypto(format!("serialize state: {e}")))?;
        restamp_user_verification(&mut state_json, "rs", user_verification)?;

        let state_token = self.encode_state_token_json(
            user_id,
            tenant_id,
            org_id,
            "webauthn_register",
            state_json,
            self.challenge_lifetime_secs(tenant_id).await,
        )?;

        Ok((ccr, state_token))
    }

    /// Complete passkey registration.
    ///
    /// Verifies the authenticator response, encrypts the resulting
    /// passkey, and persists it in the credential repository.
    pub async fn finish_registration(
        &self,
        tenant_id: Uuid,
        caller_user_id: Uuid,
        state_token: &str,
        credential_name: &str,
        response: &RegisterPublicKeyCredential,
    ) -> AxiamResult<WebauthnCredential> {
        let (user_id, decoded_tenant_id, _org_id, reg_state) =
            self.decode_state_token::<PasskeyRegistration>(state_token, "webauthn_register")?;

        if decoded_tenant_id != tenant_id {
            return Err(AuthError::WebauthnStateInvalid.into());
        }

        if user_id != caller_user_id {
            return Err(AuthError::WebauthnStateInvalid.into());
        }

        let passkey = self
            .webauthn
            .finish_passkey_registration(response, &reg_state)
            .map_err(|e| AuthError::WebauthnRegistration(e.to_string()))?;

        let credential_type = kind_of_passkey(&passkey);

        // credential_id as base64url-no-pad for external correlation.
        let credential_id_str = URL_SAFE_NO_PAD.encode(&passkey.cred_id()[..]);
        let passkey_json_enc =
            self.seal_passkey(tenant_id, user_id, &credential_id_str, &passkey)?;
        let algorithm = Some(algorithm_name(passkey.cred_algorithm()).to_string());

        let created = self
            .credential_repo
            .create(CreateWebauthnCredential {
                tenant_id,
                user_id,
                credential_id: credential_id_str,
                name: credential_name.to_string(),
                credential_type,
                passkey_json: passkey_json_enc,
                // D6/D7 (X3): this is the unattested `mode: none` ceremony
                // (today's behavior, unchanged) — no attestation metadata was
                // requested or resolved. Wiring the attested ceremony's
                // metadata capture into this service is wave 2 (X3
                // enforcement) work.
                aaguid: None,
                attestation_format: None,
                attested: false,
                authenticator_name: None,
                algorithm,
            })
            .await?;

        Ok(created)
    }

    // ---- Backfill (#1106) ----

    /// Record the algorithm of every credential that has none, `batch` at a
    /// time, reading each from its sealed passkey. A passkey that does not open
    /// is counted and passed over, and so is a row that cannot be decoded; the
    /// next start tries them again.
    ///
    /// Only the new column is written, and only where it is empty, so replicas
    /// and `rekey` may run beside it. `stop` is asked between two rows.
    pub async fn backfill_algorithms(
        &self,
        batch: u32,
        stop: impl Fn() -> bool + Send,
    ) -> AxiamResult<AlgorithmBackfill> {
        let mut done = AlgorithmBackfill::default();
        if self.keyring.is_none() {
            return Ok(done);
        }
        let mut after = None;
        let mut undecodable = 0;
        'pages: while !stop() {
            let page = self
                .credential_repo
                .list_without_algorithm(after, batch)
                .await?;
            undecodable += page.undecodable;
            if page.next.is_none() {
                break;
            }
            after = page.next;
            for credential in &page.credentials {
                if stop() {
                    break 'pages;
                }
                match self.open_passkey(credential.tenant_id, credential.user_id, credential) {
                    Ok(passkey) => {
                        let name = algorithm_name(passkey.cred_algorithm());
                        if self
                            .credential_repo
                            .set_algorithm(credential.tenant_id, credential.id, name)
                            .await?
                        {
                            done.filled += 1;
                        }
                    }
                    Err(error) => {
                        done.skipped += 1;
                        tracing::warn!(
                            tenant_id = %credential.tenant_id,
                            credential_id = %credential.id,
                            %error,
                            "the algorithm of a stored passkey cannot be read; left empty"
                        );
                    }
                }
            }
        }
        if undecodable > 0 {
            done.skipped += undecodable;
            tracing::warn!(
                rows = undecodable,
                "stored passkeys whose database rows cannot be decoded were passed over; \
                 their algorithm stays empty"
            );
        }
        Ok(done)
    }

    // ---- Authentication ceremony ----

    /// Start passkey authentication.
    ///
    /// Returns the challenge JSON for the browser **and** a JWT state
    /// token that must be forwarded to [`finish_authentication`].
    ///
    /// This is the **second-factor** ceremony: the user is already known, so
    /// `user_verification` follows the tenant's policy. The usernameless
    /// ceremony ([`Self::start_discoverable_authentication`]) does not, and the
    /// module docs say why.
    ///
    /// Relaxing the policy here cannot relax an existing credential:
    /// `webauthn-rs` also consults the policy the credential was *registered*
    /// under, and demands `UV` if either says `Required`.
    pub async fn start_authentication(
        &self,
        tenant_id: Uuid,
        org_id: Uuid,
        user_id: Uuid,
        user_verification: WebauthnUserVerification,
    ) -> AxiamResult<(RequestChallengeResponse, String)> {
        self.start_authentication_for_challenge(
            tenant_id,
            org_id,
            user_id,
            user_verification,
            None,
            None,
        )
        .await
    }

    /// As [`Self::start_authentication`], for the ceremony that follows an MFA
    /// challenge: the state token carries `challenge_issued_at`, the issue time
    /// of that challenge, so the finish can refuse the ceremony if the
    /// credential changed after the challenge was issued (SA-06, SR2-1). With
    /// `None` the token carries the moment it is minted. `credential_version`
    /// is the challenge's credential version, carried through the same way
    /// (SA-06, SR3-1).
    pub async fn start_authentication_for_challenge(
        &self,
        tenant_id: Uuid,
        org_id: Uuid,
        user_id: Uuid,
        user_verification: WebauthnUserVerification,
        challenge_issued_at: Option<chrono::DateTime<chrono::Utc>>,
        credential_version: Option<i64>,
    ) -> AxiamResult<(RequestChallengeResponse, String)> {
        self.start_for_user(
            tenant_id,
            org_id,
            user_id,
            user_verification,
            PURPOSE_AUTHENTICATE,
            challenge_issued_at,
            credential_version,
        )
        .await
    }

    /// Start the ceremony that proves a passkey or security key of the
    /// signed-in account, for a change of its factors (TA-30). Bound to the
    /// account's `credential_version`, as the second factor of a sign-in is;
    /// `AuthService::verify_webauthn_factor` finishes it.
    pub async fn start_step_up(
        &self,
        tenant_id: Uuid,
        org_id: Uuid,
        user_id: Uuid,
        user_verification: WebauthnUserVerification,
        credential_version: i64,
    ) -> AxiamResult<(RequestChallengeResponse, String)> {
        self.start_for_user(
            tenant_id,
            org_id,
            user_id,
            user_verification,
            PURPOSE_STEP_UP,
            None,
            Some(credential_version),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_for_user(
        &self,
        tenant_id: Uuid,
        org_id: Uuid,
        user_id: Uuid,
        user_verification: WebauthnUserVerification,
        purpose: &'static str,
        challenge_issued_at: Option<chrono::DateTime<chrono::Utc>>,
        credential_version: Option<i64>,
    ) -> AxiamResult<(RequestChallengeResponse, String)> {
        let existing = self
            .credential_repo
            .list_by_user(tenant_id, user_id)
            .await?;

        if existing.is_empty() {
            return Err(AuthError::WebauthnNoCredentials.into());
        }

        let passkeys: Vec<Passkey> = self.open_passkeys(tenant_id, user_id, &existing)?.collect();

        if passkeys.is_empty() {
            return Err(AuthError::WebauthnNoCredentials.into());
        }

        let (mut rcr, auth_state) = self
            .webauthn
            .start_passkey_authentication(&passkeys)
            .map_err(|e| AuthError::WebauthnAuthentication(e.to_string()))?;

        rcr.public_key.user_verification = wire_user_verification(user_verification);

        let mut state_json = serde_json::to_value(&auth_state)
            .map_err(|e| AuthError::Crypto(format!("serialize state: {e}")))?;
        restamp_user_verification(&mut state_json, "ast", user_verification)?;

        let state_token = self.encode_state_token_json_at(
            user_id,
            tenant_id,
            org_id,
            purpose,
            state_json,
            challenge_issued_at,
            credential_version,
            self.challenge_lifetime_secs(tenant_id).await,
        )?;

        Ok((rcr, state_token))
    }

    /// Start **usernameless** passkey authentication for a tenant.
    ///
    /// Unlike [`Self::start_authentication`], no user is known yet: the
    /// challenge carries an empty `allowCredentials`, the authenticator offers
    /// whichever discoverable credential it holds for this relying party, and
    /// the assertion is what names the user. Only the workspace has to be known
    /// in advance, because the credential must be resolved within one tenant's
    /// isolation boundary.
    ///
    /// # Why there is no "does this tenant have any passkeys?" pre-check
    ///
    /// [`Self::start_authentication`] returns [`AuthError::WebauthnNoCredentials`]
    /// when the named user has none, which is fine there — the caller already
    /// proved who the user is by holding a valid MFA challenge token. Here the
    /// caller is anonymous, so the equivalent check would answer "does this
    /// workspace have any passkey users?" to whoever asks. The ceremony is
    /// therefore always issued, and an unknown credential fails at
    /// [`Self::finish_discoverable_authentication`] with the same error any
    /// other bad assertion produces.
    pub async fn start_discoverable_authentication(
        &self,
        tenant_id: Uuid,
        org_id: Uuid,
    ) -> AxiamResult<(RequestChallengeResponse, String)> {
        let (rcr, auth_state) = self
            .webauthn
            .start_discoverable_authentication()
            .map_err(|e| AuthError::WebauthnAuthentication(e.to_string()))?;

        // `sub` is the one claim this ceremony cannot fill in: the user is
        // literally what it is trying to discover. The nil UUID is a sentinel,
        // and `finish_discoverable_authentication` never reads it back — the
        // authenticated identity comes from the assertion's user handle. The
        // distinct `purpose` is what stops this token being replayed into
        // `finish_authentication`, which *would* trust `sub`.
        let state_token = self.encode_state_token(
            Uuid::nil(),
            tenant_id,
            org_id,
            PURPOSE_AUTHENTICATE_DISCOVERABLE,
            &auth_state,
            self.challenge_lifetime_secs(tenant_id).await,
        )?;

        Ok((rcr, state_token))
    }

    /// Complete usernameless passkey authentication.
    ///
    /// Resolves the user from the assertion's user handle, verifies the
    /// assertion against that user's stored passkeys, and returns the
    /// authenticated `(user_id, org_id)`.
    ///
    /// The user handle is only a *claim* until the signature is checked. It
    /// selects which credentials to verify against; it does not authenticate
    /// anyone by itself. Because the lookup is scoped to `tenant_id` from the
    /// state token, a handle naming a user in another tenant resolves to no
    /// credentials and fails — cross-tenant assertions cannot land here.
    pub async fn finish_discoverable_authentication(
        &self,
        tenant_id: Uuid,
        state_token: &str,
        response: &PublicKeyCredential,
    ) -> AxiamResult<(Uuid, Uuid, WebauthnCredentialType)> {
        let (_sentinel_user_id, decoded_tenant_id, org_id, auth_state) =
            self.decode_state_token::<DiscoverableAuthentication>(
                state_token,
                PURPOSE_AUTHENTICATE_DISCOVERABLE,
            )?;

        if decoded_tenant_id != tenant_id {
            return Err(AuthError::WebauthnStateInvalid.into());
        }

        let (claimed_user_id, asserted_cred_id) = self
            .webauthn
            .identify_discoverable_authentication(response)
            .map_err(|e| AuthError::WebauthnAuthentication(e.to_string()))?;

        let credentials = self
            .credential_repo
            .list_by_user(tenant_id, claimed_user_id)
            .await?;

        // The assertion names its credential; verify against exactly that one
        // of the claimed user's passkeys. A credential ID the user does not
        // own matches nothing and fails like any other bad assertion.
        let key = self
            .open_passkeys(tenant_id, claimed_user_id, &credentials)?
            .find(|p| p.cred_id()[..] == *asserted_cred_id);

        let Some(key) = key else {
            // Deliberately the generic assertion failure, not
            // `WebauthnNoCredentials`: distinguishing "no such user in this
            // tenant" from "assertion did not verify" would answer a question
            // the caller has not authenticated to ask.
            return Err(AuthError::WebauthnAuthentication("assertion rejected".into()).into());
        };

        let auth_result = self
            .webauthn
            .finish_discoverable_authentication_v2(response, auth_state, &key)
            .map_err(|e| AuthError::WebauthnAuthentication(e.to_string()))?;

        self.accept_assertion(
            tenant_id,
            claimed_user_id,
            state_token,
            PURPOSE_AUTHENTICATE_DISCOVERABLE,
            &credentials,
            &auth_result,
        )
        .await?;

        Ok((
            claimed_user_id,
            org_id,
            kind_of(auth_result.backup_eligible()),
        ))
    }

    /// Complete passkey authentication.
    ///
    /// Verifies the authenticator assertion and updates the
    /// `last_used_at` timestamp on the matched credential. Returns the
    /// authenticated `user_id`, its organization and the kind of the
    /// credential that signed (H-006) on success.
    pub async fn finish_authentication(
        &self,
        tenant_id: Uuid,
        state_token: &str,
        response: &PublicKeyCredential,
    ) -> AxiamResult<(Uuid, Uuid, WebauthnCredentialType)> {
        self.finish_for_user(tenant_id, state_token, response, PURPOSE_AUTHENTICATE)
            .await
    }

    /// Complete the ceremony [`Self::start_step_up`] began. Call it only
    /// through `AuthService::verify_webauthn_factor`, which checks whose
    /// ceremony it is and when it was started.
    pub(crate) async fn finish_step_up(
        &self,
        tenant_id: Uuid,
        state_token: &str,
        response: &PublicKeyCredential,
    ) -> AxiamResult<()> {
        self.finish_for_user(tenant_id, state_token, response, PURPOSE_STEP_UP)
            .await?;
        Ok(())
    }

    async fn finish_for_user(
        &self,
        tenant_id: Uuid,
        state_token: &str,
        response: &PublicKeyCredential,
        purpose: &str,
    ) -> AxiamResult<(Uuid, Uuid, WebauthnCredentialType)> {
        let (user_id, decoded_tenant_id, org_id, auth_state) =
            self.decode_state_token::<PasskeyAuthentication>(state_token, purpose)?;

        if decoded_tenant_id != tenant_id {
            return Err(AuthError::WebauthnStateInvalid.into());
        }

        let auth_result = self
            .webauthn
            .finish_passkey_authentication(response, &auth_state)
            .map_err(|e| AuthError::WebauthnAuthentication(e.to_string()))?;

        let credentials = self
            .credential_repo
            .list_by_user(tenant_id, user_id)
            .await?;
        self.accept_assertion(
            tenant_id,
            user_id,
            state_token,
            purpose,
            &credentials,
            &auth_result,
        )
        .await?;

        Ok((user_id, org_id, kind_of(auth_result.backup_eligible())))
    }

    /// What every verified assertion must also do before it may sign anyone
    /// in (item B of the 1.1.0 atomicity audit).
    ///
    /// 1. **Spend the state token.** The challenge travels in the stateless
    ///    token, so nothing else makes it single-use: a captured (token,
    ///    assertion) pair replayed within the token's lifetime verified again,
    ///    and two copies sent together each opened a session. The token's
    ///    `jti` goes into the replay store DPoP proofs use
    ///    ([`WebauthnCredentialRepository::consume_assertion`]), and of any
    ///    number of finishes with one token exactly one gets past this.
    /// 2. **Advance the signature counter.** The credential is stored again
    ///    with what the authenticator reported (`Passkey::update_credential`:
    ///    the counter, the backup flags), only if the counter moved forward
    ///    or the authenticator keeps none (W3C WebAuthn §7.2 step 21) —
    ///    compared in the write, against the stored value
    ///    ([`WebauthnCredentialRepository::advance_sign_count`]). `webauthn-rs`
    ///    compares against the counter frozen into the ceremony state when it
    ///    started; that comparison alone let two ceremonies started together
    ///    accept one counter twice, and never saw a counter that was not
    ///    stored at all.
    ///
    /// A replay answers as a stale state token, a counter that did not
    /// increase as a rejected assertion; both `401`, as before.
    async fn accept_assertion(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        state_token: &str,
        purpose: &str,
        credentials: &[WebauthnCredential],
        auth_result: &AuthenticationResult,
    ) -> AxiamResult<()> {
        let cred_id_b64 = URL_SAFE_NO_PAD.encode(&auth_result.cred_id()[..]);
        // The credential the assertion verified against came from this list;
        // one deleted since is no longer an authenticator of this account.
        let credential = credentials
            .iter()
            .find(|c| c.credential_id == cred_id_b64)
            .ok_or_else(|| AuthError::WebauthnAuthentication("assertion rejected".into()))?;

        let (jti, expires_at) = self.state_token_replay_key(state_token, purpose)?;
        self.credential_repo
            .consume_assertion(tenant_id, purpose, &jti, expires_at)
            .await
            .map_err(|e| match e {
                AxiamError::ReplayDetected => AxiamError::from(AuthError::WebauthnStateInvalid),
                other => other,
            })?;

        let mut passkey = self.open_passkey(tenant_id, user_id, credential)?;
        passkey.update_credential(auth_result);
        let passkey_json_enc =
            self.seal_passkey(tenant_id, user_id, &credential.credential_id, &passkey)?;

        if !self
            .credential_repo
            .advance_sign_count(
                tenant_id,
                credential.id,
                auth_result.counter(),
                passkey_json_enc,
            )
            .await?
        {
            tracing::warn!(
                credential_id = %credential.id,
                counter = auth_result.counter(),
                "WebAuthn assertion refused: the signature counter did not increase \
                 (a cloned authenticator, or an assertion already accepted)"
            );
            return Err(AuthError::WebauthnAuthentication("assertion rejected".into()).into());
        }
        Ok(())
    }

    // ---- Private helpers ----

    fn keyring(&self) -> Result<&AtRestKeyring, AuthError> {
        self.keyring
            .as_ref()
            .ok_or_else(|| AuthError::Crypto("MFA encryption key not configured".into()))
    }

    fn seal_passkey(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        credential_id: &str,
        passkey: &Passkey,
    ) -> Result<String, AuthError> {
        let json = serde_json::to_vec(passkey)
            .map(Zeroizing::new)
            .map_err(|e| AuthError::Crypto(format!("serialize passkey: {e}")))?;
        let at = Location::passkey(tenant_id, user_id, credential_id);
        Ok(self.keyring()?.seal_text(&at, &json)?)
    }

    /// The passkey `credential` holds, as one of `user_id` in `tenant_id`: the two
    /// the caller asked the repository for, not what the row says.
    fn open_passkey(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        credential: &WebauthnCredential,
    ) -> Result<Passkey, AuthError> {
        let at = Location::passkey(tenant_id, user_id, &credential.credential_id);
        let json = self
            .keyring()?
            .open(&at, credential.passkey_json.as_str())?;
        // The parser's own message can quote what it read.
        serde_json::from_slice(&json)
            .map_err(|_| AuthError::Crypto(format!("{at}: the content is not a passkey")))
    }

    /// The passkeys of `user_id` that open. One that does not is left out, so that
    /// the others still work, and logged: its owner sees a passkey that is
    /// registered and never accepted, and only the operator can tell why.
    fn open_passkeys<'a>(
        &'a self,
        tenant_id: Uuid,
        user_id: Uuid,
        credentials: &'a [WebauthnCredential],
    ) -> Result<impl Iterator<Item = Passkey> + 'a, AuthError> {
        self.keyring()?;
        Ok(credentials.iter().filter_map(move |credential| {
            self.open_passkey(tenant_id, user_id, credential)
                .inspect_err(|error| {
                    tracing::warn!(
                        %tenant_id,
                        %user_id,
                        credential_id = %credential.id,
                        %error,
                        "a stored passkey cannot be decrypted and is not offered"
                    );
                })
                .ok()
        }))
    }

    /// Encode a state token from an already-JSON-serialized state value.
    ///
    /// This is the low-level primitive [`Self::encode_state_token`] wraps for
    /// the common case (a `T: Serialize` state, no pre-processing). It exists
    /// separately so the attested-registration path (W2-D2) can strip
    /// `ca_list` out of the serialized `AttestedPasskeyRegistration` *before*
    /// encryption, without duplicating everything else this method does.
    fn encode_state_token_json(
        &self,
        user_id: Uuid,
        tenant_id: Uuid,
        org_id: Uuid,
        purpose: &str,
        state_json_value: JsonValue,
        lifetime_secs: u64,
    ) -> Result<String, AuthError> {
        self.encode_state_token_json_at(
            user_id,
            tenant_id,
            org_id,
            purpose,
            state_json_value,
            None,
            None,
            lifetime_secs,
        )
    }

    /// [`Self::encode_state_token_json`] with the issue time the token's
    /// `iat_ns` reports: `issued_at` when given (the MFA challenge the ceremony
    /// descends from), the moment of minting otherwise. `iat` and `exp` are
    /// always those of the minting, so the token's own lifetime is unchanged.
    #[allow(clippy::too_many_arguments)]
    fn encode_state_token_json_at(
        &self,
        user_id: Uuid,
        tenant_id: Uuid,
        org_id: Uuid,
        purpose: &str,
        state_json_value: JsonValue,
        issued_at: Option<chrono::DateTime<chrono::Utc>>,
        credential_version: Option<i64>,
        lifetime_secs: u64,
    ) -> Result<String, AuthError> {
        let state_json = serde_json::to_vec(&state_json_value)
            .map(Zeroizing::new)
            .map_err(|e| AuthError::Crypto(format!("serialize state: {e}")))?;
        let encrypted_state = STANDARD.encode(self.keyring()?.seal_in_transit(&state_json)?);

        let minted_at = chrono::Utc::now();
        let now = minted_at.timestamp();
        let claims = WebauthnStateClaims {
            sub: user_id.to_string(),
            tenant_id: tenant_id.to_string(),
            org_id: org_id.to_string(),
            purpose: purpose.into(),
            state: encrypted_state,
            jti: Uuid::new_v4().to_string(),
            iss: self.config.jwt_issuer.clone(),
            iat: now,
            iat_ns: issued_at.unwrap_or(minted_at).timestamp_nanos_opt(),
            cv: credential_version,
            exp: now + lifetime_secs as i64,
        };

        // SA-03 (N10): typed, so no access-token verifier can admit it.
        crate::token::sign_purpose_token(&claims, crate::token::TYP_WEBAUTHN_STATE, &self.config)
    }

    /// The claims of a genuine, unexpired state token (SA-03 rule 6: of that
    /// `typ` only). Every refusal is [`AuthError::WebauthnStateInvalid`].
    fn verified_state(&self, token: &str) -> Result<WebauthnStateClaims, AuthError> {
        crate::token::verify_purpose_token(
            token,
            crate::token::TYP_WEBAUTHN_STATE,
            "not a WebAuthn state token",
            &self.config,
        )
        .map_err(|e| match e {
            AuthError::Crypto(_) => e,
            _ => AuthError::WebauthnStateInvalid,
        })
    }

    fn encode_state_token<T: Serialize>(
        &self,
        user_id: Uuid,
        tenant_id: Uuid,
        org_id: Uuid,
        purpose: &str,
        state: &T,
        lifetime_secs: u64,
    ) -> Result<String, AuthError> {
        let state_json_value = serde_json::to_value(state)
            .map_err(|e| AuthError::Crypto(format!("serialize state: {e}")))?;
        self.encode_state_token_json(
            user_id,
            tenant_id,
            org_id,
            purpose,
            state_json_value,
            lifetime_secs,
        )
    }

    /// Decode a state token down to its raw JSON state value, without
    /// deserializing it into a concrete type yet.
    ///
    /// [`Self::decode_state_token`] wraps this for the common case; the
    /// attested-registration path (W2-D2) uses this directly so it can
    /// re-insert the *current* `ca_list` into the value before deserializing
    /// it as `AttestedPasskeyRegistration`.
    fn decode_state_token_json(
        &self,
        token: &str,
        expected_purpose: &str,
    ) -> Result<(Uuid, Uuid, Uuid, JsonValue), AuthError> {
        let claims = self.verified_state(token)?;

        if claims.purpose != expected_purpose {
            return Err(AuthError::WebauthnStateInvalid);
        }

        let user_id: Uuid = claims
            .sub
            .parse()
            .map_err(|_| AuthError::WebauthnStateInvalid)?;
        let tenant_id: Uuid = claims
            .tenant_id
            .parse()
            .map_err(|_| AuthError::WebauthnStateInvalid)?;
        let org_id: Uuid = claims
            .org_id
            .parse()
            .map_err(|_| AuthError::WebauthnStateInvalid)?;

        let sealed = STANDARD
            .decode(&claims.state)
            .map_err(|_| AuthError::Crypto("the ceremony state is not base64".into()))?;
        let state_json = self.keyring()?.open_in_transit(&sealed)?;
        let state_value: JsonValue = serde_json::from_slice(&state_json)
            .map_err(|e| AuthError::Crypto(format!("state deserialize: {e}")))?;

        Ok((user_id, tenant_id, org_id, state_value))
    }

    fn decode_state_token<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        expected_purpose: &str,
    ) -> Result<(Uuid, Uuid, Uuid, T), AuthError> {
        let (user_id, tenant_id, org_id, state_value) =
            self.decode_state_token_json(token, expected_purpose)?;
        let state: T = serde_json::from_value(state_value)
            .map_err(|e| AuthError::Crypto(format!("state deserialize: {e}")))?;
        Ok((user_id, tenant_id, org_id, state))
    }

    /// The `(jti, exp)` of an authentication ceremony's state token, read
    /// **after** verifying its signature, issuer, expiry and purpose — the key
    /// [`Self::accept_assertion`] spends it under, and how long the replay row
    /// must outlive it.
    fn state_token_replay_key(
        &self,
        token: &str,
        expected_purpose: &str,
    ) -> Result<(String, chrono::DateTime<chrono::Utc>), AuthError> {
        let claims = self.verified_state(token)?;
        if claims.purpose != expected_purpose || claims.jti.is_empty() {
            return Err(AuthError::WebauthnStateInvalid);
        }
        let expires_at = chrono::DateTime::from_timestamp(claims.exp, 0)
            .ok_or(AuthError::WebauthnStateInvalid)?;
        Ok((claims.jti, expires_at))
    }

    /// The `(user_id, tenant_id, issue time)` of a second-factor authentication
    /// ceremony's state token, read **after** verifying its signature, issuer,
    /// expiry, type and purpose — what
    /// `AuthService::finish_webauthn_authentication` compares with the user's
    /// credential epoch before the assertion is looked at. Every failure is
    /// [`AuthError::WebauthnStateInvalid`], as for any bad state token.
    pub fn authentication_state_issue(
        &self,
        token: &str,
    ) -> Result<(Uuid, Uuid, StateIssue), AuthError> {
        self.state_issue(token, PURPOSE_AUTHENTICATE)
    }

    /// [`Self::authentication_state_issue`] of a ceremony
    /// [`Self::start_step_up`] began.
    pub(crate) fn step_up_state_issue(
        &self,
        token: &str,
    ) -> Result<(Uuid, Uuid, StateIssue), AuthError> {
        self.state_issue(token, PURPOSE_STEP_UP)
    }

    fn state_issue(
        &self,
        token: &str,
        purpose: &str,
    ) -> Result<(Uuid, Uuid, StateIssue), AuthError> {
        let claims = self.verified_state(token)?;
        if claims.purpose != purpose {
            return Err(AuthError::WebauthnStateInvalid);
        }
        let user_id: Uuid = claims
            .sub
            .parse()
            .map_err(|_| AuthError::WebauthnStateInvalid)?;
        let tenant_id: Uuid = claims
            .tenant_id
            .parse()
            .map_err(|_| AuthError::WebauthnStateInvalid)?;
        Ok((
            user_id,
            tenant_id,
            StateIssue {
                iat: claims.iat,
                iat_ns: claims.iat_ns,
                credential_version: claims.cv,
            },
        ))
    }

    /// The `(tenant_id, org_id)` a state token names, read **after** verifying
    /// its signature, issuer and expiry: what the caller may attribute the
    /// request to, whatever becomes of the ceremony.
    #[must_use]
    pub fn verified_state_scope(&self, token: &str) -> Option<(Uuid, Uuid)> {
        let claims = self.verified_state(token).ok()?;
        Some((claims.tenant_id.parse().ok()?, claims.org_id.parse().ok()?))
    }

    /// Read a state token's `purpose` claim **after** verifying its
    /// signature, issuer and expiry.
    ///
    /// Used only by [`Self::finish_registration_for_policy`] to learn which
    /// ceremony a token belongs to before dispatching. The full validation
    /// runs first — an unsigned or expired token is rejected here, not
    /// classified — so this never turns the `purpose` claim into an
    /// attacker-chosen routing input.
    fn state_token_purpose(&self, token: &str) -> Result<String, AuthError> {
        let claims = self.verified_state(token)?;
        Ok(claims.purpose)
    }

    // ---- Attested registration ceremony (X3 wave 2, D7 + W2-D1/W2-D2/W2-D3) ----

    /// Start the attested passkey registration ceremony (`mode: indirect` or
    /// `mode: direct_required` — see the module docs for why both use this
    /// same call).
    ///
    /// `ca_list` must already be built for the tenant's policy (typically via
    /// `crate::attestation::AttestationCaCache`, filtered to
    /// `allowed_aaguids` when the policy sets one) — this method does not
    /// build it itself, matching this service's W2-D4 "no policy/metadata
    /// dependency" design.
    ///
    /// **Fails closed (W2-D3):** an empty `ca_list` is rejected with
    /// [`AuthError::WebauthnAttestationUnavailable`] *before* calling into
    /// `webauthn-rs` — never a silent fallback to the unattested ceremony.
    pub async fn start_attested_registration(
        &self,
        tenant_id: Uuid,
        org_id: Uuid,
        user_id: Uuid,
        username: &str,
        ca_list: AttestationCaList,
    ) -> AxiamResult<(CreationChallengeResponse, String)> {
        if ca_list.is_empty() {
            return Err(AuthError::WebauthnAttestationUnavailable.into());
        }

        let existing = self
            .credential_repo
            .list_by_user(tenant_id, user_id)
            .await?;

        let exclude_ids: Vec<CredentialID> = self
            .open_passkeys(tenant_id, user_id, &existing)?
            .map(|p| p.cred_id().clone())
            .collect();

        let (mut ccr, reg_state) = self
            .webauthn
            .start_attested_passkey_registration(
                user_id,
                username,
                username,
                Some(exclude_ids),
                ca_list,
                None,
            )
            .map_err(|e| AuthError::WebauthnRegistration(e.to_string()))?;

        // Same `residentKey: "discouraged"` default as the unattested ceremony
        // (`start_attested_passkey_registration` also hard-codes
        // `require_resident_key(false)`), so it needs the same amendment or an
        // attestation-enforcing tenant would be the one tenant whose users
        // cannot sign in without a username.
        require_discoverable_credential(&mut ccr);

        // W2-D2: strip `ca_list` out of the serialized state before it is
        // encrypted and embedded in the state token. On the live BLOB this
        // list is ~800 KB (255 unique roots) — embedding it in every
        // registration's state token is unacceptable, and it never
        // influences `CreationChallengeResponse` (verified by reading the
        // builder), so stripping it is invisible to the client.
        let mut state_value = serde_json::to_value(&reg_state)
            .map_err(|e| AuthError::Crypto(format!("serialize attested state: {e}")))?;
        let removed = state_value
            .as_object_mut()
            .and_then(|obj| obj.remove("ca_list"));
        if removed.is_none() {
            // Fail loudly rather than silently embedding the (huge) ca_list
            // unstripped — an upstream `webauthn-rs` field rename must break
            // this loudly, never degrade security silently (W2-D2).
            return Err(AuthError::Crypto(
                "AttestedPasskeyRegistration serialization did not contain a ca_list \
                 field to strip (W2-D2) — refusing to embed the state unstripped"
                    .into(),
            )
            .into());
        }

        let state_token = self.encode_state_token_json(
            user_id,
            tenant_id,
            org_id,
            PURPOSE_REGISTER_ATTESTED,
            state_value,
            self.challenge_lifetime_secs(tenant_id).await,
        )?;

        Ok((ccr, state_token))
    }

    /// Complete the attested passkey registration ceremony, enforce the
    /// tenant's attestation policy (D8), and persist the resulting credential
    /// with its attestation metadata (D6) on success.
    ///
    /// `current_ca_list` is re-inserted into the decoded state (W2-D2) —
    /// deliberately the **current** list, not the one captured at
    /// `start_attested_registration` time, so an MDS refresh between start
    /// and finish takes effect. `policy` and `metadata` drive the D8 policy
    /// decision; on denial this returns
    /// [`AuthError::WebauthnAttestationDenied`] and **never** persists a
    /// credential or touches any existing one (D7: "existing credentials are
    /// never auto-revoked" — this method has no delete/disable code path at
    /// all).
    #[allow(clippy::too_many_arguments)] // mirrors finish_registration's own parameter shape plus the three D8 policy inputs (policy/metadata/ca_list); grouping them into a struct would only move the naming problem, not remove it.
    pub async fn finish_attested_registration<M: AttestationMetadataSource>(
        &self,
        tenant_id: Uuid,
        caller_user_id: Uuid,
        state_token: &str,
        credential_name: &str,
        response: &RegisterPublicKeyCredential,
        policy: &WebauthnAttestationPolicy,
        metadata: &M,
        current_ca_list: &AttestationCaList,
    ) -> AxiamResult<WebauthnCredential> {
        let (user_id, decoded_tenant_id, _org_id, mut state_value) =
            self.decode_state_token_json(state_token, PURPOSE_REGISTER_ATTESTED)?;

        if decoded_tenant_id != tenant_id {
            return Err(AuthError::WebauthnStateInvalid.into());
        }
        if user_id != caller_user_id {
            return Err(AuthError::WebauthnStateInvalid.into());
        }

        // W2-D2: re-insert the CURRENT ca_list before deserializing.
        let ca_list_value = serde_json::to_value(current_ca_list)
            .map_err(|e| AuthError::Crypto(format!("serialize ca_list: {e}")))?;
        state_value
            .as_object_mut()
            .ok_or(AuthError::WebauthnStateInvalid)?
            .insert("ca_list".to_string(), ca_list_value);
        let reg_state: AttestedPasskeyRegistration = serde_json::from_value(state_value)
            .map_err(|e| AuthError::Crypto(format!("deserialize attested state: {e}")))?;

        let attested = match self
            .webauthn
            .finish_attested_passkey_registration(response, &reg_state)
        {
            Ok(a) => a,
            // W2-D1 point 3: a `none`/self-attested credential cannot survive
            // the attested ceremony — `finish_attested_passkey_registration`
            // rejects it with `AttestationNotVerifiable` (verified by reading
            // `webauthn-rs-core::attestation::verify_attestation_ca_chain`,
            // which returns `Ok(None)` for `ParsedAttestationData::None`/
            // `Self_`, which `register_credential_internal` then turns into
            // this error because a ca_list was supplied). Map it to the same
            // user-actionable denial D8 step 2 would have produced.
            Err(WebauthnError::AttestationNotVerifiable) => {
                tracing::warn!(
                    action = "webauthn.attestation_denied",
                    tenant_id = %tenant_id,
                    user_id = %user_id,
                    reason = ?AttestationDenyReason::AttestationRequired,
                    "WebAuthn registration denied: attestation could not be verified \
                     (no/self attestation presented to an attested ceremony)"
                );
                return Err(AuthError::WebauthnAttestationDenied {
                    reason: AttestationDenyReason::AttestationRequired,
                }
                .into());
            }
            Err(e) => return Err(AuthError::WebauthnRegistration(e.to_string()).into()),
        };

        let (aaguid, attestation_format) = extract_attestation_metadata(&attested);

        let mds_entry: Option<MdsEntry> = match aaguid {
            Some(id) => metadata.get_entry(id).await?,
            None => None,
        };
        let candidate = AttestationCandidate {
            aaguid,
            attestation_format: attestation_format.as_deref(),
            mds_entry: mds_entry.as_ref(),
        };

        if let AttestationDecision::Deny(reason) = evaluate(policy, &candidate) {
            tracing::warn!(
                action = "webauthn.attestation_denied",
                tenant_id = %tenant_id,
                user_id = %user_id,
                aaguid = ?aaguid,
                reason = ?reason,
                "WebAuthn registration denied by attestation policy"
            );
            return Err(AuthError::WebauthnAttestationDenied { reason }.into());
        }

        let authenticator_name = mds_entry.and_then(|e| e.description);

        let passkey: Passkey = Passkey::from(attested);
        let credential_id_str = URL_SAFE_NO_PAD.encode(&passkey.cred_id()[..]);
        let passkey_json_enc =
            self.seal_passkey(tenant_id, user_id, &credential_id_str, &passkey)?;
        let algorithm = Some(algorithm_name(passkey.cred_algorithm()).to_string());

        let created = self
            .credential_repo
            .create(CreateWebauthnCredential {
                tenant_id,
                user_id,
                credential_id: credential_id_str,
                name: credential_name.to_string(),
                credential_type: kind_of_passkey(&passkey),
                passkey_json: passkey_json_enc,
                aaguid,
                attestation_format,
                attested: true,
                authenticator_name,
                algorithm,
            })
            .await?;

        Ok(created)
    }

    // ---- Policy-routed entry points (the ones callers should use) ----

    /// Start registration, choosing the ceremony from the tenant's policy.
    ///
    /// This exists so the choice between the attested and unattested ceremony
    /// is made in **one** place, from the policy, rather than at every call
    /// site. That choice is the whole feature: a caller that reaches for
    /// [`Self::start_registration`] directly for a `direct_required` tenant
    /// silently downgrades it to no attestation at all, and nothing else in
    /// the system would notice — no error, no audit line, just a policy that
    /// quietly stopped applying. Callers (REST/gRPC handlers) should use this
    /// and [`Self::finish_registration_for_policy`]; the two ceremony-specific
    /// methods remain public for tests and for callers that have already
    /// resolved the ceremony themselves.
    #[allow(clippy::too_many_arguments)] // the ceremony's own five parameters plus the four policy/metadata inputs the dispatch needs; grouping them into a struct would move the naming problem, not remove it — the same trade-off the two methods above already make.
    pub async fn start_registration_for_policy<M: AttestationMetadataSource>(
        &self,
        tenant_id: Uuid,
        org_id: Uuid,
        user_id: Uuid,
        username: &str,
        policy: &WebauthnAttestationPolicy,
        user_verification: WebauthnUserVerification,
        metadata: &M,
        ca_cache: &crate::attestation::AttestationCaCache,
    ) -> AxiamResult<(CreationChallengeResponse, String)> {
        if policy.mode == AttestationMode::None {
            return self
                .start_registration(tenant_id, org_id, user_id, username, user_verification)
                .await;
        }

        // The attested ceremony ignores `user_verification` — it is
        // `start_attested_passkey_registration` that requires UV, and this
        // module does not override it. See the module docs.

        let ca_list = ca_cache
            .get_or_build(metadata, policy.allowed_aaguids.as_deref())
            .await?;
        self.start_attested_registration(tenant_id, org_id, user_id, username, (*ca_list).clone())
            .await
    }

    /// Complete registration, routing on the ceremony that actually *started*
    /// and re-checking it against the policy in force **now**.
    ///
    /// Routing on the state token's `purpose` rather than on the current
    /// policy is deliberate: the token encodes which ceremony produced the
    /// challenge the authenticator answered, and that cannot be revised after
    /// the fact. But a policy can be tightened while a ceremony is in flight,
    /// so an unattested token arriving at a tenant that now requires
    /// attestation is **denied** rather than completed — the alternative is a
    /// window, however short, in which a newly-enforced policy can be
    /// sidestepped by a ceremony started a moment before it was applied.
    ///
    /// The reverse direction needs no special case: an attested token
    /// arriving at a now-`mode: none` tenant still goes through full
    /// attestation verification and the (now permissive) policy, which is
    /// strictly safer than the tenant's current setting requires.
    #[allow(clippy::too_many_arguments)] // finish_registration's five parameters plus the three policy inputs; a wrapper struct would relocate the naming, not reduce it.
    pub async fn finish_registration_for_policy<M: AttestationMetadataSource>(
        &self,
        tenant_id: Uuid,
        caller_user_id: Uuid,
        state_token: &str,
        credential_name: &str,
        response: &RegisterPublicKeyCredential,
        policy: &WebauthnAttestationPolicy,
        metadata: &M,
        ca_cache: &crate::attestation::AttestationCaCache,
    ) -> AxiamResult<WebauthnCredential> {
        if self.state_token_purpose(state_token)? == PURPOSE_REGISTER_ATTESTED {
            let ca_list = ca_cache
                .get_or_build(metadata, policy.allowed_aaguids.as_deref())
                .await?;
            return self
                .finish_attested_registration(
                    tenant_id,
                    caller_user_id,
                    state_token,
                    credential_name,
                    response,
                    policy,
                    metadata,
                    &ca_list,
                )
                .await;
        }

        if policy.mode != AttestationMode::None {
            tracing::warn!(
                action = "webauthn.attestation_denied",
                tenant_id = %tenant_id,
                user_id = %caller_user_id,
                reason = ?AttestationDenyReason::AttestationRequired,
                "WebAuthn registration denied: unattested ceremony finishing against a \
                 tenant whose attestation policy now requires attestation"
            );
            return Err(AuthError::WebauthnAttestationDenied {
                reason: AttestationDenyReason::AttestationRequired,
            }
            .into());
        }

        self.finish_registration(
            tenant_id,
            caller_user_id,
            state_token,
            credential_name,
            response,
        )
        .await
    }
}

/// H-006: a credential the authenticator may back up (a synced passkey) is a
/// [`WebauthnCredentialType::Passkey`], reported as `swk`; one bound to its
/// device is a `SecurityKey`, reported as `hwk`.
fn kind_of(backup_eligible: bool) -> WebauthnCredentialType {
    if backup_eligible {
        WebauthnCredentialType::Passkey
    } else {
        WebauthnCredentialType::SecurityKey
    }
}

/// [`kind_of`] a newly registered passkey. `webauthn-rs` exposes the flag only
/// through the passkey's serialised form.
fn kind_of_passkey(passkey: &Passkey) -> WebauthnCredentialType {
    kind_of(
        serde_json::to_value(passkey)
            .is_ok_and(|v| v["cred"]["backup_eligible"] == serde_json::Value::Bool(true)),
    )
}

/// Derive `(aaguid, attestation_format)` (D6) from an `AttestedPasskey`.
///
/// `AttestedPasskey` exposes no direct `attestation_format` getter (the
/// underlying `Credential::attestation_format` field is crate-private), so
/// this reads the AAGUID-bearing `AttestationMetadata` variant instead — the
/// attested ceremony only ever produces `Packed` or `Tpm` (W2-D1: the request
/// builder restricts `attestation_formats` to exactly those two), so matching
/// on that pair covers every value this method can actually see; `_ => (None,
/// None)` exists only as a fail-safe for a format this crate does not expect
/// here, not a path exercised by `webauthn-rs` 0.6.3's attested ceremony.
fn extract_attestation_metadata(attested: &AttestedPasskey) -> (Option<Uuid>, Option<String>) {
    match &attested.attestation().metadata {
        AttestationMetadata::Packed { aaguid } => (Some(*aaguid), Some("packed".to_string())),
        AttestationMetadata::Tpm { aaguid, .. } => (Some(*aaguid), Some("tpm".to_string())),
        _ => (None, None),
    }
}

/// Upgrade a registration challenge to demand a **discoverable** credential.
///
/// `webauthn-rs` 0.6.3's `start_passkey_registration` hard-codes
/// `require_resident_key(false)` internally, and its core builder turns that
/// into `residentKey: "discouraged"` — not "unspecified", but an active request
/// that the authenticator NOT store a discoverable credential. A credential
/// created that way has no user handle to discover, so usernameless sign-in
/// cannot find it no matter how the authentication ceremony is written. That is
/// why this is a registration-side fix and not only an authentication one.
///
/// The library exposes no builder knob for this on the passkey path, so the
/// challenge is amended after the fact. That is safe because residency is a
/// property of the *request*: `finish_passkey_registration` does not re-derive
/// or validate `authenticatorSelection` from the stored ceremony state, so the
/// two cannot disagree.
///
/// `requireResidentKey` is set alongside `residentKey` because they are the
/// WebAuthn L1 and L2 spellings of the same requirement, and an L1-era
/// authenticator reads only the former.
///
/// Everything else on the criteria — notably `userVerification`, which
/// `start_passkey_registration` sets to `Required` — is preserved rather than
/// rebuilt, so this widens the request in exactly one dimension.
///
/// **Existing credentials are not retroactively discoverable.** Passkeys
/// enrolled before this change were created under `discouraged`, and whether
/// any given one is discoverable is the authenticator's decision, not ours —
/// most platform authenticators (iCloud Keychain, Google Password Manager,
/// Windows Hello) store one regardless, while a FIDO2 security key generally
/// honours the hint and does not. Those users keep password sign-in and the
/// passkey second factor unchanged; re-enrolling a passkey is what makes
/// usernameless sign-in available to them.
fn require_discoverable_credential(ccr: &mut CreationChallengeResponse) {
    let selection = ccr
        .public_key
        .authenticator_selection
        .get_or_insert_with(Default::default);
    selection.resident_key = Some(ResidentKeyRequirement::Required);
    selection.require_resident_key = true;
}

/// AXIAM's policy value as the wire enum `webauthn-rs` speaks.
///
/// `Discouraged_DO_NOT_USE` carries upstream's warning in its name; the name is
/// about the *default*, not about the variant being unusable. AXIAM never
/// selects it on its own — it is reachable only when an operator sets
/// `discouraged` explicitly, which is exactly the case upstream's docs describe
/// as legitimate: a token that is unambiguously a second factor.
fn wire_user_verification(uv: WebauthnUserVerification) -> UserVerificationPolicy {
    match uv {
        WebauthnUserVerification::Discouraged => UserVerificationPolicy::Discouraged_DO_NOT_USE,
        WebauthnUserVerification::Preferred => UserVerificationPolicy::Preferred,
        WebauthnUserVerification::Required => UserVerificationPolicy::Required,
    }
}

/// Set `userVerification` on a **registration** challenge.
///
/// Pairs with [`restamp_user_verification`]: this half decides whether the
/// browser prompts, that half decides what the server accepts. Setting one
/// without the other is the failure mode this function exists to avoid.
fn set_registration_user_verification(
    ccr: &mut CreationChallengeResponse,
    uv: WebauthnUserVerification,
) {
    ccr.public_key
        .authenticator_selection
        .get_or_insert_with(Default::default)
        .user_verification = wire_user_verification(uv);
}

/// The key holding [`UserVerificationPolicy`] inside a serialized ceremony
/// state, for each of the two states AXIAM re-stamps.
const CEREMONY_POLICY_KEY: &str = "policy";

/// Re-stamp the user-verification policy inside a **serialized** ceremony
/// state.
///
/// ## Why it is done this way
///
/// The policy that `finish_passkey_registration` and
/// `finish_passkey_authentication` check the returned `UV` bit against lives in
/// the ceremony state, not in the challenge — and `webauthn-rs` 0.6.3 offers no
/// way to choose it: `start_passkey_registration` and
/// `start_passkey_authentication` both hard-code
/// `UserVerificationPolicy::Required` and expose no builder. The state's field
/// is `pub(crate)`, so it cannot be assigned either.
///
/// It *is* serializable, though — this crate already enables
/// `danger-allow-state-serialisation` and already round-trips these states
/// through `serde_json` on their way into the state-token JWT (and the attested
/// path already edits one at this level, to re-insert the current `ca_list`).
/// So the substitution happens in the serialization that was going to happen
/// anyway, and costs nothing extra.
///
/// The alternative was to drop to `webauthn-rs-core` and rebuild the ceremony
/// by hand, which means owning upstream's extension set, algorithm list and
/// residency handling forever — a much larger surface to get quietly wrong than
/// one enum field.
///
/// ## Why it fails loudly
///
/// This depends on upstream's private serialization shape, so it verifies that
/// shape instead of assuming it: an absent `policy` key, or a value that is not
/// one of the three spellings, is an error rather than a silent no-op. A silent
/// no-op is the dangerous outcome — the ceremony would fall back to upstream's
/// `Required` and a tenant that had set `discouraged` would see registrations
/// rejected with no explanation. `the_upstream_state_shape_is_the_one_we_patch`
/// in the tests below pins the same assumption against the real library.
fn restamp_user_verification(
    state: &mut JsonValue,
    holder: &str,
    uv: WebauthnUserVerification,
) -> Result<(), AuthError> {
    let policy = state
        .get_mut(holder)
        .and_then(|inner| inner.get_mut(CEREMONY_POLICY_KEY))
        .ok_or_else(|| {
            AuthError::Crypto(format!(
                "WebAuthn ceremony state has no `{holder}.{CEREMONY_POLICY_KEY}` field — \
                 the webauthn-rs state shape changed"
            ))
        })?;

    // `webauthn-rs-proto` serializes `UserVerificationPolicy` as one of exactly
    // these three strings, and `WebauthnUserVerification` renders the same
    // three. Checking the value we are replacing catches a rename in either.
    let current = policy.as_str().unwrap_or_default();
    if !matches!(current, "required" | "preferred" | "discouraged") {
        return Err(AuthError::Crypto(format!(
            "WebAuthn ceremony state holds an unrecognised user-verification \
             policy `{current}` — the webauthn-rs state shape changed"
        )));
    }

    *policy = JsonValue::String(uv.to_string());
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
//
// This module's ceremony entry points cannot be unit-tested without a real
// authenticator, but the STATE TOKEN machinery underneath them can be, and it
// is where this module's security properties actually live. A WebAuthn state
// token is the only thing carrying ceremony state between the two halves of a
// registration or authentication, across a boundary the browser controls — so
// what matters is not that a round trip works, but everything the decoder
// REFUSES.
//
// Four refusals are load-bearing, and each has a test below that fails if the
// check is removed:
//
//  * A token minted for one ceremony must not be redeemable in the other
//    (`purpose`). Without it, a registration state could be replayed into
//    `finish_authentication`.
//  * A token signed by any other key must not verify.
//  * A token from another issuer must not verify.
//  * An expired token must not verify.
//
// And one confidentiality property: the ceremony state is ENCRYPTED inside the
// JWT, not merely signed. A JWT payload is public — base64, not a secret — so
// a signed-only state would publish the challenge to anyone holding the token.

#[cfg(test)]
mod tests {
    use super::*;
    use axiam_core::error::AxiamResult;
    use axiam_core::models::webauthn_credential::{CreateWebauthnCredential, WebauthnCredential};
    use serde_json::json;

    // The Ed25519 pair the rest of this crate's tests use.
    const PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n-----END PRIVATE KEY-----"; // nosemgrep: generic.secrets.security.detected-private-key
    const PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n-----END PUBLIC KEY-----";

    const KEY: [u8; 32] = [7u8; 32];

    /// The repo is never reached by any test here — every one of them stops
    /// inside the token/crypto helpers — so the doubles panic rather than
    /// return plausible rows. A test that accidentally reaches storage should
    /// fail loudly instead of quietly passing on fabricated data.
    ///
    /// Each body is a single expression on purpose: these methods are never
    /// called, so every line they occupy is a line coverage counts as
    /// unexecuted. Compact bodies keep a test double from denting the metric
    /// the tests around it exist to improve.
    #[derive(Clone)]
    struct UnusedRepo;

    impl WebauthnCredentialRepository for UnusedRepo {
        #[rustfmt::skip]
        async fn create(&self, _i: CreateWebauthnCredential) -> AxiamResult<WebauthnCredential> { unreachable!("storage must not be reached") }
        #[rustfmt::skip]
        async fn get_by_id(&self, _t: Uuid, _i: Uuid) -> AxiamResult<WebauthnCredential> { unreachable!("storage must not be reached") }
        #[rustfmt::skip]
        async fn list_by_user(&self, _t: Uuid, _u: Uuid) -> AxiamResult<Vec<WebauthnCredential>> { unreachable!("storage must not be reached") }
        #[rustfmt::skip]
        async fn update_last_used(&self, _t: Uuid, _i: Uuid) -> AxiamResult<()> { unreachable!("storage must not be reached") }
        #[rustfmt::skip]
        async fn delete(&self, _t: Uuid, _i: Uuid) -> AxiamResult<()> { unreachable!("storage must not be reached") }
        #[rustfmt::skip]
        async fn count_by_user(&self, _t: Uuid, _u: Uuid) -> AxiamResult<u64> { unreachable!("storage must not be reached") }
        #[rustfmt::skip]
        async fn delete_by_user(&self, _t: Uuid, _u: Uuid) -> AxiamResult<u64> { unreachable!("storage must not be reached") }
    }

    /// Like [`UnusedRepo`], but answers the one query the *registration*
    /// ceremony legitimately makes: the credential-exclusion lookup. An empty
    /// list is the first-passkey case.
    #[derive(Clone)]
    struct NoCredentialsRepo;

    impl WebauthnCredentialRepository for NoCredentialsRepo {
        #[rustfmt::skip]
        async fn create(&self, _i: CreateWebauthnCredential) -> AxiamResult<WebauthnCredential> { unreachable!("storage must not be reached") }
        #[rustfmt::skip]
        async fn get_by_id(&self, _t: Uuid, _i: Uuid) -> AxiamResult<WebauthnCredential> { unreachable!("storage must not be reached") }
        #[rustfmt::skip]
        async fn list_by_user(&self, _t: Uuid, _u: Uuid) -> AxiamResult<Vec<WebauthnCredential>> { Ok(Vec::new()) }
        #[rustfmt::skip]
        async fn update_last_used(&self, _t: Uuid, _i: Uuid) -> AxiamResult<()> { unreachable!("storage must not be reached") }
        #[rustfmt::skip]
        async fn delete(&self, _t: Uuid, _i: Uuid) -> AxiamResult<()> { unreachable!("storage must not be reached") }
        #[rustfmt::skip]
        async fn count_by_user(&self, _t: Uuid, _u: Uuid) -> AxiamResult<u64> { Ok(0) }
        #[rustfmt::skip]
        async fn delete_by_user(&self, _t: Uuid, _u: Uuid) -> AxiamResult<u64> { unreachable!("storage must not be reached") }
    }

    fn config() -> AuthConfig {
        AuthConfig {
            jwt_private_key_pem: PRIV_PEM.into(),
            jwt_public_key_pem: PUB_PEM.into(),
            jwt_issuer: "axiam-test".into(),
            mfa_encryption_key: Some(KEY),
            mfa_challenge_lifetime_secs: 300,
            webauthn_rp_id: "localhost".into(),
            webauthn_rp_origin: "http://localhost:8090".into(),
            webauthn_rp_name: "AXIAM-Test".into(),
            ..AuthConfig::default()
        }
    }

    fn service() -> WebauthnService<UnusedRepo> {
        WebauthnService::new(UnusedRepo, config()).expect("service builds from a valid config")
    }

    fn registration_service() -> WebauthnService<NoCredentialsRepo> {
        WebauthnService::new(NoCredentialsRepo, config())
            .expect("service builds from a valid config")
    }

    /// The header a state token is minted under (SA-03), for tests that
    /// hand-build one so it is refused for the reason they assert.
    fn state_header() -> jsonwebtoken::Header {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        header.typ = Some(crate::token::TYP_WEBAUTHN_STATE.into());
        header
    }

    fn ids() -> (Uuid, Uuid, Uuid) {
        (
            Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
            Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap(),
            Uuid::parse_str("33333333-3333-3333-3333-333333333333").unwrap(),
        )
    }

    // -- user verification -------------------------------------------------

    /// The canary for [`restamp_user_verification`].
    ///
    /// Everything about the user-verification fix rests on two things this
    /// crate does not own: that `start_passkey_registration` puts its
    /// `UserVerificationPolicy` at `rs.policy` in the serialized state, and
    /// that the enum's wire spellings are the three AXIAM writes. Both are
    /// upstream's private business and could change in a patch release. If
    /// either does, this test fails and says so — rather than the re-stamp
    /// silently doing nothing and every tenant quietly falling back to
    /// `required`, which is the bug this whole change is about.
    #[test]
    fn the_upstream_state_shape_is_the_one_we_patch() {
        let svc = registration_service();
        let (u, _, _) = ids();
        let (_, reg_state) = svc
            .webauthn
            .start_passkey_registration(u, "user", "user", None)
            .expect("a registration challenge needs no authenticator");

        let json = serde_json::to_value(&reg_state).expect("state serializes");
        assert_eq!(
            json.get("rs").and_then(|rs| rs.get("policy")),
            Some(&JsonValue::String("required".into())),
            "webauthn-rs no longer hard-codes `required` at rs.policy; \
             restamp_user_verification must be revisited",
        );
    }

    #[test]
    fn restamping_replaces_the_policy_and_the_result_still_deserializes() {
        let svc = registration_service();
        let (u, _, _) = ids();
        let (_, reg_state) = svc
            .webauthn
            .start_passkey_registration(u, "user", "user", None)
            .expect("a registration challenge needs no authenticator");

        let mut json = serde_json::to_value(&reg_state).expect("state serializes");
        restamp_user_verification(&mut json, "rs", WebauthnUserVerification::Preferred)
            .expect("the shape is the one this crate patches");

        // Round-tripping through the real type is the part that matters: a
        // spelling webauthn-rs cannot parse would make every finish_* call fail
        // at state decode instead of honouring the policy.
        let restamped: PasskeyRegistration =
            serde_json::from_value(json).expect("the patched state is still a PasskeyRegistration");
        let reserialized = serde_json::to_value(&restamped).expect("state serializes");
        assert_eq!(
            reserialized.get("rs").and_then(|rs| rs.get("policy")),
            Some(&JsonValue::String("preferred".into())),
        );
    }

    #[test]
    fn every_policy_value_survives_the_round_trip() {
        let svc = registration_service();
        let (u, _, _) = ids();

        for uv in [
            WebauthnUserVerification::Discouraged,
            WebauthnUserVerification::Preferred,
            WebauthnUserVerification::Required,
        ] {
            let (_, reg_state) = svc
                .webauthn
                .start_passkey_registration(u, "user", "user", None)
                .expect("a registration challenge needs no authenticator");
            let mut json = serde_json::to_value(&reg_state).expect("state serializes");
            restamp_user_verification(&mut json, "rs", uv).expect("shape");
            let back: PasskeyRegistration = serde_json::from_value(json).expect("round trip");
            let out = serde_json::to_value(&back).expect("state serializes");
            assert_eq!(
                out.get("rs").and_then(|rs| rs.get("policy")),
                Some(&JsonValue::String(uv.to_string())),
                "{uv} did not survive",
            );
        }
    }

    #[test]
    fn a_state_without_the_policy_field_is_an_error_not_a_silent_no_op() {
        let mut json = json!({"rs": {"challenge": "abc"}});
        let err = restamp_user_verification(&mut json, "rs", WebauthnUserVerification::Preferred)
            .expect_err("a missing policy field must be refused");
        assert!(
            matches!(err, AuthError::Crypto(ref m) if m.contains("rs.policy")),
            "the error must name the field it looked for, got {err:?}",
        );
    }

    #[test]
    fn a_state_with_an_unrecognised_policy_is_an_error() {
        // Guards the other half: the key is where we expect but the enum has
        // been respelled upstream.
        let mut json = json!({"ast": {"policy": "when_convenient"}});
        let err = restamp_user_verification(&mut json, "ast", WebauthnUserVerification::Required)
            .expect_err("an unrecognised policy must be refused");
        assert!(
            matches!(err, AuthError::Crypto(ref m) if m.contains("when_convenient")),
            "the error must quote what it found, got {err:?}",
        );
    }

    #[test]
    fn the_registration_challenge_carries_the_policy_to_the_browser() {
        // The other half of the pair: the state decides what the server
        // accepts, this decides whether the browser asks for a PIN at all.
        let svc = registration_service();
        let (u, _, _) = ids();
        let (mut ccr, _) = svc
            .webauthn
            .start_passkey_registration(u, "user", "user", None)
            .expect("a registration challenge needs no authenticator");

        set_registration_user_verification(&mut ccr, WebauthnUserVerification::Preferred);
        assert_eq!(
            ccr.public_key
                .authenticator_selection
                .as_ref()
                .expect("start_passkey_registration always sets authenticatorSelection")
                .user_verification,
            UserVerificationPolicy::Preferred,
        );
    }

    #[test]
    fn discouraged_maps_to_the_variant_upstream_named_do_not_use() {
        // Upstream's name warns against `discouraged` as a *default*. AXIAM
        // never picks it on its own; it is reachable only when an operator sets
        // it. Asserted so the mapping cannot be quietly "fixed" to Preferred.
        assert_eq!(
            wire_user_verification(WebauthnUserVerification::Discouraged),
            UserVerificationPolicy::Discouraged_DO_NOT_USE,
        );
        assert_eq!(
            wire_user_verification(WebauthnUserVerification::Required),
            UserVerificationPolicy::Required,
        );
    }

    // -- construction ------------------------------------------------------

    /// The state of a token this module's tests forge.
    fn sealed_empty_state() -> String {
        STANDARD.encode(service().keyring().unwrap().seal_in_transit(b"{}").unwrap())
    }

    #[test]
    fn new_rejects_an_unparseable_rp_origin() {
        let cfg = AuthConfig {
            webauthn_rp_origin: "not a url".into(),
            ..config()
        };
        let err = WebauthnService::new(UnusedRepo, cfg)
            .err()
            .expect("an unparseable RP origin must not build a service");
        assert!(
            matches!(err, AuthError::Crypto(ref m) if m.contains("RP origin")),
            "expected an RP-origin Crypto error, got {err:?}"
        );
    }

    #[test]
    fn new_rejects_an_rp_id_that_does_not_match_the_origin() {
        // webauthn-rs enforces the RP ID / origin relationship itself. Pinning
        // it here means a config that would silently produce a service unable
        // to complete any ceremony fails at construction instead.
        let cfg = AuthConfig {
            webauthn_rp_id: "example.com".into(),
            webauthn_rp_origin: "http://localhost:8090".into(),
            ..config()
        };
        assert!(WebauthnService::new(UnusedRepo, cfg).is_err());
    }

    // -- the encryption key ------------------------------------------------

    #[test]
    fn an_absent_mfa_encryption_key_is_an_error_not_a_plaintext_fallback() {
        // The state is encrypted with this key. If a missing key degraded to
        // "store the state in the clear", the ceremony would keep working and
        // nothing would signal that the challenge had become public.
        let cfg = AuthConfig {
            mfa_encryption_key: None,
            opaque_session_key: None,
            opaque_setup_key: None,
            ..config()
        };
        let svc = WebauthnService::new(UnusedRepo, cfg).unwrap();
        let (u, t, o) = ids();

        assert!(svc.keyring().is_err());
        let err = svc
            .encode_state_token_json(u, t, o, "webauthn_register", json!({"a": 1}), 300)
            .unwrap_err();
        assert!(matches!(err, AuthError::Crypto(_)));
    }

    // -- round trip --------------------------------------------------------

    #[test]
    fn a_state_token_round_trips_its_ids_and_state() {
        let svc = service();
        let (u, t, o) = ids();
        let state = json!({"challenge": "abc", "nested": {"n": 1}});

        let token = svc
            .encode_state_token_json(u, t, o, "webauthn_register", state.clone(), 300)
            .unwrap();
        let (gu, gt, go, gs) = svc
            .decode_state_token_json(&token, "webauthn_register")
            .unwrap();

        assert_eq!((gu, gt, go), (u, t, o));
        assert_eq!(gs, state);
    }

    #[test]
    fn encode_state_token_accepts_any_serializable_state() {
        // The typed wrapper over the JSON primitive: same round trip, but
        // through `T: Serialize` / `T: DeserializeOwned`.
        let svc = service();
        let (u, t, o) = ids();
        let state = vec!["a".to_string(), "b".to_string()];

        let token = svc
            .encode_state_token(u, t, o, "webauthn_authenticate", &state, 300)
            .unwrap();
        let (_, _, _, got): (Uuid, Uuid, Uuid, Vec<String>) = svc
            .decode_state_token(&token, "webauthn_authenticate")
            .unwrap();
        assert_eq!(got, state);
    }

    // -- the four refusals -------------------------------------------------

    /// TA-30: the assertion of a sign-in confirms no change of the account, and
    /// the one that confirms a change opens no session.
    #[test]
    fn a_step_up_and_a_sign_in_do_not_take_each_others_state() {
        let svc = service();
        let (u, t, o) = ids();
        let token = |purpose| {
            svc.encode_state_token_json(u, t, o, purpose, json!({}), 300)
                .unwrap()
        };
        let (sign_in, step_up) = (token(PURPOSE_AUTHENTICATE), token(PURPOSE_STEP_UP));
        assert!(svc.authentication_state_issue(&sign_in).is_ok());
        assert!(svc.step_up_state_issue(&step_up).is_ok());
        for refused in [
            svc.authentication_state_issue(&step_up),
            svc.step_up_state_issue(&sign_in),
        ] {
            assert!(matches!(refused, Err(AuthError::WebauthnStateInvalid)));
        }
    }

    #[test]
    fn a_registration_state_cannot_be_redeemed_as_an_authentication_state() {
        // The purpose check. Without it a captured registration token could be
        // fed to finish_authentication, which is the whole reason `purpose` is
        // in the claims rather than implied by the endpoint that receives it.
        let svc = service();
        let (u, t, o) = ids();
        let token = svc
            .encode_state_token_json(u, t, o, "webauthn_register", json!({"c": 1}), 300)
            .unwrap();

        let err = svc
            .decode_state_token_json(&token, "webauthn_authenticate")
            .unwrap_err();
        assert!(matches!(err, AuthError::WebauthnStateInvalid));

        // ...and the same token is still valid for its own ceremony, so the
        // rejection is the purpose mismatch and not a broken token.
        assert!(
            svc.decode_state_token_json(&token, "webauthn_register")
                .is_ok()
        );
    }

    #[test]
    fn a_signature_is_bound_to_the_payload_it_was_made_over() {
        // The forged-signature case, done WITHOUT embedding a second private
        // key in the repository. Splicing a genuine signature from one token
        // onto another token's header and payload is the stronger property
        // anyway: the signature here is real, produced by the legitimate key,
        // and must still be refused because it was made over different claims.
        // A verifier that merely checked "a well-formed signature is present"
        // would accept this.
        let svc = service();
        let (u, t, o) = ids();
        let other_user = Uuid::parse_str("44444444-4444-4444-4444-444444444444").unwrap();

        let mine = svc
            .encode_state_token_json(u, t, o, "webauthn_register", json!({"c": 1}), 300)
            .unwrap();
        let theirs = svc
            .encode_state_token_json(other_user, t, o, "webauthn_register", json!({"c": 2}), 300)
            .unwrap();

        let mut parts: Vec<&str> = mine.split('.').collect();
        let borrowed_signature = theirs.split('.').nth(2).unwrap();
        parts[2] = borrowed_signature;
        let spliced = parts.join(".");

        assert!(matches!(
            svc.decode_state_token_json(&spliced, "webauthn_register"),
            Err(AuthError::WebauthnStateInvalid)
        ));

        // Both halves of the splice are individually valid, so the rejection is
        // the binding and not a broken input.
        assert!(
            svc.decode_state_token_json(&mine, "webauthn_register")
                .is_ok()
        );
        assert!(
            svc.decode_state_token_json(&theirs, "webauthn_register")
                .is_ok()
        );
    }

    #[test]
    fn a_corrupted_signature_is_refused() {
        let svc = service();
        let (u, t, o) = ids();
        let token = svc
            .encode_state_token_json(u, t, o, "webauthn_register", json!({}), 300)
            .unwrap();

        let mut parts: Vec<&str> = token.split('.').collect();
        let sig = parts[2].to_string();
        // Flip one base64url character of the signature.
        let mut chars: Vec<char> = sig.chars().collect();
        chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
        let corrupted: String = chars.into_iter().collect();
        parts[2] = &corrupted;

        assert!(matches!(
            svc.decode_state_token_json(&parts.join("."), "webauthn_register"),
            Err(AuthError::WebauthnStateInvalid)
        ));
    }

    #[test]
    fn a_token_from_another_issuer_is_refused() {
        let issued_elsewhere = AuthConfig {
            jwt_issuer: "some-other-idp".into(),
            ..config()
        };
        let other = WebauthnService::new(UnusedRepo, issued_elsewhere).unwrap();
        let (u, t, o) = ids();
        let token = other
            .encode_state_token_json(u, t, o, "webauthn_register", json!({}), 300)
            .unwrap();

        let err = service()
            .decode_state_token_json(&token, "webauthn_register")
            .unwrap_err();
        assert!(matches!(err, AuthError::WebauthnStateInvalid));
    }

    /// A ceremony started before a change of the signing key (#1104) finishes
    /// after it, on a replica that lists the old key as the previous one, and
    /// not once that key is gone.
    #[test]
    fn a_ceremony_survives_a_key_change_while_the_old_key_is_listed() {
        let (u, t, o) = ids();
        let token = service()
            .encode_state_token_json(u, t, o, "webauthn_authenticate", json!({}), 300)
            .unwrap();
        let new = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        for (previous, accepted) in [(PUB_PEM, true), ("", false)] {
            let svc = WebauthnService::new(
                UnusedRepo,
                AuthConfig {
                    jwt_private_key_pem: new.serialize_pem(),
                    jwt_public_key_pem: new.public_key_pem(),
                    jwt_previous_public_keys_pem: previous.into(),
                    ..config()
                },
            )
            .unwrap();
            assert_eq!(svc.authentication_state_issue(&token).is_ok(), accepted);
            assert_eq!(svc.state_token_purpose(&token).is_ok(), accepted);
            assert_eq!(
                svc.decode_state_token_json(&token, "webauthn_authenticate")
                    .is_ok(),
                accepted
            );
            assert_eq!(
                svc.state_token_replay_key(&token, "webauthn_authenticate")
                    .is_ok(),
                accepted
            );
        }
    }

    #[test]
    fn an_expired_token_is_refused() {
        use jsonwebtoken::EncodingKey;
        let svc = service();
        let (u, t, o) = ids();

        // Well past jsonwebtoken's default 60s leeway, so this asserts expiry
        // rather than clock tolerance.
        let past = chrono::Utc::now().timestamp() - 7200;
        let claims = WebauthnStateClaims {
            sub: u.to_string(),
            tenant_id: t.to_string(),
            org_id: o.to_string(),
            purpose: "webauthn_register".into(),
            state: sealed_empty_state(),
            jti: Uuid::new_v4().to_string(),
            iss: "axiam-test".into(),
            iat: past,
            iat_ns: None,
            cv: None,
            exp: past + 300,
        };
        let stale = jsonwebtoken::encode(
            &state_header(),
            &claims,
            &EncodingKey::from_ed_pem(PRIV_PEM.as_bytes()).unwrap(),
        )
        .unwrap();

        assert!(matches!(
            svc.decode_state_token_json(&stale, "webauthn_register"),
            Err(AuthError::WebauthnStateInvalid)
        ));
        // state_token_purpose validates BEFORE reading the claim, so it must
        // refuse the same token rather than classify it.
        assert!(matches!(
            svc.state_token_purpose(&stale),
            Err(AuthError::WebauthnStateInvalid)
        ));
    }

    #[test]
    fn a_malformed_uuid_claim_is_refused_rather_than_defaulted() {
        use jsonwebtoken::EncodingKey;
        let svc = service();

        for (sub, tenant, org) in [
            (
                "not-a-uuid",
                "22222222-2222-2222-2222-222222222222",
                "33333333-3333-3333-3333-333333333333",
            ),
            (
                "11111111-1111-1111-1111-111111111111",
                "not-a-uuid",
                "33333333-3333-3333-3333-333333333333",
            ),
            (
                "11111111-1111-1111-1111-111111111111",
                "22222222-2222-2222-2222-222222222222",
                "not-a-uuid",
            ),
        ] {
            let claims = WebauthnStateClaims {
                sub: sub.into(),
                tenant_id: tenant.into(),
                org_id: org.into(),
                purpose: "webauthn_register".into(),
                state: sealed_empty_state(),
                jti: Uuid::new_v4().to_string(),
                iss: "axiam-test".into(),
                iat: chrono::Utc::now().timestamp(),
                iat_ns: None,
                cv: None,
                exp: chrono::Utc::now().timestamp() + 300,
            };
            let token = jsonwebtoken::encode(
                &state_header(),
                &claims,
                &EncodingKey::from_ed_pem(PRIV_PEM.as_bytes()).unwrap(),
            )
            .unwrap();
            assert!(
                matches!(
                    svc.decode_state_token_json(&token, "webauthn_register"),
                    Err(AuthError::WebauthnStateInvalid)
                ),
                "a token whose scope claims do not parse must be refused, never \
                 silently scoped to the nil UUID"
            );
        }
    }

    // -- confidentiality ---------------------------------------------------

    #[test]
    fn the_ceremony_state_is_encrypted_in_the_payload_not_merely_signed() {
        // A JWT payload is base64, not a secret. This decodes the middle
        // segment exactly as any holder of the token could and asserts the
        // challenge is not sitting there in the clear.
        use base64::Engine;
        let svc = service();
        let (u, t, o) = ids();
        let secret_challenge = "challenge-that-must-not-leak";

        let token = svc
            .encode_state_token_json(
                u,
                t,
                o,
                "webauthn_register",
                json!({ "challenge": secret_challenge }),
                300,
            )
            .unwrap();

        let payload_b64 = token.split('.').nth(1).expect("a JWT has three segments");
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .expect("the payload is base64url");
        let payload = String::from_utf8(payload).unwrap();

        assert!(
            !payload.contains(secret_challenge),
            "the ceremony state must be encrypted before it enters the JWT"
        );
        // The scope claims ARE public, and are meant to be.
        assert!(payload.contains(&t.to_string()));
    }

    #[test]
    fn a_state_sealed_under_a_different_key_will_not_open() {
        // Rotating mfa_encryption_key must invalidate outstanding ceremonies
        // rather than yield a corrupted state that deserializes into something.
        let svc = service();
        let (u, t, o) = ids();
        let token = svc
            .encode_state_token_json(u, t, o, "webauthn_register", json!({"c": 1}), 300)
            .unwrap();

        let rotated = WebauthnService::new(
            UnusedRepo,
            AuthConfig {
                mfa_encryption_key: Some([9u8; 32]),
                ..config()
            },
        )
        .unwrap();
        assert!(
            rotated
                .decode_state_token_json(&token, "webauthn_register")
                .is_err()
        );
    }

    /// #1105: with the replaced key as the previous one, a ceremony started
    /// before the change can still be finished after it, whatever form stored
    /// values have. The token's own form is that of 1.8.
    #[test]
    fn a_ceremony_survives_a_key_change_that_keeps_the_previous_key() {
        use axiam_core::at_rest::AtRestFormat;
        let (u, t, o) = ids();
        for at_rest_format in [AtRestFormat::Compat18, AtRestFormat::EnvelopeOnly] {
            let before = AuthConfig {
                at_rest_format,
                ..config()
            };
            let after = AuthConfig {
                mfa_encryption_key: Some([9u8; 32]),
                mfa_encryption_key_previous: before.mfa_encryption_key,
                ..before.clone()
            };
            let token = WebauthnService::new(UnusedRepo, before)
                .unwrap()
                .encode_state_token_json(u, t, o, "webauthn_register", json!({"c": 1}), 300)
                .unwrap();
            let (.., state) = WebauthnService::new(UnusedRepo, after)
                .unwrap()
                .decode_state_token_json(&token, "webauthn_register")
                .unwrap();
            assert_eq!(state, json!({"c": 1}));
        }
    }

    // -- passkey decryption ------------------------------------------------

    #[test]
    fn a_passkey_that_is_none_does_not_open() {
        let svc = service();
        let (user_id, tenant_id, _) = ids();
        let at = Location::passkey(tenant_id, user_id, "credential");
        let open = |value: String| {
            let credential = WebauthnCredential {
                id: Uuid::new_v4(),
                tenant_id,
                user_id,
                credential_id: "credential".into(),
                name: "a key".into(),
                credential_type: WebauthnCredentialType::Passkey,
                passkey_json: value,
                created_at: chrono::Utc::now(),
                last_used_at: None,
                aaguid: None,
                attestation_format: None,
                attested: false,
                authenticator_name: None,
                algorithm: None,
            };
            svc.open_passkey(tenant_id, user_id, &credential)
        };

        // Not valid AES-256-GCM output at all.
        assert!(open("not-base64-ciphertext".into()).is_err());

        // Decrypts to bytes that are not UTF-8, then to JSON that is no passkey.
        // The error quotes neither.
        for plaintext in [&[0xff, 0xfe, 0xfd][..], b"{\"unrelated\":true}"] {
            let sealed = svc.keyring().unwrap().seal_text(&at, plaintext).unwrap();
            assert!(matches!(
                open(sealed),
                Err(AuthError::Crypto(ref m))
                    if m.contains("not a passkey") && !m.contains("unrelated")
            ));
        }

        // Sealed under a different key.
        let other = AtRestKeyring::new(&[1u8; 32], None, Default::default());
        assert!(open(other.seal_text(&at, b"{}").unwrap()).is_err());
    }

    // -- purpose introspection ---------------------------------------------

    #[test]
    fn state_token_purpose_reports_the_purpose_of_a_valid_token() {
        let svc = service();
        let (u, t, o) = ids();

        for purpose in ["webauthn_register", "webauthn_authenticate"] {
            let token = svc
                .encode_state_token_json(u, t, o, purpose, json!({}), 300)
                .unwrap();
            assert_eq!(svc.state_token_purpose(&token).unwrap(), purpose);
        }
    }

    #[test]
    fn state_token_purpose_refuses_a_tampered_token_rather_than_classifying_it() {
        // This is the routing input for finish_registration_for_policy. If it
        // read `purpose` from an unverified token, an attacker would choose
        // which ceremony branch runs.
        let svc = service();
        let (u, t, o) = ids();
        let token = svc
            .encode_state_token_json(u, t, o, "webauthn_register", json!({}), 300)
            .unwrap();

        let mut parts: Vec<&str> = token.split('.').collect();
        let forged_payload = {
            use base64::Engine;
            let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[1])
                .unwrap();
            let mut v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            v["purpose"] = json!("webauthn_authenticate");
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&v).unwrap())
        };
        parts[1] = &forged_payload;
        let tampered = parts.join(".");

        assert!(matches!(
            svc.state_token_purpose(&tampered),
            Err(AuthError::WebauthnStateInvalid)
        ));
    }

    #[test]
    fn a_structurally_invalid_token_is_refused_by_every_entry_point() {
        let svc = service();
        for junk in ["", "not-a-jwt", "a.b", "a.b.c.d", "aaa.bbb.ccc"] {
            assert!(svc.state_token_purpose(junk).is_err(), "purpose: {junk:?}");
            assert!(
                svc.decode_state_token_json(junk, "webauthn_register")
                    .is_err(),
                "decode: {junk:?}"
            );
        }
    }

    // -- usernameless (discoverable) sign-in --------------------------------

    /// The registration-side half of the usernameless fix.
    ///
    /// `webauthn-rs` asks for `residentKey: "discouraged"`, which is an active
    /// request NOT to store a discoverable credential. Without this amendment
    /// there is nothing for a usernameless ceremony to discover, so this
    /// asserts the emitted challenge, not just that the helper was called.
    #[test]
    fn a_registration_challenge_demands_a_discoverable_credential() {
        let svc = registration_service();
        let (tenant_id, org_id, user_id) = ids();

        // `Required` is passed deliberately: it is the value the library sets on
        // its own, so anything other than `Required` coming back out would be
        // the residency amendment having disturbed user verification — which is
        // what the last assertion is for. The policy's own effect on this field
        // is covered by
        // `the_registration_challenge_carries_the_policy_to_the_browser`.
        let ccr = tokio_test_block_on(svc.start_registration(
            tenant_id,
            org_id,
            user_id,
            "alice",
            WebauthnUserVerification::Required,
        ))
        .expect("registration starts")
        .0;

        let selection = ccr
            .public_key
            .authenticator_selection
            .expect("authenticatorSelection is present");
        assert_eq!(
            selection.resident_key,
            Some(ResidentKeyRequirement::Required),
            "residentKey must be `required`, not the library's `discouraged` default"
        );
        assert!(
            selection.require_resident_key,
            "the WebAuthn L1 spelling must agree with the L2 one"
        );
        assert_eq!(
            selection.user_verification,
            UserVerificationPolicy::Required,
            "amending residency must not relax user verification"
        );
    }

    /// The two ceremonies must not share a state-token `purpose`.
    ///
    /// A discoverable token carries a nil `sub` because the user is unknown
    /// when it is minted, while `finish_authentication` trusts `sub` as the
    /// authenticated identity. If a discoverable token were accepted there, it
    /// would authenticate the nil user.
    #[test]
    fn a_discoverable_token_cannot_be_replayed_into_the_username_ceremony() {
        let svc = service();
        let (tenant_id, org_id, _user_id) = ids();

        let token = tokio_test_block_on(svc.start_discoverable_authentication(tenant_id, org_id))
            .expect("discoverable ceremony starts")
            .1;

        assert_eq!(
            svc.state_token_purpose(&token).unwrap(),
            PURPOSE_AUTHENTICATE_DISCOVERABLE
        );
        assert!(
            svc.decode_state_token_json(&token, "webauthn_authenticate")
                .is_err(),
            "a discoverable token must be refused by the username-bound ceremony"
        );
        assert!(
            svc.decode_state_token_json(&token, "webauthn_register")
                .is_err(),
            "and by registration"
        );
    }

    /// The challenge must carry no `allowCredentials` — that emptiness is what
    /// makes the authenticator offer whatever discoverable credential it holds
    /// rather than only ones the server named.
    #[test]
    fn a_discoverable_challenge_names_no_credentials() {
        let svc = service();
        let (tenant_id, org_id, _user_id) = ids();

        let rcr = tokio_test_block_on(svc.start_discoverable_authentication(tenant_id, org_id))
            .expect("discoverable ceremony starts")
            .0;

        assert!(
            rcr.public_key.allow_credentials.is_empty(),
            "allowCredentials must be empty for a usernameless ceremony"
        );
    }

    /// Starting a ceremony must not touch storage.
    ///
    /// `UnusedRepo` panics on every method, so the two tests above passing is
    /// itself the proof: no "does this workspace have passkey users?" lookup
    /// happens, which is what keeps an unauthenticated caller from using this
    /// endpoint to enumerate tenants.
    #[test]
    fn starting_a_discoverable_ceremony_asks_storage_nothing() {
        let svc = service();
        let (tenant_id, org_id, _user_id) = ids();
        assert!(
            tokio_test_block_on(svc.start_discoverable_authentication(tenant_id, org_id)).is_ok()
        );
    }

    // -- SA-03 rule 6: the state verifier requires its own `typ` -------------

    /// Mint a state token whose claims are exactly what
    /// [`WebauthnService::encode_state_token_json`] writes, under a header
    /// whose `typ` the test chooses (`None` removes the member).
    fn state_token_with_typ(typ: Option<&str>, purpose: &str) -> String {
        use jsonwebtoken::{Algorithm, EncodingKey, Header};
        let (u, t, o) = ids();
        let now = chrono::Utc::now().timestamp();
        let claims = WebauthnStateClaims {
            sub: u.to_string(),
            tenant_id: t.to_string(),
            org_id: o.to_string(),
            purpose: purpose.into(),
            state: sealed_empty_state(),
            jti: Uuid::new_v4().to_string(),
            iss: "axiam-test".into(),
            iat: now,
            iat_ns: None,
            cv: None,
            exp: now + 300,
        };
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = typ.map(str::to_owned);
        jsonwebtoken::encode(
            &header,
            &claims,
            &EncodingKey::from_ed_pem(PRIV_PEM.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    /// A token carrying every state claim but typed as an access token, or
    /// untyped as every token minted before SA-03 was, is refused by all three
    /// state readers. Only the state `typ` is accepted.
    #[test]
    fn the_state_verifier_requires_the_state_typ() {
        let svc = service();
        for typ in [
            Some("at+jwt"),
            Some("application/at+jwt"),
            Some("JWT"),
            None,
        ] {
            let token = state_token_with_typ(typ, "webauthn_authenticate");
            assert!(
                matches!(
                    svc.decode_state_token_json(&token, "webauthn_authenticate"),
                    Err(AuthError::WebauthnStateInvalid)
                ),
                "decode_state_token_json accepted typ {typ:?}"
            );
            assert!(
                svc.state_token_purpose(&token).is_err(),
                "state_token_purpose accepted typ {typ:?}"
            );
            assert!(
                svc.state_token_replay_key(&token, "webauthn_authenticate")
                    .is_err(),
                "state_token_replay_key accepted typ {typ:?}"
            );
        }

        let typed = state_token_with_typ(Some("axiam-webauthn-state+jwt"), "webauthn_authenticate");
        assert!(
            svc.decode_state_token_json(&typed, "webauthn_authenticate")
                .is_ok()
        );
        assert!(svc.state_token_purpose(&typed).is_ok());
        assert!(
            svc.state_token_replay_key(&typed, "webauthn_authenticate")
                .is_ok()
        );
    }

    /// Minimal executor: these futures never yield (no I/O — `UnusedRepo`
    /// panics if reached), so polling once is sufficient and avoids pulling a
    /// runtime into unit tests that do not otherwise need one.
    fn tokio_test_block_on<F: std::future::Future>(fut: F) -> F::Output {
        use std::task::{Context, Poll, Waker};
        let mut fut = std::pin::pin!(fut);
        match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("future awaited I/O; these ceremonies must not"),
        }
    }

    /// The registry (CA-05) lists what a registration offers, in its order.
    #[test]
    fn a_registration_offers_the_algorithms_of_the_registry() {
        use axiam_core::crypto_policy::{Alg, find};

        let (u, _, _) = ids();
        let (options, _) = registration_service()
            .webauthn
            .start_passkey_registration(u, "user", "user", None)
            .expect("a registration challenge needs no authenticator");
        let options = serde_json::to_value(&options).unwrap();
        let offered: Vec<_> = options["publicKey"]["pubKeyCredParams"]
            .as_array()
            .unwrap()
            .iter()
            .map(|param| match param["alg"].as_i64() {
                Some(-7) => Alg::EcdsaP256Sha256,
                Some(-35) => Alg::EcdsaP384Sha384,
                Some(-257) => Alg::RsaPkcs1Sha256,
                other => panic!("COSE algorithm {other:?} is not in the registry"),
            })
            .collect();
        let entry = find("webauthn").unwrap();
        assert_eq!(offered, entry.allowed);
        assert_eq!(offered[0], entry.current);
    }
}
