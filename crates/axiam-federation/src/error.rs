//! Error types for federation operations (OIDC and SAML).

/// Errors that can occur during federation operations.
#[derive(Debug, thiserror::Error)]
pub enum FederationError {
    #[error("Federation config not found: {0}")]
    ConfigNotFound(String),

    #[error("Federation config is disabled")]
    ConfigDisabled,

    #[error("Federation config is incomplete (missing required credentials)")]
    ConfigIncomplete,

    #[error("Protocol mismatch: {0}")]
    ProtocolMismatch(String),

    #[error("Invalid metadata URL: {0}")]
    InvalidMetadataUrl(String),

    #[error("OIDC discovery failed: {0}")]
    DiscoveryFailed(String),

    #[error("Token exchange failed: {0}")]
    TokenExchangeFailed(String),

    #[error("ID token validation failed: {0}")]
    IdTokenValidationFailed(String),

    #[error("SAML metadata fetch/parse failed: {0}")]
    SamlMetadataFailed(String),

    #[error("SAML response validation failed: {0}")]
    SamlResponseFailed(String),

    #[error("User provisioning failed: {0}")]
    ProvisioningFailed(String),

    /// The hash gate stayed busy, so no account was written: a `503`.
    #[error("{0}")]
    Overloaded(String),

    /// Provisioning a first-time federated user collided with an existing
    /// account's username or email (a UNIQUE violation). Kept apart from
    /// [`Self::ProvisioningFailed`] so native sign-in can refuse it as a token
    /// problem rather than a server error (F4-W2-10); the browser callbacks
    /// map it to a `409` with [`UNLINKED_ACCOUNT_MESSAGE`] (U-2a).
    #[error("User provisioning failed: {reason}")]
    ProvisioningConflict {
        /// For the log.
        reason: String,
        /// Whom the browser callbacks may offer to link the provider to
        /// (LINK-AT-SIGN-IN). Every other caller ignores it.
        candidate: Option<Box<LinkCandidate>>,
    },

    // ------------------------------------------------------------------
    // JWKS / signature verification errors (plan 04-02)
    // ------------------------------------------------------------------
    /// JWKS endpoint returned an error or was unreachable (and no valid
    /// stale-while-revalidate cache entry exists).
    #[error("JWKS fetch failed: {0}")]
    JwksFetchFailed(String),

    /// The JWT header contained a `kid` not found in the JWKS (after
    /// rate-limited forced refetch).
    #[error("Unknown key id (kid) in ID token — key not in JWKS")]
    JwksKidUnknown,

    /// JWT signature verification failed.
    #[error("JWT signature invalid")]
    JwtSignatureInvalid,

    /// A required JWT claim was missing or did not match the expected value
    /// (iss, aud, exp, nonce, etc.).
    #[error("JWT claim rejected: {0}")]
    JwtClaimRejected(String),

    /// The JWT algorithm is not in the per-config allow-list, or is "none"
    /// (always rejected at code level regardless of configuration).
    #[error("Algorithm not allowed: {0}")]
    AlgorithmNotAllowed(String),

    // ------------------------------------------------------------------
    // Crypto error (plan 04-02 secrets module)
    // ------------------------------------------------------------------
    #[error("Cryptography error: {0}")]
    CryptoError(String),

    #[error("Internal error: {0}")]
    Internal(String),

    // ------------------------------------------------------------------
    // SAML XML signature / replay errors (plan 04-03)
    // ------------------------------------------------------------------
    /// The IdP signing certificate PEM is invalid (rejected at upload or at
    /// verify time if a stored cert becomes corrupt).
    #[error("Invalid IdP certificate: {0}")]
    InvalidIdpCert(String),

    /// The SAML XML signature is missing, structurally invalid, or does not
    /// verify against the configured IdP certificate.
    #[error("SAML signature invalid: {0}")]
    SamlSignatureInvalid(String),

    /// A SAML assertion with this ID has already been consumed by this tenant
    /// (replay attack detected).
    #[error("Assertion replay detected")]
    AssertionReplay,

    // ------------------------------------------------------------------
    // Login-provider errors
    // ------------------------------------------------------------------
    /// The stored configuration cannot be used as written — a missing OAuth2
    /// endpoint, a malformed Apple identifier, an unusable signing key, or a
    /// templated issuer with no accepted tenants.
    ///
    /// Distinct from [`FederationError::ConfigIncomplete`], which says only
    /// that credentials are absent: this one carries *which* part is wrong, so
    /// the operator is not left comparing their form against an IdP error page.
    #[error("Federation config is invalid: {0}")]
    ConfigInvalid(String),

    /// The provider returned no email address it affirmatively marks verified.
    ///
    /// Refused rather than provisioned. AXIAM keys account recovery,
    /// verification and administrative notification on the address; adopting an
    /// unverified one is account takeover by whoever typed it into the provider
    /// first, and provisioning without one produces an account that cannot
    /// recover itself and an operator a user row that looks real. See
    /// `claude_dev/federation-sso-login-design.md` §5.3.
    #[error(
        "the identity provider returned no verified email address; \
         AXIAM will not adopt an unverified address as an identity"
    )]
    UnverifiedExternalEmail,

    /// The userinfo endpoint answered, but not with something that identifies
    /// anyone — no subject could be mapped out of it.
    #[error("userinfo response did not identify a subject: {0}")]
    UserinfoUnusable(String),

    /// The ID token's `tid` names an external IdP tenant this config does not
    /// accept (templated-issuer path).
    #[error(
        "the identity provider tenant that issued this token is not accepted by this configuration"
    )]
    IssuerTenantNotAllowed,

    /// The tenant the sign-in is for does not admit its principals (SA-13):
    /// the provider's answer verified, but the tenant is suspended.
    ///
    /// Raised by the browser callbacks after the upstream token or assertion
    /// has verified and before any user or federation link is written (#877),
    /// so only a caller the provider has just authenticated learns it; maps to
    /// [`axiam_core::error::AxiamError::TenantSuspended`] (`403`).
    #[error("tenant is suspended")]
    TenantSuspended,

    /// The tenant the sign-in is for no longer exists: it was deleted after
    /// the login began, while the user was at the provider (SB-03, C3).
    ///
    /// Raised where [`Self::TenantSuspended`] is. Maps to the uniform `401`
    /// the callback gives for a login state whose tenant does not resolve —
    /// [`axiam_core::error::AxiamError::AuthenticationFailed`] with
    /// `"invalid federation request"` — so a deleted tenant answers as one
    /// that never existed, and is not reported as a server error.
    #[error("invalid federation request")]
    TenantGone,

    /// A reactor refused the account this sign-in would create, on
    /// `user.pre_create` or `login.post_auth` (PC-1). Nothing was written.
    /// Maps to the refusal it carries, the one every reactor-refused sign-in
    /// gets.
    #[error("a reactor refused the sign-in")]
    SignInRefused(axiam_core::error::AxiamError),
}

impl From<FederationError> for axiam_core::error::AxiamError {
    fn from(err: FederationError) -> Self {
        match err {
            FederationError::ConfigNotFound(id) => axiam_core::error::AxiamError::NotFound {
                entity: "federation_config".into(),
                id,
            },
            FederationError::ConfigDisabled
            | FederationError::ProtocolMismatch(_)
            | FederationError::InvalidMetadataUrl(_) => axiam_core::error::AxiamError::Validation {
                message: err.to_string(),
            },
            FederationError::IdTokenValidationFailed(reason)
            | FederationError::SamlResponseFailed(reason) => {
                axiam_core::error::AxiamError::AuthenticationFailed { reason }
            }
            // OIDC signature / claim errors → 401
            FederationError::JwtSignatureInvalid
            | FederationError::JwtClaimRejected(_)
            | FederationError::AlgorithmNotAllowed(_)
            | FederationError::JwksKidUnknown => {
                axiam_core::error::AxiamError::AuthenticationFailed {
                    reason: err.to_string(),
                }
            }
            // SAML signature / replay errors → 401
            FederationError::SamlSignatureInvalid(reason) => {
                axiam_core::error::AxiamError::AuthenticationFailed { reason }
            }
            FederationError::AssertionReplay => {
                axiam_core::error::AxiamError::AuthenticationFailed {
                    reason: "assertion replay".into(),
                }
            }
            // IdP cert validation error → admin-facing 400 (Validation)
            FederationError::InvalidIdpCert(msg) => {
                axiam_core::error::AxiamError::Validation { message: msg }
            }
            // A config the operator has to fix → 400, with the reason. These
            // are not authentication failures: nothing about the end user is
            // wrong, and telling them "invalid credentials" would send the
            // wrong person looking.
            FederationError::ConfigInvalid(msg) => {
                axiam_core::error::AxiamError::Validation { message: msg }
            }
            // Refusals that ARE about this sign-in attempt → 401. The
            // unverified-email message is deliberately specific: a user who
            // cannot sign in with GitHub needs to be told to verify their
            // GitHub email, not to try a different password.
            FederationError::UnverifiedExternalEmail
            | FederationError::IssuerTenantNotAllowed
            | FederationError::UserinfoUnusable(_) => {
                axiam_core::error::AxiamError::AuthenticationFailed {
                    reason: err.to_string(),
                }
            }
            // CQ-B23: upstream-IdP failures (discovery fetch/parse, token
            // exchange, JWKS fetch) are NOT our bug — the local server did
            // nothing wrong, but the external IdP is unreachable, timed out,
            // misconfigured, or returned a malformed/erroring response.
            // Mapping these to the generic `Internal` (500) catch-all
            // mislabels an upstream dependency failure as a server bug.
            // `AxiamError` has no dedicated 502 Bad Gateway variant; the
            // closest existing variant is `ServiceUnavailable` (503), which
            // — like a 502 — signals "an upstream dependency failed" rather
            // than "the server itself is broken", so it is used here instead
            // of inventing a new status/variant.
            FederationError::DiscoveryFailed(msg)
            | FederationError::TokenExchangeFailed(msg)
            | FederationError::JwksFetchFailed(msg)
            | FederationError::Overloaded(msg) => {
                axiam_core::error::AxiamError::ServiceUnavailable(msg)
            }
            // The refusal the session step gives, so the answer does not
            // depend on which of the two checks saw the suspension first.
            FederationError::TenantSuspended => axiam_core::error::AxiamError::TenantSuspended,
            FederationError::SignInRefused(refusal) => refusal,
            FederationError::TenantGone => axiam_core::error::AxiamError::AuthenticationFailed {
                reason: "invalid federation request".into(),
            },
            // A first sign-in whose verified email (or mapped username) is
            // already another account's. The person has a way forward, so this
            // is a 409 they can act on, not a 500 (U-2a). The text is fixed:
            // it names neither the address nor the account, and it is only
            // reachable after the provider authenticated the caller and
            // vouched for the email, so it tells them nothing about an address
            // they have not proven control of.
            FederationError::ProvisioningConflict { .. } => {
                axiam_core::error::AxiamError::Conflict {
                    reason: UNLINKED_ACCOUNT_MESSAGE.into(),
                }
            }
            other => axiam_core::error::AxiamError::Internal(other.to_string()),
        }
    }
}

/// A verified external identity whose address already has an account
/// (LINK-AT-SIGN-IN).
///
/// The address only says which account to **ask for**: a provider may assert
/// one it never verified. The identity is linked by nothing less than that
/// account's own sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkCandidate {
    /// The account that holds the address.
    pub target_user_id: uuid::Uuid,
    /// The identity's subject at the provider.
    pub external_subject: String,
    /// The address, as the provider reported it.
    pub email: String,
    /// The provider's name for the person: the display name, else the user
    /// name. `None` when it gave neither, or only the address again.
    pub display_name: Option<String>,
}

/// What a person is told when the address the provider reported already belongs
/// to a local account that is not linked to that provider.
///
/// The browser callbacks answer it together with an offer to link the provider
/// (LINK-AT-SIGN-IN), for a client that does not use the offer; native sign-in
/// and token exchange have answers of their own.
pub const UNLINKED_ACCOUNT_MESSAGE: &str = "This account is not linked to this identity provider. \
     Sign in with your password and link it from your profile, or ask your administrator.";
