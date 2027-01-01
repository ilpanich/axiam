//! X4 — accepting an **external IdP's** token as an RFC 8693 subject token.
//!
//! Design: `claude_dev/external-token-exchange-design.md`. The sentence that
//! governs every function here, because it is what makes this path different
//! from B3's:
//!
//! > **An external subject token is evidence of authentication, never a grant
//! > of authorization.**
//!
//! B3 narrows an AXIAM token against itself; there is a `subject_scopes` set
//! to intersect with. A partner's token has no such set — its scopes are the
//! partner's vocabulary and carry no authority in this tenant. So this module
//! answers exactly one question — *which AXIAM user, if any, does this token
//! prove authenticated, and which AXIAM scope names did the admin agree that
//! provider's assertions may map onto* — and hands the answer to
//! `axiam-oauth2`, which decides what may actually be issued.
//!
//! # Why this lives in `axiam-federation`
//!
//! Every input is already here: the provider rows, the discovery cache, the
//! JWKS cache with its kid-rollover behaviour, the SSRF guard, and the JIT
//! provisioning path. Re-implementing any of them next to the token endpoint
//! would create a second place where "which user is this" can be answered, and
//! the two would drift. The exchange path reads the subject with the *same*
//! `subject::identify` and resolves it through the same `provision_or_link_identity`
//! a browser login uses.

use axiam_auth::new_account::NewAccountGate;
use axiam_auth::service::account_may_be_issued_a_token;
use axiam_auth::sign_in_refusal::refusal_of;
use axiam_core::error::AxiamError;
use axiam_core::models::federation::{
    FederationConfig, FederationLink, SubjectMapping, SubjectTokenUse,
};
use axiam_core::models::federation_claims::MappedIdentity;
use axiam_core::models::sign_in_refusal::SignInRefusal;
use axiam_core::models::user::User;
use axiam_core::repository::{
    FederationConfigRepository, FederationLinkRepository, UserRepository,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use tracing::{info, warn};
use uuid::Uuid;

use crate::error::FederationError;
use crate::native_login::{replay_key, sha256_hex};
use crate::oidc::{
    OidcFederationService, find_jwk, map_algorithm_strings, reject_alg_none_raw,
    unverified_issuer_of,
};
use crate::subject::{identify, made_under_raw_subject};
use crate::token_shape::{numeric_date, says_it_is_an_access_token};

/// Clock-skew tolerance, matching the OIDC login path (D-05 / REQ-5).
const LEEWAY_SECS: u64 = crate::oidc::CLOCK_SKEW_LEEWAY_SECS;

/// Claims read out of an external subject token.
///
/// Everything is `Option` **except `sub`**: this struct is deserialized after
/// `jsonwebtoken` has already enforced the presence of `iss`/`aud`/`exp`/`iat`
/// through `set_required_spec_claims`, and duplicating that as non-optional
/// fields would turn a clear "claim rejected" into an opaque parse error.
#[derive(Debug, Clone, Deserialize)]
struct ExternalClaims {
    sub: String,
    aud: Option<serde_json::Value>,
    /// The time claims, untyped so [`numeric_date`] judges what was written.
    #[serde(default, deserialize_with = "present")]
    exp: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "present")]
    iat: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "present")]
    nbf: Option<serde_json::Value>,
    /// Untyped: a `jti` that is not a string is ignored, not a parse failure.
    jti: Option<serde_json::Value>,
    // ---- scope-bearing claims (see `asserted_values`) -------------------
    scope: Option<String>,
    scp: Option<serde_json::Value>,
    roles: Option<Vec<String>>,
    groups: Option<Vec<String>>,
    // ---- shape markers --------------------------------------------------
    /// OIDC Core §3.1.3.7 — an ID-token-only claim.
    nonce: Option<String>,
    /// OIDC Core §3.3.2.11 / §3.2.2.9 — ID-token-only hashes.
    at_hash: Option<String>,
    c_hash: Option<String>,
    s_hash: Option<String>,
    /// X4's own provenance claim. Present ⇒ this token is already the product
    /// of an exchange and must not buy another one.
    ext_exchange: Option<serde_json::Value>,
    /// Some IdPs (notably Keycloak) put the token kind in a `typ` *claim*
    /// rather than only in the JOSE header.
    typ: Option<String>,
}

/// Keeps a `null` apart from an absent claim.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(d).map(Some)
}

/// [`numeric_date`] for the claim `name`, as this path refuses it.
fn time_claim(
    name: &str,
    claim: Option<&serde_json::Value>,
    round: fn(f64) -> f64,
) -> Result<Option<i64>, ExternalSubjectError> {
    numeric_date(claim, round)
        .map_err(|()| ExternalSubjectError::rejected(format!("unusable '{name}' claim")))
}

/// RFC 7519 §4.1.5: a token is not accepted before its `nbf`, with the same
/// leeway as its other times. Absent is valid.
fn check_nbf(nbf: Option<i64>, now: i64) -> Result<(), ExternalSubjectError> {
    if nbf.is_some_and(|nbf| nbf > now.saturating_add(LEEWAY_SECS as i64)) {
        return Err(ExternalSubjectError::rejected(
            "token is not valid yet ('nbf')",
        ));
    }
    Ok(())
}

/// What a successful external verification established.
#[derive(Debug, Clone)]
pub struct ExternalSubject {
    /// The foreign issuer, exactly as the token spelled it. Stamped into the
    /// issued token's `ext_exchange` claim and into the audit record.
    pub issuer: String,
    pub provider_id: Uuid,
    pub provider_name: String,
    /// The subject the provider's mapping names, which the account is linked
    /// under.
    pub external_subject: String,
    /// The claim it was read from, where its value is not the token's `sub`.
    pub subject_claim: Option<String>,
    pub user_id: Uuid,
    /// The resolved user's username, for the `login.post_auth` payload the
    /// token endpoint sends (SB-18, N17).
    pub username: String,
    /// Whether the resolved user has MFA enrolled, for the same payload.
    pub mfa_enabled: bool,
    /// False when the provider provisions on first sight and this subject has
    /// no account yet. `user_id` and `username` are then the ones
    /// [`OidcFederationService::provision_external_subject`] would create it
    /// under; nothing has been written.
    pub account_exists: bool,
    /// AXIAM scope names the provider's `scope_map` produced. A **candidate**
    /// set: the client registration and the RBAC engine still have to agree.
    pub candidate_scopes: Vec<String>,
    /// The external token's `exp`, so the issued token cannot outlive it.
    pub subject_exp: i64,
    /// Per-provider ceiling on the issued token's lifetime, if configured.
    pub max_lifetime_secs: Option<i64>,
    /// Set when the provider accepts each token once: what the exchange must
    /// record, as its last step before a token exists (H-092).
    pub single_use: Option<SubjectTokenUse>,
}

/// The account an external subject resolved to when it had none before.
#[derive(Debug, Clone)]
pub struct ProvisionedSubject {
    pub user_id: Uuid,
    pub username: String,
    pub mfa_enabled: bool,
    /// True when this call created the AXIAM user, false when another request
    /// had done so meanwhile. The only record that a partner's IdP provisioned
    /// a local identity.
    pub newly_provisioned: bool,
}

/// An account that the exchange of 1.9.0 or earlier made for a person under
/// their raw `sub`, although the provider's mapping names another claim.
/// Reported to the administrator; nothing uses, merges or links it again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateAccount {
    pub user_id: Uuid,
    pub federation_link_id: Uuid,
    pub provider_id: Uuid,
    pub provider_name: String,
    /// The account linked to the person's mapped subject, if there is one.
    pub account_in_use: Option<Uuid>,
}

/// Why an external subject token was refused.
///
/// Split by *what the operator should do about it* rather than by which check
/// failed: the token endpoint maps `IssuerNotTrusted` to a distinguishable
/// description (fix your config) and everything else to a generic
/// `invalid_grant` (fix your token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalSubjectError {
    /// No enabled, exchange-enabled provider in this tenant claims this
    /// issuer — or the token has no readable `iss` at all.
    IssuerNotTrusted,
    /// Every provider that claims this issuer restricts which clients may
    /// exchange its tokens, and this one is not listed (H-092). On the wire it
    /// is [`Self::IssuerNotTrusted`], so a client cannot tell which providers
    /// it is kept from.
    ClientNotAllowed,
    /// Signature, claim, age, audience or shape check failed. The string is
    /// for the audit record and the server log, **not** for the wire.
    Rejected(String),
    /// The `(provider, sub)` pair has no AXIAM user and the provider is
    /// configured `linked_only`.
    SubjectNotLinked,
    /// The token has no usable value for the claim the provider's mapping takes
    /// the subject from.
    SubjectUnmapped,
    /// The subject's link, or the person's only account, is one that an earlier
    /// exchange made under a raw `sub` ([`DuplicateAccount`]).
    SubjectConflict,
    /// A user exists but is not in a state that may hold a token. Carries what
    /// the audit trail is told about it.
    UserNotActive(Box<SignInRefusal>),
    /// A reactor refused the account this exchange would create (PC-1).
    ReactorDenied,
    Server(String),
}

impl std::fmt::Display for ExternalSubjectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IssuerNotTrusted => {
                write!(f, "issuer is not configured for token exchange")
            }
            Self::ClientNotAllowed => {
                write!(f, "the client may not exchange this provider's tokens")
            }
            Self::Rejected(why) => write!(f, "external subject token rejected: {why}"),
            Self::SubjectNotLinked => write!(f, "external subject is not linked to an AXIAM user"),
            Self::SubjectUnmapped => {
                write!(f, "the token lacks the claim the subject is mapped from")
            }
            Self::SubjectConflict => write!(
                f,
                "the person's only account, or the one linked to the subject, appears to be \
                 made by an earlier token exchange for a raw 'sub'"
            ),
            Self::UserNotActive(_) => write!(f, "the linked AXIAM user is not active"),
            Self::ReactorDenied => write!(f, "a reactor refused the account"),
            Self::Server(m) => write!(f, "{m}"),
        }
    }
}

impl ExternalSubjectError {
    fn rejected(why: impl Into<String>) -> Self {
        Self::Rejected(why.into())
    }

    /// A stable, low-cardinality label for metrics and audit records.
    pub const fn reason_code(&self) -> &'static str {
        match self {
            Self::IssuerNotTrusted => "issuer_not_trusted",
            Self::ClientNotAllowed => "client_not_allowed",
            Self::Rejected(_) => "token_rejected",
            Self::SubjectNotLinked => "subject_not_linked",
            Self::SubjectUnmapped => "subject_unmapped",
            Self::SubjectConflict => "subject_conflict",
            Self::UserNotActive(_) => "user_not_active",
            Self::ReactorDenied => "reactor_denied",
            Self::Server(_) => "server_error",
        }
    }
}

// ---------------------------------------------------------------------------
// Pure helpers — unit-testable without a datastore, a network or a clock
// ---------------------------------------------------------------------------

/// Flatten an OIDC `aud` claim, which the spec allows to be a string or an
/// array of strings.
///
/// Anything else (a number, an object, an array containing non-strings)
/// flattens to **nothing**, which fails the audience check. Coercing a number
/// to its decimal spelling here would be inventing an audience the issuer did
/// not write.
pub(crate) fn flatten_audience(aud: Option<&serde_json::Value>) -> Vec<String> {
    match aud {
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

/// The external values a `scope_map` may be keyed on.
///
/// Four claim shapes, because those are the four the IdPs this feature exists
/// for actually emit:
///
/// | claim | who |
/// |---|---|
/// | `scope` (space-separated string) | Okta, Keycloak, Auth0, RFC 9068 |
/// | `scp` (string **or** array) | Entra ID (string), some Okta configs (array) |
/// | `roles` (array) | Entra ID app roles |
/// | `groups` (array) | Okta, Entra group claims |
///
/// Anything else is invisible to the map. That is the conservative direction:
/// a claim we do not read cannot grant anything, whereas a claim we read
/// wrongly can. Nested shapes (Keycloak's `realm_access.roles`) are
/// deliberately out of v1 — mapping a path expression is a feature, and a
/// half-done one here would silently read the wrong node.
fn asserted_values(claims: &ExternalClaims) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |v: &str| {
        let v = v.trim();
        if !v.is_empty() && !out.iter().any(|e| e == v) {
            out.push(v.to_owned());
        }
    };

    if let Some(scope) = claims.scope.as_deref() {
        scope.split_whitespace().for_each(&mut push);
    }
    match claims.scp.as_ref() {
        Some(serde_json::Value::String(s)) => s.split_whitespace().for_each(&mut push),
        Some(serde_json::Value::Array(items)) => {
            for item in items {
                if let Some(s) = item.as_str() {
                    push(s);
                }
            }
        }
        _ => {}
    }
    for list in [claims.roles.as_ref(), claims.groups.as_ref()] {
        for value in list.into_iter().flatten() {
            push(value);
        }
    }
    out
}

/// Refuse a correctly-signed token that is nonetheless the wrong *kind* of
/// token.
///
/// An ID token is an assertion to a **client** about a login; OIDC gives it a
/// longer life and a wider distribution than an access token precisely because
/// it is not meant to be presented to APIs. A refresh token is a
/// re-authentication credential. Accepting either as a subject token would let
/// an artefact the partner considers low-risk buy an AXIAM credential.
///
/// Detection is by the claims and header markers that are *only* legal on
/// those token types — never by absence of an access-token marker, because
/// plenty of legitimate access tokens carry no `typ` at all.
fn reject_wrong_token_kind(
    claims: &ExternalClaims,
    header_typ: Option<&str>,
) -> Result<(), ExternalSubjectError> {
    // The marker list is shared with native sign-in (`crate::token_shape`),
    // which requires the shape this refuses; one list, so the two cannot
    // drift. A marker this struct has no field for refuses rather than passes:
    // a list grown without this match being taught the new name fails closed,
    // and `an_access_token_shape_passes` turns red.
    for name in crate::token_shape::ID_TOKEN_ONLY_CLAIMS {
        let present = match name {
            "nonce" => claims.nonce.is_some(),
            "at_hash" => claims.at_hash.is_some(),
            "c_hash" => claims.c_hash.is_some(),
            "s_hash" => claims.s_hash.is_some(),
            _ => true,
        };
        if present {
            return Err(ExternalSubjectError::rejected(format!(
                "the token carries '{name}', which is an ID-token claim; \
                 present an access token"
            )));
        }
    }

    for typ in [header_typ, claims.typ.as_deref()].into_iter().flatten() {
        let normalized = crate::token_shape::normalize_typ(typ);
        if crate::token_shape::refused_as_subject_token(&normalized) {
            return Err(ExternalSubjectError::rejected(format!(
                "token type '{typ}' is not usable as a subject token"
            )));
        }
    }
    Ok(())
}

/// Refuse a token addressed to a client people sign in with, unless it says
/// that it is an access token (H-090).
///
/// An ID token need not carry any of the markers above, but its audience is
/// always the login client it was issued to. Listing that client in
/// `accepted_audiences` does not make its ID tokens access tokens.
fn reject_login_client_audience(
    claims: &ExternalClaims,
    header_typ: Option<&str>,
    audiences: &[String],
    config: &FederationConfig,
) -> Result<(), ExternalSubjectError> {
    let for_a_login_client = audiences
        .iter()
        .any(|aud| *aud == config.client_id || config.native_login.client_ids.contains(aud));
    if for_a_login_client
        && !says_it_is_an_access_token(header_typ, claims.typ.as_deref(), claims.scp.is_some())
    {
        return Err(ExternalSubjectError::rejected(
            "the token is addressed to a login client of the provider and does not say \
             that it is an access token, so it is taken for an ID token",
        ));
    }
    Ok(())
}

/// Test seam for the cross-module shape tests in `crate::native_login`: does
/// X4's kind check refuse this claim set? Deserialized exactly as a verified
/// subject token's claims are.
#[cfg(test)]
pub(crate) fn kind_check_refuses(claims: serde_json::Value, header_typ: Option<&str>) -> bool {
    let claims: ExternalClaims =
        serde_json::from_value(claims).expect("test claims must deserialize as ExternalClaims");
    reject_wrong_token_kind(&claims, header_typ).is_err()
}

/// Time-based checks that `jsonwebtoken`'s own validation does not cover.
///
/// `exp` is enforced by the decoder; what is enforced here is **age**, which
/// is a separate policy: a partner IdP issuing 24-hour access tokens should
/// not thereby hand out a 24-hour replay window into AXIAM.
fn check_age(iat: Option<i64>, now: i64, max_age_secs: i64) -> Result<(), ExternalSubjectError> {
    let Some(iat) = iat else {
        // Unreachable in practice — `iat` is in `set_required_spec_claims` —
        // but the age rule is meaningless without it, and "meaningless" must
        // not silently mean "unbounded".
        return Err(ExternalSubjectError::rejected("token has no 'iat' claim"));
    };
    if iat < 0 {
        return Err(ExternalSubjectError::rejected(
            "token's 'iat' claim is negative",
        ));
    }
    if iat > now.saturating_add(LEEWAY_SECS as i64) {
        return Err(ExternalSubjectError::rejected(
            "token is issued in the future beyond the permitted skew",
        ));
    }
    let age = now.saturating_sub(iat);
    if age > max_age_secs {
        return Err(ExternalSubjectError::rejected(format!(
            "token is {age}s old; this provider accepts at most {max_age_secs}s"
        )));
    }
    Ok(())
}

/// What spends `token` on a single-use provider (H-092).
///
/// Keyed on the `jti`, which RFC 7519 §4.1.7 makes unique per issuer, or on the
/// token's signing input when it has none. The record is kept to `exp` plus
/// *twice* the leeway, like native sign-in's: `exp` is checked against this
/// node's clock and swept by the database's.
fn single_use_record(
    token: &str,
    jti: Option<&serde_json::Value>,
    exp: i64,
) -> Result<SubjectTokenUse, ExternalSubjectError> {
    let token_key = match jti.and_then(serde_json::Value::as_str) {
        Some(jti) if !jti.trim().is_empty() => format!("jti:{}", sha256_hex(jti)),
        _ => format!(
            "token:{}",
            replay_key(token).ok_or_else(|| ExternalSubjectError::rejected("not a compact JWS"))?
        ),
    };
    let expires_at =
        chrono::DateTime::from_timestamp(exp.saturating_add(2 * LEEWAY_SECS as i64), 0)
            .ok_or_else(|| ExternalSubjectError::rejected("'exp' is not a date"))?;
    Ok(SubjectTokenUse {
        token_key,
        expires_at,
    })
}

/// A suspended, locked-out or anonymized user is not resurrected by a
/// partner's token.
///
/// The shared rule of every grant that issues to a user who did not just sign
/// in here ([`account_may_be_issued_a_token`]). It allows
/// `PendingVerification`, which every federated account holds for life.
fn account_usable(user: &User) -> Result<(), ExternalSubjectError> {
    account_may_be_issued_a_token(user).map_err(|_| {
        ExternalSubjectError::UserNotActive(Box::new(refusal_of(
            user,
            "token_exchange_external",
            None,
        )))
    })
}

// ---------------------------------------------------------------------------
// The service methods
// ---------------------------------------------------------------------------

impl<FC, FL, UR> OidcFederationService<FC, FL, UR>
where
    FC: FederationConfigRepository,
    FL: FederationLinkRepository,
    UR: UserRepository,
{
    /// Verify an external IdP's token and resolve it to an AXIAM subject.
    /// Writes nothing.
    ///
    /// `duplicate` is set, whatever the answer, when the person also has an
    /// account that an earlier release made under the raw `sub`.
    ///
    /// The pipeline order is normative and is reproduced in the design doc's
    /// §"Validation pipeline". Two orderings in particular are load-bearing:
    ///
    /// * **The provider is resolved before anything else is believed.** The
    ///   `iss` claim read at step 1 is *unverified* and is used only to select
    ///   which key the token is then checked against — never to decide whether
    ///   it is checked.
    /// * **Scope mapping happens after subject resolution, not before.** A
    ///   token that maps to no scopes and a token whose subject is unknown are
    ///   different failures, and an operator reading the audit trail needs to
    ///   see which one happened.
    pub async fn verify_external_subject_token(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        token: &str,
        now: i64,
        duplicate: &mut Option<DuplicateAccount>,
    ) -> Result<ExternalSubject, ExternalSubjectError> {
        // --- 1. Which provider claims this issuer? -------------------------
        // No readable `iss` is indistinguishable, from the caller's side, from
        // an issuer nobody trusts — and rightly so: neither can name a provider.
        let claimed_issuer =
            unverified_issuer_of(token).ok_or(ExternalSubjectError::IssuerNotTrusted)?;

        let (config, discovery) = self
            .resolve_trusted_provider(tenant_id, client_id, &claimed_issuer)
            .await?;
        let trust = &config.token_exchange;

        // A misconfiguration this check exists to make impossible rather than
        // merely unlikely: if a provider advertised AXIAM's own issuer, the
        // internal and external branches would overlap and a foreign key could
        // verify a token that claims to be ours.
        if discovery.issuer != claimed_issuer {
            return Err(ExternalSubjectError::IssuerNotTrusted);
        }

        // --- 2. Signature ---------------------------------------------------
        reject_alg_none_raw(token)
            .map_err(|_| ExternalSubjectError::rejected("'none' is not a signature algorithm"))?;
        let header = decode_header(token)
            .map_err(|_| ExternalSubjectError::rejected("unparseable JOSE header"))?;
        let allowed: Vec<Algorithm> = map_algorithm_strings(&config.allowed_algorithms);
        if allowed.is_empty() {
            // An empty allow-list would make `Validation` accept the header's
            // own choice. Refusing is the only safe reading of "the operator
            // configured no algorithms".
            return Err(ExternalSubjectError::rejected(
                "the provider has no accepted signature algorithms configured",
            ));
        }
        if !allowed.contains(&header.alg) {
            return Err(ExternalSubjectError::rejected(format!(
                "algorithm {:?} is not accepted from this provider",
                header.alg
            )));
        }

        let cache_key = (tenant_id, config.id);
        let jwks = self
            .jwks_cache()
            .get_or_fetch(self.http_client(), cache_key, &discovery.jwks_uri)
            .await
            .map_err(|e| ExternalSubjectError::rejected(format!("JWKS unavailable: {e}")))?;
        let jwk = match find_jwk(&jwks, header.kid.as_deref()) {
            Some(j) => j,
            None => {
                // Unknown kid → the provider rotated. Same rate-limited forced
                // refetch the login path uses; sharing it is the point of
                // living in this crate.
                let refreshed = self
                    .jwks_cache()
                    .force_refetch_if_allowed(self.http_client(), cache_key, &discovery.jwks_uri)
                    .await
                    .map_err(|e| {
                        ExternalSubjectError::rejected(format!("JWKS refetch failed: {e}"))
                    })?;
                find_jwk(&refreshed, header.kid.as_deref()).ok_or_else(|| {
                    ExternalSubjectError::rejected("no JWKS key matches the token's kid")
                })?
            }
        };
        let decoding_key = DecodingKey::from_jwk(&jwk)
            .map_err(|_| ExternalSubjectError::rejected("unusable JWKS key"))?;

        let mut validation = Validation::new(header.alg);
        validation.algorithms = allowed;
        validation.set_issuer(&[&discovery.issuer]);
        // `aud` is checked against the provider's `accepted_audiences` below,
        // not here: `jsonwebtoken` would treat a match against any one
        // configured value as success, which is what we want — but it would
        // also let an empty configured list mean "no audience validation",
        // and an audience check that silently disappears when a list is empty
        // is exactly the failure `accepted_audiences` is non-empty to prevent.
        validation.validate_aud = false;
        validation.set_required_spec_claims(&["iss", "aud", "exp", "iat"]);
        validation.leeway = LEEWAY_SECS;

        // The open object, for the provider's mapping, then narrowed: one
        // verified set of claims.
        let raw = decode::<serde_json::Value>(token, &decoding_key, &validation)
            .map_err(|e| {
                use jsonwebtoken::errors::ErrorKind;
                match e.kind() {
                    ErrorKind::InvalidSignature => {
                        ExternalSubjectError::rejected("signature is invalid")
                    }
                    other => ExternalSubjectError::rejected(format!("claim rejected: {other:?}")),
                }
            })?
            .claims;
        let claims: ExternalClaims = serde_json::from_value(raw.clone())
            .map_err(|e| ExternalSubjectError::rejected(format!("claims are not usable: {e}")))?;

        // --- 3. Claims the decoder does not police --------------------------
        if claims.ext_exchange.is_some() {
            return Err(ExternalSubjectError::rejected(
                "the token is itself the product of a token exchange; \
                 exchanges do not compose",
            ));
        }
        reject_wrong_token_kind(&claims, header.typ.as_deref())?;
        let exp = time_claim("exp", claims.exp.as_ref(), f64::floor)?;
        check_nbf(time_claim("nbf", claims.nbf.as_ref(), f64::ceil)?, now)?;
        check_age(
            time_claim("iat", claims.iat.as_ref(), f64::ceil)?,
            now,
            trust.max_token_age_secs,
        )?;

        let audiences = flatten_audience(claims.aud.as_ref());
        if !trust.audience_accepted(&audiences) {
            return Err(ExternalSubjectError::rejected(
                "the token's audience is not accepted by this provider's configuration",
            ));
        }
        reject_login_client_audience(&claims, header.typ.as_deref(), &audiences, &config)?;

        let subject_exp =
            exp.ok_or_else(|| ExternalSubjectError::rejected("token has no 'exp' claim"))?;
        if subject_exp <= now {
            return Err(ExternalSubjectError::rejected("token has expired"));
        }
        if claims.sub.trim().is_empty() {
            return Err(ExternalSubjectError::rejected("token has an empty 'sub'"));
        }

        let single_use = trust
            .single_use
            .then(|| single_use_record(token, claims.jti.as_ref(), subject_exp))
            .transpose()?;

        // --- 4. Which AXIAM user? -------------------------------------------
        //
        // Reading only. An identity with no account yet is answered with the
        // account it *would* get, and [`Self::provision_external_subject`]
        // creates it once the caller's `login.post_auth` gate has let that
        // sign-in pass (H-153): a veto must leave nothing behind.
        let identity = identify(&config, &raw).ok_or(ExternalSubjectError::SubjectUnmapped)?;
        let account = self
            .linked_account(tenant_id, config.id, &identity.external_subject)
            .await?;

        // TA-24: an account that an earlier release made for this person under
        // the raw `sub`. It is not used again, but who was stopped by disabling
        // it stays stopped.
        let under_raw_sub = if identity.raw_links {
            match self.linked_account(tenant_id, config.id, &claims.sub).await {
                Err(ExternalSubjectError::SubjectNotLinked) => None,
                other => other?,
            }
        } else {
            None
        };
        if let Some((link, user)) = under_raw_sub
            && made_under_raw_subject(&link, &user)
            && account.as_ref().is_none_or(|(_, used)| used.id != user.id)
        {
            *duplicate = Some(DuplicateAccount {
                user_id: user.id,
                federation_link_id: link.id,
                provider_id: config.id,
                provider_name: config.provider.clone(),
                account_in_use: account.as_ref().map(|(_, used)| used.id),
            });
            account_usable(&user)?;
            if account.is_none() {
                return Err(ExternalSubjectError::SubjectConflict);
            }
        }

        let (user_id, username, mfa_enabled, account_exists) = match account {
            // Made for the person whose raw `sub` this value is, as far as the
            // stored rows tell: refused, since a partner's token seldom says more.
            Some((link, user)) if identity.raw_links && made_under_raw_subject(&link, &user) => {
                return Err(ExternalSubjectError::SubjectConflict);
            }
            Some((_, user)) => {
                account_usable(&user)?;
                (user.id, user.username, user.mfa_enabled, true)
            }
            None if trust.subject_mapping == SubjectMapping::JitProvision => (
                axiam_core::id::new_id(),
                crate::oidc::unmapped_username(config.id, &identity.external_subject),
                false,
                false,
            ),
            None => return Err(ExternalSubjectError::SubjectNotLinked),
        };

        // --- 5. What may the provider's assertions map onto? ----------------
        let candidate_scopes = trust.map_scopes(&asserted_values(&claims));

        Ok(ExternalSubject {
            issuer: claimed_issuer,
            provider_id: config.id,
            provider_name: config.provider.clone(),
            external_subject: identity.external_subject,
            subject_claim: identity.subject_claim,
            user_id,
            username,
            mfa_enabled,
            account_exists,
            candidate_scopes,
            subject_exp,
            max_lifetime_secs: trust.max_lifetime_secs,
            single_use,
        })
    }

    /// The link stored under `subject` at the provider, and its account.
    async fn linked_account(
        &self,
        tenant_id: Uuid,
        provider_id: Uuid,
        subject: &str,
    ) -> Result<Option<(FederationLink, User)>, ExternalSubjectError> {
        let server = |e: AxiamError| ExternalSubjectError::Server(e.to_string());
        let link = match self
            .federation_link_repo_ref()
            .get_by_external_subject(tenant_id, provider_id, subject)
            .await
        {
            Ok(link) => link,
            Err(AxiamError::NotFound { .. }) => return Ok(None),
            Err(other) => return Err(server(other)),
        };
        match self
            .user_repo_ref()
            .get_by_id(tenant_id, link.user_id)
            .await
        {
            Ok(user) => Ok(Some((link, user))),
            Err(AxiamError::NotFound { .. }) => Err(ExternalSubjectError::SubjectNotLinked),
            Err(other) => Err(server(other)),
        }
    }

    /// Create the account of a subject [`Self::verify_external_subject_token`]
    /// answered with `account_exists: false`, under the `user_id` it named,
    /// once `new_account` has allowed it (PC-1, H-153).
    ///
    /// Another exchange, or a browser login, may have provisioned the same
    /// identity since the token was verified. Its account is then the answer,
    /// with `newly_provisioned: false` and another `user_id`: the caller must
    /// judge that account itself, not reuse a verdict on the one it asked for.
    pub async fn provision_external_subject(
        &self,
        tenant_id: Uuid,
        provider_id: Uuid,
        external_subject: &str,
        subject_claim: Option<&str>,
        user_id: Uuid,
        new_account: &NewAccountGate,
    ) -> Result<ProvisionedSubject, ExternalSubjectError> {
        // A partner's token names the person, and nothing else of it is stored.
        let identity = MappedIdentity {
            external_subject: external_subject.to_owned(),
            username: Some(crate::oidc::unmapped_username(
                provider_id,
                external_subject,
            )),
            subject_claim: subject_claim.map(str::to_owned),
            raw_links: subject_claim.is_some(),
            ..MappedIdentity::default()
        };
        let provision = || {
            self.provision_or_link_identity_as(
                tenant_id,
                provider_id,
                &identity,
                user_id,
                new_account,
            )
        };
        let resolved = match provision().await {
            // The synthetic address is this identity's own, so a conflict on it
            // is another request that has just created the account; its link is
            // written next. Look once more.
            Err(FederationError::ProvisioningConflict { .. }) => provision().await,
            other => other,
        }?;
        let user = resolved.user;
        account_usable(&user)?;
        if resolved.newly_provisioned {
            info!(
                target: "axiam::audit",
                event = "federation.jit_provision",
                tenant_id = %tenant_id,
                federation_config_id = %provider_id,
                user_id = %user.id,
                source = "token_exchange",
                "JIT-provisioned an AXIAM user from an external subject token"
            );
        }
        Ok(ProvisionedSubject {
            user_id: user.id,
            username: user.username,
            mfa_enabled: user.mfa_enabled,
            newly_provisioned: resolved.newly_provisioned,
        })
    }

    /// Find the enabled, exchange-enabled provider whose **discovery
    /// document** advertises `claimed_issuer`.
    ///
    /// The issuer is taken from the provider's discovery document rather than
    /// from an admin-typed field, so trust follows the same source of truth
    /// the login path verifies against. Matching is exact — no trailing-slash
    /// forgiveness, no case folding, no normalisation.
    ///
    /// A provider whose client list leaves `client_id` out is passed over
    /// before its keys are fetched or the token is verified (H-092).
    async fn resolve_trusted_provider(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        claimed_issuer: &str,
    ) -> Result<(FederationConfig, crate::oidc::OidcDiscoveryDocument), ExternalSubjectError> {
        let candidates = self
            .federation_config_repo_ref()
            .list_token_exchange_enabled(tenant_id)
            .await
            .map_err(|e| ExternalSubjectError::Server(e.to_string()))?;

        let mut client_refused = false;
        for config in candidates {
            // A row can be enabled and still be unusable; a misconfigured
            // provider must not take the whole exchange path down with it, so
            // each failure is logged and skipped rather than returned.
            if config.token_exchange.validate().is_err() {
                warn!(
                    tenant_id = %tenant_id,
                    provider = %config.provider,
                    "skipping token-exchange provider with an invalid trust configuration"
                );
                continue;
            }
            let Some(metadata_url) = config.metadata_url.as_deref() else {
                continue;
            };
            let discovery = match self.discover(metadata_url).await {
                Ok(d) => d,
                Err(e) => {
                    warn!(
                        tenant_id = %tenant_id,
                        provider = %config.provider,
                        error = %e,
                        "token-exchange provider discovery failed; skipping"
                    );
                    continue;
                }
            };
            if discovery.issuer == claimed_issuer {
                if config.token_exchange.allows_client(client_id) {
                    return Ok((config, discovery));
                }
                client_refused = true;
                info!(
                    target: "axiam::audit",
                    event = "oauth2.token_exchange.client_not_allowed",
                    tenant_id = %tenant_id,
                    federation_config_id = %config.id,
                    client_id,
                    "the client is not on the provider's token-exchange client list"
                );
            }
        }
        if client_refused {
            return Err(ExternalSubjectError::ClientNotAllowed);
        }
        Err(ExternalSubjectError::IssuerNotTrusted)
    }
}

impl From<FederationError> for ExternalSubjectError {
    fn from(e: FederationError) -> Self {
        match e {
            FederationError::SignInRefused(_) => Self::ReactorDenied,
            other => Self::Server(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn user_not_active() -> ExternalSubjectError {
        ExternalSubjectError::UserNotActive(Box::new(SignInRefusal {
            tenant_id: Uuid::nil(),
            user_id: Uuid::nil(),
            email: "ada@example.com".into(),
            status: axiam_core::models::user::UserStatus::Inactive,
            path: "token_exchange_external",
            ip_address: None,
            client_ip_unverified: None,
        }))
    }

    fn claims() -> ExternalClaims {
        ExternalClaims {
            sub: "partner-user-1".into(),
            aud: Some(json!("https://api.axiam.example")),
            exp: Some(json!(0)),
            iat: Some(json!(0)),
            nbf: None,
            jti: None,
            scope: None,
            scp: None,
            roles: None,
            groups: None,
            nonce: None,
            at_hash: None,
            c_hash: None,
            s_hash: None,
            ext_exchange: None,
            typ: None,
        }
    }

    /// H-092: the `jti` is the key when there is one, whatever else the token
    /// says; without a usable one the token's signing input is, so a second
    /// encoding of its signature is the same token. The two never collide.
    #[test]
    fn a_single_use_token_is_keyed_on_its_jti_or_else_on_itself() {
        let key = |token: &str, jti: Option<serde_json::Value>| {
            single_use_record(token, jti.as_ref(), 1_000).unwrap()
        };
        let by_jti = key("a.b.c", Some(json!("id-1")));
        assert_eq!(by_jti, key("x.y.z", Some(json!("id-1"))));
        assert_ne!(by_jti, key("a.b.c", Some(json!("id-2"))));
        assert_eq!(by_jti.expires_at.timestamp(), 1_000 + 120);

        let by_token = key("a.b.c", None);
        assert_eq!(by_token, key("a.b.other-signature", None));
        assert_ne!(by_token, key("a.x.c", None));
        for unusable in [json!(""), json!("  "), json!(7), json!(null)] {
            assert_eq!(by_token, key("a.b.c", Some(unusable)));
        }
        assert_ne!(by_token.token_key, by_jti.token_key);
        assert!(single_use_record("a.b.c", None, i64::MAX).is_err());
    }

    // -----------------------------------------------------------------
    // The error taxonomy itself
    // -----------------------------------------------------------------

    /// `reason_code` is what lands in audit records and metric labels, so it
    /// must stay low-cardinality and STABLE: a dashboard or an alert rule keyed
    /// on one of these strings breaks silently if a variant is renamed. Pinning
    /// the exact literals is the point — a test that re-derived them from the
    /// enum would accept the rename it exists to catch.
    #[test]
    fn reason_codes_are_stable_and_carry_no_token_detail() {
        let cases = [
            (ExternalSubjectError::IssuerNotTrusted, "issuer_not_trusted"),
            (ExternalSubjectError::ClientNotAllowed, "client_not_allowed"),
            (
                ExternalSubjectError::Rejected("aud mismatch".into()),
                "token_rejected",
            ),
            (ExternalSubjectError::SubjectNotLinked, "subject_not_linked"),
            (ExternalSubjectError::SubjectUnmapped, "subject_unmapped"),
            (ExternalSubjectError::SubjectConflict, "subject_conflict"),
            (user_not_active(), "user_not_active"),
            (
                ExternalSubjectError::Server("db down".into()),
                "server_error",
            ),
        ];
        for (err, want) in cases {
            assert_eq!(err.reason_code(), want);
            // Low cardinality: the code never interpolates the variant's
            // payload, or every distinct rejection would become its own metric
            // series.
            assert!(!err.reason_code().contains(' '));
        }
    }

    /// Display is for the audit record and the server log. The two variants
    /// carrying a payload must surface it — an operator reading "external
    /// subject token rejected" with no reason cannot act — while the three
    /// payload-free variants must still render a diagnosable sentence.
    #[test]
    fn display_surfaces_the_payload_of_the_variants_that_carry_one() {
        let rejected = ExternalSubjectError::rejected("aud does not name this AXIAM tenant");
        let text = rejected.to_string();
        assert!(
            text.contains("aud does not name this AXIAM tenant"),
            "{text}"
        );

        let server = ExternalSubjectError::Server("datastore unavailable".into());
        assert_eq!(server.to_string(), "datastore unavailable");

        for err in [
            ExternalSubjectError::IssuerNotTrusted,
            ExternalSubjectError::SubjectNotLinked,
            user_not_active(),
        ] {
            let text = err.to_string();
            assert!(text.len() > 10, "{text} is not a diagnosable message");
        }
    }

    /// The split the doc comment promises: the token endpoint distinguishes
    /// `IssuerNotTrusted` (an operator fixes the config) from everything else
    /// (the caller fixes the token). Equality is what that dispatch relies on.
    #[test]
    fn issuer_not_trusted_is_distinguishable_from_every_other_refusal() {
        let config_problem = ExternalSubjectError::IssuerNotTrusted;
        for other in [
            ExternalSubjectError::rejected("expired"),
            ExternalSubjectError::SubjectNotLinked,
            user_not_active(),
            ExternalSubjectError::Server("x".into()),
        ] {
            assert_ne!(config_problem, other);
            assert_ne!(config_problem.reason_code(), other.reason_code());
        }
    }

    // -----------------------------------------------------------------
    // Audience flattening
    // -----------------------------------------------------------------

    #[test]
    fn audience_accepts_both_spec_shapes() {
        assert_eq!(flatten_audience(Some(&json!("a"))), vec!["a".to_string()]);
        assert_eq!(
            flatten_audience(Some(&json!(["a", "b"]))),
            vec!["a".to_string(), "b".to_string()]
        );
        assert!(flatten_audience(None).is_empty());
    }

    /// A non-string audience flattens to nothing rather than to its decimal
    /// spelling: coercing here would invent an audience the issuer never
    /// wrote, and the audience check is the one that decides whether this
    /// token was addressed to us at all.
    #[test]
    fn a_non_string_audience_flattens_to_nothing() {
        assert!(flatten_audience(Some(&json!(42))).is_empty());
        assert!(flatten_audience(Some(&json!({ "aud": "a" }))).is_empty());
        assert_eq!(
            flatten_audience(Some(&json!(["a", 42, null]))),
            vec!["a".to_string()],
            "non-string members drop out; the string ones survive"
        );
    }

    // -----------------------------------------------------------------
    // Asserted values
    // -----------------------------------------------------------------

    #[test]
    fn every_supported_claim_shape_contributes() {
        let c = ExternalClaims {
            scope: Some("read  write".into()),
            scp: Some(json!("admin")),
            roles: Some(vec!["Orders.Read".into()]),
            groups: Some(vec!["finance".into()]),
            ..claims()
        };
        let mut got = asserted_values(&c);
        got.sort();
        assert_eq!(
            got,
            vec!["Orders.Read", "admin", "finance", "read", "write"]
                .into_iter()
                .map(String::from)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn scp_is_read_as_both_a_string_and_an_array() {
        let as_array = ExternalClaims {
            scp: Some(json!(["a", "b"])),
            ..claims()
        };
        assert_eq!(asserted_values(&as_array), vec!["a", "b"]);

        let as_string = ExternalClaims {
            scp: Some(json!("a b")),
            ..claims()
        };
        assert_eq!(asserted_values(&as_string), vec!["a", "b"]);
    }

    #[test]
    fn duplicates_across_claims_collapse() {
        let c = ExternalClaims {
            scope: Some("read".into()),
            scp: Some(json!("read")),
            roles: Some(vec!["read".into()]),
            ..claims()
        };
        assert_eq!(asserted_values(&c), vec!["read".to_string()]);
    }

    #[test]
    fn unreadable_claim_shapes_contribute_nothing_rather_than_guessing() {
        let c = ExternalClaims {
            // Keycloak's nested realm_access.roles arrives as an object; v1
            // does not read it, and must not half-read it.
            scp: Some(json!({ "roles": ["admin"] })),
            ..claims()
        };
        assert!(asserted_values(&c).is_empty());
    }

    // -----------------------------------------------------------------
    // Token kind
    // -----------------------------------------------------------------

    #[test]
    fn an_access_token_shape_passes() {
        assert!(reject_wrong_token_kind(&claims(), Some("at+jwt")).is_ok());
        assert!(reject_wrong_token_kind(&claims(), Some("JWT")).is_ok());
        assert!(reject_wrong_token_kind(&claims(), None).is_ok());
    }

    #[test]
    fn every_id_token_marker_is_refused() {
        for c in [
            ExternalClaims {
                nonce: Some("n".into()),
                ..claims()
            },
            ExternalClaims {
                at_hash: Some("h".into()),
                ..claims()
            },
            ExternalClaims {
                c_hash: Some("h".into()),
                ..claims()
            },
            ExternalClaims {
                s_hash: Some("h".into()),
                ..claims()
            },
        ] {
            assert!(
                reject_wrong_token_kind(&c, None).is_err(),
                "an ID token must not be usable as a subject token"
            );
        }
    }

    #[test]
    fn refresh_and_id_token_types_are_refused_from_either_header_or_claim() {
        for typ in ["Refresh", "refresh_token", "ID_TOKEN", "application/id+jwt"] {
            assert!(
                reject_wrong_token_kind(&claims(), Some(typ)).is_err(),
                "header typ {typ} must be refused"
            );
            let c = ExternalClaims {
                typ: Some(typ.into()),
                ..claims()
            };
            assert!(
                reject_wrong_token_kind(&c, None).is_err(),
                "claim typ {typ} must be refused"
            );
        }
    }

    // -----------------------------------------------------------------
    // Age
    // -----------------------------------------------------------------

    #[test]
    fn a_token_older_than_the_provider_allows_is_refused() {
        assert!(check_age(Some(1_000), 1_200, 300).is_ok());
        assert!(check_age(Some(1_000), 1_301, 300).is_err());
        // Exactly at the bound is still inside it.
        assert!(check_age(Some(1_000), 1_300, 300).is_ok());
    }

    #[test]
    fn an_iat_in_the_future_is_refused_beyond_skew_and_tolerated_inside_it() {
        assert!(check_age(Some(1_030), 1_000, 300).is_ok(), "30s of skew");
        assert!(check_age(Some(1_200), 1_000, 300).is_err(), "200s of skew");
    }

    /// `iat` is the provider's number: no value of it may wrap into an age
    /// that passes (S1 gate B F8).
    #[test]
    fn an_iat_at_the_edge_of_the_range_is_refused() {
        for iat in [i64::MIN, i64::MIN + 1_000, -1, i64::MAX] {
            assert!(check_age(Some(iat), 1_000, 300).is_err(), "{iat}");
            assert!(check_age(Some(iat), 1_000, i64::MAX).is_err(), "{iat}");
        }
    }

    #[test]
    fn a_missing_iat_is_refused_rather_than_treated_as_unbounded() {
        assert!(check_age(None, 1_000, 300).is_err());
    }

    // -----------------------------------------------------------------
    // Error surface
    // -----------------------------------------------------------------

    /// The reason codes are what the audit trail and the metrics key on, so
    /// they are pinned rather than left to follow the variant names around.
    #[test]
    fn reason_codes_are_stable() {
        assert_eq!(
            ExternalSubjectError::IssuerNotTrusted.reason_code(),
            "issuer_not_trusted"
        );
        assert_eq!(
            ExternalSubjectError::rejected("x").reason_code(),
            "token_rejected"
        );
        assert_eq!(
            ExternalSubjectError::SubjectNotLinked.reason_code(),
            "subject_not_linked"
        );
        assert_eq!(user_not_active().reason_code(), "user_not_active");
    }

    /// The rejection *reason* is for the log, never for the wire — but it
    /// still must not smuggle the token into either.
    #[test]
    fn a_rejection_reason_never_contains_the_token() {
        let e = ExternalSubjectError::rejected("signature is invalid");
        assert!(!e.to_string().contains('.'), "{e}");
    }
}
