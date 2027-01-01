//! JWT access token issuance/verification and opaque refresh token
//! generation.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use jsonwebtoken::{Algorithm, Header, TokenData, Validation};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use axiam_core::models::oauth2_client::TokenSigningAlg;
use axiam_core::models::uma::RptPermission;

use crate::config::AuthConfig;
use crate::error::AuthError;
use crate::keyring::JwtPublicKey;

/// Audience value for user-facing access tokens (issued by the login/refresh
/// flow — `sub` is a user UUID).
pub const AUD_USER: &str = "axiam:user";

/// Audience value for M2M / service-account access tokens (issued by the
/// OAuth2 Client Credentials grant — `sub` is a `client_id` string).
pub const AUD_M2M: &str = "axiam:m2m";

// ---------------------------------------------------------------------------
// JOSE `typ` — what kind of token a signature over the deployment key is (SA-03)
// ---------------------------------------------------------------------------
//
// One key at a time signs every JWT AXIAM issues: access tokens, ID tokens, the
// WebAuthn ceremony state, the MFA challenge and setup tokens, back-channel
// logout tokens and SSF SETs. Before SA-03 only the SET was explicitly typed,
// and a WebAuthn state token carried every claim `AccessTokenClaims` requires,
// so `decode_access_token` admitted it (N10). Each kind now names itself in
// the header, and every verifier requires its own name.

/// RFC 9068 §2.1 — the `typ` of every AXIAM access token.
pub const TYP_ACCESS_TOKEN: &str = "at+jwt";
/// The `typ` of an OIDC ID token: the generic RFC 7519 §5.1 value, which
/// every OIDC relying party already accepts.
pub const TYP_ID_TOKEN: &str = "JWT";
/// The `typ` of a WebAuthn ceremony state token.
pub const TYP_WEBAUTHN_STATE: &str = "axiam-webauthn-state+jwt";
/// The `typ` of the MFA challenge token issued after the password factor.
pub const TYP_MFA_CHALLENGE: &str = "axiam-mfa-challenge+jwt";
/// The `typ` of the MFA setup token issued when MFA is enforced but absent.
pub const TYP_MFA_SETUP: &str = "axiam-mfa-setup+jwt";
/// OIDC Back-Channel Logout 1.0 §2.4 — the `typ` of a logout token.
pub const TYP_LOGOUT_TOKEN: &str = "logout+jwt";
/// RFC 8417 §2.3 — the `typ` of a security event token (SET).
pub const TYP_SECURITY_EVENT: &str = "secevent+jwt";

/// Whether a header `typ` names `expected`: case-insensitive, with the
/// optional `application/` media-type prefix of RFC 7515 §4.1.9 removed.
pub fn typ_matches(typ: Option<&str>, expected: &str) -> bool {
    let Some(typ) = typ.map(str::trim) else {
        return false;
    };
    let bare = typ
        .get(..12)
        .filter(|prefix| prefix.eq_ignore_ascii_case("application/"))
        .map_or(typ, |_| &typ[12..]);
    bare.eq_ignore_ascii_case(expected)
}

/// Whether a header `typ` is what every JWT AXIAM signed before SA-03
/// carried: absent, or the generic `JWT` that `jsonwebtoken::Header::new`
/// writes. Such a token names no kind, so only its claims can tell.
fn is_untyped(typ: Option<&str>) -> bool {
    typ.is_none() || typ_matches(typ, "JWT")
}

/// Claim-set members that every AXIAM access token (`jti`, required by
/// [`AccessTokenClaims`]), purpose token (`purpose`) or logout token (`jti`)
/// carries, and that no ID token AXIAM has minted ever carried: neither
/// [`IdTokenClaims`] nor [`issue_id_token`] has a `jti`, `purpose`, `scope`
/// or `client_id` (SR2-2).
const NEVER_IN_AN_ID_TOKEN: [&str; 4] = ["jti", "purpose", "scope", "client_id"];

/// Verify an `id_token_hint` with `validation` and return its claims, or
/// `None` when it is not an ID token this deployment signed.
///
/// A previous signing key counts as for any other token, up to its end date.
/// The hint itself may have expired: it is routinely older than any live token.
///
/// Two rules beyond the signature, applied by both hint decoders
/// (end-session and `/oauth2/authorize`, CIBA):
///
/// 1. **Header.** The `typ` is an ID token's own `JWT`, or absent. An access
///    token (`at+jwt`), a purpose token or a logout token is refused, however
///    well its claims fit [`IdTokenClaims`] (Q-8 / S-10).
/// 2. **Claims.** None of [`NEVER_IN_AN_ID_TOKEN`] is present. Rule 1 cannot
///    tell an access token minted before SA-03 (`typ: JWT`) from an ID token,
///    and the hint decoders skip `exp`, so without this rule every such token
///    would stay a valid hint for good (SR2-2). It needs no relax flag: it
///    refuses nothing an ID token has ever contained.
pub fn decode_id_token_hint_claims(
    token: &str,
    config: &AuthConfig,
    validation: &Validation,
) -> Option<IdTokenClaims> {
    let data = config
        .keyring()
        .ok()?
        .decode::<serde_json::Map<String, serde_json::Value>>(token, validation, Utc::now())
        .ok()?;
    if !is_untyped(data.header.typ.as_deref()) {
        return None;
    }
    if NEVER_IN_AN_ID_TOKEN
        .iter()
        .any(|member| data.claims.contains_key(*member))
    {
        return None;
    }
    serde_json::from_value(serde_json::Value::Object(data.claims)).ok()
}

/// Whether a purpose-token verifier accepts a header `typ` (SA-03 rule 6).
///
/// Its own `typ` always. An untyped token only while
/// [`AuthConfig::require_access_token_typ`] is `false`, the one rolling
/// upgrade during which tokens minted by the previous release are still in
/// flight; the verifier's own `purpose` check then decides, as it did before.
pub fn purpose_token_typ_accepted(typ: Option<&str>, expected: &str, config: &AuthConfig) -> bool {
    typ_matches(typ, expected) || (!config.require_access_token_typ && is_untyped(typ))
}

/// Rate limit for the relaxed-window `warn!` in [`check_access_token_type`]:
/// with `require_access_token_typ` off every request may carry an untyped
/// token, and one log line per request would flood the log for the whole
/// rolling upgrade. At most one line per [`Self::INTERVAL_SECS`] per process,
/// carrying how many tokens were accepted since the previous line.
struct RelaxedTypWarning {
    /// Unix second of the last line written; `i64::MIN` before the first.
    last_logged: std::sync::atomic::AtomicI64,
    /// Acceptances since the last line, the current one included.
    accepted: std::sync::atomic::AtomicU64,
}

impl RelaxedTypWarning {
    const INTERVAL_SECS: i64 = 60;

    const fn new() -> Self {
        Self {
            last_logged: std::sync::atomic::AtomicI64::new(i64::MIN),
            accepted: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Record one acceptance at `now` (Unix seconds). `Some(n)` when a line is
    /// due, `n` being the acceptances it reports; `None` when it is not.
    fn admit(&self, now: i64) -> Option<u64> {
        use std::sync::atomic::Ordering;
        self.accepted.fetch_add(1, Ordering::Relaxed);
        let last = self.last_logged.load(Ordering::Relaxed);
        if last != i64::MIN && now.saturating_sub(last) < Self::INTERVAL_SECS {
            return None;
        }
        // One caller wins the interval; a racing one sees the new value.
        self.last_logged
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .ok()?;
        Some(self.accepted.swap(0, Ordering::Relaxed))
    }
}

static RELAXED_TYP_WARNING: RelaxedTypWarning = RelaxedTypWarning::new();

/// The access-token type gate shared by both decoders (SA-03).
///
/// 1. `typ` is `at+jwt` (case-insensitive, `application/` allowed): pass.
/// 2. `typ` is absent or the generic `JWT`: a token minted before SA-03.
///    Refused while [`AuthConfig::require_access_token_typ`] is `true`, the
///    default (D-7); admitted, with a warning, when an operator has relaxed it
///    for one rolling upgrade.
/// 3. Any other `typ`: another kind of token. Refused.
///
/// Then, whatever the `typ`: a token whose claims carry `purpose` is a
/// purpose token and is refused. This is what protects a relaxed deployment,
/// where a WebAuthn state or MFA token minted by the previous release is as
/// untyped as an access token.
fn check_access_token_type(
    header: &Header,
    token: &str,
    config: &AuthConfig,
) -> Result<(), AuthError> {
    let typ = header.typ.as_deref();
    if !typ_matches(typ, TYP_ACCESS_TOKEN) {
        if !is_untyped(typ) {
            return Err(AuthError::TokenInvalid("not an access token (typ)".into()));
        }
        if config.require_access_token_typ {
            return Err(AuthError::TokenInvalid(
                "access token has no typ at+jwt".into(),
            ));
        }
        if let Some(accepted) = RELAXED_TYP_WARNING.admit(Utc::now().timestamp()) {
            tracing::warn!(
                accepted,
                "accepted access tokens without typ at+jwt: require_access_token_typ is off \
                 (rolling-upgrade window; logged at most once every {}s)",
                RelaxedTypWarning::INTERVAL_SECS
            );
        }
    }
    if claims_carry_purpose(token) {
        return Err(AuthError::TokenInvalid(
            "a purpose token is not an access token".into(),
        ));
    }
    Ok(())
}

/// Whether the (already signature-verified) payload of `token` has a
/// `purpose` member. `AccessTokenClaims` ignores unknown members, so this is
/// read from the payload itself. An unreadable payload counts as carrying one:
/// it cannot have verified, and failing closed costs nothing.
fn claims_carry_purpose(token: &str) -> bool {
    #[derive(Deserialize)]
    struct Probe {
        #[serde(default)]
        purpose: Option<serde::de::IgnoredAny>,
    }
    let Some(payload) = token.split('.').nth(1) else {
        return true;
    };
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(payload) else {
        return true;
    };
    serde_json::from_slice::<Probe>(&bytes).map_or(true, |p| p.purpose.is_some())
}

/// Self-describing subject kind carried by an access token (FUNC-04).
///
/// Informational only (D-10) — no validator or authz path branches on this
/// claim; it exists so SDK modeling and audit attribution can distinguish
/// which kind of subject minted the token. Tokens issued before this claim
/// existed have no `sub_kind` key and deserialize to [`SubjectKind::User`]
/// via `#[serde(default)]` on [`AccessTokenClaims::sub_kind`] (D-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    /// A human user authenticated via password/social login/MFA.
    #[default]
    User,
    /// A service account authenticated via mTLS client certificate
    /// (device-auth cert-auth path).
    ServiceAccount,
    /// An OAuth2 client authenticated via the Client Credentials grant.
    OAuth2Client,
}

/// JWT claims embedded in every access token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    /// Subject — user ID (UUID string).
    pub sub: String,
    /// Tenant ID (UUID string).
    pub tenant_id: String,
    /// Organization ID (UUID string).
    pub org_id: String,
    /// Issuer.
    pub iss: String,
    /// Issued-at (Unix timestamp).
    pub iat: i64,
    /// Expiration (Unix timestamp).
    pub exp: i64,
    /// Unique token ID.
    ///
    /// For tokens issued from Phase 4 onward this equals the `session.id` of
    /// the issuing session (user flow) or a random UUIDv4 (M2M / no session
    /// row). Pre-Phase-4 tokens carry a random UUID here — D-15 session
    /// revocation tolerates this by treating the jti-to-session relationship
    /// as advisory.
    pub jti: String,
    /// OIDC session identifier — the `session.id` this token was issued from.
    ///
    /// # Why this exists alongside `jti`
    ///
    /// The `jti` doc above states the intended contract: for a user-flow token
    /// it *equals* the issuing session's id. Every login path honours it. The
    /// OAuth2 authorization-code and refresh paths did not — they minted a
    /// random `jti`, because a `jti` must be unique per token and a session
    /// issues many — so `is_session_active` looked up a session that had never
    /// existed and refused the token with "session revoked or expired".
    ///
    /// The effect was that **no OAuth2 access token could be used at
    /// `/oauth2/userinfo`**, which is to say UserInfo did not work for any OIDC
    /// client. Found by the OpenID Foundation suite: eight of the first eleven
    /// Basic OP modules failed on `EnsureHttpStatusCodeIs200` against the
    /// resource endpoint, all with the same 401.
    ///
    /// So the session travels in its own claim and `jti` goes back to being
    /// what RFC 7519 §4.1.7 says it is — a unique id for *this token*. Readers
    /// prefer `sid` and fall back to `jti`, which keeps every token issued
    /// before this claim existed working exactly as it did.
    ///
    /// `None` for a token with no session behind it: client-credentials, an
    /// RPT, a token exchange. Those are not weakened by the absence — there is
    /// no session to revoke.
    ///
    /// Named `sid` to match OIDC Core §2's ID-token claim, which already
    /// carries the same value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// OIDC Core §5.5 — UserInfo claims this grant asked for by name.
    ///
    /// An AXIAM private claim, prefixed because RFC 9068 §2.2 asks a JWT
    /// access token not to collide with the registered space and §5.5 defines
    /// no claim for carrying this. It is the *request*, resolved and filtered
    /// at the authorization endpoint
    /// (`axiam_oauth2::claims_request::userinfo_claims`) — never a value, and
    /// never something UserInfo may widen: UserInfo reads it to decide whether
    /// to release a claim it already holds.
    ///
    /// Absent for every token issued from a grant that sent no `claims`
    /// parameter, which keeps every token AXIAM issued before §5.5 support
    /// byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub axiam_requested_claims: Option<Vec<String>>,
    /// Token audience — `"axiam:user"` or `"axiam:m2m"`.
    ///
    /// `None` means the token was issued before Phase 4 and should be treated
    /// as `axiam:user` when `AuthConfig.allow_missing_aud_as_user` is `true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    /// OAuth2 scopes (space-separated string). Present when non-empty
    /// scopes are granted — both Client Credentials and Authorization
    /// Code flows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// SA-18 (N15, D-1) — the names of the subject's **global** roles in this
    /// token's tenant, assigned directly or through a group, sorted and
    /// de-duplicated. Resource-scoped assignments are not included.
    ///
    /// Present **only** when the grant carried the `roles` scope; absent — not
    /// `[]` — otherwise, so a consumer can tell "not requested" from "holds no
    /// roles". A snapshot taken at mint time, stale for at most one token
    /// lifetime: nothing on the server reads it to authorize anything, and
    /// `require_access` remains the authoritative check. Never carried by an
    /// ID token or released by UserInfo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<Vec<String>>,
    /// Self-describing subject kind (FUNC-04, D-09/D-10/D-11).
    ///
    /// Always serialized when a token is issued. Missing on decode (a
    /// pre-phase token) defaults to [`SubjectKind::User`]. Does not affect
    /// signature or expiry validation. It **does** decide one thing since S-9:
    /// the REST management routes admit a machine-audience token only when
    /// this is [`SubjectKind::ServiceAccount`], so an RFC 8693 exchange that
    /// narrowed a *user* token to `axiam:m2m` is not mistaken for a service
    /// account there. It is also what the audit log records as the actor type.
    #[serde(default)]
    pub sub_kind: SubjectKind,
    /// RFC 8693 §4.1 actor claim — B3 token exchange, **delegation only**.
    ///
    /// Present when this token was minted by an exchange that carried an
    /// `actor_token`: `sub` remains the user, and this names the party acting
    /// for them. Absent on every ordinary token, and — deliberately — absent
    /// on an *impersonation* exchange too, because impersonation's whole
    /// definition is that the resulting token records no actor. (Since #819
    /// it does carry the exchanging client's `client_id` and the
    /// [`Self::axiam_exchanged`] marker, which say that an exchange produced
    /// it, not who acted.) That is exactly why impersonation is off by
    /// default, gated behind a per-client grant, and audited: the audit
    /// record is the only place the acting is visible.
    ///
    /// Nested for chained delegation (`act.act`), capped at
    /// [`MAX_ACT_CHAIN_DEPTH`] — an uncapped chain is an unbounded field
    /// inside a signed token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<ActClaim>,
    /// UMA 2.0 `permissions` claim (X2) — present **only** on an RPT.
    ///
    /// Its presence is what makes a token an RPT; there is no separate token
    /// type, because an RPT is an ordinary AXIAM access token that additionally
    /// says which `(resource, scopes)` pairs were allowed when it was issued.
    ///
    /// These are a **record of a decision already made**, not an input to a
    /// future one. Nothing in the authorization path reads this claim to grant
    /// anything: a live check re-evaluates against the engine. That matters
    /// because a grant revoked after issuance does not retroactively empty a
    /// live RPT — which is why RPT lifetime is bounded to the minimum of the
    /// subject token's remaining life, the configured maximum, and 300 s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<RptPermission>>,
    /// Provenance of a cross-domain exchange (X4) — present **only** on a
    /// token minted from an *external* IdP's subject token.
    ///
    /// Two jobs, and the second is the reason it is inside the signed token
    /// rather than only in the audit log:
    ///
    /// 1. A resource server can tell a cross-domain token from a
    ///    locally-issued one without asking us anything.
    /// 2. **It makes the exchange non-transitive.** Both exchange paths refuse
    ///    a subject token carrying this claim, so a token minted from a
    ///    partner's token can never be exchanged again — ours or theirs.
    ///    Without it, trust composes silently: A trusts B, B trusts C,
    ///    therefore A trusts C, which nobody configured and nobody can see.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext_exchange: Option<ExtExchangeClaim>,
    /// AXIAM private claim: this token was minted by an RFC 8693 token
    /// exchange (G-D, #819). Always `true` when present; absent on every other
    /// token, so a token from any other grant is byte-identical to one issued
    /// before this claim existed.
    ///
    /// # Why a new claim, and why every exchange shape carries it
    ///
    /// Since #819 an exchanged token carries RFC 9068's `client_id`, naming
    /// the client that ran the exchange. That alone would make it look, to
    /// the #518 actor-token rule, like a token *issued to* that client — and
    /// it is not: the client only had to *hold* the subject token, which may
    /// have been issued to anybody (an MCP server holds its callers' tokens by
    /// design). Exchanging a foreign token and then presenting the result as
    /// an `actor_token` would write the foreign token's `sub` into `act`,
    /// which is exactly what #518 (D-5) refuses. This claim is what lets
    /// `axiam_oauth2::token_exchange` refuse an exchanged token as an actor.
    ///
    /// No existing claim covers all three exchange shapes: `act` is absent on
    /// an impersonation, `ext_exchange` is present only on X4, and a missing
    /// `sid` is shared with client-credentials tokens and RPTs. Hence a
    /// separate, `axiam_`-prefixed claim (RFC 9068 §2.2 asks private claims
    /// not to collide with the registered space, as
    /// [`Self::axiam_requested_claims`] does).
    ///
    /// It is inside the signed token and only [`issue_exchanged_token`] sets
    /// it; a `token.pre_issue` reactor cannot, because reactor claims render
    /// under `ext`. It weakens the "indistinguishable" property of an
    /// impersonation exchange only to the extent that `client_id` already
    /// does: a resource server can see that the token came from an exchange,
    /// not whether it was a delegation or an impersonation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub axiam_exchanged: Option<bool>,
    /// RFC 7800 / RFC 8705 §3.1 confirmation claim (X5.1) — present **only**
    /// on a sender-constrained token.
    ///
    /// Its presence changes what the token *is*. An ordinary AXIAM access
    /// token is a bearer credential: whoever holds it may use it. A token
    /// carrying `cnf` is not — it names a key, and a resource server that
    /// accepts it without checking that the caller holds that key has silently
    /// converted it back into a bearer token. That is why the SDK contract
    /// (§10.1, contract 1.15) makes the check mandatory rather than optional,
    /// and why it is phrased as "reject when you cannot verify" rather than
    /// "verify when you can": a middleware that does not understand `cnf` must
    /// refuse the token, not ignore the claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<CnfClaim>,
    /// RFC 9068 §2.2 — the `client_id` this token was issued to (W7, X7 G8).
    ///
    /// Present on a token minted by the OAuth2 authorization-code grant and by
    /// a refresh of one, by the CIBA and device grants, and (since #819) by a
    /// token exchange, where it names the *exchanging* client; absent
    /// everywhere else, including on every token issued before this wave. Absent is not "unknown to be safe": a resource
    /// server that needs to know which relying party is holding a token, and
    /// finds no answer, must treat the answer as *no relying party it can
    /// name*.
    ///
    /// # Why AXIAM needed it
    ///
    /// The UserInfo endpoint releases `phone_number` and `address` only while
    /// a consent record exists, and a consent record names the relying party
    /// it was given to (`axiam_oauth2::sensitive::consent_type`). Until this
    /// claim existed, an access token identified its subject and its scopes
    /// but not its audience-in-fact, so UserInfo could not tell whose consent
    /// to look for — and "any consent this user ever gave" would release a
    /// postal address to a client the user consented to a *different* client
    /// receiving. The claim is what makes per-client consent enforceable at
    /// the point of release rather than only at the point of authorization.
    ///
    /// It is also what makes M10 checkable: a `fapi2`-issued token is
    /// recognisable as such at UserInfo, where no authorization request is in
    /// hand and neither of the other two FAPI gates has run.
    ///
    /// A client-credentials token does not carry it, and does not need to: its
    /// `sub` *is* the `client_id` ([`AccessTokenSpec::oauth2_client`]).
    /// Duplicating it would create two fields that can disagree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// X1 — custom claims contributed by a `token.pre_issue` reactor.
    ///
    /// # Why a nested object rather than flattened top-level claims
    ///
    /// The reactor patch keys are `ext.department`, `ext.cost_center`, … and
    /// the obvious rendering is one top-level claim per key. That would need
    /// `#[serde(flatten)]`, and `flatten` forces serde to buffer the **whole
    /// struct** through an intermediate map on *every* deserialization — which
    /// is to say on every access-token validation, the hottest path in the
    /// product. Reactors are not allowed to cost the un-hooked path anything
    /// (X1.6: "hot-path cells must show zero delta"), so the claim is a nested
    /// object whose absence costs one `Option` check.
    ///
    /// Keys are stored with the `ext.` prefix **stripped**: the namespace is
    /// the claim name, so `ext.department` reads back as `ext: {"department":
    /// …}`. Nothing outside the namespace can appear here — the allow-list is
    /// enforced by the reply validator, again by the gate, and the prefix is
    /// removed by the one function that builds this map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext: Option<std::collections::BTreeMap<String, String>>,
}

impl AccessTokenClaims {
    /// Whether this token is a UMA requesting party token (RPT).
    ///
    /// An RPT authorizes the resource-server permissions it lists and nothing
    /// else. It names a user as `sub` and that user's session as `sid`, so
    /// every reader that admits a token as *its user's sign-in* must ask this
    /// first: the REST user extractor, the gRPC interceptor, the UMA grant's
    /// `claim_token`, and the token exchange's subject and actor tokens. An
    /// introspection endpoint reads an RPT like any other token.
    ///
    /// The claim's **presence** decides, not its content: an RPT with an empty
    /// permission list is still not a sign-in.
    pub fn is_rpt(&self) -> bool {
        self.permissions.is_some()
    }

    /// Whether this token was minted by a grant that names **no session**: a
    /// client's token without `sid` (the device grant, a code grant with no
    /// session), an RPT, or an exchanged token (`axiam_exchanged`, and before
    /// #819 `act` or `ext_exchange`).
    ///
    /// Its `jti` is minted fresh for that one token and names no session row,
    /// so a lookup by it would find nothing and refuse a live token.
    pub fn is_grant_without_session(&self) -> bool {
        self.sid.is_none()
            && (self.client_id.is_some()
                || self.is_rpt()
                || self.act.is_some()
                || self.ext_exchange.is_some()
                || self.axiam_exchanged.is_some())
    }

    /// The raw session identifier this token names, if it names one.
    ///
    /// The single statement of the rule every reader of a token's session
    /// applies (the REST extractor, REST and gRPC introspection): `sid` first,
    /// else `jti`, unless the token comes from a grant that names no session
    /// ([`Self::is_grant_without_session`]), which names none.
    ///
    /// The `jti` fallback is what covers a first-party sign-in token (password,
    /// OPAQUE, TOTP, WebAuthn, directory): the login path stores its session's
    /// id in `jti` and sets no `sid` (see the `sid` field). Reading `sid` alone
    /// would leave exactly those tokens active after logout.
    ///
    /// Returned unparsed so that each caller decides what an unusable
    /// identifier means for it.
    pub fn session_reference(&self) -> Option<&str> {
        match self.sid.as_deref() {
            Some(sid) => Some(sid),
            None if self.is_grant_without_session() => None,
            None => Some(&self.jti),
        }
    }
}

/// The `ext.` namespace prefix a `token.pre_issue` patch key carries, and the
/// only prefix [`ext_claims_from_patch`] will accept.
pub const EXT_CLAIM_PREFIX: &str = "ext.";

/// Turn a validated `token.pre_issue` patch into the `ext` claim object.
///
/// Returns `None` for an empty patch so an unhooked token is byte-identical to
/// one issued before X1 existed.
///
/// # This is a renderer, not a second allow-list
///
/// A key that is not in the `ext.` namespace has already been refused twice
/// (the reply validator, then the gate). If one arrives here anyway it is
/// **dropped and logged at ERROR** rather than written under some fallback
/// name: this function's contract is that everything it emits is inside the
/// namespace, and the only way to keep that true when handed something outside
/// it is not to emit it. Dropping is safe *here specifically* — unlike in the
/// reply path, where §22.4 rule 1 forbids partial application — because by this
/// point the operation has already been authorized to proceed and no reactor
/// author is being told their field was applied.
pub fn ext_claims_from_patch(
    patch: &std::collections::BTreeMap<String, String>,
) -> Option<std::collections::BTreeMap<String, String>> {
    let mut claims = std::collections::BTreeMap::new();
    for (key, value) in patch {
        match key.strip_prefix(EXT_CLAIM_PREFIX) {
            Some(name) if !name.is_empty() => {
                claims.insert(name.to_string(), value.clone());
            }
            _ => {
                tracing::error!(
                    target: "axiam::reactor",
                    claim = %key,
                    "a token.pre_issue patch key outside the `ext.` namespace reached \
                     claim rendering — two allow-list checks were bypassed; dropping it"
                );
            }
        }
    }
    (!claims.is_empty()).then_some(claims)
}

/// RFC 7800 confirmation claim, carrying either or both of the two
/// sender-constraining methods AXIAM implements.
///
/// Deliberately a struct of optional fields rather than an enum: RFC 7800
/// permits several confirmation methods in one claim, and a token that arrived
/// carrying a method AXIAM does not implement must still round-trip through
/// `serde` intact rather than fail to decode. What it must *not* do is
/// validate — see [`CnfClaim::names_only_known_methods`], which answers `false`
/// for exactly that case, and [`verify_token_binding`], which treats it as a
/// refusal.
///
/// # Both at once is a conjunction, never a disjunction
///
/// A `cnf` carrying both `x5t#S256` and `jkt` means the holder must satisfy
/// **both**. Reading it as "either will do" would let a client that had asked
/// for two constraints be used with one — which is strictly weaker than what it
/// asked for, and is the failure mode of every "check whichever we can" binding
/// validator.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CnfClaim {
    /// RFC 8705 §3.1 `x5t#S256` — the base64url-encoded (unpadded) SHA-256
    /// digest of the DER-encoded client certificate the token was issued to.
    #[serde(rename = "x5t#S256", default, skip_serializing_if = "Option::is_none")]
    pub x5t_s256: Option<String>,
    /// RFC 9449 §6.1 `jkt` — the base64url-encoded (unpadded) SHA-256 RFC 7638
    /// thumbprint of the public key whose DPoP proof was presented at the token
    /// endpoint.
    ///
    /// A token carrying this is usable only by a caller that can sign a fresh
    /// DPoP proof with the corresponding private key, on every request. That is
    /// a different cost class from `x5t#S256` — an asymmetric verification per
    /// request rather than one SHA-256 — and `axiam_oauth2::dpop`'s module docs
    /// say so with a measured number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jkt: Option<String>,
}

impl CnfClaim {
    /// Build a certificate-thumbprint confirmation (RFC 8705 §3.1).
    pub fn from_certificate_thumbprint(thumbprint: impl Into<String>) -> Self {
        Self {
            x5t_s256: Some(thumbprint.into()),
            jkt: None,
        }
    }

    /// Build a DPoP key-thumbprint confirmation (RFC 9449 §6).
    pub fn from_dpop_thumbprint(jkt: impl Into<String>) -> Self {
        Self {
            x5t_s256: None,
            jkt: Some(jkt.into()),
        }
    }

    /// Add a DPoP confirmation to an existing one, producing a `cnf` that
    /// demands both.
    #[must_use]
    pub fn with_dpop_thumbprint(mut self, jkt: impl Into<String>) -> Self {
        self.jkt = Some(jkt.into());
        self
    }

    /// The certificate thumbprint this token is bound to, if it names one.
    pub fn certificate_thumbprint(&self) -> Option<&str> {
        self.x5t_s256.as_deref()
    }

    /// The DPoP key thumbprint this token is bound to, if it names one.
    pub fn dpop_thumbprint(&self) -> Option<&str> {
        self.jkt.as_deref()
    }

    /// Whether this confirmation names at least one method this build can
    /// check, and no method it cannot.
    ///
    /// The second half is what makes the invariant hold. A `cnf` that names
    /// *some* method a validator understands alongside one it does not is still
    /// a constraint the validator cannot fully enforce — but AXIAM's
    /// [`CnfClaim`] can only represent the two it implements, so anything
    /// unknown deserializes into neither field and this answers `false`. A
    /// `cnf` naming no method at all — `{}` — also answers `false`, because an
    /// empty confirmation is not the same as an absent one and reading it as
    /// "unbound" would let a stripped claim downgrade a token.
    pub fn names_only_known_methods(&self) -> bool {
        self.x5t_s256.is_some() || self.jkt.is_some()
    }
}

/// X4 provenance claim: which foreign issuer's token this one came from.
///
/// Deliberately just the issuer. The external `sub` is in the audit record,
/// not here — a downstream service has no use for a partner-local identifier
/// and every reason not to key anything on it, whereas the issuer is what a
/// policy would actually branch on.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExtExchangeClaim {
    /// The external IdP's `iss`, exactly as it appeared in the subject token.
    pub iss: String,
}

/// RFC 8693 §4.1 `act` claim: who is acting on the subject's behalf.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActClaim {
    /// The actor's identifier — a `client_id` for a service actor.
    pub sub: String,
    /// The previous actor in a delegation chain, innermost last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<Box<ActClaim>>,
}

impl ActClaim {
    /// Number of actors in this chain, counting `self`.
    pub fn depth(&self) -> usize {
        1 + self.act.as_ref().map_or(0, |inner| inner.depth())
    }
}

/// How many actors an `act` chain may name before an exchange is refused.
///
/// Three is not a round number chosen for tidiness: beyond a
/// user → gateway → service → service hop nobody reads the chain, and the
/// claim is carried in every request the token authenticates. A cap makes the
/// token size bounded; no cap makes it a function of how many times an
/// attacker can re-exchange.
pub const MAX_ACT_CHAIN_DEPTH: usize = 3;

// ---------------------------------------------------------------------------
// Signing — one tail, one place (F4)
// ---------------------------------------------------------------------------

/// Sign `claims` with the deployment's active key, naming it in the header, or
/// with the key that signs `alg` where a client asked for one (#1109).
///
/// Generic over the claim type so the ID token, whose claims are a different
/// struct entirely, signs through the same path as the access tokens rather
/// than past it.
///
/// The `kid` (X7 §1.3) is the one the JWKS publishes for the key: both come from
/// [`JwtPublicKey::kid`], so they cannot be configured apart. It is what lets a
/// key change publish two keys without a relying party guessing between them.
fn sign_claims<T: Serialize>(
    claims: &T,
    typ: &str,
    alg: Option<TokenSigningAlg>,
    config: &AuthConfig,
) -> Result<String, AuthError> {
    sign_with_header(claims, typ, true, alg, config)
}

/// The one encoder behind every token AXIAM signs: the key for `alg` (`None`:
/// the active one), its algorithm, the given `typ` and, when `named`, the key's
/// `kid`.
fn sign_with_header<T: Serialize>(
    claims: &T,
    typ: &str,
    named: bool,
    alg: Option<TokenSigningAlg>,
    config: &AuthConfig,
) -> Result<String, AuthError> {
    let ring = config.keyring()?;
    let (key, private) = ring.signer(alg)?;
    let mut header = Header::new(key.public().algorithm());
    // SA-03 — every token names its kind; see `TYP_ACCESS_TOKEN`.
    header.typ = Some(typ.to_owned());
    header.kid = named.then(|| key.kid().to_owned());
    jsonwebtoken::encode(&header, claims, private)
        .map_err(|e| AuthError::Crypto(format!("JWT encode: {e}")))
}

/// Sign a purpose token (WebAuthn state, MFA challenge, MFA setup) with the
/// deployment key, under its own `typ` (SA-03).
///
/// The same key as the access and ID tokens, but **no `kid`** (S-8): only
/// AXIAM reads a purpose token back, and [`verify_purpose_token`] tries its own
/// one to three configured keys, never a JWKS lookup. A relying party that selects keys strictly by
/// `kid` therefore finds no key for a purpose token, which is the one
/// separation such verifiers relied on before purpose tokens were typed (N14).
/// `typ` must not be [`TYP_ACCESS_TOKEN`]: the whole point of the header is
/// that the two can never be mistaken for each other.
pub fn sign_purpose_token<T: Serialize>(
    claims: &T,
    typ: &str,
    config: &AuthConfig,
) -> Result<String, AuthError> {
    if typ_matches(Some(typ), TYP_ACCESS_TOKEN) || is_untyped(Some(typ)) {
        return Err(AuthError::Crypto(format!(
            "a purpose token cannot be typed {typ}"
        )));
    }
    sign_with_header(claims, typ, false, None, config)
}

/// Sign an OIDC back-channel logout token (`typ: logout+jwt`) with the
/// deployment key, naming that key's JWKS `kid` (#880, contract 1.69).
///
/// Unlike a purpose token, a logout token is verified by a **relying party**,
/// through the JWKS, and standard RP libraries — the AXIAM SDKs among them —
/// select the key by `kid`: without one the token is unverifiable for them, and
/// ambiguous for everybody once a rotation publishes two keys. So it is signed
/// through [`sign_claims`], the same header as the access and ID tokens.
///
/// The `kid` makes it a token a strictly-by-`kid` verifier finds a key for, so
/// what keeps it from passing for an access token is not the key lookup but its
/// `typ` (refused by every access-token decoder here, and by CONTRACT §10.1
/// rule 10) and its claim set, which carries no `tenant_id` or `org_id`
/// (refused by [`AccessTokenClaims`] and by §10.1 rule 4).
///
/// `alg` is the client's `id_token_signed_response_alg`: a relying party
/// verifies a logout token as it verifies an ID token (Back-Channel Logout 1.0
/// §2.6).
pub fn sign_logout_token<T: Serialize>(
    claims: &T,
    alg: Option<TokenSigningAlg>,
    config: &AuthConfig,
) -> Result<String, AuthError> {
    sign_claims(claims, TYP_LOGOUT_TOKEN, alg, config)
}

/// Sign a security event token (`typ: secevent+jwt`) with the deployment key,
/// naming that key's JWKS `kid`: its receiver selects the key by it.
/// `axiam_oauth2::ssf::sign_set` decides what may be signed.
pub fn sign_security_event_token<T: Serialize>(
    claims: &T,
    config: &AuthConfig,
) -> Result<String, AuthError> {
    sign_claims(claims, TYP_SECURITY_EVENT, None, config)
}

/// The JWKS `kid` of the Ed25519 public key in `public_key_pem`, or `None` when
/// the PEM is not a well-formed Ed25519 `SubjectPublicKeyInfo` (exactly 44 DER
/// bytes: a 12-byte OID header and the 32-byte key).
///
/// The derivation is [`JwtPublicKey::kid`]. Issuance and the JWKS take it from
/// the keyring; this is for a caller that holds a PEM.
pub fn ed25519_jwk_kid(public_key_pem: &str) -> Option<String> {
    use base64::engine::general_purpose::STANDARD;

    let b64: String = public_key_pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let der = STANDARD.decode(&b64).ok()?;
    if der.len() != 44 {
        return None;
    }
    let raw = <[u8; 32]>::try_from(&der[12..]).ok()?;
    Some(JwtPublicKey::Ed25519(raw).kid())
}

// ---------------------------------------------------------------------------
// AccessTokenSpec — one description of a token, one way to mint it (F4)
// ---------------------------------------------------------------------------

/// When an access token expires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expiry {
    /// `iat + config.access_token_lifetime_secs` — the ordinary grants.
    FromConfig,
    /// `iat + n`, for a caller that computed its own ceiling (the UMA RPT
    /// takes the minimum of the subject token's remaining life, the
    /// deployment ceiling and the protocol default).
    Lifetime(i64),
    /// An absolute instant, for RFC 8693 exchange, where the new token must
    /// not outlive what authorised it.
    At(i64),
}

/// Everything an AXIAM access token can carry, described once.
///
/// # Why this exists
///
/// Token issuance had grown into twelve functions in three telescoping chains:
///
/// ```text
/// issue_access_token -> _bound -> _enriched
/// issue_client_credentials_token -> _bound -> _enriched
/// issue_service_account_client_credentials_token -> _enriched
/// ```
///
/// Each tier existed only to add one parameter to the tier below.
/// `issue_access_token_bound` is a one-line delegation that adds `cnf`;
/// `_enriched` is a one-line delegation that adds `ext`. Five of the twelve
/// carried `#[allow(clippy::too_many_arguments)]`, and `issue_id_token` takes
/// ten positional parameters, five of them `Option`.
///
/// The shape had a cost beyond looking untidy: **adding one claim meant adding
/// one function per chain**, so a module whose entire job is "describe a token
/// and sign it" was closed to extension. It also meant five copies of the
/// signing tail and five copies of the `scopes.join(" ")` dance, each free to
/// drift.
///
/// A spec plus [`sign_claims`] replaces that. New claims become new builder
/// methods with a default, and every grant reaches the signer through one
/// path.
///
/// # Cost
///
/// None at runtime. The spec is a stack value, monomorphised away, and it
/// performs exactly the allocations the inline versions did (`scope`,
/// `aud`, the id strings). The twelve named functions remain as thin
/// delegations, so no caller had to change and no token changed shape --
/// which is what the existing token suites assert.
///
/// # Example
///
/// ```ignore
/// let token = AccessTokenSpec::user(user_id, tenant_id, org_id, session.id.to_string())
///     .scopes(&granted)
///     .cnf(certificate_binding_for(&client, &proofs)?)
///     .issue(&config)?;
/// ```
#[derive(Debug, Clone)]
pub struct AccessTokenSpec {
    sub: String,
    sub_kind: SubjectKind,
    tenant_id: Uuid,
    org_id: Uuid,
    scope: Option<String>,
    jti: String,
    sid: Option<String>,
    aud: String,
    expiry: Expiry,
    cnf: Option<CnfClaim>,
    ext: Option<std::collections::BTreeMap<String, String>>,
    act: Option<ActClaim>,
    permissions: Option<Vec<RptPermission>>,
    ext_exchange: Option<ExtExchangeClaim>,
    exchanged: bool,
    client_id: Option<String>,
    requested_userinfo_claims: Option<Vec<String>>,
    roles: Option<Vec<String>>,
}

impl AccessTokenSpec {
    fn new(
        sub: String,
        sub_kind: SubjectKind,
        tenant_id: Uuid,
        org_id: Uuid,
        jti: String,
        aud: &str,
    ) -> Self {
        Self {
            sub,
            sub_kind,
            tenant_id,
            org_id,
            scope: None,
            jti,
            sid: None,
            aud: aud.to_owned(),
            expiry: Expiry::FromConfig,
            cnf: None,
            ext: None,
            act: None,
            permissions: None,
            ext_exchange: None,
            exchanged: false,
            client_id: None,
            requested_userinfo_claims: None,
            roles: None,
        }
    }

    /// A token for a logged-in user, audience [`AUD_USER`].
    ///
    /// `jti` should be the issuing `session.id`, which is what makes D-15's
    /// stateless revocation check possible without a datastore read.
    pub fn user(user_id: Uuid, tenant_id: Uuid, org_id: Uuid, jti: impl Into<String>) -> Self {
        Self::new(
            user_id.to_string(),
            SubjectKind::User,
            tenant_id,
            org_id,
            jti.into(),
            AUD_USER,
        )
    }

    /// A token for the OAuth2 client-credentials grant, audience [`AUD_M2M`].
    ///
    /// `sub` is the `client_id`, and `jti` is a fresh UUIDv4: there is no
    /// session row behind a machine token, so the `jti` is a uniqueness marker
    /// inside an already-signed JWT rather than a record id.
    pub fn oauth2_client(client_id: &str, tenant_id: Uuid, org_id: Uuid) -> Self {
        Self::new(
            client_id.to_owned(),
            SubjectKind::OAuth2Client,
            tenant_id,
            org_id,
            Uuid::new_v4().to_string(),
            AUD_M2M,
        )
    }

    /// A token for a service account, audience [`AUD_M2M`].
    ///
    /// Both service-account paths -- mTLS device auth and client credentials --
    /// mint this shape, so the audience describes what kind of principal holds
    /// the token rather than which endpoint issued it (§17.2 residual 1).
    pub fn service_account(
        user_id: Uuid,
        tenant_id: Uuid,
        org_id: Uuid,
        jti: impl Into<String>,
    ) -> Self {
        Self::new(
            user_id.to_string(),
            SubjectKind::ServiceAccount,
            tenant_id,
            org_id,
            jti.into(),
            AUD_M2M,
        )
    }

    /// A token minted by an RFC 8693 exchange, where the caller decides the
    /// subject, its kind and the audience.
    ///
    /// Always stamps the `axiam_exchanged` marker
    /// ([`AccessTokenClaims::axiam_exchanged`]), so no exchange path can forget
    /// it: the #518 actor-token rule depends on it.
    pub fn exchanged(
        subject: &str,
        sub_kind: SubjectKind,
        tenant_id: Uuid,
        org_id: Uuid,
        jti: impl Into<String>,
        aud: &str,
    ) -> Self {
        let mut spec = Self::new(
            subject.to_owned(),
            sub_kind,
            tenant_id,
            org_id,
            jti.into(),
            aud,
        );
        spec.exchanged = true;
        spec
    }

    /// Stamp a space-separated `scope` claim. An empty slice omits the claim.
    #[must_use]
    pub fn scopes(mut self, scopes: &[String]) -> Self {
        self.scope = if scopes.is_empty() {
            None
        } else {
            Some(scopes.join(" "))
        };
        self
    }

    /// Name the relying party this token was issued to (RFC 9068 §2.2, W7).
    ///
    /// `None` reproduces the token every caller received before this method
    /// existed, byte for byte, which is why only the OAuth2 grants call it
    /// with `Some` — the code, refresh, CIBA and device grants (#681), and
    /// since #819 the token exchange. The claim is a fact about a grant; a
    /// token minted by a login or an mTLS device sign-in has no relying party
    /// to name.
    ///
    /// #681 put an exchange in the second group too. That was wrong: an
    /// exchange is a grant at the token endpoint by an authenticated client,
    /// and RFC 9068 §2.2 makes `client_id` REQUIRED on a JWT access token, so
    /// [`issue_exchanged_token`] names the *exchanging* client. Naming it does
    /// not make the token "issued to" that client in the #518 sense — see
    /// [`AccessTokenClaims::axiam_exchanged`] for why an exchanged token is
    /// still never accepted as an `actor_token`.
    #[must_use]
    pub fn client_id(mut self, client_id: Option<&str>) -> Self {
        self.client_id = client_id.map(str::to_owned);
        self
    }

    /// Override the audience.
    #[must_use]
    pub fn aud(mut self, aud: &str) -> Self {
        self.aud = aud.to_owned();
        self
    }

    /// Sender-constrain the token (RFC 8705 §3 / RFC 9449). `None` leaves it
    /// unbound and reproduces the token a client that registered no binding
    /// has always received.
    #[must_use]
    pub fn cnf(mut self, cnf: Option<CnfClaim>) -> Self {
        self.cnf = cnf;
        self
    }

    /// Carry the `ext` claims a `token.pre_issue` reactor contributed (X1).
    ///
    /// This must be the **rendered** map from `ext_claims_from_patch`, not a
    /// raw reactor patch: neither this builder nor [`sign_claims`] knows about
    /// the allow-list, and neither must be the place anyone thinks it is
    /// enforced.
    #[must_use]
    pub fn ext(mut self, ext: Option<std::collections::BTreeMap<String, String>>) -> Self {
        self.ext = ext;
        self
    }

    /// Name the party acting on the subject's behalf (RFC 8693 §4.1,
    /// delegation only).
    #[must_use]
    pub fn act(mut self, act: Option<ActClaim>) -> Self {
        self.act = act;
        self
    }

    /// Record that the subject arrived from an external issuer (X4).
    #[must_use]
    pub fn ext_exchange(mut self, ext_exchange: Option<ExtExchangeClaim>) -> Self {
        self.ext_exchange = ext_exchange;
        self
    }

    /// Make this an RPT by attaching the UMA permission set (X2).
    ///
    /// Deliberately does not also stamp `scope`: two places to read authority
    /// from, only one of which was evaluated, is a resource server's worst
    /// case.
    #[must_use]
    pub fn permissions(mut self, permissions: Vec<RptPermission>) -> Self {
        self.permissions = Some(permissions);
        self
    }

    /// Carry the `roles` claim (SA-18, N15). `None` — every grant that was
    /// not granted the `roles` scope — leaves the claim absent and the token
    /// byte-identical to one minted before the claim existed.
    ///
    /// The caller decides the value (the global role names, read at mint
    /// time); this builder neither reads roles nor checks the scope.
    #[must_use]
    pub fn roles(mut self, roles: Option<Vec<String>>) -> Self {
        self.roles = roles;
        self
    }

    /// Bind this token to the session it was issued from (`sid`).
    ///
    /// Call it wherever a session exists. Omitting it does not fail — it
    /// produces a token nothing can revoke ahead of its expiry, which is
    /// correct for client-credentials and wrong for anything a user signed in
    /// for. See [`AccessTokenClaims::sid`].
    #[must_use]
    /// OIDC Core §5.5 — the UserInfo claims this grant asked for by name.
    ///
    /// An empty slice leaves the claim absent, so a grant that sent no
    /// `claims` parameter produces a byte-identical token to one issued before
    /// this method existed. That is the same property `cnf`, `ext` and
    /// `client_id` each preserve, and it is what lets the OAuth2 paths call
    /// this unconditionally.
    pub fn requested_userinfo_claims(mut self, claims: &[String]) -> Self {
        self.requested_userinfo_claims = (!claims.is_empty()).then(|| claims.to_vec());
        self
    }

    pub fn session(mut self, session_id: Option<Uuid>) -> Self {
        self.sid = session_id.map(|s| s.to_string());
        self
    }

    /// Expire `secs` after issuance instead of after
    /// `config.access_token_lifetime_secs`.
    #[must_use]
    pub fn lifetime_secs(mut self, secs: i64) -> Self {
        self.expiry = Expiry::Lifetime(secs);
        self
    }

    /// Expire at an absolute instant. Issuing refuses if it has already
    /// passed, because a token that is born expired is a caller bug rather
    /// than a short-lived credential.
    #[must_use]
    pub fn expires_at(mut self, unix_ts: i64) -> Self {
        self.expiry = Expiry::At(unix_ts);
        self
    }

    /// Build the claim set as of `now`.
    ///
    /// Split out from [`Self::issue`] so the tests can pin the clock and
    /// compare two tokens byte for byte; `issue` is the only public way in,
    /// and it always reads the real clock. An auth library that let a caller
    /// choose `iat` would be handing out a backdating primitive.
    fn claims_at(&self, config: &AuthConfig, now: i64) -> Result<AccessTokenClaims, AuthError> {
        let exp = match self.expiry {
            Expiry::FromConfig => now + config.access_token_lifetime_secs as i64,
            Expiry::Lifetime(secs) => now + secs,
            Expiry::At(ts) => {
                if ts <= now {
                    return Err(AuthError::Crypto(
                        "exchanged token would already be expired".into(),
                    ));
                }
                ts
            }
        };
        Ok(AccessTokenClaims {
            sub: self.sub.clone(),
            tenant_id: self.tenant_id.to_string(),
            org_id: self.org_id.to_string(),
            iss: config.effective_issuer().to_owned(),
            iat: now,
            exp,
            jti: self.jti.clone(),
            sid: self.sid.clone(),
            aud: Some(self.aud.clone()),
            scope: self.scope.clone(),
            sub_kind: self.sub_kind,
            act: self.act.clone(),
            permissions: self.permissions.clone(),
            ext_exchange: self.ext_exchange.clone(),
            axiam_exchanged: self.exchanged.then_some(true),
            cnf: self.cnf.clone(),
            ext: self.ext.clone(),
            client_id: self.client_id.clone(),
            axiam_requested_claims: self.requested_userinfo_claims.clone(),
            roles: self.roles.clone(),
        })
    }

    /// Mint and sign the token.
    pub fn issue(&self, config: &AuthConfig) -> Result<String, AuthError> {
        let claims = self.claims_at(config, Utc::now().timestamp())?;
        sign_claims(&claims, TYP_ACCESS_TOKEN, None, config)
    }
}

/// Issue a signed JWT access token.
///
/// `jti` should be the `session.id` of the issuing session (pass
/// `session.id.to_string()`). This enables stateless session revocation
/// checks in D-15 without a DB lookup.
///
/// `aud` should be [`AUD_USER`] for user-facing tokens.
///
/// When `scopes` is non-empty a space-separated `scope` claim is
/// included in the token; otherwise the claim is omitted.
pub fn issue_access_token(
    user_id: Uuid,
    tenant_id: Uuid,
    org_id: Uuid,
    scopes: &[String],
    config: &AuthConfig,
    jti: String,
    aud: &str,
) -> Result<String, AuthError> {
    issue_access_token_bound(user_id, tenant_id, org_id, scopes, config, jti, aud, None)
}

/// [`issue_access_token`], optionally **sender-constrained** to a client
/// certificate (X5.1, RFC 8705 §3).
///
/// Passing `Some(cnf)` adds the confirmation claim; passing `None` produces a
/// byte-identical token to [`issue_access_token`], which is why that function
/// is a one-line delegation rather than a copy. Every existing caller keeps
/// issuing unbound tokens without knowing this parameter exists — the FAPI
/// posture stays one switch on one client, not a change to token issuance
/// everywhere.
///
/// # Cost
///
/// One `Option<CnfClaim>` move and, when bound, ~60 extra bytes inside the
/// signed payload. No extra cryptography: the certificate was verified during
/// the TLS handshake and its thumbprint is a SHA-256 over bytes already in
/// memory. This is the basis of X5.1's "certificate-bound tokens at IoT
/// prices" claim — see `benchmarks/` `bench-quick` for the measurement, and
/// the X5.1 table for the measured figure rather than the predicted one.
#[allow(clippy::too_many_arguments)]
pub fn issue_access_token_bound(
    user_id: Uuid,
    tenant_id: Uuid,
    org_id: Uuid,
    scopes: &[String],
    config: &AuthConfig,
    jti: String,
    aud: &str,
    cnf: Option<CnfClaim>,
) -> Result<String, AuthError> {
    issue_access_token_enriched(
        user_id, tenant_id, org_id, scopes, config, jti, aud, cnf, None,
    )
}

/// [`issue_access_token_bound`], carrying the `ext` claims a `token.pre_issue`
/// reactor contributed (X1).
///
/// Passing `None` produces a byte-identical token to
/// [`issue_access_token_bound`], which is why that function is a one-line
/// delegation rather than a copy — the same relationship, and for the same
/// reason, that X5.1's `cnf` parameter has to [`issue_access_token`].
///
/// `ext` is the **rendered** claim map from [`ext_claims_from_patch`], not a
/// raw reactor patch: this function does not know about the allow-list and
/// must not be the place anyone thinks it is enforced.
#[allow(clippy::too_many_arguments)]
pub fn issue_access_token_enriched(
    user_id: Uuid,
    tenant_id: Uuid,
    org_id: Uuid,
    scopes: &[String],
    config: &AuthConfig,
    jti: String,
    aud: &str,
    cnf: Option<CnfClaim>,
    ext: Option<std::collections::BTreeMap<String, String>>,
) -> Result<String, AuthError> {
    // No `sid`, deliberately. Every caller of this wrapper is a login path,
    // and a login path passes the session's own id as `jti` — the contract
    // `AccessTokenClaims::jti` documents. The reader falls back to `jti` when
    // `sid` is absent, so these tokens resolve to the same session they always
    // did, and no login path had to change for the OAuth2 fix.
    issue_access_token_for_client(
        user_id,
        tenant_id,
        org_id,
        scopes,
        config,
        jti,
        aud,
        cnf,
        ext,
        None,
        None,
        &[],
    )
}

/// [`issue_access_token_enriched`], naming the relying party the grant was
/// made to (W7, RFC 9068 §2.2).
///
/// Passing `None` produces a byte-identical token to
/// [`issue_access_token_enriched`], which is why *that* function is a one-line
/// delegation rather than a copy — the same relationship, and for the same
/// reason, that `cnf` and `ext` already have to the ones above them.
///
/// Only the OAuth2 authorization-code and refresh paths pass `Some` here; the
/// CIBA and device grants name their client through [`AccessTokenSpec`]
/// directly (#681). Every other issuance site — login, WebAuthn, federation,
/// token exchange — mints a token that no relying party was granted, and
/// naming one would be asserting something untrue about it.
///
/// `requested_userinfo_claims` is the OIDC Core §5.5 list the grant asked for
/// by name (T-241). An **empty slice produces a byte-identical token** to one
/// minted without it, which is the same relationship — and the reason for it —
/// that `cnf`, `ext` and `client_id` already have to the wrappers above. The
/// list is a *request*, already filtered by `claims_request::RELEASABLE` at
/// the authorization endpoint; nothing here decides a release.
#[allow(clippy::too_many_arguments)]
pub fn issue_access_token_for_client(
    user_id: Uuid,
    tenant_id: Uuid,
    org_id: Uuid,
    scopes: &[String],
    config: &AuthConfig,
    jti: String,
    aud: &str,
    cnf: Option<CnfClaim>,
    ext: Option<std::collections::BTreeMap<String, String>>,
    client_id: Option<&str>,
    session_id: Option<Uuid>,
    requested_userinfo_claims: &[String],
) -> Result<String, AuthError> {
    AccessTokenSpec::user(user_id, tenant_id, org_id, jti)
        .aud(aud)
        .scopes(scopes)
        .cnf(cnf)
        .ext(ext)
        .client_id(client_id)
        // The authorization-code and refresh paths both have a session and
        // both pass it. Without this the token is unusable at every
        // session-validated endpoint, UserInfo included.
        .session(session_id)
        .requested_userinfo_claims(requested_userinfo_claims)
        .issue(config)
}

/// Read the `iss` claim of a JWT **without verifying anything** (X4).
///
/// This is a routing primitive, not a validation one. It answers "which key
/// should this token be checked against" — never "is this token good". Both
/// destinations verify: a token claiming AXIAM's issuer is checked against
/// AXIAM's signing key, and a token claiming a partner's issuer is checked
/// against that partner's JWKS. A forged `iss` therefore selects the branch in
/// which it fails, which is why reading it unverified is safe here and would
/// not be anywhere that acts on the answer.
///
/// Returns `None` for anything that is not a three-part JWT with a
/// base64url-decodable JSON payload carrying a string `iss`.
pub fn unverified_issuer_of(token: &str) -> Option<String> {
    let mut parts = token.split('.');
    let (_header, payload, signature) = (parts.next()?, parts.next()?, parts.next()?);
    // A two-part token is an unsigned JWT; there is no branch that would
    // accept one, so refuse to route it at all rather than let it reach a
    // signature check that reports a less specific failure.
    if signature.is_empty() || parts.next().is_some() {
        return None;
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let json: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    json.get("iss")?.as_str().map(str::to_owned)
}

/// Issue an access token for an RFC 8693 token exchange (B3).
///
/// Distinct from [`issue_access_token`] in exactly the two ways the exchange
/// needs, and no others:
///
/// * **`expires_at` is supplied by the caller, not derived from the config.**
///   An exchanged token must never outlive the subject token it came from, or
///   an exchange becomes a lifetime-laundering step: hold a token for thirty
///   seconds, exchange it, hold the result for fifteen minutes. The caller
///   computes `min(subject remaining, configured max)` and passes it here.
/// * **`act` may be set**, naming the delegating party (§4.1).
/// * **`ext_exchange` may be set** (X4), naming the foreign issuer whose token
///   bought this one. Both exchange paths refuse a subject token that carries
///   it, which is what makes the exchange non-transitive.
/// * **`cnf` may be set** (SEC-096), binding the *result* to the credential the
///   exchanging client proved at the token endpoint. See the note on the
///   parameter below for why this is not the subject token's `cnf`.
/// * **`client_id` is the exchanging client** (RFC 9068 §2.2, #819), and the
///   token carries the `axiam_exchanged` marker
///   ([`AccessTokenClaims::axiam_exchanged`]), which keeps it from ever
///   counting as a token issued to that client when presented as an
///   `actor_token` (#518).
///
/// Everything else — issuer, algorithm, key handling — is identical, so an
/// exchanged token validates through exactly the same path as any other.
///
/// # `cnf` and who it names
///
/// An exchange does **not** inherit the subject token's sender constraint. RFC
/// 8705 §3 binds a token to the certificate presented *at the token endpoint by
/// the party the token is for*; the exchanging client is a different party from
/// the subject, so copying the subject's `cnf` would bind the new token to a
/// certificate its holder does not have.
///
/// What the caller passes here is derived from what **this** request proved —
/// the exchanging client's own verified client certificate or DPoP proof,
/// through the same `certificate_binding_for` that the three ordinary grants
/// use. Passing `None` reproduces the pre-SEC-096 bytes exactly, which is what
/// every client that asked for no binding still gets.
#[allow(clippy::too_many_arguments)]
pub fn issue_exchanged_token(
    subject: &str,
    sub_kind: SubjectKind,
    tenant_id: Uuid,
    org_id: Uuid,
    scopes: &[String],
    config: &AuthConfig,
    jti: String,
    aud: &str,
    expires_at: i64,
    act: Option<ActClaim>,
    ext_exchange: Option<ExtExchangeClaim>,
    cnf: Option<CnfClaim>,
    client_id: &str,
) -> Result<String, AuthError> {
    exchanged_token_spec(
        subject,
        sub_kind,
        tenant_id,
        org_id,
        scopes,
        jti,
        aud,
        expires_at,
        act,
        ext_exchange,
        cnf,
        client_id,
    )
    .issue(config)
}

/// The [`AccessTokenSpec`] [`issue_exchanged_token`] signs, for a caller that
/// adds a claim before signing (the SA-18 `roles` claim, which the exchange
/// recomputes for the subject when the narrowed scopes keep `roles`).
#[allow(clippy::too_many_arguments)]
pub fn exchanged_token_spec(
    subject: &str,
    sub_kind: SubjectKind,
    tenant_id: Uuid,
    org_id: Uuid,
    scopes: &[String],
    jti: String,
    aud: &str,
    expires_at: i64,
    act: Option<ActClaim>,
    ext_exchange: Option<ExtExchangeClaim>,
    cnf: Option<CnfClaim>,
    client_id: &str,
) -> AccessTokenSpec {
    AccessTokenSpec::exchanged(subject, sub_kind, tenant_id, org_id, jti, aud)
        // RFC 9068 §2.2 (#819): the client that ran the exchange.
        .client_id(Some(client_id))
        .scopes(scopes)
        .expires_at(expires_at)
        .act(act)
        .ext_exchange(ext_exchange)
        // SEC-096: the exchanging client's OWN constraint, never the subject
        // token's -- see the function's doc comment.
        .cnf(cnf)
}

/// Issue a JWT access token for OAuth2 Client Credentials grant (M2M).
///
/// The `sub` claim is the OAuth2 `client_id` (not a user UUID).
/// `jti` is a random UUID — service accounts have no session row.
/// `aud` is set to [`AUD_M2M`].
/// If `scopes` is non-empty, a space-separated `scope` claim is
/// included in the token.
pub fn issue_client_credentials_token(
    client_id: &str,
    tenant_id: Uuid,
    org_id: Uuid,
    scopes: &[String],
    config: &AuthConfig,
) -> Result<String, AuthError> {
    issue_client_credentials_token_bound(client_id, tenant_id, org_id, scopes, config, None)
}

/// [`issue_client_credentials_token`], optionally sender-constrained to a
/// client certificate (X5.1, RFC 8705 §3).
///
/// This is the grant where certificate binding matters most: a
/// client-credentials token has no user behind it and typically a long tail of
/// machine callers, so a leaked one is usable by anything that can reach the
/// resource server. Binding it to the certificate the client already presents
/// on every connection removes that.
pub fn issue_client_credentials_token_bound(
    client_id: &str,
    tenant_id: Uuid,
    org_id: Uuid,
    scopes: &[String],
    config: &AuthConfig,
    cnf: Option<CnfClaim>,
) -> Result<String, AuthError> {
    issue_client_credentials_token_enriched(client_id, tenant_id, org_id, scopes, config, cnf, None)
}

/// [`issue_client_credentials_token_bound`], carrying the `ext` claims a
/// `token.pre_issue` reactor contributed (X1).
///
/// The machine-to-machine grant is hooked for the same reason the user grants
/// are: `token.pre_issue` is about the *token*, and a client-credentials token
/// is the one most likely to be handed to a partner system whose claims someone
/// wants to enrich. Passing `None` reproduces the pre-X1 token exactly.
pub fn issue_client_credentials_token_enriched(
    client_id: &str,
    tenant_id: Uuid,
    org_id: Uuid,
    scopes: &[String],
    config: &AuthConfig,
    cnf: Option<CnfClaim>,
    ext: Option<std::collections::BTreeMap<String, String>>,
) -> Result<String, AuthError> {
    issue_client_credentials_token_for_resource(
        client_id, tenant_id, org_id, scopes, config, cnf, ext, None,
    )
}

/// [`issue_client_credentials_token_enriched`], addressed at an RFC 8707
/// resource rather than at AXIAM itself (T21.3).
///
/// Passing `None` produces a byte-identical token to
/// [`issue_client_credentials_token_enriched`] — which is why *that* function
/// is now a one-line delegation rather than a copy, the same relationship, and
/// the same reason, that `cnf` and `ext` already have to the wrappers above
/// it. Every existing caller keeps minting `axiam:m2m` without knowing this
/// parameter exists (I2).
///
/// `resource` is the **normalised** value
/// `axiam_oauth2::resource::resolve_requested` returned, never the client's
/// raw parameter: this function performs no validation and must not be
/// mistaken for the place the allow-list is enforced.
#[allow(clippy::too_many_arguments)]
pub fn issue_client_credentials_token_for_resource(
    client_id: &str,
    tenant_id: Uuid,
    org_id: Uuid,
    scopes: &[String],
    config: &AuthConfig,
    cnf: Option<CnfClaim>,
    ext: Option<std::collections::BTreeMap<String, String>>,
    resource: Option<&str>,
) -> Result<String, AuthError> {
    let spec = AccessTokenSpec::oauth2_client(client_id, tenant_id, org_id)
        .scopes(scopes)
        .cnf(cnf)
        .ext(ext);
    match resource {
        Some(aud) => spec.aud(aud),
        None => spec,
    }
    .issue(config)
}

/// Issue an RPT — the requesting party token of the UMA 2.0 grant (X2).
///
/// An RPT is an ordinary AXIAM access token for `subject_id` that additionally
/// carries the [`AccessTokenClaims::permissions`] claim. It is deliberately not
/// a distinct token type: every existing validator, audience check and
/// revocation path applies to it unchanged, which is what stops the RPT from
/// becoming a second credential format with its own gaps.
///
/// `lifetime_secs` is decided by the caller — `axiam_oauth2::uma` computes it
/// as the minimum of the subject token's remaining life, the deployment
/// ceiling, and the protocol default. It is **not** re-derived from
/// `config.access_token_lifetime_secs`, because an RPT must never outlive the
/// token that authorised it.
///
/// `session_id` is the session the subject token rests on; the RPT carries it
/// as `sid` so that the session ending ends the RPT's authority.
///
/// `aud` is [`AUD_USER`]: the subject is the requesting party, a user. The RPT
/// does **not** authenticate as that user on AXIAM's own surfaces
/// ([`AccessTokenClaims::is_rpt`]).
pub fn issue_rpt(
    subject_id: Uuid,
    tenant_id: Uuid,
    org_id: Uuid,
    permissions: Vec<RptPermission>,
    lifetime_secs: i64,
    session_id: Option<Uuid>,
    config: &AuthConfig,
    cnf: Option<CnfClaim>,
) -> Result<String, AuthError> {
    rpt_spec(
        subject_id,
        tenant_id,
        org_id,
        permissions,
        lifetime_secs,
        session_id,
        cnf,
    )
    .issue(config)
}

/// The [`AccessTokenSpec`] [`issue_rpt`] signs, for a caller that adds to it
/// first — the UMA ticket grant adds the client that redeemed the ticket (#1112)
/// and the `ext` claims a `token.pre_issue` reactor contributed (X1, SB-18)
/// before signing.
pub fn rpt_spec(
    subject_id: Uuid,
    tenant_id: Uuid,
    org_id: Uuid,
    permissions: Vec<RptPermission>,
    lifetime_secs: i64,
    session_id: Option<Uuid>,
    cnf: Option<CnfClaim>,
) -> AccessTokenSpec {
    AccessTokenSpec::user(subject_id, tenant_id, org_id, Uuid::new_v4().to_string())
        // The session of the claim_token the RPT was minted from (N3): with a
        // `sid` the RPT is no longer "a grant that names no session", so
        // introspection and REST admission end it with the session.
        .session(session_id)
        // The `permissions` claim carries the authority. Stamping an OAuth2
        // `scope` too would give a resource server two disagreeing places to
        // read authority from, and only one of them was evaluated -- so this
        // spec deliberately never calls `.scopes()`.
        .permissions(permissions)
        .lifetime_secs(lifetime_secs)
        // SEC-096: the RPT carries the constraint the *redeeming client*
        // proved at the token endpoint, on the same terms as every other
        // grant. `None` for a client that registered no binding, which
        // reproduces the pre-SEC-096 bytes.
        .cnf(cnf)
}

/// Issue a JWT access token for a service account authenticated via mTLS
/// client certificate (device-auth cert-auth path, resolving `TODO(T15)`).
///
/// The `sub` claim is the service account's `user_id` (mirrors the shape
/// the device-auth handler previously passed to [`issue_access_token`]).
/// `jti` is caller-supplied — service-account/device auth has no session
/// row, so callers pass a random UUID. `scope` is empty: a device's
/// authorization comes from the roles assigned to its service account.
///
/// # ⚠ Breaking change — `aud` is now [`AUD_M2M`]
///
/// This function used to stamp [`AUD_USER`], so a certificate-authenticated
/// device received a **user**-audience token and passed every user-facing
/// route guard. That was a documented back-compat decision, but it meant the
/// same principal got a user token by certificate and a machine token by
/// secret, leaving the SEC-006 / §4.3 audience narrowing only half applied
/// (§17.2 residual 1).
///
/// Both service-account authentication paths — mTLS here, and
/// [`issue_service_account_client_credentials_token`] — now mint
/// [`AUD_M2M`]. The audience finally describes *what kind of principal
/// holds the token* rather than which endpoint happened to issue it.
///
/// **Operator impact:** a device can no longer call user-facing routes. Which
/// routes a service-account token — this one or a client-credentials one —
/// *can* call, since S-9 (DF-013):
///
/// * `POST /authz/check` and `/authz/check/batch`;
/// * the management families **resources, scopes, permissions, roles**
///   (assignments included), **groups, service accounts, certificates**
///   (generate, sign-csr, bind, list, get, revoke) and **webhooks** — the
///   routes whose permission is in `axiam_api_rest::permissions::M2M_MANAGEMENT_FAMILIES`.
///
/// Reaching a route is not being allowed on it: each is authorized by the roles
/// assigned to the service account, and an account with none is refused every
/// one of them with 403. An account in an ordinary tenant acts in that tenant
/// only; one in the organization scope may name a tenant of its organization in
/// `X-Axiam-Tenant` on the same terms as an organization administrator. No
/// service account issues under the organization CA. Everything else — `/users/me` and the rest of self-service,
/// MFA, sessions, passwords, organizations and tenants, settings, CA
/// certificates, PGP keys, SCIM tokens, federation configuration, and every
/// other family — still refuses a machine token with 401. Those grants were
/// previously implicit; each further family is a decision to argue on its own.
/// # The `cnf` parameter (S-3)
///
/// `Some` binds the token to the certificate the device presented, per RFC 8705
/// §3.1 — and it is the whole point of this path. A device proves possession of
/// a private key to obtain this token; leaving the token a bearer credential
/// afterwards throws that proof away at the moment it becomes useful, and makes
/// a token read off a device's disk, or out of a log, as good as the key it was
/// issued against. [`verify_token_binding`] then refuses it anywhere the
/// certificate is not presented again.
///
/// `None` is not a convenience default: it is what a caller passes when the
/// certificate reached AXIAM by a means AXIAM cannot re-verify at the point of
/// use. The caller decides, because the caller is the one that knows how the
/// certificate arrived.
///
/// `POST /auth/device` mints the same token through [`AccessTokenSpec`], which
/// can also carry a reactor's `ext` claims (H-152).
pub fn issue_service_account_token(
    user_id: Uuid,
    tenant_id: Uuid,
    org_id: Uuid,
    jti: String,
    cnf: Option<CnfClaim>,
    config: &AuthConfig,
) -> Result<String, AuthError> {
    // §17.2 residual 1: this used to stamp AUD_USER. See the breaking-change
    // note above; `AccessTokenSpec::service_account` stamps AUD_M2M, which is
    // what makes both service-account paths agree.
    AccessTokenSpec::service_account(user_id, tenant_id, org_id, jti)
        .cnf(cnf)
        .issue(config)
}

/// Mint a service-account access token for the **OAuth2 client-credentials**
/// grant.
///
/// The sibling of [`issue_service_account_token`], which the mTLS device-auth
/// path uses. The two now agree on **`aud`, `sub` and `sub_kind`** — this is a
/// service account either way, and since the residual-1 narrowing both paths
/// stamp [`AUD_M2M`], so §4.3 / `SEC-006` route narrowing keeps both off user
/// routes.
///
/// *(This comment previously said the device path stamps [`AUD_USER`] for
/// backwards compatibility and that the two were "deliberately distinct" in
/// audience. That has been the inverse of the code since the residual-1 flip.)*
///
/// **`sub` is the service-account id**, not the `client_id`, on both paths. The
/// authorization engine resolves roles by subject id, so a token whose `sub`
/// were the opaque `sa_…` client id would authenticate but carry no resolvable
/// grants. This is what makes a service account the *same principal* whether it
/// authenticated by certificate or by secret.
///
/// Two claims still differ, both because of how each path is reached:
///
/// * **`jti` is generated here**, whereas the mTLS path takes it from the
///   caller. Neither path has a session row to derive one from.
/// * **`scope` may be populated here.** The device path has no way to request
///   scopes; this grant does, though a service account registers none, so in
///   practice `scopes` is empty and this collapses to `None` (§12.1).
pub fn issue_service_account_client_credentials_token(
    service_account_id: Uuid,
    tenant_id: Uuid,
    org_id: Uuid,
    scopes: &[String],
    config: &AuthConfig,
) -> Result<String, AuthError> {
    issue_service_account_client_credentials_token_enriched(
        service_account_id,
        tenant_id,
        org_id,
        scopes,
        config,
        None,
        None,
    )
}

/// [`issue_service_account_client_credentials_token`], carrying the `ext`
/// claims a `token.pre_issue` reactor contributed (X1).
///
/// The service-account grant is hooked for the same reason every other grant
/// is, and for one more: it is the grant a caller would reach for if they
/// wanted to mint a token without a reactor watching. A hook that covers three
/// of the four issuance paths is not a hook, it is a detour sign.
/// `cnf` carries the same meaning as on [`issue_service_account_token`], and
/// exists here so the two service-account minting paths have the same shape
/// rather than one of them being the one where binding is not expressible. Its
/// caller passes `None` today: this grant authenticates by client secret, and
/// the mTLS-authenticated client-credentials path builds its own `cnf` through
/// `axiam_oauth2::token::certificate_binding_for`, which is where a client's
/// registered binding posture is read.
pub fn issue_service_account_client_credentials_token_enriched(
    service_account_id: Uuid,
    tenant_id: Uuid,
    org_id: Uuid,
    scopes: &[String],
    config: &AuthConfig,
    ext: Option<std::collections::BTreeMap<String, String>>,
    cnf: Option<CnfClaim>,
) -> Result<String, AuthError> {
    AccessTokenSpec::service_account(
        service_account_id,
        tenant_id,
        org_id,
        Uuid::new_v4().to_string(),
    )
    .scopes(scopes)
    .ext(ext)
    .cnf(cnf)
    .issue(config)
}

/// The session evidence an ID token may carry (X7.2, plan §4.3).
///
/// Three OpenID Connect claims that describe the *authentication* behind a
/// token rather than the token itself: `auth_time` (when the end user
/// authenticated), `acr` (which assurance class that authentication reached)
/// and `amr` (which methods it used).
///
/// # Emitted for nobody
///
/// This wave lands the plumbing and no policy. Both mint sites construct
/// [`Self::NONE`], every claim is `skip_serializing_if`-suppressed when empty,
/// and the resulting token is byte-for-byte the token the same request
/// produced before — which is invariant 4 of `claude_dev/basic-op-gap-plan.md`
/// and is asserted rather than asserted-to-be-obvious (see the golden tests in
/// `oauth2_flow_test`).
///
/// The reason the type exists before the policy does is ordering: the evidence
/// has to be *recorded* at the moment it is true, and the claim has to be
/// *shaped* before anything decides who receives it. Deciding who receives it
/// is the honour lane, a later wave.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdTokenEvidence {
    /// Seconds since the epoch at which the end user authenticated
    /// (OIDC Core §2, `auth_time`).
    pub auth_time: Option<i64>,
    /// The authentication context class reference the session satisfied.
    pub acr: Option<String>,
    /// RFC 8176 method references, in the order they were recorded.
    pub amr: Vec<String>,
}

impl IdTokenEvidence {
    /// No evidence at all — the token carries none of the three claims.
    ///
    /// What every ID token AXIAM mints today is built from, and what makes
    /// "the claim set is unchanged" a property of the code rather than of a
    /// careful reading of it.
    pub const NONE: Self = Self {
        auth_time: None,
        acr: None,
        amr: Vec::new(),
    };

    /// Whether this carries nothing, i.e. adds no claim to a token.
    pub fn is_empty(&self) -> bool {
        self.auth_time.is_none() && self.acr.is_none() && self.amr.is_empty()
    }
}

/// OIDC ID Token claims per OpenID Connect Core 1.0 section 2.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdTokenClaims {
    /// Issuer identifier.
    pub iss: String,
    /// Subject — user ID (UUID string).
    pub sub: String,
    /// Audience — the OAuth2 `client_id`.
    pub aud: String,
    /// Expiration (Unix timestamp).
    pub exp: i64,
    /// Issued-at (Unix timestamp).
    pub iat: i64,
    /// Nonce echoed from the authorization request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// Session identifier (B5).
    ///
    /// Carried so that RP-initiated logout can end *one* session rather than
    /// every session the subject holds, and so that a back-channel logout
    /// token can name the session precisely. An ID token that identifies only
    /// the user forces both to be all-or-nothing, which is not what a user
    /// logging out on their laptop asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// Tenant ID (UUID string) — **never emitted; retained to read old tokens**.
    ///
    /// # Why it stopped being emitted
    ///
    /// It is an AXIAM extension claim, and OIDC Core §5.4 places
    /// scope-requested claims at the UserInfo endpoint for the authorization
    /// code flow. The OIDF suite calls an unrequested claim out by name —
    /// `EnsureIdTokenDoesNotContainNonRequestedClaims: id_token contains
    /// non-requested claim 'tenant_id'` — in both the Basic OP and the FAPI 2.0
    /// lanes, with the reasoning that an ID token is often forwarded as proof
    /// of an authentication event, so anything in it travels further than the
    /// relying party that asked for it.
    ///
    /// # Why this costs no relying party anything
    ///
    /// `sdks/CONTRACT.md` binds both identifiers to two other places, and
    /// neither moves: an SDK resolves them "from the access-token claims
    /// returned by login", and `UserInfo { sub, tenant_id, org_id, … }` still
    /// carries both as always-present members. The ID token was a third copy
    /// that nothing was specified to read.
    ///
    /// # Why the field survives
    ///
    /// `Option` + `default` so that `axiam_oauth2::logout` can still decode an
    /// ID token minted before this change — an `id_token_hint` is presented by
    /// a relying party holding a token AXIAM issued at some earlier point, and
    /// a required member would make every one of those a decode failure at
    /// exactly the moment somebody is trying to log out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Organization ID (UUID string) — never emitted; see [`Self::tenant_id`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    /// User email — **never emitted**; `email` scope is answered at UserInfo.
    ///
    /// OIDC Core §5.4 again, and the suite states the consequence rather than
    /// the rule: "as per the spec link for this response_type scope=email is a
    /// short hand for 'please give me access to the user's email address in the
    /// userinfo response'… it could be a bug in the server and may result in
    /// user data being exposed in unintended ways if the relying party did not
    /// expect the email to be in the id_token, and then uses the id_token to
    /// provide proof of the authentication event to other parties."
    /// (`EnsureIdTokenDoesNotContainEmailForScopeEmail`, oidcc-alternate-happy-flow.)
    ///
    /// `preferred_username` is deliberately NOT treated the same way. The suite
    /// accepts it under `scope=profile` — it appears in a passing FAPI
    /// happy-flow's supplied claim set and is not flagged — because §5.4 lets an
    /// OP place profile claims in the ID token, and only `email` carries the
    /// specific warning above.
    ///
    /// Retained, `Option` + `default`, for [`Self::tenant_id`]'s decode reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Preferred username — included only when `profile` scope is requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    /// X7.2 — when the end user authenticated (OIDC Core §2).
    ///
    /// `skip_serializing_if` + `default` on all three of these: absent from
    /// every token AXIAM mints today, and absent from the struct's view of a
    /// token minted before they existed. A `null` here rather than an absent
    /// member would be a visible change to every relying party's parser, which
    /// is the change this wave promises not to make.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
    /// X7.2 — the authentication context class reference (OIDC Core §2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// X7.2 — the authentication methods references (RFC 8176).
    ///
    /// A `Vec<String>` rather than a `Vec<Amr>` because this type is also used
    /// to *decode* a token (`id_token_hint`), and refusing to parse a token
    /// because one of its `amr` values is unknown would be a decode failure
    /// where the specification asks for a claim that is simply not understood.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
}

/// Issue a signed OIDC ID token.
///
/// `signing_alg` is the client's registered `id_token_signed_response_alg`;
/// `None` signs with the deployment's active key. An algorithm no key signs is
/// an error, never a token of another algorithm (#1109).
///
/// The token carries standard OIDC claims only. `tenant_id`, `org_id` and
/// `email` are deliberately NOT among them — see [`IdTokenClaims::tenant_id`]
/// and [`IdTokenClaims::email`] for the OIDC Core §5.4 argument and for why no
/// relying party loses anything. `preferred_username` is still gated behind
/// `scope=profile`, which §5.4 permits.
///
/// `evidence` (X7.2) contributes `auth_time`, `acr` and `amr`, each emitted
/// only when it carries a value. Every caller in this wave passes
/// [`IdTokenEvidence::NONE`], so the claim set is exactly what it was before
/// the parameter existed; the decision of *who* receives session evidence is
/// the honour lane and belongs to a later wave.
#[allow(clippy::too_many_arguments)]
pub fn issue_id_token(
    user_id: Uuid,
    client_id: &str,
    nonce: Option<&str>,
    username: Option<&str>,
    scopes: &[String],
    config: &AuthConfig,
    session_id: Option<Uuid>,
    evidence: &IdTokenEvidence,
    signing_alg: Option<TokenSigningAlg>,
) -> Result<String, AuthError> {
    let now = Utc::now().timestamp();
    let has_scope = |s: &str| scopes.iter().any(|sc| sc == s);

    let claims = IdTokenClaims {
        iss: config.effective_issuer().to_owned(),
        sub: user_id.to_string(),
        aud: client_id.to_owned(),
        exp: now + config.access_token_lifetime_secs as i64,
        iat: now,
        nonce: nonce.map(str::to_owned),
        sid: session_id.map(|s| s.to_string()),
        // Never emitted — see the three fields' own documentation. Left as
        // explicit `None`s rather than dropped from the initialiser so that the
        // decision is visible where the token is built, and so that adding a
        // field to the struct still fails to compile here.
        tenant_id: None,
        org_id: None,
        email: None,
        preferred_username: if has_scope("profile") {
            username.map(str::to_owned)
        } else {
            None
        },
        auth_time: evidence.auth_time,
        acr: evidence.acr.clone(),
        amr: evidence.amr.clone(),
    };

    sign_claims(&claims, TYP_ID_TOKEN, signing_alg, config)
}

/// Decode and verify a JWT access token.
///
/// Audience validation: when `aud` is present it must be either
/// [`AUD_USER`] or [`AUD_M2M`]. When `aud` is absent (pre-Phase-4 token)
/// the library skips the audience check, preserving backward compatibility
/// during the rollout window. Per-route narrowing to a specific audience
/// happens in plan 04-04.
/// The T21.6 issuer check, applied to an already-signature-verified claim set.
///
/// A no-op on a deployment with `tenant_issuer_paths` off: `jsonwebtoken` has
/// already pinned `iss` to the root issuer there, and this function's own
/// first test asserts it accepts exactly what that pinning accepts.
///
/// With tenant paths on it enforces **two** rules, and the second is the one
/// that matters:
///
/// 1. `iss` is the root issuer or a `{root}/t/{uuid}` tenant issuer
///    ([`AuthConfig::accepts_issuer`]);
/// 2. a tenant issuer **agrees with the `tenant_id` claim**.
///
/// Rule 2 exists because the JWKS is shared. One key set signs every tenant's
/// tokens — RFC 8414 permits that and the deployment documentation says so —
/// so once rule 1 admits `{root}/t/{B}`, the signature alone no longer
/// distinguishes a token minted for tenant `A` from one minted for `B`. If
/// `iss` and `tenant_id` were allowed to disagree, the two claims would be two
/// answers to "which tenant is this?", and every consumer that picked the
/// other one from the one that was checked would be a cross-tenant hole.
/// Refusing the disagreement outright means there is only ever one answer.
///
/// Rule 2 is deliberately **not** conditional on rule 1's tenant form being
/// used: a root-issuer token names no tenant in its `iss`, so there is nothing
/// to disagree with and its `tenant_id` stands alone exactly as it does today.
fn enforce_issuer(
    claims: AccessTokenClaims,
    config: &AuthConfig,
) -> Result<AccessTokenClaims, AuthError> {
    if !config.tenant_issuer_paths {
        return Ok(claims);
    }
    if !config.accepts_issuer(&claims.iss) {
        return Err(AuthError::TokenInvalid("InvalidIssuer".into()));
    }
    if let Some(issuer_tenant) = config.tenant_of_issuer(&claims.iss)
        && claims.tenant_id != issuer_tenant.to_string()
    {
        return Err(AuthError::TokenInvalid(
            "issuer names a different tenant from the tenant_id claim".into(),
        ));
    }
    Ok(claims)
}

/// `token` verified with the keyring and with one refusal per outcome.
fn decode_with_keyring<T: DeserializeOwned>(
    token: &str,
    validation: &Validation,
    config: &AuthConfig,
) -> Result<TokenData<T>, AuthError> {
    config
        .keyring()?
        .decode(token, validation, Utc::now())
        .map_err(|e| match e.kind() {
            jsonwebtoken::errors::ErrorKind::ExpiredSignature => AuthError::TokenExpired,
            _ => AuthError::TokenInvalid(e.to_string()),
        })
}

/// The common tail of the two access-token decoders, which differ only in the
/// `validation` they pass. The algorithm a `Validation` is made with decides
/// nothing: the keyring puts the key's own in its place.
fn verified_access_claims(
    token: &str,
    validation: &Validation,
    config: &AuthConfig,
) -> Result<AccessTokenClaims, AuthError> {
    let data = decode_with_keyring::<AccessTokenClaims>(token, validation, config)?;
    // SA-03 (N10) — only an access token is an access token.
    check_access_token_type(&data.header, token, config)?;
    enforce_issuer(data.claims, config)
}

/// Verify a purpose token (WebAuthn state, MFA challenge, MFA setup): signature,
/// issuer, expiry and its own `typ` (SA-03 rule 6). The caller checks the
/// `purpose` claim.
///
/// # Errors
///
/// [`AuthError::Crypto`] when the configured keys are unusable,
/// [`AuthError::TokenExpired`], or [`AuthError::TokenInvalid`], which carries
/// `wrong_kind` for a genuine token of another kind.
pub(crate) fn verify_purpose_token<T: DeserializeOwned>(
    token: &str,
    typ: &str,
    wrong_kind: &str,
    config: &AuthConfig,
) -> Result<T, AuthError> {
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&[&config.jwt_issuer]);
    validation.set_required_spec_claims(&["sub", "exp", "iat", "iss"]);
    let data = decode_with_keyring::<T>(token, &validation, config)?;
    if !purpose_token_typ_accepted(data.header.typ.as_deref(), typ, config) {
        return Err(AuthError::TokenInvalid(wrong_kind.to_owned()));
    }
    Ok(data.claims)
}

/// Decode and verify an AXIAM access token: signature, issuer, expiry, `aud`
/// (when present, `axiam:user` or `axiam:m2m`) and token type.
///
/// Token type (SA-03, N10): the header `typ` must be `at+jwt` (an untyped
/// token is admitted only while [`AuthConfig::require_access_token_typ`] is
/// off), and a token whose claims carry `purpose` is refused whatever its
/// `typ` — see `check_access_token_type`. Without this a WebAuthn ceremony
/// state token, signed with the same key and carrying every required claim,
/// decoded as an access token.
pub fn decode_access_token(
    token: &str,
    config: &AuthConfig,
) -> Result<AccessTokenClaims, AuthError> {
    let mut validation = Validation::new(Algorithm::EdDSA);
    // T21.6 — `set_issuer` pins ONE string, which is the right check for a
    // deployment with one issuer and cannot express "the root issuer or any
    // `{root}/t/{uuid}`". With tenant paths off the pinned check is kept
    // verbatim; with them on the set is checked by `enforce_issuer` after the
    // decode, which is the only place that decides it. `iss` stays a required
    // claim either way, so nothing is accepted for want of one.
    if !config.tenant_issuer_paths {
        validation.set_issuer(&[config.root_issuer()]);
    }
    // Do NOT require `aud` — pre-Phase-4 tokens omit it (D-20 back-compat).
    validation.set_required_spec_claims(&["sub", "exp", "iat", "iss"]);
    // Accept both user and M2M audiences; presence is checked for membership
    // only when the claim exists (jsonwebtoken skips aud check when token has
    // no `aud` claim and validate_aud=true with a configured audience set).
    validation.set_audience(&[AUD_USER, AUD_M2M]);
    validation.leeway = 60;

    verified_access_claims(token, &validation, config)
}

/// Decode and verify an access token **without pinning its audience** (T21.3).
///
/// The sibling of [`decode_access_token`], and the difference between them is
/// the whole of I3. That one is what AXIAM's own resource endpoints run, and it
/// pins `aud` to [`AUD_USER`] or [`AUD_M2M`] so that a token minted for
/// somebody else's MCP server is **refused** by AXIAM's own APIs. This one
/// verifies everything else a token must satisfy — the signature under
/// AXIAM's own public keys, the issuer, the expiry and the `nbf`/`iat`
/// windows — and then treats `aud` as *data* to be reported rather than as a
/// gate to be passed.
///
/// # Why that is safe here and nowhere else
///
/// The distinction is between **authenticating a caller** and **describing a
/// token**. Introspection (RFC 7662) does the second: an authenticated
/// resource server asks what a token it is holding says, and the answer
/// includes `aud` precisely so that the resource server can decide whether the
/// token is for it. Refusing to describe a token because its audience is not
/// AXIAM's own would make introspection unusable for every resource server
/// that is not AXIAM — which is every resource server RFC 8707 exists for.
///
/// So the rule for callers is short and has no exceptions: **anything that
/// decides whether a request may proceed calls [`validate_access_token`]**,
/// and this function is called only by code that is reporting, never by code
/// that is admitting. There is exactly one caller today,
/// `axiam_oauth2::token::TokenService::introspect_token`, and it hands the
/// result to a JSON body.
pub fn decode_access_token_any_audience(
    token: &str,
    config: &AuthConfig,
) -> Result<AccessTokenClaims, AuthError> {
    let mut validation = Validation::new(Algorithm::EdDSA);
    // Identical to `decode_access_token` in every respect but one: the issuer
    // is still pinned (a token AXIAM did not mint is not AXIAM's to describe),
    // the required claims are the same, and the leeway is the same. T21.6's
    // widening applies here too, and by the same mechanism — see the comment
    // on `decode_access_token`.
    if !config.tenant_issuer_paths {
        validation.set_issuer(&[config.root_issuer()]);
    }
    validation.set_required_spec_claims(&["sub", "exp", "iat", "iss"]);
    // The one difference. `validate_aud = false` makes jsonwebtoken skip the
    // membership check entirely rather than compare against a wider set —
    // there is no set that could be written here, because the whole point is
    // that the audience is a URI the deployment's operator chose.
    validation.validate_aud = false;
    validation.leeway = 60;

    verified_access_claims(token, &validation, config)
}

/// Validated JWT claims — a newtype proving the token was verified.
///
/// Used by the API layer to extract authenticated context from
/// incoming requests.
#[derive(Debug, Clone)]
pub struct ValidatedClaims(pub AccessTokenClaims);

/// Pre-validated user identity that can be cached in request extensions.
///
/// When the audit middleware (or any other middleware) validates a JWT,
/// it stores a `CachedUserIdentity` so downstream extractors can skip
/// re-verification.
///
/// # What "re-verification" means here, and what it does not
///
/// Signature, expiry and issuer are properties of the **token**, so checking
/// them twice on one request buys nothing and this cache exists to skip the
/// second check. Sender-constraining is not a property of the token: RFC 8705
/// §3 and RFC 9449 §7.1 are statements about the connection or the proof that
/// carried it *on this request*, and no cached answer can stand in for them.
///
/// That distinction was not made, and the consequence was a real hole: every
/// route reached through `AuthenticatedUser` accepted a certificate-bound
/// access token presented over a connection with no client certificate at all,
/// because the extractor took the cached claims and never reached the code that
/// checks `cnf`. It surfaced in the OIDF FAPI 2.0 lane, where
/// `EnsureHttpStatusCodeIs4xx` called UserInfo through the plain front door
/// with a bound token and was answered `200` and a full claim set.
///
/// [`Self::token`] exists so the extractor can complete the check it must not
/// skip — a DPoP proof binds to the token's own hash (`ath`), so the raw string
/// is needed and not just its claims.
#[derive(Debug, Clone)]
pub struct CachedUserIdentity {
    pub user_id: uuid::Uuid,
    pub tenant_id: uuid::Uuid,
    pub org_id: uuid::Uuid,
    pub claims: ValidatedClaims,
    /// The encoded token these claims came from, for the sender-constraint
    /// check the cache deliberately does not perform.
    pub token: String,
}

/// Validate a JWT access token (signature, expiry, issuer) and return
/// the verified claims.
///
/// This is the entry point for request-level authentication
/// middleware. It is purely stateless — no database lookup is
/// performed.
pub fn validate_access_token(
    token: &str,
    config: &AuthConfig,
) -> Result<ValidatedClaims, AuthError> {
    decode_access_token(token, config).map(ValidatedClaims)
}

/// What a caller can actually prove about itself on *this* request (X5.1).
///
/// A struct rather than two `Option<&str>` parameters because both are
/// base64url-unpadded SHA-256 digests of the same length: swapping them would
/// compile, and would mean checking a certificate binding against a DPoP key.
///
/// [`Default`] is "proves nothing", which is what an ordinary bearer request
/// legitimately carries. That default is deliberately the *weakest* value, so a
/// caller that forgets to populate it fails closed on bound tokens rather than
/// passing.
#[derive(Debug, Clone, Copy, Default)]
pub struct PresentedProofs<'a> {
    /// `x5t#S256` of the client certificate rustls verified during the
    /// handshake — `axiam_oauth2::mtls::thumbprint_s256` produces it.
    ///
    /// Only ever derived from a verified peer chain. A value taken from a
    /// header or a request body would make the whole mechanism decorative,
    /// which is why `axiam_oauth2::mtls`'s module docs refuse the
    /// `X-Client-Certificate` proxy header by construction.
    pub certificate_thumbprint: Option<&'a str>,
    /// `jkt` of the key that signed a DPoP proof **which has already been
    /// verified** for this request — `axiam_oauth2::dpop::verify_dpop_proof`
    /// produces it.
    ///
    /// This is the field it is easiest to get catastrophically wrong. It must
    /// come from a *verified* proof: a `jkt` lifted out of an unverified proof
    /// header is attacker-controlled, and passing one here turns DPoP into a
    /// self-signed permission slip.
    pub dpop_thumbprint: Option<&'a str>,
}

impl<'a> PresentedProofs<'a> {
    /// Only a client certificate.
    pub fn certificate(thumbprint: &'a str) -> Self {
        Self {
            certificate_thumbprint: Some(thumbprint),
            dpop_thumbprint: None,
        }
    }

    /// Only a verified DPoP proof.
    pub fn dpop(jkt: &'a str) -> Self {
        Self {
            certificate_thumbprint: None,
            dpop_thumbprint: Some(jkt),
        }
    }
}

/// Enforce a token's sender constraint against what the caller actually proved
/// on *this* request (X5.1; RFC 8705 §3.2 and RFC 9449 §7.1).
///
/// This is the half of sender-constraining that makes the other half worth
/// anything. Issuing a `cnf` claim costs an attacker nothing if every resource
/// server ignores it; the constraint only exists at the point of use.
///
/// # The decision table
///
/// | token `cnf` | `x5t#S256` evidence | `jkt` evidence | result | why |
/// |---|---|---|---|---|
/// | absent | — | — | `Ok` | an ordinary bearer token; binding was never claimed, and a resource server must not start demanding proofs from callers holding perfectly valid unbound tokens |
/// | `x5t#S256` only | matching | — | `Ok` | the caller holds the private key for the certificate the token was issued to |
/// | `x5t#S256` only | absent, different, or unparseable | — | `Err` | a bound token in the hands of something that cannot prove it is the intended holder |
/// | `jkt` only | — | matching | `Ok` | the caller signed a fresh DPoP proof with the key the token names |
/// | `jkt` only | — | absent or different | `Err` | as above, for the DPoP half |
/// | **both** | matching | matching | `Ok` | a token that named two constraints is honoured only when **both** hold |
/// | **both** | either one missing or wrong | | `Err` | "whichever we can check" is not a conjunction, and reading it as one would use a token under weaker terms than it was issued under |
/// | present, naming neither | anything | anything | `Err` | the token names a confirmation method this build cannot check, so it cannot be honoured |
///
/// The last row is the one that is easy to get wrong, and it is the invariant
/// the SDK contract's §10.1 rule 9 makes mandatory across all eleven SDKs: **a
/// `cnf` naming a confirmation method the validator cannot check is refused,
/// never read as unbound.** Treating an unrecognised confirmation as "no
/// constraint" downgrades a sender-constrained token to a bearer token exactly
/// when a newer authorization server has started issuing a constraint this
/// validator predates — the moment at which failing open is most expensive.
///
/// An **empty** `cnf` (`{}`) takes that same last row rather than the first. An
/// absent claim means "never bound"; an empty object means "bound by something
/// that did not survive the trip", and the difference matters because the
/// second is what a claim-stripping intermediary produces.
///
/// # Ordinary clients
///
/// Row one is load-bearing and is asserted by a dedicated regression test. Every
/// token AXIAM issued before X5.1, and every token it issues to a client that
/// has never heard of DPoP, carries no `cnf` and therefore returns `Ok` without
/// any evidence at all. Nothing in this function can make a resource server
/// start demanding a proof from such a caller.
pub fn verify_token_binding(
    claims: &AccessTokenClaims,
    presented: PresentedProofs<'_>,
) -> Result<(), AuthError> {
    let Some(cnf) = claims.cnf.as_ref() else {
        return Ok(());
    };

    if !cnf.names_only_known_methods() {
        return Err(AuthError::TokenInvalid(
            "token carries a confirmation claim naming a method this server cannot verify".into(),
        ));
    }

    if let Some(expected) = cnf.certificate_thumbprint() {
        let Some(got) = presented.certificate_thumbprint else {
            return Err(AuthError::TokenInvalid(
                "token is certificate-bound but no client certificate was presented".into(),
            ));
        };
        if !thumbprints_match(expected, got) {
            return Err(AuthError::TokenInvalid(
                "token is bound to a different client certificate than the one presented".into(),
            ));
        }
    }

    if let Some(expected) = cnf.dpop_thumbprint() {
        let Some(got) = presented.dpop_thumbprint else {
            return Err(AuthError::TokenInvalid(
                "token is DPoP-bound but no verified DPoP proof accompanied the request".into(),
            ));
        };
        if !thumbprints_match(expected, got) {
            return Err(AuthError::TokenInvalid(
                "token is bound to a different DPoP key than the one that signed the proof".into(),
            ));
        }
    }

    Ok(())
}

/// Constant-time for the same reason `axiam_oauth2::mtls` is: the value is
/// usually public, but the one case where it is not — an attacker probing which
/// certificate or key a stolen token is bound to — should not be a
/// character-at-a-time oracle.
fn thumbprints_match(expected: &str, presented: &str) -> bool {
    use subtle::ConstantTimeEq;
    expected.as_bytes().ct_eq(presented.as_bytes()).into()
}

/// [`verify_token_binding`] for a validator that can check a client certificate
/// and nothing else (X5.1, RFC 8705 §3.2).
///
/// Retained because it is a genuinely different capability, not merely an older
/// spelling: a resource server behind an mTLS listener with no DPoP support can
/// check `x5t#S256` and cannot check `jkt`. Calling this expresses exactly that,
/// and — crucially — a `jkt`-bound token reaching it is **refused**, because a
/// validator that cannot check a constraint must not honour a token that
/// carries it. That refusal is the whole point of keeping the narrower entry
/// point rather than quietly widening every caller to the new one.
pub fn verify_certificate_binding(
    claims: &AccessTokenClaims,
    presented_thumbprint: Option<&str>,
) -> Result<(), AuthError> {
    if claims
        .cnf
        .as_ref()
        .is_some_and(|c| c.dpop_thumbprint().is_some())
    {
        return Err(AuthError::TokenInvalid(
            "token is DPoP-bound and this validator can only check certificate binding".into(),
        ));
    }
    verify_token_binding(
        claims,
        PresentedProofs {
            certificate_thumbprint: presented_thumbprint,
            dpop_thumbprint: None,
        },
    )
}

/// Generate a cryptographically random opaque refresh token
/// (32 bytes → base64url-encoded, no padding).
pub fn generate_refresh_token() -> String {
    use rand::RngExt;
    let mut rng = rand::rng();
    let bytes: [u8; 32] = rng.random();
    URL_SAFE_NO_PAD.encode(bytes)
}

/// SHA-256 hash of a raw refresh token, hex-encoded.
///
/// This is the value stored in the database as `session.token_hash`.
pub fn hash_refresh_token(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

/// W3 — generate the OP browser-session token carried by `axiam_op_session`
/// (32 bytes → base64url, no padding).
///
/// Separate bytes from the refresh token, not a second encoding of it. The two
/// credentials have different reach: the refresh token renews API access from
/// one path under a `SameSite=Strict` cookie, while this one is sent on a
/// cross-site top-level navigation to `/oauth2/authorize` and buys an
/// authorization code for a registered relying party. Deriving one from the
/// other would mean a disclosure of either is a disclosure of both.
pub fn generate_browser_session_token() -> String {
    use rand::RngExt;
    let mut rng = rand::rng();
    let bytes: [u8; 32] = rng.random();
    URL_SAFE_NO_PAD.encode(bytes)
}

/// SHA-256 hash of an OP browser-session token, hex-encoded.
///
/// This is the value stored as `session.browser_token_hash`, and the value
/// `/oauth2/authorize` looks a cookie up by. The token itself is never stored,
/// for the reason the refresh token is not: a database read must not yield a
/// credential.
pub fn hash_browser_session_token(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{DecodingKey, EncodingKey};

    /// Generate an Ed25519 key pair in PEM format for testing.
    fn test_keypair() -> (String, String) {
        // Use a pre-generated Ed25519 test key pair (PEM).
        // Generated with: openssl genpkey -algorithm Ed25519
        let private_key = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n-----END PRIVATE KEY-----"; // nosemgrep: generic.secrets.security.detected-private-key

        let public_key = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=
-----END PUBLIC KEY-----";

        (private_key.into(), public_key.into())
    }

    fn test_config() -> AuthConfig {
        let (priv_pem, pub_pem) = test_keypair();
        AuthConfig {
            jwt_private_key_pem: priv_pem,
            jwt_public_key_pem: pub_pem,
            trust_forwarded_client_cert: false,
            access_token_lifetime_secs: 900,
            refresh_token_lifetime_secs: 2_592_000,
            jwt_issuer: "axiam-test".into(),
            pepper: None,
            pepper_previous: None,
            mfa_encryption_key_previous: None,
            federation_encryption_key_previous: None,
            opaque_session_key_previous: None,
            opaque_setup_key_previous: None,
            at_rest_format: Default::default(),
            password_hash_1_7_compat: false,
            min_password_length: 12,
            mfa_encryption_key: None,
            opaque_session_key: None,
            opaque_setup_key: None,
            federation_encryption_key: None,
            allow_missing_aud_as_user: true,
            cookie_secure: true,
            mfa_challenge_lifetime_secs: 300,
            totp_issuer: "AXIAM-Test".into(),
            max_failed_login_attempts: 5,
            lockout_duration_secs: 300,
            lockout_backoff_multiplier: 2.0,
            max_lockout_duration_secs: 3600,
            auth_code_lifetime_secs: 600,
            oauth2_issuer_url: String::new(),
            oauth2_mtls_base_url: String::new(),
            oauth2_default_tenant_id: String::new(),
            tenant_issuer_paths: false,
            request_issuer: None,
            revocation_feed_enabled: false,
            sso_spa_origins: Vec::new(),
            email_verification_grace_period_hours: 24,
            password_reset_token_expiry_hours: 1,
            webauthn_rp_id: "localhost".into(),
            webauthn_rp_origin: "http://localhost:8090".into(),
            webauthn_rp_name: "AXIAM-Test".into(),
            jwt_keyring: None,
            jwt_second_private_key_pem: String::new(),
            jwt_second_public_key_pem: String::new(),
            jwt_next_public_keys_pem: String::new(),
            jwt_previous_public_keys_pem: String::new(),
            jwt_previous_keys_until: String::new(),
            hibp_breaker_threshold: 5,
            hibp_breaker_cooldown_secs: 30,
            max_concurrent_hashes: 0,
            hash_acquire_timeout_secs: 5,
            session_validation_cache_ttl_secs: 0,
            require_access_token_typ: true,
            private_key_jwt_issuer_audience_only: false,
            require_native_link_state: false,
        }
    }

    #[test]
    fn jwt_roundtrip() {
        let config = test_config();
        let user_id = Uuid::new_v4();
        let tenant_id = Uuid::new_v4();
        let org_id = Uuid::new_v4();
        let jti = Uuid::new_v4().to_string();

        let token = issue_access_token(
            user_id,
            tenant_id,
            org_id,
            &[],
            &config,
            jti.clone(),
            AUD_USER,
        )
        .unwrap();
        let claims = decode_access_token(&token, &config).unwrap();

        assert_eq!(claims.sub, user_id.to_string());
        assert_eq!(claims.tenant_id, tenant_id.to_string());
        assert_eq!(claims.org_id, org_id.to_string());
        assert_eq!(claims.iss, "axiam-test");
        assert_eq!(claims.jti, jti);
        assert_eq!(claims.aud, Some(AUD_USER.to_string()));
    }

    #[test]
    fn jti_equals_session_id() {
        // D-15: jti must equal the issuing session.id so revocation can be
        // performed statlessly without a DB lookup.
        let config = test_config();
        let session_id = "00000000-0000-0000-0000-000000000001".to_string();
        let token = issue_access_token(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            &[],
            &config,
            session_id.clone(),
            AUD_USER,
        )
        .unwrap();
        let claims = decode_access_token(&token, &config).unwrap();
        assert_eq!(claims.jti, session_id);
        assert_eq!(claims.aud, Some("axiam:user".to_string()));
    }

    #[test]
    fn jti_is_unique() {
        let config = test_config();
        let uid = Uuid::new_v4();
        let tid = Uuid::new_v4();
        let oid = Uuid::new_v4();

        let t1 = issue_access_token(
            uid,
            tid,
            oid,
            &[],
            &config,
            Uuid::new_v4().to_string(),
            AUD_USER,
        )
        .unwrap();
        let t2 = issue_access_token(
            uid,
            tid,
            oid,
            &[],
            &config,
            Uuid::new_v4().to_string(),
            AUD_USER,
        )
        .unwrap();

        let c1 = decode_access_token(&t1, &config).unwrap();
        let c2 = decode_access_token(&t2, &config).unwrap();
        assert_ne!(c1.jti, c2.jti);
    }

    #[test]
    fn refresh_token_is_url_safe() {
        let token = generate_refresh_token();
        // base64url characters only (A-Z a-z 0-9 - _), no padding.
        assert!(
            token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );
        // 32 bytes → 43 base64url chars.
        assert_eq!(token.len(), 43);
    }

    #[test]
    fn refresh_token_hash_is_deterministic() {
        let raw = "some-refresh-token";
        assert_eq!(hash_refresh_token(raw), hash_refresh_token(raw));
    }

    #[test]
    fn different_tokens_different_hashes() {
        let h1 = hash_refresh_token("token-a");
        let h2 = hash_refresh_token("token-b");
        assert_ne!(h1, h2);
    }

    #[test]
    fn client_credentials_token_roundtrip() {
        let config = test_config();
        let client_id = "my-service-client";
        let tenant_id = Uuid::new_v4();
        let org_id = Uuid::new_v4();
        let scopes = vec!["read:data".to_owned(), "write:data".to_owned()];

        let token =
            issue_client_credentials_token(client_id, tenant_id, org_id, &scopes, &config).unwrap();

        let claims = decode_access_token(&token, &config).unwrap();
        assert_eq!(claims.sub, client_id);
        assert_eq!(claims.tenant_id, tenant_id.to_string());
        assert_eq!(claims.org_id, org_id.to_string());
        assert_eq!(claims.iss, "axiam-test");
        assert_eq!(claims.scope.as_deref(), Some("read:data write:data"));
    }

    #[test]
    fn client_credentials_token_no_scopes() {
        let config = test_config();
        let token = issue_client_credentials_token(
            "svc-client",
            Uuid::new_v4(),
            Uuid::new_v4(),
            &[],
            &config,
        )
        .unwrap();

        let claims = decode_access_token(&token, &config).unwrap();
        assert_eq!(claims.sub, "svc-client");
        assert!(claims.scope.is_none());
    }

    #[test]
    fn user_token_has_no_scope_claim() {
        let config = test_config();
        let token = issue_access_token(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            &[],
            &config,
            Uuid::new_v4().to_string(),
            AUD_USER,
        )
        .unwrap();

        let claims = decode_access_token(&token, &config).unwrap();
        assert!(claims.scope.is_none());
    }

    #[test]
    fn user_token_includes_scopes() {
        let config = test_config();
        let scopes = vec!["openid".to_owned(), "email".to_owned()];
        let token = issue_access_token(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            &scopes,
            &config,
            Uuid::new_v4().to_string(),
            AUD_USER,
        )
        .unwrap();

        let claims = decode_access_token(&token, &config).unwrap();
        assert_eq!(claims.scope.as_deref(), Some("openid email"),);
    }

    // ------------------------------------------------------------------
    // ID token tests
    // ------------------------------------------------------------------

    /// Helper to decode an ID token with the test public key.
    fn decode_id_token(token: &str, config: &AuthConfig) -> IdTokenClaims {
        let key = DecodingKey::from_ed_pem(config.jwt_public_key_pem.as_bytes()).unwrap();
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[config.effective_issuer()]);
        validation.set_required_spec_claims(&["sub", "exp", "iat", "iss"]);
        // ID token `aud` is the client_id, not the issuer.
        validation.set_audience(&["test-client"]);
        jsonwebtoken::decode::<IdTokenClaims>(token, &key, &validation)
            .unwrap()
            .claims
    }

    #[test]
    fn id_token_roundtrip() {
        let config = test_config();
        let user_id = Uuid::new_v4();
        let scopes = vec![
            "openid".to_owned(),
            "email".to_owned(),
            "profile".to_owned(),
        ];

        let token = issue_id_token(
            user_id,
            "test-client",
            Some("abc123"),
            Some("jdoe"),
            &scopes,
            &config,
            None,
            &IdTokenEvidence::NONE,
            None,
        )
        .unwrap();

        let claims = decode_id_token(&token, &config);

        assert_eq!(claims.sub, user_id.to_string());
        assert_eq!(claims.aud, "test-client");
        assert_eq!(claims.iss, "axiam-test");
        assert_eq!(claims.nonce.as_deref(), Some("abc123"));
        assert_eq!(claims.preferred_username.as_deref(), Some("jdoe"),);
    }

    /// OIDC Core §5.4 — the three claims the ID token no longer carries.
    ///
    /// Asserted over the RAW payload rather than over `IdTokenClaims`, and that
    /// is the whole point: the struct still HAS all three fields so that an
    /// `id_token_hint` minted before this change can be decoded, so reading
    /// them back through it would answer `None` whether the claim was omitted
    /// or merely deserialised into an `Option` — which is the shape of test
    /// that let two defects survive on this branch already.
    ///
    /// The scopes here are `openid email profile`, so every one of the three
    /// would have been emitted under the old rule. What must remain is
    /// `preferred_username`: §5.4 permits profile claims in the ID token and
    /// the OIDF suite accepts it there, so this test also pins that the change
    /// stopped where it was supposed to.
    #[test]
    fn the_id_token_carries_no_unrequested_claim() {
        let config = test_config();
        let token = issue_id_token(
            Uuid::new_v4(),
            "test-client",
            Some("abc123"),
            Some("jdoe"),
            &[
                "openid".to_owned(),
                "email".to_owned(),
                "profile".to_owned(),
            ],
            &config,
            None,
            &IdTokenEvidence::NONE,
            None,
        )
        .unwrap();

        let payload = payload_of(&token);
        for absent in ["tenant_id", "org_id", "email"] {
            assert!(
                payload.get(absent).is_none(),
                "id_token must not carry {absent}: {payload}"
            );
        }
        assert_eq!(
            payload.get("preferred_username").and_then(|v| v.as_str()),
            Some("jdoe"),
            "scope=profile still places preferred_username in the id_token: {payload}"
        );
    }

    /// Decode a JWT payload as raw JSON, so a test can compare the *claim
    /// set* rather than the fields this build happens to have a struct for.
    fn payload_of(jwt: &str) -> serde_json::Value {
        use base64::Engine;
        let payload = jwt.split('.').nth(1).expect("a JWT has three parts");
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .expect("base64url payload");
        serde_json::from_slice(&bytes).expect("the payload is JSON")
    }

    /// **T2.6 (unit half) — the golden claim set.**
    ///
    /// The whole claim set, as one list, so that a member can neither appear
    /// nor disappear unnoticed.
    ///
    /// Two properties in one assertion. X7.2's: `auth_time`, `acr` and `amr`
    /// stay absent when no evidence is supplied, and absent means ABSENT — a
    /// `"auth_time": null` is as visible to a relying party's parser as a
    /// value, which is why those three are `skip_serializing_if` and not merely
    /// `Option`. And OIDC Core §5.4's: `tenant_id`, `org_id` and `email` are
    /// gone, even though the scopes here ask for `email` and `profile`. See
    /// [`IdTokenClaims::tenant_id`] for why removing them costs no relying
    /// party anything and [`IdTokenClaims::email`] for why
    /// `preferred_username` stays.
    #[test]
    fn an_id_token_with_no_evidence_has_exactly_todays_claim_set() {
        let config = test_config();
        let token = issue_id_token(
            Uuid::new_v4(),
            "test-client",
            Some("abc123"),
            Some("jdoe"),
            &[
                "openid".to_owned(),
                "email".to_owned(),
                "profile".to_owned(),
            ],
            &config,
            Some(Uuid::new_v4()),
            &IdTokenEvidence::NONE,
            None,
        )
        .unwrap();

        let mut members: Vec<String> = payload_of(&token)
            .as_object()
            .expect("claims are an object")
            .keys()
            .cloned()
            .collect();
        members.sort();
        assert_eq!(
            members,
            [
                "aud",
                "exp",
                "iat",
                "iss",
                "nonce",
                "preferred_username",
                "sid",
                "sub",
            ],
            "the ID token claim set is the OIDC Core §5.4 one and nothing else"
        );
    }

    /// The other half of the same property: the claims *do* appear when
    /// evidence is supplied, in their OIDC spellings and types.
    ///
    /// Nothing in this wave supplies any — `emits_session_evidence` answers
    /// `false` for every client — so this test is what proves the plumbing is
    /// real rather than merely inert, and what the honour lane will be
    /// measured against.
    #[test]
    fn evidence_becomes_the_three_oidc_claims_when_it_is_given() {
        let config = test_config();
        let authenticated_at = 1_764_500_000_i64;
        let token = issue_id_token(
            Uuid::new_v4(),
            "test-client",
            None,
            None,
            &["openid".to_owned()],
            &config,
            None,
            &IdTokenEvidence {
                auth_time: Some(authenticated_at),
                acr: Some("urn:axiam:acr:mfa".into()),
                amr: vec!["pwd".into(), "otp".into(), "mfa".into()],
            },
            None,
        )
        .unwrap();

        let payload = payload_of(&token);
        assert_eq!(payload["auth_time"], serde_json::json!(authenticated_at));
        assert_eq!(payload["acr"], serde_json::json!("urn:axiam:acr:mfa"));
        assert_eq!(payload["amr"], serde_json::json!(["pwd", "otp", "mfa"]));

        // And a partial set stays partial: an empty `amr` is absent, not `[]`.
        let partial = issue_id_token(
            Uuid::new_v4(),
            "test-client",
            None,
            None,
            &["openid".to_owned()],
            &config,
            None,
            &IdTokenEvidence {
                auth_time: Some(authenticated_at),
                acr: None,
                amr: vec![],
            },
            None,
        )
        .unwrap();
        let partial = payload_of(&partial);
        assert!(partial.get("acr").is_none());
        assert!(partial.get("amr").is_none());
    }

    /// OIDC Core §12.2 in the shape this crate can assert: the claim is a
    /// function of the evidence and of nothing else — not of the clock, not of
    /// which mint site called. Two tokens minted from the same evidence a
    /// moment apart agree on `auth_time` and differ on `iat`.
    ///
    /// That is what makes "a refreshed ID token's `auth_time` equals the
    /// original's" a consequence of copying the evidence across rotation
    /// (which `AuthService::refresh` does, and `session_evidence_rotation_test`
    /// asserts) rather than a second rule someone has to remember.
    #[test]
    fn auth_time_follows_the_evidence_and_never_the_clock() {
        let config = test_config();
        let evidence = IdTokenEvidence {
            auth_time: Some(1_700_000_000),
            acr: None,
            amr: vec!["pwd".into()],
        };
        let mint = || {
            issue_id_token(
                Uuid::new_v4(),
                "test-client",
                None,
                None,
                &["openid".to_owned()],
                &config,
                None,
                &evidence,
                None,
            )
            .unwrap()
        };
        let first = payload_of(&mint());
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let second = payload_of(&mint());

        assert_eq!(first["auth_time"], second["auth_time"]);
        assert_ne!(
            first["iat"], second["iat"],
            "the tokens must genuinely have been minted at different times"
        );
    }

    #[test]
    fn id_token_includes_nonce() {
        let config = test_config();
        let scopes = vec!["openid".to_owned()];

        let with_nonce = issue_id_token(
            Uuid::new_v4(),
            "test-client",
            Some("my-nonce"),
            None,
            &scopes,
            &config,
            None,
            &IdTokenEvidence::NONE,
            None,
        )
        .unwrap();

        let without_nonce = issue_id_token(
            Uuid::new_v4(),
            "test-client",
            None,
            None,
            &scopes,
            &config,
            None,
            &IdTokenEvidence::NONE,
            None,
        )
        .unwrap();

        let c1 = decode_id_token(&with_nonce, &config);
        assert_eq!(c1.nonce.as_deref(), Some("my-nonce"));

        let c2 = decode_id_token(&without_nonce, &config);
        assert!(c2.nonce.is_none());
    }

    /// `scope=email` places the address at UserInfo, never in the ID token.
    ///
    /// Both halves assert absence now. Kept as two cases rather than collapsed
    /// into one, because "omitted whatever the scopes say" is a stronger claim
    /// than "omitted when nobody asked", and the second half is what would
    /// catch a future `claims`-parameter implementation leaking it back in
    /// through the scope path.
    #[test]
    fn id_token_email_scope() {
        let config = test_config();
        let uid = Uuid::new_v4();

        // With email scope
        let token_with = issue_id_token(
            uid,
            "test-client",
            None,
            None,
            &["openid".to_owned(), "email".to_owned()],
            &config,
            None,
            &IdTokenEvidence::NONE,
            None,
        )
        .unwrap();
        assert!(payload_of(&token_with).get("email").is_none());

        // Without email scope
        let token_without = issue_id_token(
            uid,
            "test-client",
            None,
            None,
            &["openid".to_owned()],
            &config,
            None,
            &IdTokenEvidence::NONE,
            None,
        )
        .unwrap();
        assert!(payload_of(&token_without).get("email").is_none());
    }

    #[test]
    fn id_token_profile_scope() {
        let config = test_config();
        let uid = Uuid::new_v4();

        // With profile scope
        let token_with = issue_id_token(
            uid,
            "test-client",
            None,
            Some("jdoe"),
            &["openid".to_owned(), "profile".to_owned()],
            &config,
            None,
            &IdTokenEvidence::NONE,
            None,
        )
        .unwrap();
        let c = decode_id_token(&token_with, &config);
        assert_eq!(c.preferred_username.as_deref(), Some("jdoe"),);

        // Without profile scope
        let token_without = issue_id_token(
            uid,
            "test-client",
            None,
            Some("jdoe"),
            &["openid".to_owned()],
            &config,
            None,
            &IdTokenEvidence::NONE,
            None,
        )
        .unwrap();
        let c = decode_id_token(&token_without, &config);
        assert!(c.preferred_username.is_none());
    }

    // ------------------------------------------------------------------
    // sub_kind tests (FUNC-04, D-09/D-10/D-11)
    // ------------------------------------------------------------------

    #[test]
    fn missing_sub_kind_defaults_to_user() {
        // D-11: a pre-phase token payload with no `sub_kind` key must still
        // deserialize successfully, defaulting to `SubjectKind::User`.
        let json = r#"{
            "sub": "some-subject",
            "tenant_id": "00000000-0000-0000-0000-000000000001",
            "org_id": "00000000-0000-0000-0000-000000000002",
            "iss": "axiam-test",
            "iat": 0,
            "exp": 9999999999,
            "jti": "00000000-0000-0000-0000-000000000003"
        }"#;
        let claims: AccessTokenClaims = serde_json::from_str(json).unwrap();
        assert_eq!(claims.sub_kind, SubjectKind::User);
    }

    #[test]
    fn issue_access_token_stamps_user_sub_kind() {
        let config = test_config();
        let token = issue_access_token(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            &[],
            &config,
            Uuid::new_v4().to_string(),
            AUD_USER,
        )
        .unwrap();
        let claims = decode_access_token(&token, &config).unwrap();
        assert_eq!(claims.sub_kind, SubjectKind::User);
    }

    #[test]
    fn issue_client_credentials_token_stamps_oauth2_client_sub_kind() {
        let config = test_config();
        let token = issue_client_credentials_token(
            "svc-client",
            Uuid::new_v4(),
            Uuid::new_v4(),
            &[],
            &config,
        )
        .unwrap();
        let claims = decode_access_token(&token, &config).unwrap();
        assert_eq!(claims.sub_kind, SubjectKind::OAuth2Client);
    }

    #[test]
    fn issue_service_account_token_stamps_service_account_sub_kind() {
        let config = test_config();
        let user_id = Uuid::new_v4();
        let tenant_id = Uuid::new_v4();
        let org_id = Uuid::new_v4();
        let jti = Uuid::new_v4().to_string();

        let token =
            issue_service_account_token(user_id, tenant_id, org_id, jti.clone(), None, &config)
                .unwrap();
        let claims = decode_access_token(&token, &config).unwrap();

        assert_eq!(claims.sub, user_id.to_string());
        assert_eq!(claims.tenant_id, tenant_id.to_string());
        assert_eq!(claims.org_id, org_id.to_string());
        assert_eq!(claims.jti, jti);
        assert_eq!(claims.sub_kind, SubjectKind::ServiceAccount);
    }

    #[test]
    fn validate_access_token_accepts_service_account_token() {
        // D-10: sub_kind is informational only — validation must not reject
        // (or otherwise treat differently) a ServiceAccount-kinded token.
        let config = test_config();
        let token = issue_service_account_token(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4().to_string(),
            None,
            &config,
        )
        .unwrap();

        let validated = validate_access_token(&token, &config).unwrap();
        assert_eq!(validated.0.sub_kind, SubjectKind::ServiceAccount);
    }

    // -----------------------------------------------------------------
    // S-3 / DF-014 — a device token is bound to the certificate that
    // obtained it
    // -----------------------------------------------------------------

    /// A device authenticates by proving possession of a private key. Before
    /// S-3 the token it got back was a plain bearer credential, so the proof
    /// bought exactly nothing after the handshake that made it: a token lifted
    /// off the device's flash, or out of a log, was as good as the key.
    #[test]
    fn a_device_token_carries_the_certificate_thumbprint() {
        let config = test_config();
        // The shape `axiam_oauth2::mtls::thumbprint_s256` produces:
        // base64url, unpadded, 43 characters for a SHA-256.
        let thumbprint = "Zm9yLXRlc3RpbmctYS00My1jaGFyYWN0ZXItdGh1bWIw";
        let token = issue_service_account_token(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4().to_string(),
            Some(CnfClaim::from_certificate_thumbprint(thumbprint)),
            &config,
        )
        .unwrap();

        let claims = decode_access_token(&token, &config).unwrap();
        assert_eq!(
            claims
                .cnf
                .as_ref()
                .and_then(CnfClaim::certificate_thumbprint),
            Some(thumbprint),
            "the certificate the device presented must name the token it received"
        );
        assert_eq!(claims.sub_kind, SubjectKind::ServiceAccount);
    }

    /// The token that claim produces is refused by the very check every
    /// resource server runs, when the certificate is not presented again —
    /// which is the theft scenario the claim exists for.
    #[test]
    fn a_device_token_is_refused_when_its_certificate_is_not_presented() {
        let thumbprint = "Zm9yLXRlc3RpbmctYS00My1jaGFyYWN0ZXItdGh1bWIw";
        let claims = claims_with_cnf(Some(CnfClaim::from_certificate_thumbprint(thumbprint)));

        assert!(
            verify_token_binding(&claims, PresentedProofs::default()).is_err(),
            "a bound device token presented over a connection with no client \
             certificate is a stolen token until proved otherwise"
        );
        assert!(
            verify_token_binding(
                &claims,
                PresentedProofs::certificate("some-other-thumbprint")
            )
            .is_err(),
            "another device's certificate is not this device's certificate"
        );
        assert!(
            verify_token_binding(&claims, PresentedProofs::certificate(thumbprint)).is_ok(),
            "the I4 twin: the device that obtained the token still uses it"
        );
    }

    /// **I1.** `None` reproduces the pre-S-3 token exactly. It is what the
    /// trusted-proxy header path passes — see
    /// `CertificateAuthenticated::certificate_thumbprint` for why — and what
    /// every token minted before this change carries, so the migration lasts
    /// one access-token lifetime and costs nobody a refusal.
    #[test]
    fn an_unbound_device_token_is_byte_for_byte_what_it_always_was() {
        let config = test_config();
        let (user, tenant, org, jti) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4().to_string(),
        );

        let token = issue_service_account_token(user, tenant, org, jti, None, &config).unwrap();
        let claims = decode_access_token(&token, &config).unwrap();

        assert!(
            claims.cnf.is_none(),
            "no claim was asked for and none is made"
        );
        assert!(
            verify_token_binding(&claims, PresentedProofs::default()).is_ok(),
            "an unbound token must not start demanding proofs"
        );
    }

    // -----------------------------------------------------------------
    // SEC-096 — an exchange no longer strips sender-constraining
    // -----------------------------------------------------------------

    /// Before SEC-096 `issue_exchanged_token` had no `cnf` parameter at all,
    /// so **every** exchanged token was a plain bearer token — a client
    /// holding a `cnf.jkt`-bound token that is useless to a thief could
    /// exchange it and get back an unconstrained one with the same subject.
    #[test]
    fn an_exchanged_token_carries_the_confirmation_claim_it_was_given() {
        let config = test_config();
        let token = issue_exchanged_token(
            &Uuid::new_v4().to_string(),
            SubjectKind::User,
            Uuid::new_v4(),
            Uuid::new_v4(),
            &["read".to_string()],
            &config,
            Uuid::new_v4().to_string(),
            AUD_USER,
            Utc::now().timestamp() + 60,
            None,
            None,
            Some(CnfClaim::from_dpop_thumbprint(JKT)),
            "oa_exchanger",
        )
        .unwrap();

        let claims = decode_access_token(&token, &config).unwrap();
        assert_eq!(
            claims.cnf.as_ref().and_then(CnfClaim::dpop_thumbprint),
            Some(JKT),
            "the exchanging client's own proof must bind the token it receives"
        );
    }

    /// The other half of the same property: `None` reproduces the pre-SEC-096
    /// bytes exactly, so every client that registered no binding is unaffected.
    #[test]
    fn an_unbound_exchange_still_produces_a_token_with_no_cnf() {
        let config = test_config();
        let token = issue_exchanged_token(
            &Uuid::new_v4().to_string(),
            SubjectKind::User,
            Uuid::new_v4(),
            Uuid::new_v4(),
            &["read".to_string()],
            &config,
            Uuid::new_v4().to_string(),
            AUD_USER,
            Utc::now().timestamp() + 60,
            None,
            None,
            None,
            "oa_exchanger",
        )
        .unwrap();

        assert!(decode_access_token(&token, &config).unwrap().cnf.is_none());
    }

    /// SEC-096, the UMA half: an RPT is an access token and takes the
    /// redeeming client's constraint on the same terms.
    #[test]
    fn an_rpt_carries_the_confirmation_claim_it_was_given() {
        let config = test_config();
        let bound = issue_rpt(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            vec![],
            60,
            None,
            &config,
            Some(CnfClaim::from_dpop_thumbprint(JKT)),
        )
        .unwrap();
        assert_eq!(
            decode_access_token(&bound, &config)
                .unwrap()
                .cnf
                .as_ref()
                .and_then(CnfClaim::dpop_thumbprint),
            Some(JKT)
        );

        let unbound = issue_rpt(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            vec![],
            60,
            None,
            &config,
            None,
        )
        .unwrap();
        assert!(
            decode_access_token(&unbound, &config)
                .unwrap()
                .cnf
                .is_none()
        );
    }

    // -----------------------------------------------------------------
    // X4 — the ext_exchange provenance claim
    // -----------------------------------------------------------------

    #[test]
    fn an_ordinary_exchanged_token_carries_no_provenance_claim() {
        let config = test_config();
        let token = issue_exchanged_token(
            &Uuid::new_v4().to_string(),
            SubjectKind::User,
            Uuid::new_v4(),
            Uuid::new_v4(),
            &["read".to_string()],
            &config,
            Uuid::new_v4().to_string(),
            AUD_USER,
            Utc::now().timestamp() + 60,
            None,
            None,
            None,
            "oa_exchanger",
        )
        .unwrap();

        let claims = decode_access_token(&token, &config).unwrap();
        assert!(
            claims.ext_exchange.is_none(),
            "a same-domain B3 exchange must not claim a foreign provenance"
        );
        // And the key must be absent from the wire, not present-and-null: a
        // resource server testing `\"ext_exchange\" in claims` is doing the
        // documented thing.
        let payload = token.split('.').nth(1).unwrap();
        let json = String::from_utf8(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap(),
        )
        .unwrap();
        assert!(!json.contains("ext_exchange"), "wire payload: {json}");
    }

    // -----------------------------------------------------------------
    // G-D (#819) — client_id and the exchange marker
    // -----------------------------------------------------------------

    /// RFC 9068 §2.2: an exchanged token names the client that ran the
    /// exchange, and carries the `axiam_exchanged` marker the #518 actor rule
    /// reads.
    #[test]
    fn an_exchanged_token_names_the_exchanging_client_and_is_marked() {
        let config = test_config();
        let token = issue_exchanged_token(
            &Uuid::new_v4().to_string(),
            SubjectKind::User,
            Uuid::new_v4(),
            Uuid::new_v4(),
            &["read".to_string()],
            &config,
            Uuid::new_v4().to_string(),
            AUD_USER,
            Utc::now().timestamp() + 60,
            None,
            None,
            None,
            "oa_exchanger",
        )
        .unwrap();

        let claims = decode_access_token(&token, &config).unwrap();
        assert_eq!(claims.client_id.as_deref(), Some("oa_exchanger"));
        assert_eq!(claims.axiam_exchanged, Some(true));
    }

    /// The marker is additive: every token that is not from an exchange is
    /// byte-identical to one issued before it existed — no key on the wire.
    #[test]
    fn a_token_from_any_other_grant_carries_no_exchange_marker() {
        let config = test_config();
        let user = AccessTokenSpec::user(Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), "j")
            .client_id(Some("oa_rp"))
            .issue(&config)
            .unwrap();
        let machine = issue_client_credentials_token(
            "oa_machine",
            Uuid::new_v4(),
            Uuid::new_v4(),
            &[],
            &config,
        )
        .unwrap();
        for token in [user, machine] {
            let payload = token.split('.').nth(1).unwrap();
            let json = String::from_utf8(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(payload)
                    .unwrap(),
            )
            .unwrap();
            assert!(
                !json.contains("axiam_exchanged"),
                "a non-exchange token must not carry the marker key"
            );
            assert!(
                decode_access_token_any_audience(&token, &config)
                    .unwrap()
                    .axiam_exchanged
                    .is_none()
            );
        }
    }

    #[test]
    fn a_cross_domain_exchange_stamps_the_foreign_issuer_and_it_survives_a_round_trip() {
        let config = test_config();
        let token = issue_exchanged_token(
            &Uuid::new_v4().to_string(),
            SubjectKind::User,
            Uuid::new_v4(),
            Uuid::new_v4(),
            &["read".to_string()],
            &config,
            Uuid::new_v4().to_string(),
            AUD_USER,
            Utc::now().timestamp() + 60,
            None,
            Some(ExtExchangeClaim {
                iss: "https://partner.example/".into(),
            }),
            None,
            "oa_exchanger",
        )
        .unwrap();

        let claims = decode_access_token(&token, &config).unwrap();
        assert_eq!(
            claims.ext_exchange,
            Some(ExtExchangeClaim {
                iss: "https://partner.example/".into()
            }),
            "the provenance claim is what makes the exchange non-transitive; \
             a decode that loses it silently restores transitivity"
        );
    }

    // -----------------------------------------------------------------------
    // X5.1 — RFC 8705 §3 certificate binding
    // -----------------------------------------------------------------------

    /// A thumbprint of the right shape. The value itself is arbitrary; what
    /// matters is that it is the same string on both sides of the comparison.
    const TP: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const OTHER_TP: &str = "bWluZS1ub3QteW91cnMtdGhpcy1pcy00My1jaGFyc18";

    fn claims_with_cnf(cnf: Option<CnfClaim>) -> AccessTokenClaims {
        AccessTokenClaims {
            axiam_requested_claims: None,
            roles: None,
            sub: Uuid::new_v4().to_string(),
            tenant_id: Uuid::new_v4().to_string(),
            org_id: Uuid::new_v4().to_string(),
            iss: "axiam-test".into(),
            iat: 0,
            exp: i64::MAX,
            jti: Uuid::new_v4().to_string(),
            sid: None,
            aud: Some(AUD_M2M.into()),
            scope: None,
            sub_kind: SubjectKind::OAuth2Client,
            act: None,
            permissions: None,
            ext_exchange: None,
            axiam_exchanged: None,
            cnf,
            ext: None,
            client_id: None,
        }
    }

    /// An unbound token is a bearer token, and must not start demanding
    /// certificates. This is the regression test for "X5.1 broke every
    /// existing deployment".
    #[test]
    fn an_unbound_token_is_accepted_with_or_without_a_certificate() {
        let claims = claims_with_cnf(None);
        assert!(verify_certificate_binding(&claims, None).is_ok());
        assert!(verify_certificate_binding(&claims, Some(TP)).is_ok());
    }

    #[test]
    fn a_bound_token_is_accepted_only_with_its_own_certificate() {
        let claims = claims_with_cnf(Some(CnfClaim::from_certificate_thumbprint(TP)));
        assert!(verify_certificate_binding(&claims, Some(TP)).is_ok());
        assert!(verify_certificate_binding(&claims, Some(OTHER_TP)).is_err());
        assert!(verify_certificate_binding(&claims, None).is_err());
    }

    /// The row that is easiest to get wrong: a confirmation naming a method
    /// this build cannot check must be REFUSED, never read as "unbound". Read
    /// as unbound, a sender-constrained token silently degrades to a bearer
    /// token the moment a newer AS issues a constraint this validator
    /// predates.
    #[test]
    fn an_unrecognised_confirmation_method_is_refused_not_ignored() {
        // A `cnf` naming a method AXIAM does not implement — RFC 7800's `jwe`
        // encrypted-key confirmation — decodes to a `CnfClaim` with neither
        // field set. (Until X5.1's second half, `jkt` was the example here;
        // it is now a method this build *can* check, which is the point of
        // this change.)
        for raw in [
            r#"{"jwe":"eyJhbGciOiJSU0Et...opaque"}"#,
            // An empty confirmation is not an absent one. It is what a
            // claim-stripping intermediary leaves behind.
            r#"{}"#,
        ] {
            let cnf: CnfClaim =
                serde_json::from_str(raw).expect("a cnf naming another method must still decode");
            assert!(!cnf.names_only_known_methods(), "{raw}");

            let claims = claims_with_cnf(Some(cnf));
            assert!(verify_token_binding(&claims, PresentedProofs::default()).is_err());
            assert!(verify_token_binding(&claims, PresentedProofs::certificate(TP)).is_err());
            assert!(verify_token_binding(&claims, PresentedProofs::dpop(JKT)).is_err());
        }
    }

    /// The claim must serialize under RFC 8705's exact key. `x5t#S256` is not
    /// a legal Rust identifier, so it can only be right by way of the serde
    /// rename — which is exactly the kind of thing that gets dropped in a
    /// refactor and produces a claim no conforming resource server reads.
    #[test]
    fn cnf_serializes_under_the_rfc_8705_key() {
        let json = serde_json::to_string(&CnfClaim::from_certificate_thumbprint(TP)).unwrap();
        assert_eq!(json, format!(r#"{{"x5t#S256":"{TP}"}}"#));
    }

    // -----------------------------------------------------------------------
    // X5.1 second half — RFC 9449 DPoP binding
    // -----------------------------------------------------------------------

    /// A JWK thumbprint of the right shape.
    const JKT: &str = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";
    const OTHER_JKT: &str = "YW5vdGhlci1rZXktdGh1bWJwcmludC00My1jaGFycw";

    /// The positive regression test the contract requires of every SDK, and
    /// which the server owes too: **a client that has never heard of DPoP must
    /// get exactly the token behaviour it got before.** The likeliest way to
    /// break DPoP support is a resource-server path that starts demanding a
    /// proof from every caller, and this is what catches it.
    #[test]
    fn an_unbound_token_never_demands_a_dpop_proof() {
        let claims = claims_with_cnf(None);
        assert!(verify_token_binding(&claims, PresentedProofs::default()).is_ok());
        assert!(verify_token_binding(&claims, PresentedProofs::dpop(JKT)).is_ok());
        assert!(verify_token_binding(&claims, PresentedProofs::certificate(TP)).is_ok());
        // ...and the narrower entry point agrees, since an unbound token is
        // within any validator's competence.
        assert!(verify_certificate_binding(&claims, None).is_ok());
    }

    #[test]
    fn a_dpop_bound_token_is_accepted_only_with_its_own_key() {
        let claims = claims_with_cnf(Some(CnfClaim::from_dpop_thumbprint(JKT)));
        assert!(verify_token_binding(&claims, PresentedProofs::dpop(JKT)).is_ok());
        assert!(verify_token_binding(&claims, PresentedProofs::dpop(OTHER_JKT)).is_err());
        assert!(verify_token_binding(&claims, PresentedProofs::default()).is_err());
        // A certificate is not a substitute for a proof.
        assert!(verify_token_binding(&claims, PresentedProofs::certificate(TP)).is_err());
    }

    /// Both confirmations present is a conjunction. Honouring the token on one
    /// of the two would use it under weaker terms than it was issued under.
    #[test]
    fn a_doubly_bound_token_demands_both_proofs() {
        let claims = claims_with_cnf(Some(
            CnfClaim::from_certificate_thumbprint(TP).with_dpop_thumbprint(JKT),
        ));

        assert!(
            verify_token_binding(
                &claims,
                PresentedProofs {
                    certificate_thumbprint: Some(TP),
                    dpop_thumbprint: Some(JKT),
                }
            )
            .is_ok()
        );

        for weaker in [
            PresentedProofs::certificate(TP),
            PresentedProofs::dpop(JKT),
            PresentedProofs::default(),
            PresentedProofs {
                certificate_thumbprint: Some(TP),
                dpop_thumbprint: Some(OTHER_JKT),
            },
            PresentedProofs {
                certificate_thumbprint: Some(OTHER_TP),
                dpop_thumbprint: Some(JKT),
            },
        ] {
            assert!(
                verify_token_binding(&claims, weaker).is_err(),
                "a doubly-bound token must not be honoured on partial evidence: {weaker:?}"
            );
        }
    }

    /// A validator that can only check certificates must **refuse** a
    /// DPoP-bound token rather than pass it as unbound. This is rule 9's
    /// invariant applied to AXIAM's own narrower entry point, and it is the
    /// behaviour every SDK that cannot verify a proof must copy.
    #[test]
    fn a_certificate_only_validator_refuses_a_dpop_bound_token() {
        let claims = claims_with_cnf(Some(CnfClaim::from_dpop_thumbprint(JKT)));
        assert!(verify_certificate_binding(&claims, None).is_err());
        assert!(verify_certificate_binding(&claims, Some(TP)).is_err());

        // ...including when the token also carries a certificate binding it
        // *could* have checked. Half a conjunction is not the conjunction.
        let both = claims_with_cnf(Some(
            CnfClaim::from_certificate_thumbprint(TP).with_dpop_thumbprint(JKT),
        ));
        assert!(verify_certificate_binding(&both, Some(TP)).is_err());
    }

    #[test]
    fn the_dpop_confirmation_serializes_under_rfc_9449s_key() {
        let json = serde_json::to_string(&CnfClaim::from_dpop_thumbprint(JKT)).unwrap();
        assert_eq!(json, format!(r#"{{"jkt":"{JKT}"}}"#));

        let both = serde_json::to_string(
            &CnfClaim::from_certificate_thumbprint(TP).with_dpop_thumbprint(JKT),
        )
        .unwrap();
        assert_eq!(both, format!(r#"{{"x5t#S256":"{TP}","jkt":"{JKT}"}}"#));
    }

    #[test]
    fn a_dpop_bound_token_round_trips_through_a_real_jwt() {
        let config = test_config();
        let token = issue_client_credentials_token_bound(
            "oa_test",
            Uuid::new_v4(),
            Uuid::new_v4(),
            &[],
            &config,
            Some(CnfClaim::from_dpop_thumbprint(JKT)),
        )
        .expect("issue DPoP-bound token");

        let claims = validate_access_token(&token, &config).expect("validate").0;
        assert_eq!(
            claims.cnf.as_ref().and_then(CnfClaim::dpop_thumbprint),
            Some(JKT)
        );
        assert!(verify_token_binding(&claims, PresentedProofs::dpop(JKT)).is_ok());
        assert!(verify_token_binding(&claims, PresentedProofs::dpop(OTHER_JKT)).is_err());
    }

    /// A bound token must survive a real encode/decode round trip with the
    /// claim intact — the unit tests above operate on in-memory claims, which
    /// would not catch a `skip_serializing_if` that dropped the field.
    #[test]
    fn a_bound_token_round_trips_through_a_real_jwt() {
        let config = test_config();
        let token = issue_client_credentials_token_bound(
            "oa_test",
            Uuid::new_v4(),
            Uuid::new_v4(),
            &[],
            &config,
            Some(CnfClaim::from_certificate_thumbprint(TP)),
        )
        .expect("issue bound token");

        let claims = validate_access_token(&token, &config).expect("validate").0;
        assert_eq!(
            claims
                .cnf
                .as_ref()
                .and_then(CnfClaim::certificate_thumbprint),
            Some(TP)
        );
        assert!(verify_certificate_binding(&claims, Some(TP)).is_ok());
        assert!(verify_certificate_binding(&claims, Some(OTHER_TP)).is_err());
    }

    /// An unbound token must carry NO `cnf` key at all, not `"cnf":null`.
    /// A null would still be an unknown key to a strict resource server, and
    /// it would grow every token AXIAM has ever issued by six bytes for no
    /// reason.
    #[test]
    fn an_unbound_token_carries_no_cnf_key() {
        let config = test_config();
        let token = issue_access_token(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            &[],
            &config,
            Uuid::new_v4().to_string(),
            AUD_USER,
        )
        .expect("issue");
        let payload = token.split('.').nth(1).expect("payload");
        let decoded = URL_SAFE_NO_PAD.decode(payload).expect("b64");
        let json: serde_json::Value = serde_json::from_slice(&decoded).expect("json");
        assert!(
            json.get("cnf").is_none(),
            "an unbound token must not carry a cnf key at all, got {json}"
        );
    }

    // -----------------------------------------------------------------------
    // AccessTokenSpec (F4) — the named functions and the spec are one path
    // -----------------------------------------------------------------------

    /// Decode without verifying signature/expiry: these tests are about the
    /// claim set, and a validation failure would mask a claim difference.
    fn decode_claims(token: &str, config: &AuthConfig) -> AccessTokenClaims {
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.validate_exp = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();
        let key = DecodingKey::from_ed_pem(config.jwt_public_key_pem.as_bytes())
            .expect("test public key parses");
        jsonwebtoken::decode::<AccessTokenClaims>(token, &key, &validation)
            .expect("token decodes")
            .claims
    }

    /// Assert two tokens carry the same claims, ignoring only the two fields
    /// that move with the wall clock. `exp - iat` IS compared, because the
    /// lifetime is a property of the spec rather than of when it ran.
    fn assert_same_claims(left: &AccessTokenClaims, right: &AccessTokenClaims) {
        assert_eq!(left.sub, right.sub, "sub");
        assert_eq!(left.tenant_id, right.tenant_id, "tenant_id");
        assert_eq!(left.org_id, right.org_id, "org_id");
        assert_eq!(left.iss, right.iss, "iss");
        assert_eq!(left.aud, right.aud, "aud");
        assert_eq!(left.scope, right.scope, "scope");
        assert_eq!(left.sub_kind, right.sub_kind, "sub_kind");
        assert_eq!(left.act, right.act, "act");
        assert_eq!(left.permissions, right.permissions, "permissions");
        assert_eq!(left.ext_exchange, right.ext_exchange, "ext_exchange");
        assert_eq!(left.cnf, right.cnf, "cnf");
        assert_eq!(left.ext, right.ext, "ext");
        assert_eq!(left.exp - left.iat, right.exp - right.iat, "lifetime");
    }

    #[test]
    fn spec_and_issue_access_token_agree() {
        let config = test_config();
        let (user, tenant, org) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let jti = Uuid::new_v4().to_string();
        let scopes = vec!["openid".to_string(), "profile".to_string()];

        let named = issue_access_token(user, tenant, org, &scopes, &config, jti.clone(), AUD_USER)
            .expect("named issuer");
        let spec = AccessTokenSpec::user(user, tenant, org, jti)
            .scopes(&scopes)
            .issue(&config)
            .expect("spec issuer");

        assert_same_claims(
            &decode_claims(&named, &config),
            &decode_claims(&spec, &config),
        );
    }

    #[test]
    fn spec_and_issue_client_credentials_token_agree_except_for_the_random_jti() {
        let config = test_config();
        let (tenant, org) = (Uuid::new_v4(), Uuid::new_v4());
        let scopes = vec!["api:read".to_string()];

        let named = issue_client_credentials_token("svc-1", tenant, org, &scopes, &config)
            .expect("named issuer");
        let spec = AccessTokenSpec::oauth2_client("svc-1", tenant, org)
            .scopes(&scopes)
            .issue(&config)
            .expect("spec issuer");

        let (a, b) = (
            decode_claims(&named, &config),
            decode_claims(&spec, &config),
        );
        assert_same_claims(&a, &b);
        // Both mint a fresh jti — a machine token has no session row behind it.
        assert_ne!(a.jti, b.jti, "each call must mint its own jti");
    }

    /// QR1-1: the one statement of "which session does this token name".
    #[test]
    fn session_reference_is_sid_else_jti_unless_the_grant_names_no_session() {
        let config = test_config();
        let (tenant, org) = (Uuid::new_v4(), Uuid::new_v4());
        let (sid, jti) = (Uuid::new_v4(), Uuid::new_v4());

        // A first-party sign-in token: `jti` is the session, no `sid`.
        let sign_in = AccessTokenSpec::user(Uuid::new_v4(), tenant, org, jti.to_string())
            .issue(&config)
            .unwrap();
        let claims = decode_claims(&sign_in, &config);
        assert_eq!(claims.session_reference(), Some(jti.to_string().as_str()));

        // `sid` wins over `jti`.
        let oauth2 = AccessTokenSpec::user(Uuid::new_v4(), tenant, org, jti.to_string())
            .session(Some(sid))
            .client_id(Some("c"))
            .issue(&config)
            .unwrap();
        let claims = decode_claims(&oauth2, &config);
        assert_eq!(claims.session_reference(), Some(sid.to_string().as_str()));

        // A grant that names no session: its `jti` is not one.
        let device = AccessTokenSpec::user(Uuid::new_v4(), tenant, org, jti.to_string())
            .client_id(Some("c"))
            .issue(&config)
            .unwrap();
        let claims = decode_claims(&device, &config);
        assert!(claims.is_grant_without_session());
        assert_eq!(claims.session_reference(), None);
    }

    #[test]
    fn an_empty_scope_slice_omits_the_claim_entirely() {
        // Not cosmetic: `"scope": ""` and an absent `scope` are different
        // answers to "what was granted", and a resource server that splits on
        // whitespace sees one empty scope rather than none.
        let config = test_config();
        let token = AccessTokenSpec::user(Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), "j")
            .scopes(&[])
            .issue(&config)
            .expect("issues");
        assert_eq!(decode_claims(&token, &config).scope, None);
    }

    #[test]
    fn the_default_lifetime_comes_from_the_config() {
        let config = test_config();
        let claims = decode_claims(
            &AccessTokenSpec::user(Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), "j")
                .issue(&config)
                .expect("issues"),
            &config,
        );
        assert_eq!(
            claims.exp - claims.iat,
            config.access_token_lifetime_secs as i64
        );
    }

    #[test]
    fn lifetime_secs_overrides_the_config_default() {
        // What the UMA RPT needs: an RPT must never outlive the token that
        // authorised it, so its ceiling is computed by the caller.
        let config = test_config();
        let claims = decode_claims(
            &AccessTokenSpec::user(Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), "j")
                .lifetime_secs(60)
                .issue(&config)
                .expect("issues"),
            &config,
        );
        assert_eq!(claims.exp - claims.iat, 60);
    }

    #[test]
    fn expires_at_in_the_past_is_refused_rather_than_issued() {
        // A token that is born expired is a caller bug, not a short-lived
        // credential. The message is the one issue_exchanged_token has always
        // returned, because callers match on it.
        let config = test_config();
        let err = AccessTokenSpec::exchanged(
            "sub",
            SubjectKind::User,
            Uuid::new_v4(),
            Uuid::new_v4(),
            "j",
            AUD_USER,
        )
        .expires_at(Utc::now().timestamp() - 1)
        .issue(&config)
        .expect_err("an already-expired instant must be refused");
        assert!(
            err.to_string().contains("already be expired"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn every_named_issuer_stamps_the_audience_and_subject_kind_it_documents() {
        // One table, six entry points. The pairing of `aud` with `sub_kind` is
        // what §4.3 / SEC-006 route narrowing reads, and §17.2 residual 1 was
        // exactly a case of these two disagreeing.
        let config = test_config();
        let (user, tenant, org) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let none: Vec<String> = vec![];

        let cases: Vec<(&str, String, &str, SubjectKind)> = vec![
            (
                "issue_access_token",
                issue_access_token(user, tenant, org, &none, &config, "j".into(), AUD_USER)
                    .unwrap(),
                AUD_USER,
                SubjectKind::User,
            ),
            (
                "issue_client_credentials_token",
                issue_client_credentials_token("c", tenant, org, &none, &config).unwrap(),
                AUD_M2M,
                SubjectKind::OAuth2Client,
            ),
            (
                "issue_service_account_token",
                issue_service_account_token(user, tenant, org, "j".into(), None, &config).unwrap(),
                AUD_M2M,
                SubjectKind::ServiceAccount,
            ),
            (
                "issue_service_account_client_credentials_token",
                issue_service_account_client_credentials_token(user, tenant, org, &none, &config)
                    .unwrap(),
                AUD_M2M,
                SubjectKind::ServiceAccount,
            ),
            (
                "issue_rpt",
                issue_rpt(user, tenant, org, vec![], 300, None, &config, None).unwrap(),
                AUD_USER,
                SubjectKind::User,
            ),
        ];

        for (name, token, expected_aud, expected_kind) in cases {
            let claims = decode_claims(&token, &config);
            assert_eq!(claims.aud.as_deref(), Some(expected_aud), "{name}: aud");
            assert_eq!(claims.sub_kind, expected_kind, "{name}: sub_kind");
            assert_eq!(claims.iss, config.effective_issuer(), "{name}: iss");
        }
    }

    #[test]
    fn an_rpt_minted_from_a_session_names_it_as_its_sid() {
        // N3: with a `sid` the RPT is bound to the session, so introspection
        // and REST admission end it with the session.
        let config = test_config();
        let session = Uuid::new_v4();
        let claims = decode_claims(
            &issue_rpt(
                Uuid::new_v4(),
                Uuid::new_v4(),
                Uuid::new_v4(),
                vec![],
                300,
                Some(session),
                &config,
                None,
            )
            .unwrap(),
            &config,
        );
        assert_eq!(
            claims.session_reference(),
            Some(session.to_string().as_str())
        );
    }

    #[test]
    fn an_rpt_carries_permissions_and_never_a_scope() {
        // Two places to read authority from, only one of which was evaluated,
        // is a resource server's worst case — so `permissions()` deliberately
        // does not also stamp `scope`.
        let config = test_config();
        let claims = decode_claims(
            &issue_rpt(
                Uuid::new_v4(),
                Uuid::new_v4(),
                Uuid::new_v4(),
                vec![],
                300,
                None,
                &config,
                None,
            )
            .expect("issues"),
            &config,
        );
        assert!(claims.permissions.is_some(), "an RPT carries permissions");
        assert!(claims.is_rpt());
        // Presence decides: an RPT that lists nothing is still an RPT.
        let mut empty = claims.clone();
        empty.permissions = Some(Vec::new());
        assert!(empty.is_rpt());
        assert_eq!(claims.scope, None, "an RPT must never carry a scope claim");
    }

    #[test]
    fn ext_and_cnf_default_to_absent() {
        // The pre-X1 / pre-SEC-096 bytes: a spec that adds neither must
        // reproduce the token every existing caller already receives.
        let config = test_config();
        let claims = decode_claims(
            &AccessTokenSpec::user(Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), "j")
                .issue(&config)
                .expect("issues"),
            &config,
        );
        assert!(claims.cnf.is_none());
        assert!(claims.ext.is_none());
        assert!(claims.act.is_none());
        assert!(claims.ext_exchange.is_none());
        assert!(claims.permissions.is_none());
        assert!(!claims.is_rpt());
    }

    #[test]
    fn sign_claims_is_the_only_signer_and_it_uses_eddsa() {
        // The header is what a verifier reads first; six inline copies of this
        // choice meant "AXIAM signs with EdDSA" could have changed in five of
        // them.
        let config = test_config();
        let token = AccessTokenSpec::user(Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), "j")
            .issue(&config)
            .expect("issues");
        let header = jsonwebtoken::decode_header(&token).expect("header decodes");
        assert_eq!(header.alg, Algorithm::EdDSA);
    }

    // -- X7 §1.3: the JWKS `kid` in the signed header ---------------------

    /// Every token AXIAM signs now names the key that verifies it. The JWKS
    /// has always published a `kid`; the tokens never carried one, so an RP
    /// had to try the whole set. Naming it is additive and is what lets a
    /// rotation publish two keys without the RP guessing.
    #[test]
    fn every_signed_token_names_its_verifying_key() {
        let config = test_config();
        let token = issue_access_token(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            &[],
            &config,
            Uuid::new_v4().to_string(),
            AUD_USER,
        )
        .unwrap();

        let header = jsonwebtoken::decode_header(&token).expect("the header decodes");
        assert_eq!(header.alg, Algorithm::EdDSA, "escalation B: EdDSA only");
        assert_eq!(
            header.kid.as_deref(),
            ed25519_jwk_kid(&config.jwt_public_key_pem).as_deref(),
            "the header's kid must be the one the JWKS publishes"
        );
        assert!(header.kid.is_some(), "the kid must actually be present");

        // The token still verifies — a header field is additive, and the
        // signature covers it, so getting this wrong would break every token.
        decode_access_token(&token, &config).expect("a kid-bearing token still verifies");
    }

    /// The derivation is over the *public* key, deterministic, and 64 bits of
    /// SHA-256 hex — the shape `build_jwks` has always published.
    #[test]
    fn the_kid_is_a_deterministic_digest_of_the_public_key() {
        let (_, pub_pem) = test_keypair();
        let a = ed25519_jwk_kid(&pub_pem).expect("a valid SPKI yields a kid");
        let b = ed25519_jwk_kid(&pub_pem).expect("a valid SPKI yields a kid");
        assert_eq!(a, b);
        assert_eq!(a.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));

        // Whitespace and CRLF in an env-var-supplied PEM must not change it.
        let messy = pub_pem.replace('\n', "\r\n") + "\n  ";
        assert_eq!(ed25519_jwk_kid(&messy).as_deref(), Some(a.as_str()));
    }

    /// A public key that cannot be read has no `kid`, and nothing is signed
    /// beside it: no verifier could check the token. A resolved configuration
    /// does not get here, because the server does not start with one (#1104).
    #[test]
    fn nothing_is_signed_beside_an_unusable_public_key() {
        for bad in [
            "",
            "not a pem",
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
        ] {
            assert_eq!(ed25519_jwk_kid(bad), None, "{bad:?}");
            let mut config = test_config();
            config.jwt_public_key_pem = bad.into();
            assert!(matches!(
                AccessTokenSpec::user(Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), "j")
                    .issue(&config),
                Err(AuthError::Crypto(_))
            ));
        }
    }

    // -----------------------------------------------------------------------
    // W7 / X7 G8 — the RFC 9068 §2.2 `client_id` claim
    // -----------------------------------------------------------------------

    /// The claim is absent unless a caller names a relying party, and a token
    /// minted without one is **byte-identical** to what the same call produced
    /// before W7. That is invariant 4 for the hottest path in the product:
    /// every login, device flow, federation callback and exchange keeps
    /// issuing exactly the token it issued.
    #[test]
    fn a_token_that_names_no_client_is_byte_identical_to_a_pre_w7_one() {
        let config = test_config();
        let (user, tenant, org) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let scopes = vec!["openid".to_owned()];
        let jti = Uuid::new_v4().to_string();

        let plain = AccessTokenSpec::user(user, tenant, org, jti.clone())
            .scopes(&scopes)
            .claims_at(&config, 1_700_000_000)
            .unwrap();
        let explicit_none = AccessTokenSpec::user(user, tenant, org, jti)
            .scopes(&scopes)
            .client_id(None)
            .claims_at(&config, 1_700_000_000)
            .unwrap();

        assert_eq!(plain.client_id, None);
        assert_eq!(
            serde_json::to_string(&plain).unwrap(),
            serde_json::to_string(&explicit_none).unwrap(),
        );
        assert!(
            !serde_json::to_string(&plain).unwrap().contains("client_id"),
            "an absent claim must be omitted, not serialised as null"
        );
    }

    /// Naming a relying party puts it in the claims and nowhere else — the
    /// `sub` still names the end user, which is what makes `client_id` a
    /// statement about the *grant* rather than about the subject.
    #[test]
    fn naming_a_client_adds_the_claim_and_changes_nothing_else() {
        let config = test_config();
        let (user, tenant, org) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let jti = Uuid::new_v4().to_string();

        let named = AccessTokenSpec::user(user, tenant, org, jti.clone())
            .client_id(Some("oa_shop"))
            .claims_at(&config, 1_700_000_000)
            .unwrap();
        let anonymous = AccessTokenSpec::user(user, tenant, org, jti)
            .claims_at(&config, 1_700_000_000)
            .unwrap();

        assert_eq!(named.client_id.as_deref(), Some("oa_shop"));
        assert_eq!(named.sub, user.to_string());
        assert_eq!(named.aud, anonymous.aud);
        assert_eq!(named.jti, anonymous.jti);
        assert_eq!(named.exp, anonymous.exp);
    }

    /// A token issued before W7 has no such field, and must still decode. The
    /// release gate reads the resulting `None` as "no relying party I can
    /// name" and releases nothing — the fail-closed direction.
    #[test]
    fn a_pre_w7_token_decodes_with_no_client_id() {
        let json = r#"{
            "sub": "00000000-0000-0000-0000-000000000001",
            "tenant_id": "00000000-0000-0000-0000-000000000002",
            "org_id": "00000000-0000-0000-0000-000000000003",
            "iss": "axiam-test", "iat": 0, "exp": 9999999999,
            "jti": "j", "aud": "axiam:user"
        }"#;
        let claims: AccessTokenClaims = serde_json::from_str(json).unwrap();
        assert_eq!(claims.client_id, None);
    }

    /// The client-credentials shape does not carry it, and does not need to:
    /// its `sub` *is* the `client_id`, and two fields that can disagree is one
    /// field too many.
    #[test]
    fn a_client_credentials_token_carries_no_separate_client_id() {
        let config = test_config();
        let claims = AccessTokenSpec::oauth2_client("oa_machine", Uuid::new_v4(), Uuid::new_v4())
            .claims_at(&config, 1_700_000_000)
            .unwrap();
        assert_eq!(claims.sub, "oa_machine");
        assert_eq!(claims.client_id, None);
    }

    // -----------------------------------------------------------------------
    // T21.6 — the issuer rules `enforce_issuer` applies
    // -----------------------------------------------------------------------

    const T21_6_TENANT: &str = "11111111-2222-3333-4444-555555555555";
    const T21_6_OTHER: &str = "99999999-8888-7777-6666-555555555555";

    fn t21_6_config(tenant_issuer_paths: bool) -> AuthConfig {
        AuthConfig {
            oauth2_issuer_url: "https://id.example.com".into(),
            tenant_issuer_paths,
            ..test_config()
        }
    }

    fn t21_6_token(config: &AuthConfig, tenant_id: Uuid) -> String {
        issue_access_token(
            Uuid::new_v4(),
            tenant_id,
            Uuid::new_v4(),
            &[],
            config,
            Uuid::new_v4().to_string(),
            AUD_USER,
        )
        .expect("token issue")
    }

    /// I1. With the flag off the accepted set is one string, and a token
    /// carrying a tenant-shaped issuer is refused exactly as any foreign issuer
    /// always was.
    #[test]
    fn with_tenant_paths_off_only_the_root_issuer_decodes() {
        let off = t21_6_config(false);
        let tenant = Uuid::parse_str(T21_6_TENANT).unwrap();

        let root_token = t21_6_token(&off, tenant);
        assert!(decode_access_token(&root_token, &off).is_ok());

        // Signed by the same key, naming a tenant issuer: refused, because the
        // deployment does not serve that issuer.
        let on = t21_6_config(true);
        let tenant_token = t21_6_token(&on.for_tenant_path(tenant).unwrap(), tenant);
        assert!(
            decode_access_token(&tenant_token, &off).is_err(),
            "a tenant issuer must not decode on a deployment that does not serve tenant paths"
        );
    }

    #[test]
    fn with_tenant_paths_on_both_issuer_forms_decode() {
        let on = t21_6_config(true);
        let tenant = Uuid::parse_str(T21_6_TENANT).unwrap();

        let root_token = t21_6_token(&on, tenant);
        let tenant_token = t21_6_token(&on.for_tenant_path(tenant).unwrap(), tenant);

        assert_eq!(
            decode_access_token(&root_token, &on).unwrap().iss,
            "https://id.example.com"
        );
        assert_eq!(
            decode_access_token(&tenant_token, &on).unwrap().iss,
            format!("https://id.example.com/t/{T21_6_TENANT}")
        );
    }

    /// The rule the shared JWKS makes necessary. One key set signs every
    /// tenant, so `iss` and `tenant_id` are two answers to "which tenant is
    /// this?" that a forged pairing would get past the signature. They must
    /// agree, or the token is not decodable at all.
    #[test]
    fn an_issuer_that_names_a_different_tenant_than_the_claim_is_refused() {
        let on = t21_6_config(true);
        let tenant = Uuid::parse_str(T21_6_TENANT).unwrap();
        let other = Uuid::parse_str(T21_6_OTHER).unwrap();

        // Minted with tenant A's issuer but tenant B's `tenant_id`.
        let mismatched = t21_6_token(&on.for_tenant_path(tenant).unwrap(), other);
        let err = decode_access_token(&mismatched, &on)
            .expect_err("iss and tenant_id must not be allowed to disagree");
        assert!(matches!(err, AuthError::TokenInvalid(_)), "got {err:?}");

        // And the coherent pairing still decodes, so the test above is not
        // passing because everything is refused.
        let coherent = t21_6_token(&on.for_tenant_path(other).unwrap(), other);
        assert!(decode_access_token(&coherent, &on).is_ok());
    }

    /// The root issuer names no tenant, so there is nothing for its
    /// `tenant_id` to disagree with — it stands alone exactly as it does today.
    #[test]
    fn a_root_issuer_token_is_not_subject_to_the_coherence_rule() {
        let on = t21_6_config(true);
        let token = t21_6_token(&on, Uuid::parse_str(T21_6_OTHER).unwrap());
        assert!(decode_access_token(&token, &on).is_ok());
    }

    /// I3 is about `aud`, and T21.6 widened only `iss`. A resource-bound token
    /// is still refused by the audience-pinning decoder on both issuer forms.
    #[test]
    fn widening_the_issuer_set_does_not_widen_the_audience_set() {
        let on = t21_6_config(true);
        let tenant = Uuid::parse_str(T21_6_TENANT).unwrap();
        let scoped = on.for_tenant_path(tenant).unwrap();

        let foreign_audience = issue_access_token(
            Uuid::new_v4(),
            tenant,
            Uuid::new_v4(),
            &[],
            &scoped,
            Uuid::new_v4().to_string(),
            "https://mcp.example.com",
        )
        .expect("token issue");

        assert!(
            decode_access_token(&foreign_audience, &on).is_err(),
            "a foreign audience must stay refused however the issuer is spelled"
        );
        // The audience-agnostic sibling introspection uses still reads it, and
        // still pins the issuer set.
        assert!(decode_access_token_any_audience(&foreign_audience, &on).is_ok());
    }

    // -- SA-03 (N10): typed access tokens ---------------------------------

    /// Sign `claims` with the test key under a header whose `typ` the test
    /// picks (`None` removes the member).
    fn sign_with_typ(claims: &serde_json::Value, typ: Option<&str>) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = typ.map(str::to_owned);
        header.kid = ed25519_jwk_kid(&test_config().jwt_public_key_pem);
        jsonwebtoken::encode(
            &header,
            claims,
            &EncodingKey::from_ed_pem(test_config().jwt_private_key_pem.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    /// Every claim `AccessTokenClaims` requires, plus `aud`.
    fn access_shaped_claims() -> serde_json::Value {
        let now = Utc::now().timestamp();
        serde_json::json!({
            "sub": Uuid::new_v4().to_string(),
            "tenant_id": Uuid::new_v4().to_string(),
            "org_id": Uuid::new_v4().to_string(),
            "iss": "axiam-test",
            "iat": now,
            "exp": now + 900,
            "jti": Uuid::new_v4().to_string(),
            "aud": AUD_USER,
        })
    }

    fn relaxed() -> AuthConfig {
        AuthConfig {
            require_access_token_typ: false,
            ..test_config()
        }
    }

    fn both_decoders_accept(token: &str, config: &AuthConfig) -> bool {
        let strict = decode_access_token(token, config).is_ok();
        let any = decode_access_token_any_audience(token, config).is_ok();
        assert_eq!(strict, any, "the two decoders must agree on the type gate");
        strict
    }

    /// Every kind of access token AXIAM mints carries `typ: at+jwt` and a
    /// `kid`, and decodes. The ID token keeps the generic `JWT`.
    #[test]
    fn every_access_token_is_typed_at_jwt_and_names_its_key() {
        let config = test_config();
        let (t, o) = (Uuid::new_v4(), Uuid::new_v4());
        let tokens = [
            AccessTokenSpec::user(Uuid::new_v4(), t, o, "s")
                .issue(&config)
                .unwrap(),
            AccessTokenSpec::oauth2_client("client", t, o)
                .issue(&config)
                .unwrap(),
            AccessTokenSpec::service_account(Uuid::new_v4(), t, o, "s")
                .issue(&config)
                .unwrap(),
            issue_client_credentials_token("client", t, o, &[], &config).unwrap(),
        ];
        for token in &tokens {
            let header = jsonwebtoken::decode_header(token).unwrap();
            assert_eq!(header.typ.as_deref(), Some(TYP_ACCESS_TOKEN));
            assert!(header.kid.is_some());
            assert!(both_decoders_accept(token, &config));
        }

        let id = issue_id_token(
            Uuid::new_v4(),
            "rp",
            None,
            None,
            &[],
            &config,
            None,
            &IdTokenEvidence::NONE,
            None,
        )
        .unwrap();
        let header = jsonwebtoken::decode_header(&id).unwrap();
        assert_eq!(header.typ.as_deref(), Some(TYP_ID_TOKEN));
        assert!(header.kid.is_some());
    }

    /// `at+jwt` is compared case-insensitively, with or without the
    /// `application/` prefix.
    #[test]
    fn the_access_token_typ_is_compared_as_a_media_type() {
        let config = test_config();
        for typ in [
            "at+jwt",
            "AT+JWT",
            "application/at+jwt",
            "Application/At+Jwt",
        ] {
            let token = sign_with_typ(&access_shaped_claims(), Some(typ));
            assert!(both_decoders_accept(&token, &config), "typ {typ} refused");
        }
    }

    /// Strict by default (D-7): a token with no `typ`, or the generic `JWT`
    /// every earlier release wrote, is refused. Relaxed, it is accepted.
    #[test]
    fn an_untyped_access_token_is_refused_unless_the_operator_relaxes_it() {
        assert!(AuthConfig::default().require_access_token_typ);
        for typ in [None, Some("JWT")] {
            let token = sign_with_typ(&access_shaped_claims(), typ);
            assert!(!both_decoders_accept(&token, &test_config()), "{typ:?}");
            assert!(both_decoders_accept(&token, &relaxed()), "{typ:?}");
        }
    }

    /// Any other `typ` names another kind of token: refused in both modes.
    #[test]
    fn a_token_of_another_type_is_refused_in_both_modes() {
        for typ in [
            TYP_WEBAUTHN_STATE,
            TYP_MFA_CHALLENGE,
            TYP_MFA_SETUP,
            TYP_LOGOUT_TOKEN,
            "secevent+jwt",
            "dpop+jwt",
        ] {
            let token = sign_with_typ(&access_shaped_claims(), Some(typ));
            assert!(!both_decoders_accept(&token, &test_config()), "{typ}");
            assert!(!both_decoders_accept(&token, &relaxed()), "{typ}");
        }
    }

    /// Rule (b): a `purpose` claim is refused whatever the `typ` and mode.
    /// This is what protects a relaxed deployment from the previous
    /// release's untyped WebAuthn state and MFA tokens.
    #[test]
    fn a_purpose_claim_is_refused_whatever_the_typ() {
        let mut claims = access_shaped_claims();
        claims["purpose"] = "webauthn_authenticate_discoverable".into();
        claims.as_object_mut().unwrap().remove("aud");
        for typ in [Some("at+jwt"), Some("JWT"), None] {
            let token = sign_with_typ(&claims, typ);
            assert!(!both_decoders_accept(&token, &test_config()), "{typ:?}");
            assert!(!both_decoders_accept(&token, &relaxed()), "{typ:?}");
        }
    }

    #[test]
    fn typ_matching_is_exact_after_normalisation() {
        assert!(typ_matches(Some(" at+jwt "), TYP_ACCESS_TOKEN));
        assert!(!typ_matches(Some("at+jwt2"), TYP_ACCESS_TOKEN));
        assert!(!typ_matches(Some("application/"), TYP_ACCESS_TOKEN));
        assert!(!typ_matches(Some("xapplication/at+jwt"), TYP_ACCESS_TOKEN));
        assert!(!typ_matches(None, TYP_ACCESS_TOKEN));
        // A multi-byte prefix must not panic on the slice.
        assert!(!typ_matches(Some("ééééééé/at+jwt"), TYP_ACCESS_TOKEN));
    }

    /// A purpose token can never be signed as an access token or untyped.
    #[test]
    fn sign_purpose_token_refuses_an_access_or_untyped_typ() {
        let claims = serde_json::json!({"sub": "x"});
        for typ in [TYP_ACCESS_TOKEN, "application/at+jwt", "JWT"] {
            assert!(sign_purpose_token(&claims, typ, &test_config()).is_err());
        }
        assert!(sign_purpose_token(&claims, TYP_MFA_SETUP, &test_config()).is_ok());
    }

    /// Q-9: the relaxed-window warning is written once per interval, and each
    /// line counts every acceptance since the previous one.
    #[test]
    fn the_relaxed_typ_warning_is_rate_limited() {
        let w = RelaxedTypWarning::new();
        let t0 = 1_000_000;
        assert_eq!(w.admit(t0), Some(1), "the first acceptance is logged");
        for dt in [0, 1, 30, RelaxedTypWarning::INTERVAL_SECS - 1] {
            assert_eq!(w.admit(t0 + dt), None, "suppressed at +{dt}s");
        }
        assert_eq!(
            w.admit(t0 + RelaxedTypWarning::INTERVAL_SECS),
            Some(5),
            "the next line reports the four suppressed acceptances and itself"
        );
        assert_eq!(w.admit(t0 + RelaxedTypWarning::INTERVAL_SECS + 1), None);
        // A clock that steps back does not unlock a burst of lines.
        assert_eq!(w.admit(t0), None);
    }

    /// S-8: a purpose token names no JWKS key — a verifier that selects keys
    /// strictly by `kid` finds none for it — and still verifies under the
    /// deployment key, which is how every AXIAM purpose verifier selects it.
    #[test]
    fn a_purpose_token_names_no_key_and_still_verifies() {
        let config = test_config();
        let now = Utc::now().timestamp();
        let claims = serde_json::json!({
            "sub": Uuid::new_v4().to_string(),
            "purpose": "mfa_setup",
            "iss": config.jwt_issuer,
            "iat": now,
            "exp": now + 300,
        });
        let key = DecodingKey::from_ed_pem(config.jwt_public_key_pem.as_bytes()).unwrap();
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[&config.jwt_issuer]);
        validation.set_required_spec_claims(&["sub", "exp", "iat", "iss"]);
        for typ in [TYP_WEBAUTHN_STATE, TYP_MFA_CHALLENGE, TYP_MFA_SETUP] {
            let token = sign_purpose_token(&claims, typ, &config).unwrap();
            let header = jsonwebtoken::decode_header(&token).unwrap();
            assert_eq!(header.kid, None, "a {typ} token must carry no kid");
            assert_eq!(header.typ.as_deref(), Some(typ));
            jsonwebtoken::decode::<serde_json::Value>(&token, &key, &validation)
                .unwrap_or_else(|e| panic!("a kid-less {typ} token must still verify: {e}"));
        }
    }

    // -- #1104: several keys ------------------------------------------------

    /// A fresh Ed25519 pair: `(private PEM, public PEM)`.
    fn fresh_pair() -> (String, String) {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("an Ed25519 key");
        (pair.serialize_pem(), pair.public_key_pem())
    }

    fn config_with(active: &(String, String), next: &str, previous: &str) -> AuthConfig {
        let mut config = AuthConfig {
            jwt_private_key_pem: active.0.clone(),
            jwt_public_key_pem: active.1.clone(),
            jwt_next_public_keys_pem: next.into(),
            jwt_previous_public_keys_pem: previous.into(),
            ..test_config()
        };
        config.resolve_keys().expect("good keys");
        config
    }

    fn access_token(config: &AuthConfig) -> String {
        AccessTokenSpec::user(Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), "j")
            .issue(config)
            .expect("issues")
    }

    /// A token that names another key than the one that signed it is refused.
    #[test]
    fn a_token_naming_another_key_is_refused() {
        let (one, two) = (fresh_pair(), fresh_pair());
        let config = config_with(&one, &two.1, "");
        for (signer, named, accepted) in [
            (&one, Some(&one), true),
            (&two, Some(&two), true),
            (&one, None, true),
            (&two, None, true),
            (&one, Some(&two), false),
            (&two, Some(&one), false),
            (&one, Some(&fresh_pair()), false),
        ] {
            let mut header = Header::new(Algorithm::EdDSA);
            header.typ = Some(TYP_ACCESS_TOKEN.into());
            header.kid = named.map(|pair| ed25519_jwk_kid(&pair.1).unwrap());
            let token = jsonwebtoken::encode(
                &header,
                &access_shaped_claims(),
                &EncodingKey::from_ed_pem(signer.0.as_bytes()).unwrap(),
            )
            .unwrap();
            assert_eq!(decode_access_token(&token, &config).is_ok(), accepted);
            assert_eq!(
                decode_access_token_any_audience(&token, &config).is_ok(),
                accepted
            );
        }
    }

    /// The end date holds on the request path too, without a restart: the keys
    /// are resolved once, before it, and the same configuration refuses the
    /// token once it has passed.
    #[test]
    fn a_retired_key_past_its_end_date_is_refused() {
        let (old, new) = (fresh_pair(), fresh_pair());
        let token = access_token(&config_with(&old, "", ""));
        let mut config = config_with(&new, "", &old.1);
        let until = Utc::now() + chrono::Duration::seconds(3);
        config.jwt_previous_keys_until = until.to_rfc3339();
        config.resolve_keys().unwrap();
        assert!(decode_access_token(&token, &config).is_ok());
        assert!(decode_access_token_any_audience(&token, &config).is_ok());

        while Utc::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(decode_access_token(&token, &config).is_err());
        assert!(decode_access_token_any_audience(&token, &config).is_err());
    }

    /// TA-34 (N-039): a retired key signed nothing after its end date, so a
    /// token that says it did is refused before that date too.
    #[test]
    fn a_retired_key_token_issued_after_the_end_date_is_refused() {
        let (old, new) = (fresh_pair(), fresh_pair());
        let mut config = config_with(&new, "", &old.1);
        let now = Utc::now().timestamp();
        config.jwt_previous_keys_until = (Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
        config.resolve_keys().unwrap();

        for (iat, accepted) in [(now, true), (now + 7200, false)] {
            let mut claims = access_shaped_claims();
            claims["iat"] = iat.into();
            claims["exp"] = (iat + 300).into();
            let mut header = Header::new(Algorithm::EdDSA);
            header.typ = Some(TYP_ACCESS_TOKEN.into());
            header.kid = Some(ed25519_jwk_kid(&old.1).unwrap());
            let token = jsonwebtoken::encode(
                &header,
                &claims,
                &EncodingKey::from_ed_pem(old.0.as_bytes()).unwrap(),
            )
            .unwrap();
            assert_eq!(decode_access_token(&token, &config).is_ok(), accepted);
        }
    }

    /// A key change with several replicas: those before the switch and those
    /// after it accept each other's access and purpose tokens. Without the
    /// step that announces the new key first, they do not.
    #[test]
    fn replicas_before_and_after_the_switch_accept_each_other() {
        let (old, new) = (fresh_pair(), fresh_pair());
        let before = config_with(&old, &new.1, "");
        let after = config_with(&new, "", &old.1);
        let unprepared = config_with(&old, "", "");
        let finished = config_with(&new, "", "");

        let from_before = access_token(&before);
        let from_after = access_token(&after);
        for config in [&before, &after] {
            for token in [&from_before, &from_after] {
                assert!(decode_access_token(token, config).is_ok());
                assert!(decode_access_token_any_audience(token, config).is_ok());
            }
        }
        assert!(decode_access_token(&from_after, &unprepared).is_err());
        assert!(decode_access_token(&from_before, &finished).is_err());
        assert!(decode_access_token_any_audience(&from_before, &finished).is_err());

        // Purpose tokens name no key and are accepted the same way, and as an
        // access token under no key of either ring.
        let now = Utc::now().timestamp();
        for typ in [TYP_WEBAUTHN_STATE, TYP_MFA_CHALLENGE, TYP_MFA_SETUP] {
            let mut claims = access_shaped_claims();
            claims.as_object_mut().unwrap().remove("aud");
            claims["exp"] = (now + 300).into();
            let verify = |token: &str, config: &AuthConfig| {
                verify_purpose_token::<serde_json::Value>(token, typ, "another kind", config)
            };
            for issuer in [&before, &after] {
                let token = sign_purpose_token(&claims, typ, issuer).unwrap();
                for config in [&before, &after] {
                    assert!(verify(&token, config).is_ok());
                    assert!(decode_access_token(&token, config).is_err());
                    assert!(
                        verify_purpose_token::<serde_json::Value>(
                            &token,
                            "axiam-other+jwt",
                            "another kind",
                            config
                        )
                        .is_err()
                    );
                }
            }
            let of_old = sign_purpose_token(&claims, typ, &before).unwrap();
            assert!(verify(&of_old, &finished).is_err());
        }

        // The pending key never signs.
        let kid = |token: &str| jsonwebtoken::decode_header(token).unwrap().kid;
        assert_eq!(kid(&from_before), ed25519_jwk_kid(&old.1));
        assert_eq!(kid(&from_after), ed25519_jwk_kid(&new.1));
    }
}

/// This file and the registry agree (CA-05).
#[cfg(test)]
mod crypto_policy_tests {
    use super::*;
    use axiam_core::crypto_policy::{Alg, find};

    /// The digest the registry names for `id`.
    fn digest(id: &str, input: &[u8]) -> Vec<u8> {
        match find(id).unwrap().current {
            Alg::Sha256 => Sha256::digest(input).to_vec(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn stored_tokens_are_digested_as_the_registry_says() {
        let raw = generate_refresh_token();
        let expected = hex::encode(digest("stored-token-digest", raw.as_bytes()));
        assert!(hash_refresh_token(&raw) == expected);
        assert!(hash_browser_session_token(&raw) == expected);
    }
}
