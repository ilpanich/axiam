//! OAuth2 Token Exchange (RFC 8693) — B3.
//!
//! Design and rationale: `claude_dev/token-exchange-design.md`. The short
//! version, because it governs every function below:
//!
//! > **An exchange may only ever narrow.** There is no input, no
//! > configuration and no client grant that causes the issued token to permit
//! > something the subject token did not already permit.
//!
//! Each check here is that rule restated for one dimension — scopes,
//! audience, lifetime, actor identity — and each has a test named after the
//! thing it stops.
//!
//! Like the device grant, this is a **separate service** rather than another
//! arm of [`crate::token::TokenService`]: it needs different collaborators,
//! and the REST layer keeps the seam at one `match` on `grant_type`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axiam_auth::config::AuthConfig;
use axiam_auth::machine::TokenPrincipal;
use axiam_auth::new_account::NewAccountGate;
use axiam_auth::token::{
    AUD_M2M, AUD_USER, AccessTokenClaims, ActClaim, ExtExchangeClaim, MAX_ACT_CHAIN_DEPTH,
    SubjectKind, decode_access_token, exchanged_token_spec, unverified_issuer_of,
};
use axiam_core::models::federation::SubjectTokenUse;
use axiam_core::models::oauth2_client::OAuth2Client;
use axiam_core::models::sign_in_refusal::{SharedSignInRefusalSink, SignInRefusal};
use axiam_core::models::tenant_settings::SharedTenantSettings;
use axiam_core::repository::TenantRepository;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::OAuth2Error;

/// The grant type this service handles.
pub const TOKEN_EXCHANGE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// The subject/actor token type for an AXIAM-issued access token.
///
/// Since X4 this is no longer the *only* admissible subject token type — see
/// [`TOKEN_TYPE_JWT`] — but it remains the only type an exchange **issues**,
/// and the only type an `actor_token` may be.
pub const TOKEN_TYPE_ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";

/// RFC 8693 §3 generic JWT subject-token type (X4).
///
/// Accepted only on the external path: a caller presenting a partner's token
/// rarely knows whether that IdP would call it an "access token" in AXIAM's
/// sense, and RFC 8693 provides this type for exactly that case. The token is
/// still shape-checked — an ID token labelled `…:jwt` is refused just as
/// firmly as one labelled `…:id_token`.
pub const TOKEN_TYPE_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";

/// Token types a caller sometimes reaches for and never gets (X4).
///
/// Named individually rather than lumped into "unsupported" because a caller
/// who sent one has made a *specific* mistake, and "unsupported
/// subject_token_type" sends them looking for a config switch that does not
/// exist. Refusing these is a security property, not a gap: a refresh token is
/// a re-authentication credential and an ID token is an assertion to a client
/// about a login — neither is a bearer credential for an API, and both are
/// treated as lower-risk artefacts by the IdPs that issue them.
pub const TOKEN_TYPE_REFRESH_TOKEN: &str = "urn:ietf:params:oauth:token-type:refresh_token";
pub const TOKEN_TYPE_ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";

/// Grant-list entry that permits impersonation.
///
/// Encoded as a grant-type entry rather than a new column: the client
/// registration already carries a list of what a client may do, adding to it
/// needs no migration, and an operator reading `grant_types` sees this
/// capability in the same place as every other one.
pub const MAY_IMPERSONATE_GRANT: &str = "urn:axiam:params:oauth:grant-type:may-impersonate";

/// The OAuth2 client an AXIAM access token was issued to, as far as the token
/// says (#518, D-5).
///
/// The rule: an `actor_token` is accepted only when the token itself shows it
/// was issued to the exchanging client — otherwise the client could write
/// somebody else's `sub` into `act`, and an MCP server holds its callers'
/// tokens by design.
///
/// * A token from the code, refresh, CIBA or device grant carries RFC 9068's
///   `client_id`, and that is the answer. AXIAM tokens carry no `azp`.
/// * A client-credentials token carries no `client_id`, because its `sub`
///   *is* the `client_id` and its audience is [`AUD_M2M`]; so for an
///   `axiam:m2m` token without the claim the `sub` is returned. A service
///   account's token (also `axiam:m2m`) has a UUID `sub`, and a client's
///   `client_id` is an `oa_` identifier or a CIMD document URL, so it compares
///   unequal to every client.
/// * A console sign-in names no client at all: `None`.
/// * **A token minted by a token exchange is never an actor: `None`** (#819).
///   Since #819 an exchanged token carries `client_id` — the *exchanging*
///   client, as RFC 9068 §2.2 requires — but that client only had to *hold*
///   the subject token, not be the party it was issued to. Accepting it here
///   would reopen #518 in two requests: exchange a foreign token as the
///   subject (a delegation using the client's own client-credentials actor),
///   then present the result as the `actor_token`, and the foreign token's
///   `sub` lands in `act`. The `axiam_exchanged` marker, which every exchange
///   shape carries (B3 delegation and impersonation, X4), is what this reads;
///   `act` and `ext_exchange` are checked too, so a shape that somehow lost
///   the marker still fails closed. Exchanged tokens minted before #819 carry
///   no `client_id` and were refused by the first two arms already.
///
/// Read from the claims rather than `sub_kind`, which stays informational
/// (D-10). `may_act` (RFC 8693 §4.4), which would let a subject token name
/// other parties allowed to act for it, is not read; it is planned for
/// `1.0.x`.
fn actor_token_client(actor: &AccessTokenClaims) -> Option<&str> {
    if actor.axiam_exchanged.is_some() || actor.act.is_some() || actor.ext_exchange.is_some() {
        return None;
    }
    match (&actor.client_id, actor.aud.as_deref()) {
        (Some(client_id), _) => Some(client_id.as_str()),
        (None, Some(AUD_M2M)) => Some(actor.sub.as_str()),
        (None, _) => None,
    }
}

/// `POST /oauth2/token` with `grant_type=…:token-exchange` (RFC 8693 §2.1).
#[derive(Clone, Deserialize, utoipa::ToSchema)]
pub struct TokenExchangeRequest {
    pub subject_token: String,
    pub subject_token_type: String,
    /// RFC 8693 §2.1. Optional, and the AS picks the default — but a client
    /// that *names* a type it does not get must be told, not handed an
    /// access token and left to discover the difference. v1 issues access
    /// tokens only, so any other explicit value is refused.
    pub requested_token_type: Option<String>,
    /// Presence of an actor token selects **delegation**; absence selects
    /// **impersonation**, which is off unless the client is granted it.
    pub actor_token: Option<String>,
    pub actor_token_type: Option<String>,
    /// Space-separated. Absent means "the subject's own scopes".
    pub scope: Option<String>,
    /// Target audience for the issued token. **The allow-list is the client's
    /// `allowed_resources`** (T21.3 / D2), in union with the `redirect_uris`
    /// SEC-089 documented — which is deprecated and lasts one release.
    ///
    /// A target is accepted if it is one of AXIAM's two built-in audiences, or
    /// appears in `allowed_resources`, or (deprecated) appears in
    /// `redirect_uris`. The last branch logs a warning naming the client and
    /// the target when it is the one that matched, so an operator has the list
    /// of registrations to migrate before it goes. Both call sites in this
    /// file — the same-domain exchange and the X4 external one — go through
    /// [`client_may_address`], which is one function precisely so the two
    /// cannot come apart. Full write-up in
    /// `docs/api/token-exchange.md#audience`.
    pub audience: Option<String>,
    /// RFC 8707. Treated as a synonym of `audience`; if both are given they
    /// must agree, because silently preferring one would make the request
    /// mean something the caller did not write.
    pub resource: Option<String>,
}
axiam_core::redacted_debug!(TokenExchangeRequest);

/// RFC 8693 §2.2.1 response.
#[derive(Serialize, utoipa::ToSchema)]
pub struct TokenExchangeResponse {
    pub access_token: String,
    /// Mandatory per §2.2.1, and not decoration: a client that asked for one
    /// token type and got another must be able to tell.
    pub issued_token_type: String,
    pub token_type: String,
    pub expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}
axiam_core::redacted_debug!(TokenExchangeResponse);

// ---------------------------------------------------------------------------
// X4 ports
// ---------------------------------------------------------------------------

/// What verifying an external IdP's subject token established.
///
/// Mirrors `axiam_federation::token_exchange::ExternalSubject` without
/// importing it — `axiam-oauth2` does not depend on `axiam-federation`, and
/// `axiam-api-rest` is the composition root that owns both. Same seam UMA's
/// [`crate::uma::PermissionEvaluator`] uses, for the same reason.
#[derive(Debug, Clone)]
pub struct ResolvedExternalSubject {
    /// The foreign issuer, verbatim. Stamped into the issued token.
    pub issuer: String,
    pub provider_id: Uuid,
    pub provider_name: String,
    /// The subject the provider's mapping names, which the account is linked
    /// under.
    pub external_subject: String,
    /// The claim it was read from, where its value is not the token's `sub`.
    pub subject_claim: Option<String>,
    pub user_id: Uuid,
    /// The resolved user's username, for the `login.post_auth` payload (SB-18).
    pub username: String,
    /// Whether the resolved user has MFA enrolled, for the same payload.
    pub mfa_enabled: bool,
    /// False when the subject has no account yet. `user_id` and `username` are
    /// then the ones [`ExternalSubjectResolver::provision`] would create it
    /// under.
    pub account_exists: bool,
    /// AXIAM scope names the provider's `scope_map` produced.
    ///
    /// A **candidate** set and nothing more. Names in here have been agreed by
    /// an AXIAM admin as things this provider's assertions *may* map onto —
    /// not as things this user holds. The client registration and the RBAC
    /// engine still have to agree, below.
    pub candidate_scopes: Vec<String>,
    /// The external token's `exp`, so the issued token cannot outlive it.
    pub subject_exp: i64,
    pub max_lifetime_secs: Option<i64>,
    /// Set when the provider accepts each token once (H-092).
    pub single_use: Option<SubjectTokenUse>,
}

/// Why an external subject token was refused, in the shape this crate answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalSubjectRejection {
    /// No trusted, exchange-enabled provider claims the token's issuer.
    IssuerNotTrusted,
    /// The token is good and names an account that may not be issued one, for
    /// its status or a running failed-login lockout. The payload is for the
    /// audit record; the wire answer is that of [`Self::Rejected`].
    AccountRefused(Box<SignInRefusal>),
    /// Anything else about the token. The payload is for the audit record.
    Rejected(String),
    Server(String),
}

impl ExternalSubjectRejection {
    /// Stable label for the audit record and metrics.
    pub fn reason_code(&self) -> &'static str {
        match self {
            Self::IssuerNotTrusted => "issuer_not_trusted",
            Self::AccountRefused(_) => "user_not_active",
            Self::Rejected(_) => "token_rejected",
            Self::Server(_) => "server_error",
        }
    }
}

/// The account behind an external subject that had none before (H-153).
#[derive(Debug, Clone)]
pub struct ProvisionedAccount {
    pub user_id: Uuid,
    pub username: String,
    pub mfa_enabled: bool,
    /// False when another request provisioned the identity meanwhile.
    pub newly_provisioned: bool,
}

/// Resolves an external IdP's token to an AXIAM subject (X4).
pub trait ExternalSubjectResolver: Send + Sync {
    /// Verify the `subject_token` that `client_id` presented and name its
    /// subject. Writes nothing.
    fn resolve<'a>(
        &'a self,
        tenant_id: Uuid,
        client_id: &'a str,
        subject_token: &'a str,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<ResolvedExternalSubject, ExternalSubjectRejection>>
                + Send
                + 'a,
        >,
    >;

    /// Create the account of a subject [`Self::resolve`] answered with
    /// `account_exists: false`, once `new_account` has allowed it, or answer
    /// the one that exists by now.
    fn provision<'a>(
        &'a self,
        tenant_id: Uuid,
        subject: &'a ResolvedExternalSubject,
        new_account: &'a NewAccountGate,
    ) -> Pin<
        Box<dyn Future<Output = Result<ProvisionedAccount, ExternalSubjectRejection>> + Send + 'a>,
    >;

    /// Spend a single-use subject token of `issuer`: refused when it is
    /// already spent, and a server error when that cannot be recorded.
    fn consume<'a>(
        &'a self,
        tenant_id: Uuid,
        issuer: &'a str,
        token: &'a SubjectTokenUse,
    ) -> Pin<Box<dyn Future<Output = Result<(), ExternalSubjectRejection>> + Send + 'a>>;
}

/// Answers "which of these scope names does this subject actually hold" (X4).
///
/// The port exists because a partner's token proves *authentication* and
/// nothing else: what the resolved user may do is a question only the RBAC
/// engine can answer, and `axiam-oauth2` cannot see the engine. Implemented in
/// the composition root over `axiam-authz`.
///
/// The contract is one-directional and that is the whole point: an
/// implementation may return **fewer** names than it was given, never more and
/// never different ones. A caller treats the result as a filter, not as a
/// source of scopes.
pub trait SubjectScopeAuthority: Send + Sync {
    fn held_scopes<'a>(
        &'a self,
        tenant_id: Uuid,
        subject_id: Uuid,
        candidates: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>>;
}

/// What an exchange did, for the audit record.
///
/// Impersonation is the reason this type exists. A delegated token carries an
/// `act` claim naming who acted; an impersonated one deliberately does not, so
/// the audit entry is the *only* surviving evidence that the acting party was
/// not the subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeKind {
    Delegation,
    Impersonation,
    /// X4 — the subject token came from a trusted external IdP.
    ///
    /// A third kind rather than a flavour of impersonation, even though the
    /// issued token also carries no `act` claim. The distinction is what the
    /// acting party's authority rests on: an impersonating client asserts on
    /// *its own* authority that it may be the user, while an external exchange
    /// presents a trusted IdP's signed assertion that the user authenticated,
    /// addressed to us. Different evidence, different gate (the per-provider
    /// trust block, not `may_impersonate`), and an audit reader must be able
    /// to tell them apart at a glance.
    External,
}

impl ExchangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Delegation => "delegation",
            Self::Impersonation => "impersonation",
            Self::External => "external",
        }
    }
}

/// Provenance of an [`ExchangeKind::External`] exchange, for the audit record.
#[derive(Debug, Clone)]
pub struct ExternalProvenance {
    pub issuer: String,
    pub provider_id: Uuid,
    pub provider_name: String,
    pub external_subject: String,
    pub newly_provisioned: bool,
}

/// The outcome the caller audits and returns.
///
/// `Debug` is hand-written rather than derived: it would otherwise print the
/// freshly-minted access token into whatever log line touched it, which is the
/// one thing in this struct that must never be logged. Same reasoning, and the
/// same `[REDACTED]` marker, as `FederationConfig`'s secret columns.
pub struct ExchangeOutcome {
    pub response: TokenExchangeResponse,
    pub kind: ExchangeKind,
    pub subject: String,
    pub actor: Option<String>,
    pub granted_scopes: Vec<String>,
    pub audience: String,
    /// Present exactly when `kind == External` (X4).
    pub external: Option<ExternalProvenance>,
}

impl std::fmt::Debug for ExchangeOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExchangeOutcome")
            .field("access_token", &"[REDACTED]")
            .field("issued_token_type", &self.response.issued_token_type)
            .field("expires_in", &self.response.expires_in)
            .field("kind", &self.kind)
            .field("subject", &self.subject)
            .field("actor", &self.actor)
            .field("granted_scopes", &self.granted_scopes)
            .field("audience", &self.audience)
            .field("external", &self.external)
            .finish()
    }
}

/// Intersect the three scope sets, preserving the caller's requested order.
///
/// A free function, not a method, because it is the single most important
/// thing in the feature and should be testable without a datastore, a client
/// or a token. `requested` is already defaulted to the subject's scopes by the
/// caller when the parameter was absent.
///
/// Returns `Err` naming the first requested scope that fails. **Refusing
/// rather than silently dropping** is deliberate: a quietly-narrowed token
/// works for some calls and not others, and the caller discovers that at the
/// second service with no idea why. An error at the exchange is actionable.
pub fn narrow_scopes(
    requested: &[String],
    subject_scopes: &[String],
    client_scopes: &[String],
) -> Result<Vec<String>, OAuth2Error> {
    let mut granted: Vec<String> = Vec::with_capacity(requested.len());
    for scope in requested {
        if !subject_scopes.contains(scope) {
            return Err(OAuth2Error::InvalidScope(format!(
                "the subject token does not hold scope '{scope}'"
            )));
        }
        // The client's own registration bounds the result even when the
        // subject token is broader. This is what stops a compromised
        // low-privilege service that has captured an admin's token from
        // minting an admin token: it can only ever reach its own ceiling.
        if !client_scopes.contains(scope) {
            return Err(OAuth2Error::InvalidScope(format!(
                "the exchanging client is not registered for scope '{scope}'"
            )));
        }
        if !granted.contains(scope) {
            granted.push(scope.clone());
        }
    }
    if granted.is_empty() {
        return Err(OAuth2Error::InvalidScope(
            "the exchange would grant no scopes at all".into(),
        ));
    }
    Ok(granted)
}

/// Whether a client may impersonate.
pub fn client_may_impersonate(client: &OAuth2Client) -> bool {
    client
        .grant_types
        .iter()
        .any(|g| g == MAY_IMPERSONATE_GRANT)
}

/// AXIAM's own two audiences are always addressable — they are not
/// third-party systems, and refusing them would make the common "narrow a
/// user token to an M2M token" case impossible to express.
fn is_builtin_audience(target: &str) -> bool {
    target == AUD_USER || target == AUD_M2M
}

/// Whether `target` is an audience this client may address, under D2's union
/// (T21.3).
///
/// # What changed, and why the old rule is still here
///
/// SEC-089 recorded that this grant's allow-list *was*
/// `client.redirect_uris` — there was no audience field, so adding a redirect
/// URI also authorised it as a token audience. That is a surprising coupling
/// between two lists that mean different things, and T21.3 replaces it with
/// [`OAuth2Client::allowed_resources`], which means exactly this and nothing
/// else.
///
/// The redirect-URI branch is kept for **one release** rather than removed in
/// the same change, and that is a deliberate, dated decision rather than
/// timidity. Removing it outright would break every deployment that has a
/// working exchange today: their clients name an audience that is registered
/// as a redirect URI, and the first they would learn of the change is
/// `invalid_target` in production. So the rule is the union, the redirect-URI
/// branch logs a deprecation warning naming the client and the target when it
/// is the branch that matched, and an operator who reads their logs has the
/// list of registrations to migrate before the branch goes.
///
/// The union widens nothing: every target that was accepted before is still
/// accepted, and `allowed_resources` was empty on every client that existed
/// before this change. It is `allowed_resources` that is new, and it is the
/// only list the code grant has ever consulted — `redirect_uris` are read
/// here and in the external-exchange path below, and nowhere else.
fn client_may_address(client: &OAuth2Client, target: &str) -> bool {
    if is_builtin_audience(target) || client.allowed_resources.iter().any(|r| r == target) {
        return true;
    }
    // D2's deprecated half. Normalised comparison is deliberately NOT applied:
    // this branch reproduces the exact `contains()` SEC-089 documented, so a
    // target that matched before matches now and a target that did not, does
    // not. Widening a deprecated rule on its way out would be the one change
    // nobody asked for.
    if client.redirect_uris.iter().any(|u| u == target) {
        tracing::warn!(
            client_id = %client.client_id,
            target = %target,
            "DEPRECATED (SEC-089 / T21.3): this token exchange named an audience that is \
             registered only as a redirect_uri. Redirect URIs will stop authorising token \
             audiences in the next release - add the target to this client's \
             allowed_resources now. See docs/api/token-exchange.md#audience"
        );
        return true;
    }
    false
}

fn parse_scopes(raw: Option<&str>) -> Option<Vec<String>> {
    raw.map(|s| s.split_whitespace().map(str::to_owned).collect())
}

/// Where an exchange request came from, for the `login.post_auth` payload of
/// the external exchange (SB-18, N17).
///
/// The service never sees the HTTP request; the token endpoint hands over what
/// every other sign-in door sends a reactor — the caller's address and user
/// agent — so an address-based rule (the embargoed-region example) can refuse
/// this door as it refuses the others. Both absent for a caller that has none
/// (the default), which is what the tests of the exchange's own arithmetic
/// pass.
///
/// The caller of a token exchange is the **exchanging backend** (a server
/// calling `/oauth2/token` with its client credentials), so `ip_address` and
/// `user_agent` are that backend's, never the end user's. The end user's
/// address is at most `client_ip_unverified`: what the backend said it was.
#[derive(Debug, Clone, Default)]
pub struct ExchangeOrigin {
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub client_ip_unverified: Option<UnverifiedClientIp>,
}

impl ExchangeOrigin {
    /// The text recorded as `client_ip_unverified`.
    fn client_ip_recorded(&self) -> Option<String> {
        self.client_ip_unverified
            .as_ref()
            .map(UnverifiedClientIp::as_recorded)
    }
}

/// The end user's address as the calling backend states it in the form
/// parameter [`CLIENT_IP_PARAMETER`] (H-149).
///
/// A statement, not evidence: it is recorded, and no rate limit, lockout,
/// network rule or authorization decision may use it. So the type gives out
/// nothing but the text to record. It is not an address:
///
/// ```compile_fail
/// use axiam_oauth2::token_exchange::UnverifiedClientIp;
/// fn into_limiter(ip: UnverifiedClientIp) -> std::net::IpAddr {
///     ip.into()
/// }
/// ```
///
/// ```compile_fail
/// use axiam_oauth2::token_exchange::UnverifiedClientIp;
/// fn is_loopback(ip: &UnverifiedClientIp) -> bool {
///     ip.is_loopback()
/// }
/// ```
///
/// ```compile_fail
/// use axiam_oauth2::token_exchange::UnverifiedClientIp;
/// fn as_address(ip: UnverifiedClientIp) -> std::net::IpAddr {
///     ip.0
/// }
/// ```
///
/// ```compile_fail
/// use axiam_oauth2::token_exchange::UnverifiedClientIp;
/// fn as_text(ip: &UnverifiedClientIp) -> &str {
///     ip
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedClientIp(std::net::IpAddr);

/// The form parameter of the token-exchange grant that names the end user's
/// address.
pub const CLIENT_IP_PARAMETER: &str = "axiam_client_ip";

impl UnverifiedClientIp {
    /// Read the parameter: one IPv4 or IPv6 literal, with no port, brackets,
    /// zone, list or space. An IPv4-mapped address becomes the IPv4 one.
    ///
    /// # Errors
    ///
    /// `invalid_request` for anything else, the empty string included.
    pub fn parse(stated: &str) -> Result<Self, OAuth2Error> {
        stated
            .parse::<std::net::IpAddr>()
            .map(|ip| Self(ip.to_canonical()))
            .map_err(|_| Self::invalid())
    }

    /// The refusal of a value that is not one address, or of a repeated
    /// parameter.
    #[must_use]
    pub fn invalid() -> OAuth2Error {
        OAuth2Error::InvalidRequest(format!("{CLIENT_IP_PARAMETER} is not a valid IP address"))
    }

    /// The canonical text, for the record under the name
    /// `client_ip_unverified`.
    #[must_use]
    pub fn as_recorded(&self) -> String {
        self.0.to_string()
    }
}

/// The `sub_kind` label a `token.pre_issue` payload carries for a subject.
fn pre_issue_subject_kind(kind: SubjectKind) -> &'static str {
    match kind {
        SubjectKind::User => "user",
        SubjectKind::ServiceAccount => "service_account",
        SubjectKind::OAuth2Client => "oauth2_client",
    }
}

/// Whether the principal a same-domain subject or actor token names is still
/// live. For a user (wave-5 review F2, the N3 rule the uma-ticket grant applies
/// to its `claim_token`): the session the token names, then the account. For a
/// service account or an OAuth2 client (H-026): the principal itself.
///
/// A seam rather than repositories in this crate: the session check is the
/// one the REST extractor and introspection use
/// (`axiam_api_rest::SessionValidator`), and the account read is the cached one
/// every grant makes. The REST state implements it over both.
pub trait SubjectLiveness: Send + Sync {
    /// Whether a non-expired, non-revoked session `session_id` of `user_id`
    /// exists in `tenant_id`.
    fn session_is_live<'a>(
        &'a self,
        tenant_id: Uuid,
        session_id: Uuid,
        user_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;

    /// The account `user_id` names in `tenant_id`, as the user repository
    /// reads it.
    fn account<'a>(
        &'a self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> Pin<
        Box<
            dyn Future<Output = axiam_core::error::AxiamResult<axiam_core::models::user::User>>
                + Send
                + 'a,
        >,
    >;

    /// Whether the machine principals a token names may still act
    /// (`axiam_auth::machine::machine_may_act`): `Err(AuthenticationFailed)`
    /// when one may not, any other error when it could not be read.
    ///
    /// Read them without a cache: the exchanged token gets a new `iat`, so an
    /// exchange that does not see a secret rotation yet would hand out a token
    /// the rotation no longer ends (#1112).
    fn machine<'a>(
        &'a self,
        tenant_id: Uuid,
        principal: TokenPrincipal<'a>,
    ) -> Pin<Box<dyn Future<Output = axiam_core::error::AxiamResult<()>> + Send + 'a>>;
}

/// The one `error_description` every liveness refusal answers: whether the
/// session ended, names none, or the account may no longer act is the audit
/// log's business, not the caller's.
const SUBJECT_NOT_LIVE: &str = "subject token is not valid";

/// Token-exchange service.
#[derive(Clone)]
pub struct TokenExchangeService<TR> {
    tenant_repo: TR,
    auth_config: AuthConfig,
    /// Independent ceiling on an exchanged token's lifetime, applied on top of
    /// "never outlives its subject".
    max_lifetime_secs: i64,
    /// #1166 — the tenant's access token lifetime, a second ceiling.
    tenant_settings: Option<SharedTenantSettings>,
    /// X4 — resolves external subject tokens. `None` disables the external
    /// path entirely: a deployment that never wires this in cannot accept a
    /// foreign token no matter how a provider row is configured, which is the
    /// behaviour every pre-X4 test asserts and must keep asserting.
    external_resolver: Option<std::sync::Arc<dyn ExternalSubjectResolver>>,
    /// X4 — the RBAC engine's answer for the resolved user.
    ///
    /// Paired with `external_resolver` and checked as a pair: an external
    /// exchange with no way to consult the engine would have to either fail or
    /// skip the check, and skipping it is how `scope_map` output becomes an
    /// authority in its own right.
    scope_authority: Option<std::sync::Arc<dyn SubjectScopeAuthority>>,
    /// SA-18 (N15) — where the subject's global role names are read when the
    /// narrowed scopes keep `roles`. See [`crate::roles_claim`].
    role_source: crate::roles_claim::SharedRoleSource,
    /// X1 / SB-18 (N17) — the reactor chain behind `token.pre_issue`, which
    /// every exchange runs, and `login.post_auth`, which the external exchange
    /// also runs (the partner's token is the credential, so it is a sign-in).
    ///
    /// A field rather than an `Option` for the reason
    /// `TokenService::reactor_gate` is: a deployment without reactors holds the
    /// no-op gate, so every exchange runs the same code.
    reactor_gate: axiam_core::models::reactor::SharedReactorGate,
    /// Wave-5 review F2, H-026 — the liveness check a same-domain subject or
    /// actor token faces. `None` refuses every such token (`server_error`),
    /// as an unwired role source refuses `roles`: a deployment that forgot to
    /// wire it fails closed rather than exchanging a logged-out user's token.
    liveness: Option<std::sync::Arc<dyn SubjectLiveness>>,
    /// Where an exchange refused for the account's status is recorded, as a
    /// refused sign-in is (S2 review A, L2). `None` leaves it to the log.
    sign_in_refusal: Option<SharedSignInRefusalSink>,
    audit_minimisation: axiam_core::audit_minimisation::AuditMinimisation,
}

impl<TR> TokenExchangeService<TR>
where
    TR: TenantRepository,
{
    pub fn new(tenant_repo: TR, auth_config: AuthConfig, max_lifetime_secs: i64) -> Self {
        Self {
            tenant_repo,
            auth_config,
            max_lifetime_secs,
            tenant_settings: None,
            external_resolver: None,
            scope_authority: None,
            role_source: crate::roles_claim::unwired(),
            reactor_gate: axiam_core::models::reactor::noop_reactor_gate(),
            liveness: None,
            sign_in_refusal: None,
            audit_minimisation: Default::default(),
        }
    }

    /// Cap each tenant's exchanged tokens at its access token lifetime (#1166).
    pub fn with_tenant_settings(mut self, source: SharedTenantSettings) -> Self {
        self.tenant_settings = Some(source);
        self
    }

    async fn lifetime_ceiling(&self, tenant_id: Uuid) -> i64 {
        let config = axiam_auth::tenant_config::config_for_tenant(
            self.tenant_settings.as_ref(),
            &self.auth_config,
            tenant_id,
        )
        .await;
        self.max_lifetime_secs
            .min(i64::try_from(config.access_token_lifetime_secs).unwrap_or(i64::MAX))
    }

    /// Install the record of refused accounts. The answer is the same with and
    /// without it.
    #[must_use]
    pub fn with_sign_in_refusal_sink(mut self, sink: SharedSignInRefusalSink) -> Self {
        self.sign_in_refusal = Some(sink);
        self
    }

    /// Record that the account behind a token was refused for its status.
    async fn record_refused_account(&self, refusal: SignInRefusal) {
        if let Some(sink) = &self.sign_in_refusal {
            sink.refused(refusal).await;
        }
    }

    /// The wire answer to an external subject's refusal, the refusal of an
    /// account recorded.
    async fn refuse_external(
        &self,
        e: ExternalSubjectRejection,
        origin: &ExchangeOrigin,
    ) -> OAuth2Error {
        if let ExternalSubjectRejection::AccountRefused(refusal) = &e {
            self.record_refused_account(SignInRefusal {
                ip_address: origin.ip_address.clone(),
                client_ip_unverified: origin.client_ip_recorded(),
                ..(**refusal).clone()
            })
            .await;
        }
        external_refusal(e)
    }

    /// Install the subject liveness check (wave-5 review F2). Until one is
    /// installed a same-domain subject or actor token is refused with
    /// `server_error`.
    #[must_use]
    pub fn with_subject_liveness(mut self, liveness: std::sync::Arc<dyn SubjectLiveness>) -> Self {
        self.liveness = Some(liveness);
        self
    }

    /// The liveness rule for a same-domain token. A user's (the N3 rule, wave-5
    /// review F2) names a live session of an account that may still act; the
    /// answer is the session id the exchanged token is stamped with. A client's
    /// or a service account's names no session (`None`), and its principal must
    /// still exist and be active (H-026).
    ///
    /// Every refusal is the same `invalid_grant`; the reason is logged for the
    /// audit trail. A datastore failure is a generic `server_error`, its
    /// detail logged and never sent.
    async fn live_principal_session(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        role: &'static str,
        claims: &axiam_auth::token::AccessTokenClaims,
        origin: &ExchangeOrigin,
    ) -> Result<Option<Uuid>, OAuth2Error> {
        let refuse = |reason: &str| {
            tracing::info!(
                target: "axiam::audit",
                event = "oauth2.token_exchange.subject_refused",
                tenant_id = %tenant_id,
                client_id = %client_id,
                token = role,
                subject = %claims.sub,
                client_ip_unverified =
                    self.client_ip_logged(origin.client_ip_unverified.as_ref()),
                reason = %reason,
                "token exchange refused: the token's principal is not live"
            );
            OAuth2Error::InvalidGrant(SUBJECT_NOT_LIVE.into())
        };
        let Some(liveness) = self.liveness.as_ref() else {
            tracing::error!(
                "token exchange: no subject liveness check is wired; refusing the token"
            );
            return Err(OAuth2Error::ServerError("server error".into()));
        };
        let is_user = claims.sub_kind == SubjectKind::User;
        // #1112: a user's token names the client it was issued through.
        if !is_user || claims.client_id.is_some() {
            match liveness
                .machine(tenant_id, TokenPrincipal::of(claims))
                .await
            {
                Ok(()) => {}
                Err(axiam_core::error::AxiamError::AuthenticationFailed { .. }) => {
                    return Err(refuse("the machine principal may not act"));
                }
                Err(e) => {
                    tracing::error!(
                        tenant_id = %tenant_id,
                        error = %e,
                        "token exchange: the subject's machine principal could not be read"
                    );
                    return Err(OAuth2Error::ServerError("server error".into()));
                }
            }
        }
        if !is_user {
            return Ok(None);
        }
        let Ok(user_id) = Uuid::parse_str(&claims.sub) else {
            return Err(refuse("the subject is not a user id"));
        };
        // `sid`, else the `jti` of a console sign-in token; a user token of a
        // grant that names no session (device grant, an exchanged token from
        // before F2) has none and cannot show it is live.
        let session_id = match claims.session_reference().map(Uuid::parse_str) {
            Some(Ok(session_id)) => session_id,
            _ => return Err(refuse("the token names no session")),
        };
        if !liveness
            .session_is_live(tenant_id, session_id, user_id)
            .await
        {
            return Err(refuse("the session is revoked, expired or another user's"));
        }
        match liveness.account(tenant_id, user_id).await {
            Ok(account) => {
                if let Err(reason) = axiam_auth::service::account_may_be_issued_a_token(&account) {
                    let path = if role == "actor" {
                        "token_exchange_actor"
                    } else {
                        "token_exchange_subject"
                    };
                    self.record_refused_account(SignInRefusal {
                        client_ip_unverified: origin.client_ip_recorded(),
                        ..axiam_auth::sign_in_refusal::refusal_of(
                            &account,
                            path,
                            origin.ip_address.as_deref(),
                        )
                    })
                    .await;
                    return Err(refuse(&format!("the account may not act: {reason}")));
                }
            }
            Err(axiam_core::error::AxiamError::NotFound { .. }) => {
                return Err(refuse("the account does not exist"));
            }
            Err(e) => {
                tracing::error!(
                    tenant_id = %tenant_id,
                    error = %e,
                    "token exchange: the subject's account could not be read"
                );
                return Err(OAuth2Error::ServerError("server error".into()));
            }
        }
        Ok(Some(session_id))
    }

    /// Install the reactor gate (X1, SB-18). Until one is installed the no-op
    /// gate answers every event with `allow`.
    #[must_use]
    pub fn with_reactor_gate(
        mut self,
        gate: axiam_core::models::reactor::SharedReactorGate,
    ) -> Self {
        self.reactor_gate = gate;
        self
    }

    /// Reduce the stated client address in this grant's log lines as the audit
    /// rows are reduced (`AXIAM__AUDIT__MINIMISE`, B10). Off until set.
    #[must_use]
    pub fn with_audit_minimisation(
        mut self,
        minimisation: axiam_core::audit_minimisation::AuditMinimisation,
    ) -> Self {
        self.audit_minimisation = minimisation;
        self
    }

    /// The stated client address as this grant's log lines write it. The rows
    /// and the reactors get [`UnverifiedClientIp::as_recorded`]; the rows are
    /// reduced where they are written.
    #[must_use]
    pub fn client_ip_logged(&self, stated: Option<&UnverifiedClientIp>) -> Option<String> {
        stated.and_then(|ip| self.audit_minimisation.address(&ip.as_recorded()))
    }

    /// Install the role source for the `roles` claim (SA-18). Until one is
    /// installed an exchange whose narrowed scopes keep `roles` is refused
    /// with `server_error`; any other exchange never reads it.
    #[must_use]
    pub fn with_role_source(mut self, source: crate::roles_claim::SharedRoleSource) -> Self {
        self.role_source = source;
        self
    }

    /// The `roles` claim for an exchanged token (SA-18): absent unless the
    /// narrowed scopes keep `roles`, and then recomputed for the subject —
    /// never copied from the subject token, which may be up to one lifetime
    /// stale.
    async fn exchanged_roles(
        &self,
        tenant_id: Uuid,
        subject: &str,
        sub_kind: SubjectKind,
        granted: &[String],
    ) -> Result<Option<Vec<String>>, OAuth2Error> {
        use crate::roles_claim::RolesSubject;
        let who = match sub_kind {
            SubjectKind::OAuth2Client => RolesSubject::Client,
            SubjectKind::User | SubjectKind::ServiceAccount => match Uuid::parse_str(subject) {
                Ok(id) => RolesSubject::Principal(id),
                // A user or service-account subject is a UUID; one that is not
                // cannot be looked up, and an empty claim would be a guess.
                Err(_) if crate::roles_claim::grants_roles(granted) => {
                    return Err(OAuth2Error::InvalidGrant(
                        "the subject token's subject is not a principal id".into(),
                    ));
                }
                Err(_) => return Ok(None),
            },
        };
        crate::roles_claim::roles_claim(self.role_source.as_ref(), tenant_id, who, granted).await
    }

    /// Enable the X4 external path (both collaborators, together).
    ///
    /// Taken as a pair on purpose. There is no useful configuration in which
    /// external subject tokens are accepted but the engine is not consulted,
    /// and a builder that let the two be set independently would make that
    /// configuration expressible.
    pub fn with_external_subjects(
        mut self,
        resolver: std::sync::Arc<dyn ExternalSubjectResolver>,
        authority: std::sync::Arc<dyn SubjectScopeAuthority>,
    ) -> Self {
        self.external_resolver = Some(resolver);
        self.scope_authority = Some(authority);
        self
    }

    /// Perform an exchange.
    ///
    /// The exchanging client is assumed already authenticated by the caller —
    /// the token endpoint does that for every grant — and `client` is the row
    /// that authentication produced.
    ///
    /// `cnf` is the confirmation claim the *exchanging client* earned on this
    /// request, produced by `TokenService::certificate_binding_for` from the
    /// certificate or DPoP proof it actually presented (SEC-096). It is
    /// threaded in rather than computed here because the transport context
    /// belongs to the HTTP layer and this service must not learn about it.
    /// `None` — every client that registered no binding — issues exactly the
    /// bytes this grant issued before SEC-096.
    /// The config the exchanged token is signed under (T21.6).
    ///
    /// See `TokenService::minting_config`: `Borrowed`, and therefore exactly
    /// today's behaviour, for every request that did not arrive on a
    /// `/t/{tenant_id}` path.
    fn minting_config<'a>(&'a self, issuer: Option<&str>) -> std::borrow::Cow<'a, AuthConfig> {
        match issuer {
            None => std::borrow::Cow::Borrowed(&self.auth_config),
            Some(issuer) => std::borrow::Cow::Owned(AuthConfig {
                request_issuer: Some(issuer.to_owned()),
                ..self.auth_config.clone()
            }),
        }
    }

    /// [`Self::exchange_at`] for a request that arrived on the deployment-wide
    /// token endpoint.
    pub async fn exchange(
        &self,
        tenant_id: Uuid,
        client: &OAuth2Client,
        req: TokenExchangeRequest,
        cnf: Option<axiam_auth::token::CnfClaim>,
    ) -> Result<ExchangeOutcome, OAuth2Error> {
        self.exchange_at(tenant_id, client, req, cnf, None).await
    }

    /// [`Self::exchange_from`] for a caller that has no origin to report.
    pub async fn exchange_at(
        &self,
        tenant_id: Uuid,
        client: &OAuth2Client,
        req: TokenExchangeRequest,
        cnf: Option<axiam_auth::token::CnfClaim>,
        issuer: Option<&str>,
    ) -> Result<ExchangeOutcome, OAuth2Error> {
        self.exchange_from(
            tenant_id,
            client,
            req,
            cnf,
            issuer,
            &ExchangeOrigin::default(),
        )
        .await
    }

    /// RFC 8693 token exchange, told which issuer the request arrived under.
    ///
    /// `issuer` is `None` for `/oauth2/token` and `Some("{root}/t/{tenant}")`
    /// for the T21.6 per-tenant path. It decides the `iss` of the **minted**
    /// token and nothing else: which subject tokens are accepted, which
    /// audiences may be named and every other decision here reads the
    /// deployment's own issuer set, so a caller cannot widen its rights by
    /// choosing a path.
    ///
    /// `origin` is where the request came from; the external path forwards it
    /// to the `login.post_auth` reactor (SB-18).
    pub async fn exchange_from(
        &self,
        tenant_id: Uuid,
        client: &OAuth2Client,
        req: TokenExchangeRequest,
        cnf: Option<axiam_auth::token::CnfClaim>,
        issuer: Option<&str>,
        origin: &ExchangeOrigin,
    ) -> Result<ExchangeOutcome, OAuth2Error> {
        if !client
            .grant_types
            .iter()
            .any(|g| g == TOKEN_EXCHANGE_GRANT_TYPE)
        {
            return Err(OAuth2Error::UnauthorizedClient(
                "client is not registered for the token-exchange grant".into(),
            ));
        }

        // Checked before anything is decoded: a client asking for a refresh
        // token wants a different thing entirely, and answering it with an
        // access token would satisfy the request shape while defeating the
        // lifetime cap the whole grant is built around.
        if let Some(want) = req.requested_token_type.as_deref()
            && want != TOKEN_TYPE_ACCESS_TOKEN
        {
            return Err(OAuth2Error::InvalidRequest(format!(
                "unsupported requested_token_type '{want}'; \
                 v1 issues only {TOKEN_TYPE_ACCESS_TOKEN}"
            )));
        }

        // Named refusals first (X4). A caller who sent a refresh or ID token
        // type has made a specific mistake, and "unsupported
        // subject_token_type" would send them hunting for a config switch that
        // does not and will not exist.
        match req.subject_token_type.as_str() {
            TOKEN_TYPE_REFRESH_TOKEN => {
                return Err(OAuth2Error::InvalidRequest(
                    "a refresh token is a re-authentication credential, not a subject \
                     token; present an access token"
                        .into(),
                ));
            }
            TOKEN_TYPE_ID_TOKEN => {
                return Err(OAuth2Error::InvalidRequest(
                    "an ID token asserts a login to a client, not authority at an API; \
                     present an access token"
                        .into(),
                ));
            }
            TOKEN_TYPE_ACCESS_TOKEN | TOKEN_TYPE_JWT => {}
            other => {
                return Err(OAuth2Error::InvalidRequest(format!(
                    "unsupported subject_token_type '{other}'; \
                     accepted types are {TOKEN_TYPE_ACCESS_TOKEN} and {TOKEN_TYPE_JWT}"
                )));
            }
        }

        // --- internal or external? (X4) --------------------------------------
        //
        // Routed on the subject token's UNVERIFIED `iss`, which is safe
        // precisely because neither destination trusts it: a token claiming to
        // be ours is checked against our signing key, and a token claiming a
        // partner's issuer is checked against that partner's JWKS. The claim
        // chooses which key the token faces, never whether it faces one.
        //
        // A token with no readable `iss` takes the internal path, where
        // `decode_access_token` refuses it — that is the same answer this grant
        // gave before X4 existed, and it keeps "malformed" a single failure
        // rather than two that differ by which branch noticed.
        let claimed_issuer = unverified_issuer_of(&req.subject_token);
        let is_external = match claimed_issuer.as_deref() {
            // T21.6 — "ours" is the deployment's issuer set, not one string.
            // With tenant paths off that set is exactly `{root_issuer()}` and
            // this is the comparison it has always been; with them on a token
            // minted under `{root}/t/{uuid}` is ours too, and routing it to
            // the *external* path would have meant verifying an AXIAM token
            // against a partner's JWKS.
            Some(iss) => !self.auth_config.accepts_issuer(iss),
            None => false,
        };

        if is_external {
            return self
                .exchange_external(tenant_id, client, req, cnf, issuer, origin)
                .await;
        }

        // From here down is B3, unchanged except for the transitivity check.
        if req.subject_token_type == TOKEN_TYPE_JWT {
            return Err(OAuth2Error::InvalidRequest(format!(
                "subject_token_type {TOKEN_TYPE_JWT} is for tokens from external \
                 issuers; an AXIAM-issued token must be presented as \
                 {TOKEN_TYPE_ACCESS_TOKEN}"
            )));
        }

        // --- the subject ---------------------------------------------------
        let subject = decode_access_token(&req.subject_token, &self.auth_config)
            .map_err(|_| OAuth2Error::InvalidGrant("subject token is not valid".into()))?;

        // No re-exchange of a cross-domain token (X4), on this path too. The
        // external path refuses the claim on the way in; this refuses it on
        // the way back round. Without both, trust composes silently: a
        // partner's token buys an AXIAM token, and that token buys another one
        // whose provenance nobody can see.
        if subject.ext_exchange.is_some() {
            return Err(OAuth2Error::InvalidRequest(
                "the subject token is already the product of a cross-domain exchange; \
                 exchanges do not compose"
                    .into(),
            ));
        }

        // Cross-tenant is `invalid_grant`, not a distinct error: a caller
        // learning that their token is valid SOMEWHERE ELSE is a
        // tenant-enumeration signal.
        if subject.tenant_id != tenant_id.to_string() {
            return Err(OAuth2Error::InvalidGrant(
                "subject token is not valid".into(),
            ));
        }

        // An RPT carries the permissions of one UMA grant, not a sign-in, so it
        // does not authorize an exchange in its user's name.
        if subject.is_rpt() {
            return Err(OAuth2Error::InvalidGrant(
                "subject token is not valid".into(),
            ));
        }

        // Wave-5 review F2 (the N3 rule): the signature and `exp` alone would
        // let a logged-out or locked user's unexpired token buy a new one. A
        // user subject must name a live session of an account that may act,
        // and the exchanged token names that session, so it ends with it.
        let subject_read = std::time::Instant::now();
        let subject_session = self
            .live_principal_session(tenant_id, &client.client_id, "subject", &subject, origin)
            .await?;

        // No unbounded re-exchange. A token already carrying a full `act`
        // chain cannot be exchanged again — otherwise the chain, and the
        // token, grows one re-exchange at a time.
        if let Some(act) = subject.act.as_ref()
            && act.depth() >= MAX_ACT_CHAIN_DEPTH
        {
            return Err(OAuth2Error::InvalidRequest(format!(
                "subject token already names {MAX_ACT_CHAIN_DEPTH} actors; \
                 it cannot be exchanged again"
            )));
        }

        // --- delegation or impersonation ------------------------------------
        let (kind, actor_sub) = match req.actor_token.as_deref() {
            Some(actor_token) => {
                match req.actor_token_type.as_deref() {
                    Some(t) if t == TOKEN_TYPE_ACCESS_TOKEN => {}
                    _ => {
                        return Err(OAuth2Error::InvalidRequest(
                            "actor_token_type must be supplied and must be an access token".into(),
                        ));
                    }
                }
                let actor = decode_access_token(actor_token, &self.auth_config)
                    .map_err(|_| OAuth2Error::InvalidGrant("actor token is not valid".into()))?;
                // As for the subject: an RPT is nobody's sign-in.
                if actor.tenant_id != tenant_id.to_string() || actor.is_rpt() {
                    return Err(OAuth2Error::InvalidGrant("actor token is not valid".into()));
                }
                // #518 — the actor is a party the exchanging client can show
                // it *is*: a token issued to that client. Any other same-tenant
                // token is somebody else's, and naming it in `act` would let
                // the client attribute the delegation to that party. RFC 8693
                // §2.2.2: an actor token "unacceptable based on policy" is
                // `invalid_request`.
                if actor_token_client(&actor) != Some(client.client_id.as_str()) {
                    return Err(OAuth2Error::InvalidRequest(
                        "actor_token was not issued to the exchanging client".into(),
                    ));
                }
                // F2: a user actor (a code-grant token of this client) is held
                // to the same rule as a user subject.
                self.live_principal_session(tenant_id, &client.client_id, "actor", &actor, origin)
                    .await?;
                (ExchangeKind::Delegation, Some(actor.sub))
            }
            None => {
                // Impersonation. The resulting token records no actor — only
                // `client_id` and `axiam_exchanged` (#819) say an exchange
                // produced it, not who acted — so it is off unless the
                // client was explicitly granted it — and a client without the
                // grant is REFUSED rather than silently downgraded to
                // delegation, which would hand back a token that is not the
                // one they asked for.
                if !client_may_impersonate(client) {
                    return Err(OAuth2Error::UnauthorizedClient(
                        "impersonation requires the may_impersonate grant; \
                         supply an actor_token to delegate instead"
                            .into(),
                    ));
                }
                (ExchangeKind::Impersonation, None)
            }
        };

        // --- scopes ----------------------------------------------------------
        let subject_scopes: Vec<String> = subject
            .scope
            .as_deref()
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        let requested =
            parse_scopes(req.scope.as_deref()).unwrap_or_else(|| subject_scopes.clone());
        let granted = narrow_scopes(&requested, &subject_scopes, &client.scopes)?;

        // --- audience ---------------------------------------------------------
        let target = match (req.audience.as_deref(), req.resource.as_deref()) {
            (Some(a), Some(r)) if a != r => {
                return Err(OAuth2Error::InvalidRequest(
                    "audience and resource disagree; supply one or make them equal".into(),
                ));
            }
            (Some(a), _) => Some(a),
            (None, Some(r)) => Some(r),
            (None, None) => None,
        };
        let audience = match target {
            Some(t) => {
                // An unconstrained `aud` would let a service mint tokens
                // addressed at systems it has no relationship with — the mesh
                // equivalent of an open redirect. The client's registered URIs
                // are its declared relationships.
                //
                // T21.3 / D2: the allow-list is `client.allowed_resources`,
                // in union with the `client.redirect_uris` SEC-089 recorded,
                // for one deprecation release. `client_may_address` carries
                // the whole rule and the warning; the same call is made at
                // the X4 external-exchange site further down this file, and
                // the two must keep sharing one function rather than two
                // copies of a condition.
                if !client_may_address(client, t) {
                    return Err(OAuth2Error::InvalidTarget(format!(
                        "'{t}' is not a registered target for this client"
                    )));
                }
                t.to_owned()
            }
            // Inherit. `aud` is optional on pre-Phase-4 tokens, which
            // `decode_access_token` treats as user tokens.
            None => subject.aud.clone().unwrap_or_else(|| AUD_USER.to_string()),
        };

        // --- lifetime ----------------------------------------------------------
        let now = Utc::now().timestamp();
        let subject_remaining = subject.exp - now;
        if subject_remaining <= 0 {
            return Err(OAuth2Error::InvalidGrant(
                "subject token has expired".into(),
            ));
        }
        // Never outlives its subject. Without this an exchange launders
        // lifetime: hold a token for thirty seconds, exchange it, hold the
        // result for the full access-token lifetime.
        let lifetime = subject_remaining.min(self.lifetime_ceiling(tenant_id).await);
        let expires_at = now + lifetime;

        // --- issue --------------------------------------------------------------
        let tenant = self
            .tenant_repo
            .get_by_id(tenant_id)
            .await
            .map_err(|e| OAuth2Error::ServerError(e.to_string()))?;
        // SA-13 (N16, D-3): the tenant is in hand; a suspended one issues
        // nothing (the client's authentication refused it already).
        if !axiam_core::models::tenant::tenant_accepts_principals(&tenant) {
            return Err(OAuth2Error::TenantSuspended);
        }

        let act = actor_sub.as_ref().map(|actor| ActClaim {
            sub: actor.clone(),
            act: subject.act.clone().map(Box::new),
        });

        // The subject kind is carried through UNCHANGED, including when the
        // target is the machine audience (SEC-088).
        //
        // An earlier revision rewrote it to `OAuth2Client` whenever
        // `audience == AUD_M2M`, while `sub` stayed the subject's own id. That
        // produced the one combination the extractor contract says cannot
        // occur — see `AuthenticatedServiceAccount::subject` in
        // `axiam-api-rest`, which documents `sub_kind = oauth2_client` as
        // meaning `sub` IS an OAuth2 client id (`oa_…`). A user UUID wearing
        // that label is a type confusion aimed squarely at whoever writes the
        // first consumer of that extractor.
        //
        // The audience change is the real and intended effect of narrowing a
        // user token for a machine API. Relabelling the *subject* to match the
        // audience answers a different question, and answers it wrongly: who
        // the principal is did not change. A consumer that needs to know the
        // token arrived by exchange has `act` and the audit record, which the
        // impersonation path already relies on as its only evidence.
        // SA-18 (N15) — `roles` survives only if the narrowing kept the scope.
        let roles = self
            .exchanged_roles(tenant_id, &subject.sub, subject.sub_kind, &granted)
            .await?;
        // X1 / SB-18 (N17, D-3) — an exchange mints an access token, so
        // `token.pre_issue` runs, with the subject the token is for and the
        // scopes it carries. Last before the mint, so a veto leaves nothing
        // behind.
        let ext = crate::token::run_pre_issue_gate(
            &self.reactor_gate,
            tenant_id,
            &subject.sub,
            pre_issue_subject_kind(subject.sub_kind),
            &client.client_id,
            &granted,
            origin.client_ip_recorded().as_deref(),
        )
        .await?;
        // #1112: the reactors can take seconds. A user's exchanged token ends
        // with the session, but a service account's gets an `iat` later than a
        // rotation of the secret in the meantime, so the subject is asked again.
        if subject.sub_kind == SubjectKind::ServiceAccount
            && subject_read.elapsed() >= axiam_auth::machine::ACCOUNT_READ_VALID_FOR
        {
            self.live_principal_session(tenant_id, &client.client_id, "subject", &subject, origin)
                .await?;
        }
        let access_token = exchanged_token_spec(
            &subject.sub,
            subject.sub_kind,
            tenant_id,
            tenant.organization_id,
            &granted,
            Uuid::new_v4().to_string(),
            &audience,
            expires_at,
            act,
            // Same-domain: no foreign provenance to record.
            None,
            cnf.clone(),
            // RFC 9068 §2.2 (#819): the client that ran the exchange. Never
            // read as "issued to" by `actor_token_client`.
            &client.client_id,
        )
        // F2: the subject's session, so the exchanged token ends with it
        // (introspection and REST admission read `sid`). `None` for a
        // client's or service account's subject, which names no session.
        .session(subject_session)
        .roles(roles)
        .ext(ext)
        .issue(&self.minting_config(issuer))
        .map_err(|e| OAuth2Error::ServerError(e.to_string()))?;

        Ok(ExchangeOutcome {
            response: TokenExchangeResponse {
                access_token,
                issued_token_type: TOKEN_TYPE_ACCESS_TOKEN.to_string(),
                // RFC 9449 §5: a DPoP-bound token is announced as such.
                // Certificate-bound tokens stay `Bearer` (RFC 8705 leaves the
                // HTTP scheme alone), so this is `Bearer` for every client
                // that did not ask for DPoP binding.
                token_type: crate::dpop::token_type_for(cnf.as_ref()),
                expires_in: lifetime as u64,
                scope: Some(granted.join(" ")),
                // No refresh token, ever. One would let the holder outlive the
                // subject token indefinitely — the lifetime cap above,
                // defeated. Re-run the exchange.
            },
            kind,
            subject: subject.sub,
            actor: actor_sub,
            granted_scopes: granted,
            audience,
            external: None,
        })
    }

    /// X4 — the external branch of [`Self::exchange`].
    ///
    /// Separate function, not a `match` arm, because it shares almost nothing
    /// with the internal path: the subject is resolved by a different
    /// authority, the scopes come from a different source, and the answer to
    /// "what may this token do" is decided by the RBAC engine rather than by
    /// another token. Splicing the two would produce a function where every
    /// line needs a "…but not on the external path" qualifier, which is the
    /// shape mistakes hide in.
    ///
    /// The **order** of the checks below is the design doc's §"Validation
    /// pipeline" and is normative.
    async fn exchange_external(
        &self,
        tenant_id: Uuid,
        client: &OAuth2Client,
        req: TokenExchangeRequest,
        cnf: Option<axiam_auth::token::CnfClaim>,
        issuer: Option<&str>,
        origin: &ExchangeOrigin,
    ) -> Result<ExchangeOutcome, OAuth2Error> {
        // Not configured ⇒ the external path does not exist. Deliberately the
        // same answer as "no provider trusts this issuer": whether a
        // deployment has X4 wired in at all is not something an authenticated
        // client needs to distinguish from a provider it did not configure.
        let (Some(resolver), Some(authority)) = (
            self.external_resolver.as_ref(),
            self.scope_authority.as_ref(),
        ) else {
            return Err(OAuth2Error::InvalidGrant(ISSUER_NOT_TRUSTED.into()));
        };

        // Delegation across a trust boundary needs a second trust decision —
        // "may this actor act for a subject *this IdP* vouched for" — that X4
        // does not make. Refused before the token is verified so the answer
        // does not depend on whether the subject token happened to be good.
        if req.actor_token.is_some() || req.actor_token_type.is_some() {
            return Err(OAuth2Error::InvalidRequest(
                "actor_token is not supported for subject tokens from external \
                 issuers in v1"
                    .into(),
            ));
        }

        let mut external = match resolver
            .resolve(tenant_id, &client.client_id, &req.subject_token)
            .await
        {
            Ok(external) => external,
            Err(e) => return Err(self.refuse_external(e, origin).await),
        };

        let tenant = self
            .tenant_repo
            .get_by_id(tenant_id)
            .await
            .map_err(|e| OAuth2Error::ServerError(e.to_string()))?;
        // SA-13 (N16, D-3): the tenant is in hand; a suspended one issues
        // nothing (the client's authentication refused it already).
        if !axiam_core::models::tenant::tenant_accepts_principals(&tenant) {
            return Err(OAuth2Error::TenantSuspended);
        }

        // H-153, PC-1: a subject with no account yet is judged before it gets
        // one, on `user.pre_create` and `login.post_auth`, so a veto, or a
        // `fail_closed` reactor that times out, leaves nothing behind.
        let mut newly_provisioned = false;
        let mut sign_in_allowed = false;
        if !external.account_exists {
            let new_account = NewAccountGate::new(
                Arc::clone(&self.reactor_gate),
                tenant.organization_id,
                origin.ip_address.clone(),
                origin.user_agent.clone(),
            )
            .with_client_ip_unverified(origin.client_ip_recorded());
            let account = match resolver.provision(tenant_id, &external, &new_account).await {
                Ok(account) => account,
                Err(e) => return Err(self.refuse_external(e, origin).await),
            };
            // Another request may have provisioned the identity while the
            // reactors were deciding. The verdict was about an account that then
            // never came to exist, so the one that does is judged below.
            sign_in_allowed = account.newly_provisioned;
            newly_provisioned = account.newly_provisioned;
            external.user_id = account.user_id;
            external.username = account.username;
            external.mfa_enabled = account.mfa_enabled;
        }

        // --- scopes: four gates, and the partner's token is not one of them --
        //
        // `candidate_scopes` is what an AXIAM admin agreed this provider's
        // assertions may map onto. It is not what the user holds, and it is
        // certainly not what the partner said — deny-by-default mapping has
        // already dropped everything unmapped.
        let requested_explicitly = req.scope.is_some();
        let requested =
            parse_scopes(req.scope.as_deref()).unwrap_or_else(|| external.candidate_scopes.clone());

        // Gate 1 + 2: the map's output and the exchanging client's ceiling.
        // Reusing `narrow_scopes` is deliberate — the client-ceiling rule that
        // stops a low-privilege service minting an admin token is exactly the
        // same rule here, and a second implementation of it would be a second
        // thing to keep correct.
        let mapped_and_registered = if requested_explicitly {
            narrow_scopes(&requested, &external.candidate_scopes, &client.scopes)?
        } else {
            // The default drops rather than refuses — see the design doc. A
            // provider's `scope_map` is written for a provider, not a user, so
            // a no-`scope` call that refused on the first name the caller
            // could not have would fail for everyone but the most privileged
            // user in the tenant.
            let kept: Vec<String> = requested
                .into_iter()
                .filter(|s| external.candidate_scopes.contains(s) && client.scopes.contains(s))
                .collect();
            if kept.is_empty() {
                return Err(OAuth2Error::InvalidScope(
                    "no scope this provider maps to is registered for this client".into(),
                ));
            }
            kept
        };

        // Gate 3: the RBAC engine, at mint time. Deny-override (B1) applies —
        // see the authority's implementation. This is the check that makes an
        // external token evidence of authentication rather than a grant of
        // authorization: without it, an admin's `scope_map` would be an
        // authority in its own right and every user the provider vouches for
        // would hold the same scopes.
        let held = authority
            .held_scopes(tenant_id, external.user_id, &mapped_and_registered)
            .await
            .map_err(OAuth2Error::ServerError)?;

        let granted: Vec<String> = if requested_explicitly {
            if let Some(missing) = mapped_and_registered.iter().find(|s| !held.contains(s)) {
                return Err(OAuth2Error::InvalidScope(format!(
                    "the resolved user does not hold scope '{missing}'"
                )));
            }
            mapped_and_registered
        } else {
            mapped_and_registered
                .into_iter()
                .filter(|s| held.contains(s))
                .collect()
        };
        if granted.is_empty() {
            return Err(OAuth2Error::InvalidScope(
                "the exchange would grant no scopes at all".into(),
            ));
        }

        // --- audience --------------------------------------------------------
        //
        // B3's rule, with one change that matters: when the request names no
        // target the issued token gets AXIAM's own user audience. It never
        // inherits the external token's `aud`, which names the *partner's*
        // resource server and would be meaningless here — or, worse,
        // coincidentally meaningful.
        let target = match (req.audience.as_deref(), req.resource.as_deref()) {
            (Some(a), Some(r)) if a != r => {
                return Err(OAuth2Error::InvalidRequest(
                    "audience and resource disagree; supply one or make them equal".into(),
                ));
            }
            (Some(a), _) => Some(a),
            (None, Some(r)) => Some(r),
            (None, None) => None,
        };
        let audience = match target {
            Some(t) => {
                // T21.3 / D2: the same rule as the same-domain exchange path
                // above, through the same function, which is what stops the
                // two coming apart — they did not share one before, and
                // SEC-089's note had to ask a future author to keep them in
                // step by hand.
                if !client_may_address(client, t) {
                    return Err(OAuth2Error::InvalidTarget(format!(
                        "'{t}' is not a registered target for this client"
                    )));
                }
                t.to_owned()
            }
            None => AUD_USER.to_string(),
        };

        // --- lifetime ---------------------------------------------------------
        let now = Utc::now().timestamp();
        let subject_remaining = external.subject_exp - now;
        if subject_remaining <= 0 {
            return Err(OAuth2Error::InvalidGrant(
                "subject token has expired".into(),
            ));
        }
        let mut lifetime = subject_remaining.min(self.lifetime_ceiling(tenant_id).await);
        if let Some(provider_max) = external.max_lifetime_secs {
            lifetime = lifetime.min(provider_max);
        }
        if lifetime <= 0 {
            return Err(OAuth2Error::InvalidGrant(
                "subject token has expired".into(),
            ));
        }

        // --- issue --------------------------------------------------------------
        // The sign-in gate, for a subject whose account existed already.
        if !sign_in_allowed {
            self.external_sign_in_verdict(&tenant, client, &external, origin)
                .await?;
        }
        // ... and `token.pre_issue`, the hook every grant that mints an access
        // token goes through.
        let ext = crate::token::run_pre_issue_gate(
            &self.reactor_gate,
            tenant_id,
            &external.user_id.to_string(),
            "user",
            &client.client_id,
            &granted,
            origin.client_ip_recorded().as_deref(),
        )
        .await?;

        // SA-18 (N15) — the resolved local user's roles, when `roles` was
        // granted.
        let roles = crate::roles_claim::roles_claim(
            self.role_source.as_ref(),
            tenant_id,
            crate::roles_claim::RolesSubject::Principal(external.user_id),
            &granted,
        )
        .await?;

        // H-092: spent last, after everything that can refuse the exchange, so
        // a refused one does not burn the token; and before a token exists, so
        // of two concurrent exchanges only one is issued.
        if let Some(token) = &external.single_use {
            resolver
                .consume(tenant_id, &external.issuer, token)
                .await
                .map_err(external_refusal)?;
        }
        let access_token = exchanged_token_spec(
            &external.user_id.to_string(),
            // The subject is an AXIAM user — resolved through the federation
            // link, which is what a federated login resolves through too.
            SubjectKind::User,
            tenant_id,
            tenant.organization_id,
            &granted,
            Uuid::new_v4().to_string(),
            &audience,
            now + lifetime,
            // No `act`: nobody acted *for* the user. The IdP asserted that the
            // user authenticated, which is a different statement, and the one
            // `ext_exchange` records.
            None,
            Some(ExtExchangeClaim {
                iss: external.issuer.clone(),
            }),
            cnf.clone(),
            // RFC 9068 §2.2 (#819): the client that ran the exchange. Never
            // read as "issued to" by `actor_token_client`.
            &client.client_id,
        )
        .roles(roles)
        .ext(ext)
        .issue(&self.minting_config(issuer))
        .map_err(|e| OAuth2Error::ServerError(e.to_string()))?;

        Ok(ExchangeOutcome {
            response: TokenExchangeResponse {
                access_token,
                issued_token_type: TOKEN_TYPE_ACCESS_TOKEN.to_string(),
                // SEC-096, as on the same-domain path above.
                token_type: crate::dpop::token_type_for(cnf.as_ref()),
                expires_in: lifetime as u64,
                scope: Some(granted.join(" ")),
            },
            kind: ExchangeKind::External,
            subject: external.user_id.to_string(),
            actor: None,
            granted_scopes: granted,
            audience,
            external: Some(ExternalProvenance {
                issuer: external.issuer,
                provider_id: external.provider_id,
                provider_name: external.provider_name,
                external_subject: external.external_subject,
                newly_provisioned,
            }),
        })
    }

    /// X1 / SB-18 (N17, D-3) — `login.post_auth` on the external exchange.
    ///
    /// The partner's token is the credential and the resolved user is who it
    /// signs in, so this is a sign-in door: the event fires after the
    /// credentials verify (the partner's signature, audience and age, and the
    /// link) and before an account is provisioned (H-153) or a token exists. It
    /// is the same verdict function the SAML, OIDC, passkey and native-grant
    /// doors use (SEC-095), so a `require_mfa` this one-round-trip grant cannot
    /// perform is refused rather than dropped. A veto is the generic
    /// `invalid_grant` the partner-token refusals already are, so it tells the
    /// caller nothing a bad token would not.
    async fn external_sign_in_verdict(
        &self,
        tenant: &axiam_core::models::tenant::Tenant,
        client: &OAuth2Client,
        external: &ResolvedExternalSubject,
        origin: &ExchangeOrigin,
    ) -> Result<(), OAuth2Error> {
        axiam_auth::service::federated_login_post_auth_verdict(
            &self.reactor_gate,
            tenant.id,
            tenant.organization_id,
            external.user_id,
            &external.username,
            external.mfa_enabled,
            origin.ip_address.as_deref(),
            origin.user_agent.as_deref(),
            &axiam_auth::service::LoginPostAuthExtra {
                client_ip_unverified: origin.client_ip_recorded(),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| {
            tracing::info!(
                target: "axiam::audit",
                event = "oauth2.token_exchange.reactor_refused",
                tenant_id = %tenant.id,
                client_id = %client.client_id,
                user_id = %external.user_id,
                account_exists = external.account_exists,
                client_ip_unverified =
                    self.client_ip_logged(origin.client_ip_unverified.as_ref()),
                error = %e,
                "external token exchange refused by a login.post_auth reactor"
            );
            OAuth2Error::InvalidGrant("subject token is not valid".into())
        })
    }
}

/// The wire answer to an external subject's refusal.
fn external_refusal(e: ExternalSubjectRejection) -> OAuth2Error {
    match e {
        ExternalSubjectRejection::IssuerNotTrusted => {
            OAuth2Error::InvalidGrant(ISSUER_NOT_TRUSTED.into())
        }
        // The precise reason is not for the wire: which of a dozen checks
        // refused a token is a map of our validation order, drawn one request
        // at a time.
        ExternalSubjectRejection::Rejected(_) | ExternalSubjectRejection::AccountRefused(_) => {
            OAuth2Error::InvalidGrant("subject token is not valid".into())
        }
        ExternalSubjectRejection::Server(m) => OAuth2Error::ServerError(m),
    }
}

/// The one X4 refusal given a distinguishable description.
///
/// The exchanging client is an authenticated confidential client of this
/// tenant, not an anonymous prober: telling it that an issuer it named is not
/// configured leaks nothing it could not get by asking the admin, and without
/// it an SDK cannot tell "fix your trust configuration" from "fix your token".
/// Pinned as a constant because the SDK contract's §15 addendum quotes it.
pub const ISSUER_NOT_TRUSTED: &str =
    "the subject token's issuer is not configured for token exchange";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stated_client_ip_is_one_address_recorded_canonically() {
        for (stated, recorded) in [
            ("203.0.113.9", "203.0.113.9"),
            ("2001:DB8:0:0:0:0:0:9", "2001:db8::9"),
            ("::ffff:203.0.113.9", "203.0.113.9"),
            ("10.0.0.7", "10.0.0.7"),
            ("::1", "::1"),
            ("0000:0000:0000:0000:0000:ffff:203.000.113.009", ""),
            ("0000:0000:0000:0000:0000:ffff:203.0.113.9", "203.0.113.9"),
        ] {
            let parsed = UnverifiedClientIp::parse(stated).map(|ip| ip.as_recorded());
            assert_eq!(parsed.unwrap_or_default(), recorded, "{stated}");
        }
        for refused in [
            "",
            " ",
            "203.0.113.9:443",
            "[2001:db8::9]",
            "[2001:db8::9]:443",
            "fe80::1%eth0",
            "203.0.113.9, 10.0.0.7",
            "203.0.113.9 ",
            "203.0.113.0/24",
            "localhost",
            "unknown",
            // 46 characters, one more than the longest address.
            "00000:0000:0000:0000:0000:ffff:255.255.255.255",
        ] {
            let refusal = UnverifiedClientIp::parse(refused).expect_err(refused);
            assert_eq!(refusal.error_code(), "invalid_request", "{refused}");
            assert!(
                refusal
                    .to_string()
                    .contains("axiam_client_ip is not a valid IP address"),
                "{refusal}"
            );
        }
    }
    use axiam_core::models::oauth2_client::AuthnRequestParamsMode;

    /// F4-W1-04 (#823) — hand-built actor claims for the fail-closed arms of
    /// [`actor_token_client`]: a token naming `oa_exchanger` as its client,
    /// with no `axiam_exchanged` marker, plus whatever `extra` adds.
    fn actor_claims(extra: serde_json::Value) -> AccessTokenClaims {
        let mut claims = serde_json::json!({
            "sub": "00000000-0000-4000-8000-000000000001",
            "tenant_id": "00000000-0000-4000-8000-000000000002",
            "org_id": "00000000-0000-4000-8000-000000000003",
            "iss": "https://axiam.test",
            "iat": 1_700_000_000,
            "exp": 1_700_000_900,
            "jti": "f4w104",
            "aud": AUD_USER,
            "client_id": "oa_exchanger",
        });
        let (Some(base), Some(extra)) = (claims.as_object_mut(), extra.as_object()) else {
            panic!("both are JSON objects");
        };
        base.extend(extra.clone());
        serde_json::from_value(claims).expect("the hand-built claims deserialize")
    }

    /// The control: with no marker, `act` or `ext_exchange`, the `client_id`
    /// claim is the answer.
    #[test]
    fn f4w104_a_plain_client_bound_token_names_its_client() {
        let claims = actor_claims(serde_json::json!({}));
        assert!(claims.axiam_exchanged.is_none());
        assert_eq!(actor_token_client(&claims), Some("oa_exchanger"));
    }

    /// An exchanged token that lost its marker but carries `act` (a B3
    /// delegation shape) is still never an actor, even for the client it
    /// names.
    #[test]
    fn f4w104_an_unmarked_token_with_act_is_never_an_actor() {
        let claims = actor_claims(serde_json::json!({ "act": { "sub": "oa_exchanger" } }));
        assert!(claims.axiam_exchanged.is_none() && claims.act.is_some());
        assert_eq!(actor_token_client(&claims), None);
    }

    /// Likewise an unmarked token carrying `ext_exchange` (the X4 shape).
    #[test]
    fn f4w104_an_unmarked_token_with_ext_exchange_is_never_an_actor() {
        let claims = actor_claims(serde_json::json!({
            "ext_exchange": { "iss": "https://partner.example" }
        }));
        assert!(claims.axiam_exchanged.is_none() && claims.ext_exchange.is_some());
        assert_eq!(actor_token_client(&claims), None);
    }

    /// And the marker alone is enough, with neither of the other two.
    #[test]
    fn f4w104_the_marker_alone_refuses_the_actor() {
        let claims = actor_claims(serde_json::json!({ "axiam_exchanged": true }));
        assert!(claims.act.is_none() && claims.ext_exchange.is_none());
        assert_eq!(actor_token_client(&claims), None);
    }

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn narrowing_keeps_only_what_all_three_sets_hold() {
        let granted = narrow_scopes(
            &v(&["read", "write"]),
            &v(&["read", "write", "admin"]),
            &v(&["read", "write", "delete"]),
        )
        .unwrap();
        assert_eq!(granted, v(&["read", "write"]));
    }

    #[test]
    fn a_scope_the_subject_lacks_is_refused_not_dropped() {
        let err = narrow_scopes(
            &v(&["read", "admin"]),
            &v(&["read"]),
            &v(&["read", "admin"]),
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "invalid_scope");
        assert!(
            err.error_description().contains("admin"),
            "the error should name the offending scope: {err}"
        );
    }

    #[test]
    fn the_clients_own_ceiling_bounds_a_broader_subject_token() {
        // The headline case: a low-privilege service holding an admin's token
        // must not be able to mint an admin token.
        let err = narrow_scopes(&v(&["admin"]), &v(&["admin", "read"]), &v(&["read"])).unwrap_err();
        assert_eq!(err.error_code(), "invalid_scope");
        assert!(err.error_description().contains("client"));
    }

    #[test]
    fn an_empty_result_is_an_error_rather_than_a_scopeless_token() {
        let err = narrow_scopes(&[], &v(&["read"]), &v(&["read"])).unwrap_err();
        assert_eq!(err.error_code(), "invalid_scope");
    }

    #[test]
    fn duplicate_requested_scopes_collapse() {
        let granted = narrow_scopes(&v(&["read", "read"]), &v(&["read"]), &v(&["read"])).unwrap();
        assert_eq!(granted, v(&["read"]));
    }

    /// The property the whole feature exists to preserve, over every
    /// combination of three scope sets: whatever comes out is a subset of all
    /// three inputs. Exhaustive rather than randomised — the universe is four
    /// scopes, so every case can simply be enumerated.
    #[test]
    fn granted_is_always_a_subset_of_all_three_inputs() {
        let universe = ["a", "b", "c", "d"];
        let subsets: Vec<Vec<String>> = (0u8..16)
            .map(|mask| {
                universe
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| mask & (1 << i) != 0)
                    .map(|(_, s)| (*s).to_string())
                    .collect()
            })
            .collect();

        for requested in &subsets {
            for subject in &subsets {
                for client in &subsets {
                    match narrow_scopes(requested, subject, client) {
                        Ok(granted) => {
                            assert!(!granted.is_empty(), "an Ok result is never empty");
                            for s in &granted {
                                assert!(requested.contains(s), "widened past requested");
                                assert!(subject.contains(s), "widened past the subject token");
                                assert!(client.contains(s), "widened past the client");
                            }
                        }
                        Err(e) => assert_eq!(e.error_code(), "invalid_scope"),
                    }
                }
            }
        }
    }

    #[test]
    fn act_chain_depth_counts_every_actor() {
        let one = ActClaim {
            sub: "a".into(),
            act: None,
        };
        assert_eq!(one.depth(), 1);
        let two = ActClaim {
            sub: "b".into(),
            act: Some(Box::new(one)),
        };
        assert_eq!(two.depth(), 2);
        let three = ActClaim {
            sub: "c".into(),
            act: Some(Box::new(two)),
        };
        assert_eq!(three.depth(), MAX_ACT_CHAIN_DEPTH);
    }

    #[test]
    fn impersonation_is_off_unless_the_grant_is_present() {
        let mut client = OAuth2Client {
            id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            client_id: "oa_x".into(),
            client_secret_hash: String::new(),
            name: "svc".into(),
            redirect_uris: vec![],
            grant_types: vec![TOKEN_EXCHANGE_GRANT_TYPE.into()],
            scopes: v(&["read"]),
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            require_par: false,
            profile: axiam_core::models::oauth2_client::ClientProfile::Standard,
            token_endpoint_auth_method:
                axiam_core::models::oauth2_client::ClientAuthMethod::ClientSecretPost,
            tls_client_auth_subject_dn: None,
            tls_client_auth_san_dns: None,
            tls_client_auth_san_uri: None,
            self_signed_tls_client_auth_thumbprints: vec![],
            tls_client_certificate_bound_access_tokens: false,
            jwks: None,
            jwks_uri: None,
            dpop_bound_access_tokens: false,
            dpop_require_nonce: false,
            authn_request_params: AuthnRequestParamsMode::Ignore,
            browser_sso: false,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            allowed_resources: Vec::new(),
            managed_by: axiam_core::models::oauth2_client::ManagedBy::Admin,
            registered_with_initial_access_token: false,
            last_authorized_at: None,
            ciba: Default::default(),
            default_idp: None,
            id_token_signed_response_alg: None,
        };
        assert!(
            !client_may_impersonate(&client),
            "a client registered only for the exchange grant must not impersonate"
        );
        client.grant_types.push(MAY_IMPERSONATE_GRANT.into());
        assert!(client_may_impersonate(&client));
    }

    // =================================================================
    // X4 — the external branch
    // =================================================================

    mod external {
        use super::*;
        use crate::jwt_forgeries;
        use axiam_core::error::AxiamResult;
        use axiam_core::models::tenant::{CreateTenant, Tenant, TenantStatus, UpdateTenant};
        use axiam_core::repository::{PaginatedResult, Pagination};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        // ---- collaborators ------------------------------------------

        #[derive(Clone)]
        struct StubTenantRepo {
            org_id: Uuid,
        }

        impl TenantRepository for StubTenantRepo {
            async fn get_organization_tenant(
                &self,
                _organization_id: uuid::Uuid,
            ) -> axiam_core::error::AxiamResult<Tenant> {
                unimplemented!("this stub has no organization scope")
            }

            async fn create(&self, _input: CreateTenant) -> AxiamResult<Tenant> {
                unimplemented!()
            }
            async fn get_by_id(&self, id: Uuid) -> AxiamResult<Tenant> {
                Ok(Tenant {
                    kind: axiam_core::models::tenant::TenantKind::Standard,
                    id,
                    organization_id: self.org_id,
                    name: "t".into(),
                    slug: "t".into(),
                    status: TenantStatus::Active,
                    metadata: serde_json::json!({}),
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                })
            }
            async fn get_by_slug(&self, _o: Uuid, _s: &str) -> AxiamResult<Tenant> {
                unimplemented!()
            }
            async fn update(&self, _id: Uuid, _i: UpdateTenant) -> AxiamResult<Tenant> {
                unimplemented!()
            }
            async fn delete(&self, _id: Uuid) -> AxiamResult<()> {
                unimplemented!()
            }
            async fn list_by_organization(
                &self,
                _o: Uuid,
                _p: Pagination,
            ) -> AxiamResult<PaginatedResult<Tenant>> {
                unimplemented!()
            }
        }

        struct StubResolver {
            outcome: Result<ResolvedExternalSubject, ExternalSubjectRejection>,
            called: AtomicBool,
        }

        impl StubResolver {
            fn ok(subject: ResolvedExternalSubject) -> Arc<Self> {
                Arc::new(Self {
                    outcome: Ok(subject),
                    called: AtomicBool::new(false),
                })
            }
            fn err(e: ExternalSubjectRejection) -> Arc<Self> {
                Arc::new(Self {
                    outcome: Err(e),
                    called: AtomicBool::new(false),
                })
            }
        }

        impl ExternalSubjectResolver for StubResolver {
            fn resolve<'a>(
                &'a self,
                _tenant_id: Uuid,
                _client_id: &'a str,
                _subject_token: &'a str,
            ) -> Pin<
                Box<
                    dyn Future<Output = Result<ResolvedExternalSubject, ExternalSubjectRejection>>
                        + Send
                        + 'a,
                >,
            > {
                self.called.store(true, Ordering::SeqCst);
                let outcome = self.outcome.clone();
                Box::pin(async move { outcome })
            }

            fn provision<'a>(
                &'a self,
                _tenant_id: Uuid,
                _subject: &'a ResolvedExternalSubject,
                _new_account: &'a NewAccountGate,
            ) -> Pin<
                Box<
                    dyn Future<Output = Result<ProvisionedAccount, ExternalSubjectRejection>>
                        + Send
                        + 'a,
                >,
            > {
                unreachable!("every stubbed subject has an account")
            }

            fn consume<'a>(
                &'a self,
                _tenant_id: Uuid,
                _issuer: &'a str,
                _token: &'a SubjectTokenUse,
            ) -> Pin<Box<dyn Future<Output = Result<(), ExternalSubjectRejection>> + Send + 'a>>
            {
                unreachable!("no stubbed provider is single-use")
            }
        }

        /// An authority that holds exactly the scopes it was told to.
        ///
        /// Mirrors the real contract deliberately — a **filter**, never a
        /// source. A stub that could return a name it was not given would let
        /// a test pass that the real port makes impossible.
        struct StubAuthority(Vec<String>);

        impl SubjectScopeAuthority for StubAuthority {
            fn held_scopes<'a>(
                &'a self,
                _tenant_id: Uuid,
                _subject_id: Uuid,
                candidates: &'a [String],
            ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>>
            {
                let held: Vec<String> = candidates
                    .iter()
                    .filter(|c| self.0.contains(c))
                    .cloned()
                    .collect();
                Box::pin(async move { Ok(held) })
            }
        }

        // ---- fixtures ------------------------------------------------

        const EXT_ISS: &str = "https://partner.example";

        fn auth_config() -> AuthConfig {
            let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
            AuthConfig {
                jwt_private_key_pem: kp.serialize_pem(),
                jwt_public_key_pem: kp.public_key_pem(),
                access_token_lifetime_secs: 900,
                jwt_issuer: "axiam-test".into(),
                oauth2_issuer_url: "https://id.axiam.test".into(),
                sso_spa_origins: Vec::new(),
                ..AuthConfig::default()
            }
        }

        fn subject(candidates: &[&str]) -> ResolvedExternalSubject {
            ResolvedExternalSubject {
                issuer: EXT_ISS.into(),
                provider_id: Uuid::new_v4(),
                provider_name: "PartnerIdP".into(),
                external_subject: "partner-user-1".into(),
                subject_claim: None,
                user_id: Uuid::new_v4(),
                username: "partner-user".into(),
                mfa_enabled: false,
                account_exists: true,
                candidate_scopes: candidates.iter().map(|s| (*s).to_string()).collect(),
                subject_exp: Utc::now().timestamp() + 600,
                max_lifetime_secs: None,
                single_use: None,
            }
        }

        fn client(scopes: &[&str]) -> OAuth2Client {
            OAuth2Client {
                id: Uuid::new_v4(),
                tenant_id: Uuid::new_v4(),
                client_id: "oa_gateway".into(),
                client_secret_hash: String::new(),
                name: "gateway".into(),
                redirect_uris: vec![],
                grant_types: vec![TOKEN_EXCHANGE_GRANT_TYPE.into()],
                scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
                post_logout_redirect_uris: Vec::new(),
                backchannel_logout_uri: None,
                require_par: false,
                profile: axiam_core::models::oauth2_client::ClientProfile::Standard,
                token_endpoint_auth_method:
                    axiam_core::models::oauth2_client::ClientAuthMethod::ClientSecretPost,
                tls_client_auth_subject_dn: None,
                tls_client_auth_san_dns: None,
                tls_client_auth_san_uri: None,
                self_signed_tls_client_auth_thumbprints: vec![],
                tls_client_certificate_bound_access_tokens: false,
                jwks: None,
                jwks_uri: None,
                dpop_bound_access_tokens: false,
                dpop_require_nonce: false,
                authn_request_params: AuthnRequestParamsMode::Ignore,
                browser_sso: false,
                created_at: Utc::now(),
                updated_at: Utc::now(),
                allowed_resources: Vec::new(),
                managed_by: axiam_core::models::oauth2_client::ManagedBy::Admin,
                registered_with_initial_access_token: false,
                last_authorized_at: None,
                ciba: Default::default(),
                default_idp: None,
                id_token_signed_response_alg: None,
            }
        }

        /// A syntactically well-formed JWT whose payload names `iss`.
        ///
        /// Never verified by anything in these tests — the resolver is stubbed
        /// — so the signature segment is a placeholder. What it exercises is
        /// the *routing* decision, which is the only thing the unverified
        /// payload is allowed to influence.
        fn foreign_token(iss: &str) -> String {
            use base64::Engine;
            let b64 = |v: &serde_json::Value| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(serde_json::to_vec(v).unwrap())
            };
            format!(
                "{}.{}.{}",
                b64(&serde_json::json!({ "alg": "RS256", "typ": "at+jwt" })),
                b64(&serde_json::json!({ "iss": iss, "sub": "partner-user-1" })),
                "c2ln"
            )
        }

        fn service(
            cfg: &AuthConfig,
            resolver: Arc<dyn ExternalSubjectResolver>,
            authority: Arc<dyn SubjectScopeAuthority>,
        ) -> TokenExchangeService<StubTenantRepo> {
            TokenExchangeService::new(
                StubTenantRepo {
                    org_id: Uuid::new_v4(),
                },
                cfg.clone(),
                900,
            )
            .with_external_subjects(resolver, authority)
            .with_subject_liveness(Arc::new(LiveSubjects))
        }

        /// Every session live and every principal active (wave-5 review
        /// F2): these tests are about the external path and the actor rule,
        /// which a user subject reaches only past the liveness check.
        struct LiveSubjects;

        impl SubjectLiveness for LiveSubjects {
            fn session_is_live<'a>(
                &'a self,
                _tenant_id: Uuid,
                _session_id: Uuid,
                _user_id: Uuid,
            ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
                Box::pin(async { true })
            }

            fn account<'a>(
                &'a self,
                tenant_id: Uuid,
                user_id: Uuid,
            ) -> Pin<
                Box<dyn Future<Output = AxiamResult<axiam_core::models::user::User>> + Send + 'a>,
            > {
                let now = chrono::Utc::now();
                let user = axiam_core::models::user::User {
                    id: user_id,
                    tenant_id,
                    username: "u".into(),
                    email: "u@example.test".into(),
                    // Not a credential: an unusable placeholder generated per run.
                    password_hash: Uuid::new_v4().to_string(),
                    status: axiam_core::models::user::UserStatus::Active,
                    mfa_enabled: false,
                    mfa_secret: None,
                    totp_last_used_step: None,
                    failed_login_attempts: 0,
                    last_failed_login_at: None,
                    locked_until: None,
                    password_failures: 0,
                    email_verified_at: None,
                    email_provenance: None,
                    deletion_pending: false,
                    scheduled_purge_at: None,
                    phone_number: None,
                    phone_number_verified_at: None,
                    address: None,
                    directory_external_id: None,
                    credential_changed_at: None,
                    credential_version: 0,
                    metadata: serde_json::json!({}),
                    created_at: now,
                    updated_at: now,
                };
                Box::pin(async move { Ok(user) })
            }

            fn machine<'a>(
                &'a self,
                _tenant_id: Uuid,
                _principal: TokenPrincipal<'a>,
            ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
                Box::pin(async { Ok(()) })
            }
        }

        fn request(token: String, scope: Option<&str>) -> TokenExchangeRequest {
            TokenExchangeRequest {
                subject_token: token,
                subject_token_type: TOKEN_TYPE_JWT.into(),
                requested_token_type: None,
                actor_token: None,
                actor_token_type: None,
                scope: scope.map(str::to_owned),
                audience: None,
                resource: None,
            }
        }

        // ---- the happy path, and what it proves ----------------------

        #[tokio::test]
        async fn a_trusted_partner_token_mints_a_narrowed_axiam_token() {
            let cfg = auth_config();
            let subj = subject(&["read:orders"]);
            let user_id = subj.user_id;
            let svc = service(
                &cfg,
                StubResolver::ok(subj),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );

            let outcome = svc
                .exchange(
                    Uuid::new_v4(),
                    &client(&["read:orders", "write:orders"]),
                    request(foreign_token(EXT_ISS), None),
                    None,
                )
                .await
                .expect("a fully-permitted exchange must succeed");

            assert_eq!(outcome.kind, ExchangeKind::External);
            assert_eq!(outcome.granted_scopes, vec!["read:orders".to_string()]);
            assert_eq!(outcome.subject, user_id.to_string());
            assert_eq!(
                outcome.external.as_ref().unwrap().issuer,
                EXT_ISS,
                "the audit record must name the foreign issuer"
            );

            let claims = decode_access_token(&outcome.response.access_token, &cfg).unwrap();
            assert_eq!(
                claims.ext_exchange.map(|e| e.iss),
                Some(EXT_ISS.to_string()),
                "the issued token must carry its provenance"
            );
            assert!(
                claims.act.is_none(),
                "nobody acted FOR the user; the IdP asserted the user authenticated"
            );
            assert_eq!(claims.sub, user_id.to_string());
        }

        /// The headline invariant: the partner's token never widens anything.
        /// A scope the map produces but the engine refuses does not come out.
        #[tokio::test]
        async fn the_engine_bounds_the_result_even_when_the_map_is_generous() {
            let cfg = auth_config();
            let svc = service(
                &cfg,
                StubResolver::ok(subject(&["read:orders", "admin"])),
                // The user holds `read:orders` and nothing else.
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );

            let outcome = svc
                .exchange(
                    Uuid::new_v4(),
                    &client(&["read:orders", "admin"]),
                    request(foreign_token(EXT_ISS), None),
                    None,
                )
                .await
                .unwrap();

            assert_eq!(
                outcome.granted_scopes,
                vec!["read:orders".to_string()],
                "an admin-configured scope_map is not an authority; the engine is"
            );
        }

        #[tokio::test]
        async fn an_explicitly_requested_scope_the_user_lacks_is_refused_not_dropped() {
            let cfg = auth_config();
            let svc = service(
                &cfg,
                StubResolver::ok(subject(&["read:orders", "admin"])),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );

            let err = svc
                .exchange(
                    Uuid::new_v4(),
                    &client(&["read:orders", "admin"]),
                    request(foreign_token(EXT_ISS), Some("read:orders admin")),
                    None,
                )
                .await
                .unwrap_err();

            assert_eq!(err.error_code(), "invalid_scope");
            assert!(
                err.error_description().contains("admin"),
                "the error must name the offending scope: {err}"
            );
        }

        /// SEC-096. The exchanging client's own confirmation claim reaches
        /// the issued token, and the response announces `DPoP` for it.
        ///
        /// Before SEC-096 the token-exchange grant `return`ed from
        /// `handlers::token` above `dpop_from_request`, so no proof was ever
        /// verified on this path and `issue_exchanged_token` had no `cnf`
        /// parameter to give one to: a `cnf.jkt`-bound token could be
        /// exchanged for a plain bearer token with the same subject and a
        /// subset of the same scopes.
        #[tokio::test]
        async fn an_exchange_carries_the_exchanging_clients_binding() {
            let cfg = auth_config();
            let svc = service(
                &cfg,
                StubResolver::ok(subject(&["read:orders"])),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );

            let jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";
            let outcome = svc
                .exchange(
                    Uuid::new_v4(),
                    &client(&["read:orders"]),
                    request(foreign_token(EXT_ISS), None),
                    Some(axiam_auth::token::CnfClaim::from_dpop_thumbprint(jkt)),
                )
                .await
                .expect("a fully-permitted exchange must succeed");

            assert_eq!(
                outcome.response.token_type, "DPoP",
                "RFC 9449 §5: a DPoP-bound token is announced as such"
            );
            let claims = decode_access_token(&outcome.response.access_token, &cfg).unwrap();
            assert_eq!(
                claims
                    .cnf
                    .as_ref()
                    .and_then(axiam_auth::token::CnfClaim::dpop_thumbprint),
                Some(jkt),
                "the exchanged token must be sender-constrained to the exchanging \
                 client's key, not laundered into a bearer token"
            );
        }

        /// The same property in the other direction: a client that registered
        /// no binding gets byte-for-byte what it got before SEC-096.
        #[tokio::test]
        async fn an_unbound_exchange_is_unchanged_by_sec_096() {
            let cfg = auth_config();
            let svc = service(
                &cfg,
                StubResolver::ok(subject(&["read:orders"])),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );

            let outcome = svc
                .exchange(
                    Uuid::new_v4(),
                    &client(&["read:orders"]),
                    request(foreign_token(EXT_ISS), None),
                    None,
                )
                .await
                .unwrap();

            assert_eq!(outcome.response.token_type, "Bearer");
            assert!(
                decode_access_token(&outcome.response.access_token, &cfg)
                    .unwrap()
                    .cnf
                    .is_none()
            );
        }

        #[tokio::test]
        async fn the_exchanging_clients_own_ceiling_still_applies() {
            let cfg = auth_config();
            let svc = service(
                &cfg,
                StubResolver::ok(subject(&["admin"])),
                Arc::new(StubAuthority(vec!["admin".into()])),
            );

            // Everything else says yes; the client is not registered for it.
            let err = svc
                .exchange(
                    Uuid::new_v4(),
                    &client(&["read:orders"]),
                    request(foreign_token(EXT_ISS), Some("admin")),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.error_code(), "invalid_scope");
        }

        #[tokio::test]
        async fn an_unmapped_partner_token_yields_no_token_at_all() {
            let cfg = auth_config();
            let svc = service(
                &cfg,
                StubResolver::ok(subject(&[])),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );

            let err = svc
                .exchange(
                    Uuid::new_v4(),
                    &client(&["read:orders"]),
                    request(foreign_token(EXT_ISS), None),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.error_code(), "invalid_scope");
        }

        // ---- routing --------------------------------------------------

        /// A deployment that never wired X4 in cannot accept a foreign token,
        /// whatever a provider row says — and answers the same way as "no
        /// provider trusts this issuer".
        #[tokio::test]
        async fn without_the_external_collaborators_a_foreign_token_is_untrusted() {
            let cfg = auth_config();
            let svc = TokenExchangeService::new(
                StubTenantRepo {
                    org_id: Uuid::new_v4(),
                },
                cfg.clone(),
                900,
            );

            let err = svc
                .exchange(
                    Uuid::new_v4(),
                    &client(&["read:orders"]),
                    request(foreign_token(EXT_ISS), None),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.error_code(), "invalid_grant");
            assert_eq!(err.error_description(), ISSUER_NOT_TRUSTED);
        }

        #[tokio::test]
        async fn an_untrusted_issuer_says_so_distinguishably() {
            let cfg = auth_config();
            let svc = service(
                &cfg,
                StubResolver::err(ExternalSubjectRejection::IssuerNotTrusted),
                Arc::new(StubAuthority(vec![])),
            );

            let err = svc
                .exchange(
                    Uuid::new_v4(),
                    &client(&["read:orders"]),
                    request(foreign_token("https://nobody.example"), None),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.error_description(), ISSUER_NOT_TRUSTED);
        }

        /// Every *other* refusal is generic: which of a dozen checks refused a
        /// token is a map of our validation order, drawn one request at a time.
        #[tokio::test]
        async fn every_other_rejection_reason_stays_off_the_wire() {
            let cfg = auth_config();
            let svc = service(
                &cfg,
                StubResolver::err(ExternalSubjectRejection::Rejected(
                    "signature is invalid".into(),
                )),
                Arc::new(StubAuthority(vec![])),
            );

            let err = svc
                .exchange(
                    Uuid::new_v4(),
                    &client(&["read:orders"]),
                    request(foreign_token(EXT_ISS), None),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.error_code(), "invalid_grant");
            assert_eq!(err.error_description(), "subject token is not valid");
            assert!(!err.error_description().contains("signature"));
        }

        /// A token claiming AXIAM's own issuer takes the internal path, where
        /// it faces AXIAM's signing key — the routing claim is unverified, and
        /// choosing a branch is all it can do.
        #[tokio::test]
        async fn a_token_claiming_our_issuer_is_verified_against_our_key() {
            let cfg = auth_config();
            let resolver = StubResolver::ok(subject(&["read:orders"]));
            let svc = service(
                &cfg,
                resolver.clone(),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );

            let mut req = request(foreign_token(cfg.effective_issuer()), None);
            req.subject_token_type = TOKEN_TYPE_ACCESS_TOKEN.into();
            let err = svc
                .exchange(Uuid::new_v4(), &client(&["read:orders"]), req, None)
                .await
                .unwrap_err();

            assert_eq!(err.error_code(), "invalid_grant");
            assert!(
                !resolver.called.load(Ordering::SeqCst),
                "a token claiming our issuer must never reach the external resolver"
            );
        }

        // ---- the invariants X4 exists to hold ------------------------

        #[tokio::test]
        async fn an_actor_token_is_refused_across_a_trust_boundary() {
            let cfg = auth_config();
            let resolver = StubResolver::ok(subject(&["read:orders"]));
            let svc = service(
                &cfg,
                resolver.clone(),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );

            let mut req = request(foreign_token(EXT_ISS), None);
            req.actor_token = Some("whatever".into());
            req.actor_token_type = Some(TOKEN_TYPE_ACCESS_TOKEN.into());

            let err = svc
                .exchange(Uuid::new_v4(), &client(&["read:orders"]), req, None)
                .await
                .unwrap_err();
            assert_eq!(err.error_code(), "invalid_request");
            assert!(
                !resolver.called.load(Ordering::SeqCst),
                "refused before the token is verified, so the answer cannot \
                 depend on whether the subject token happened to be good"
            );
        }

        #[tokio::test]
        async fn refresh_and_id_subject_token_types_are_refused_by_name() {
            let cfg = auth_config();
            let svc = service(
                &cfg,
                StubResolver::ok(subject(&["read:orders"])),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );

            for (ty, needle) in [
                (TOKEN_TYPE_REFRESH_TOKEN, "re-authentication"),
                (TOKEN_TYPE_ID_TOKEN, "asserts a login"),
            ] {
                let mut req = request(foreign_token(EXT_ISS), None);
                req.subject_token_type = ty.into();
                let err = svc
                    .exchange(Uuid::new_v4(), &client(&["read:orders"]), req, None)
                    .await
                    .unwrap_err();
                assert_eq!(err.error_code(), "invalid_request");
                assert!(
                    err.error_description().contains(needle),
                    "{ty} should be refused by name, got: {err}"
                );
            }
        }

        /// The transitivity ban, in the direction only this crate can test:
        /// an AXIAM token that itself came from a cross-domain exchange cannot
        /// buy another one.
        #[tokio::test]
        async fn a_token_minted_by_an_external_exchange_cannot_be_exchanged_again() {
            let cfg = auth_config();
            let svc = service(
                &cfg,
                StubResolver::ok(subject(&["read:orders"])),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );

            let first = svc
                .exchange(
                    Uuid::new_v4(),
                    &client(&["read:orders"]),
                    request(foreign_token(EXT_ISS), None),
                    None,
                )
                .await
                .unwrap();

            // Present the result back as a subject token — same issuer as us,
            // so it takes the internal path and is cryptographically valid.
            let mut req = request(first.response.access_token, None);
            req.subject_token_type = TOKEN_TYPE_ACCESS_TOKEN.into();
            let err = svc
                .exchange(Uuid::new_v4(), &client(&["read:orders"]), req, None)
                .await
                .unwrap_err();

            assert_eq!(err.error_code(), "invalid_request");
            assert!(
                err.error_description().contains("do not compose"),
                "got: {err}"
            );
        }

        /// G-D (#819): the X4 token names the exchanging client in RFC 9068's
        /// `client_id` and carries the `axiam_exchanged` marker.
        #[tokio::test]
        async fn an_external_exchange_names_the_exchanging_client_and_is_marked() {
            let cfg = auth_config();
            let svc = service(
                &cfg,
                StubResolver::ok(subject(&["read:orders"])),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );
            let outcome = svc
                .exchange(
                    Uuid::new_v4(),
                    &client(&["read:orders"]),
                    request(foreign_token(EXT_ISS), None),
                    None,
                )
                .await
                .unwrap();
            let claims = decode_access_token(&outcome.response.access_token, &cfg).unwrap();
            assert_eq!(claims.client_id.as_deref(), Some("oa_gateway"));
            assert_eq!(claims.axiam_exchanged, Some(true));
        }

        /// G-D (#819) and #518 (D-5): the actor-token rule accepts only a token
        /// the exchanging client can show was *issued to it*. An X4 token now
        /// carries that client's `client_id`, but the client only had to hold
        /// a partner's token to get it, so presenting it as the `actor_token`
        /// — by the very client it names — is refused exactly as a foreign
        /// token is. Otherwise the partner-asserted user would land in `act`,
        /// and cross-domain trust would compose through the actor position.
        #[tokio::test]
        async fn an_external_exchange_result_is_refused_as_its_own_clients_actor_token() {
            let cfg = auth_config();
            let tenant = Uuid::new_v4();
            let svc = service(
                &cfg,
                StubResolver::ok(subject(&["read:orders"])),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );
            let gateway = client(&["read:orders"]);
            let first = svc
                .exchange(
                    tenant,
                    &gateway,
                    request(foreign_token(EXT_ISS), None),
                    None,
                )
                .await
                .unwrap();

            let subject_token = axiam_auth::token::issue_access_token(
                Uuid::new_v4(),
                tenant,
                Uuid::new_v4(),
                &["read:orders".to_string()],
                &cfg,
                Uuid::new_v4().to_string(),
                AUD_USER,
            )
            .unwrap();
            let mut req = request(subject_token, None);
            req.subject_token_type = TOKEN_TYPE_ACCESS_TOKEN.into();
            req.actor_token = Some(first.response.access_token);
            req.actor_token_type = Some(TOKEN_TYPE_ACCESS_TOKEN.into());

            let err = svc.exchange(tenant, &gateway, req, None).await.unwrap_err();
            assert_eq!(err.error_code(), "invalid_request");
            assert_eq!(
                err.error_description(),
                "actor_token was not issued to the exchanging client"
            );
        }

        /// #1109 — AXIAM's own tokens, as subject and as actor: the signature is
        /// checked under the algorithm of the key, whichever key is active.
        #[tokio::test]
        async fn no_forged_own_token_is_exchanged() {
            use jwt_forgeries::{ed25519, forgeries, p384};
            let (ed, ec) = (ed25519(), p384());
            for (active, second) in [(&ed, &ec), (&ec, &ed)] {
                let cfg = AuthConfig {
                    jwt_private_key_pem: active.0.clone(),
                    jwt_public_key_pem: active.1.clone(),
                    jwt_second_private_key_pem: second.0.clone(),
                    jwt_second_public_key_pem: second.1.clone(),
                    ..auth_config()
                };
                let second_kid = crate::oidc::build_jwks(&cfg.keyring().unwrap(), Utc::now()).keys
                    [1]
                .kid
                .clone();
                let svc = service(
                    &cfg,
                    StubResolver::ok(subject(&["read:orders"])),
                    Arc::new(StubAuthority(vec!["read:orders".into()])),
                );
                let (tenant, mut gateway) = (Uuid::new_v4(), client(&["read:orders"]));
                gateway.grant_types.push(MAY_IMPERSONATE_GRANT.into());
                let own = axiam_auth::token::issue_access_token(
                    Uuid::new_v4(),
                    tenant,
                    Uuid::new_v4(),
                    &["read:orders".to_string()],
                    &cfg,
                    Uuid::new_v4().to_string(),
                    AUD_USER,
                )
                .unwrap();
                let exchange = |subject: String| {
                    let mut req = request(subject, None);
                    req.subject_token_type = TOKEN_TYPE_ACCESS_TOKEN.into();
                    svc.exchange(tenant, &gateway, req, None)
                };
                let issued = exchange(own.clone()).await.expect("a genuine token");
                let actor = issued.response.access_token;
                let acting = |actor: String| {
                    let mut req = request(own.clone(), None);
                    req.subject_token_type = TOKEN_TYPE_ACCESS_TOKEN.into();
                    req.actor_token = Some(actor);
                    req.actor_token_type = Some(TOKEN_TYPE_ACCESS_TOKEN.into());
                    svc.exchange(tenant, &gateway, req, None)
                };
                for (what, forged) in forgeries(&own, active, second, &second_kid) {
                    let err = exchange(forged).await.expect_err(&what);
                    assert_eq!(err.error_code(), "invalid_grant", "{what}");
                }
                // What a genuine actor token is refused for is not its signature.
                let genuine = acting(actor.clone())
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string());
                for (what, forged) in forgeries(&actor, active, second, &second_kid) {
                    let err = acting(forged).await.map(|_| ()).expect_err(&what);
                    assert_ne!(genuine, Err(err.to_string()), "{what}");
                }
            }
        }

        #[tokio::test]
        async fn the_issued_token_never_outlives_the_partners_token() {
            let cfg = auth_config();
            let mut subj = subject(&["read:orders"]);
            // The partner's token has 30 seconds left; the server-wide cap is
            // 900. Without the min(), an exchange would launder lifetime.
            subj.subject_exp = Utc::now().timestamp() + 30;
            let svc = service(
                &cfg,
                StubResolver::ok(subj),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );

            let outcome = svc
                .exchange(
                    Uuid::new_v4(),
                    &client(&["read:orders"]),
                    request(foreign_token(EXT_ISS), None),
                    None,
                )
                .await
                .unwrap();
            assert!(
                outcome.response.expires_in <= 30,
                "expires_in was {}",
                outcome.response.expires_in
            );
        }

        #[tokio::test]
        async fn a_per_provider_lifetime_ceiling_is_honoured() {
            let cfg = auth_config();
            let mut subj = subject(&["read:orders"]);
            subj.max_lifetime_secs = Some(60);
            let svc = service(
                &cfg,
                StubResolver::ok(subj),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );

            let outcome = svc
                .exchange(
                    Uuid::new_v4(),
                    &client(&["read:orders"]),
                    request(foreign_token(EXT_ISS), None),
                    None,
                )
                .await
                .unwrap();
            assert!(outcome.response.expires_in <= 60);
        }

        #[tokio::test]
        async fn an_expired_partner_token_buys_nothing() {
            let cfg = auth_config();
            let mut subj = subject(&["read:orders"]);
            subj.subject_exp = Utc::now().timestamp() - 1;
            let svc = service(
                &cfg,
                StubResolver::ok(subj),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );

            let err = svc
                .exchange(
                    Uuid::new_v4(),
                    &client(&["read:orders"]),
                    request(foreign_token(EXT_ISS), None),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.error_code(), "invalid_grant");
        }

        /// The issued `aud` is AXIAM's, never the partner's — the external
        /// token's audience names *their* resource server.
        #[tokio::test]
        async fn the_partners_audience_is_never_inherited() {
            let cfg = auth_config();
            let svc = service(
                &cfg,
                StubResolver::ok(subject(&["read:orders"])),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );

            let outcome = svc
                .exchange(
                    Uuid::new_v4(),
                    &client(&["read:orders"]),
                    request(foreign_token(EXT_ISS), None),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(outcome.audience, AUD_USER);
        }

        #[tokio::test]
        async fn an_unregistered_audience_is_invalid_target() {
            let cfg = auth_config();
            let svc = service(
                &cfg,
                StubResolver::ok(subject(&["read:orders"])),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );

            let mut req = request(foreign_token(EXT_ISS), None);
            req.audience = Some("https://not-registered.example".into());
            let err = svc
                .exchange(Uuid::new_v4(), &client(&["read:orders"]), req, None)
                .await
                .unwrap_err();
            assert_eq!(err.error_code(), "invalid_target");
        }

        #[tokio::test]
        async fn a_client_without_the_exchange_grant_gets_nowhere_near_the_resolver() {
            let cfg = auth_config();
            let resolver = StubResolver::ok(subject(&["read:orders"]));
            let svc = service(
                &cfg,
                resolver.clone(),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );

            let mut c = client(&["read:orders"]);
            c.grant_types.clear();
            let err = svc
                .exchange(
                    Uuid::new_v4(),
                    &c,
                    request(foreign_token(EXT_ISS), None),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.error_code(), "unauthorized_client");
            assert!(!resolver.called.load(Ordering::SeqCst));
        }

        /// `may_impersonate` is deliberately NOT the gate here — the evidence
        /// is a trusted IdP's signed assertion, not the client's own say-so.
        #[tokio::test]
        async fn the_external_path_does_not_require_the_impersonation_grant() {
            let cfg = auth_config();
            let svc = service(
                &cfg,
                StubResolver::ok(subject(&["read:orders"])),
                Arc::new(StubAuthority(vec!["read:orders".into()])),
            );

            let c = client(&["read:orders"]);
            assert!(!client_may_impersonate(&c));
            assert!(
                svc.exchange(
                    Uuid::new_v4(),
                    &c,
                    request(foreign_token(EXT_ISS), None),
                    None
                )
                .await
                .is_ok()
            );
        }

        /// Exhaustive over the three gates the request itself does not set:
        /// whatever comes out is a subset of every one of them. The single
        /// most valuable test in the feature, mirroring B3's own property test
        /// one layer up.
        #[tokio::test]
        async fn granted_is_always_a_subset_of_map_client_and_engine() {
            let universe = ["a", "b", "c"];
            let subsets: Vec<Vec<String>> = (0u8..8)
                .map(|mask| {
                    universe
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| mask & (1 << i) != 0)
                        .map(|(_, s)| (*s).to_string())
                        .collect()
                })
                .collect();
            let cfg = auth_config();

            for candidates in &subsets {
                for client_scopes in &subsets {
                    for held in &subsets {
                        let mut subj = subject(&[]);
                        subj.candidate_scopes = candidates.clone();
                        let svc = service(
                            &cfg,
                            StubResolver::ok(subj),
                            Arc::new(StubAuthority(held.clone())),
                        );
                        let mut c = client(&[]);
                        c.scopes = client_scopes.clone();

                        match svc
                            .exchange(
                                Uuid::new_v4(),
                                &c,
                                request(foreign_token(EXT_ISS), None),
                                None,
                            )
                            .await
                        {
                            Ok(outcome) => {
                                assert!(!outcome.granted_scopes.is_empty());
                                for s in &outcome.granted_scopes {
                                    assert!(candidates.contains(s), "escaped the scope map");
                                    assert!(client_scopes.contains(s), "escaped the client");
                                    assert!(held.contains(s), "escaped the engine");
                                }
                            }
                            Err(e) => assert_eq!(e.error_code(), "invalid_scope"),
                        }
                    }
                }
            }
        }
    }
}
