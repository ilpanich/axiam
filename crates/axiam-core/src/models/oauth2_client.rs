//! OAuth2 client domain model.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::session::Amr;

/// A JWS algorithm AXIAM can sign its own tokens with (#1109).
///
/// What a client may register as `id_token_signed_response_alg`, and what a key
/// of the deployment signs: Ed25519 keys sign [`Self::EdDsa`], P-384 keys
/// [`Self::Es384`], and neither the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
pub enum TokenSigningAlg {
    /// Ed25519 (RFC 8037).
    #[serde(rename = "EdDSA")]
    EdDsa,
    /// ECDSA on P-384 with SHA-384 (RFC 7518 §3.4).
    #[serde(rename = "ES384")]
    Es384,
}

impl TokenSigningAlg {
    /// Every algorithm.
    pub const ALL: [Self; 2] = [Self::EdDsa, Self::Es384];

    /// The JOSE spelling, on the wire and in storage.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
            Self::Es384 => "ES384",
        }
    }

    /// Parse the JOSE spelling, exactly (JOSE names are case-sensitive).
    #[must_use]
    pub fn from_wire(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|alg| alg.as_str() == raw)
    }
}

impl std::fmt::Display for TokenSigningAlg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which security posture a client is registered under (X5.1).
///
/// This is the FAPI "one switch". FAPI 2.0 is not a single feature but a
/// bundle of constraints — mandatory PAR, mandatory PKCE with `S256`,
/// mandatory strong client authentication, mandatory sender-constrained
/// tokens, and a refusal of every relaxation the base specs permit. Encoding
/// them as one profile rather than a dozen independent booleans means an
/// operator cannot register a client that is *nearly* FAPI, and a reviewer
/// can answer "is this client financial-grade?" by reading one field.
///
/// The same philosophy as the rate-limit postures: ordinary clients see no
/// behaviour change at all, because [`Standard`](Self::Standard) is the serde
/// default and every row written before schema v38 decodes to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ClientProfile {
    /// Everything AXIAM did before X5. No added requirements.
    #[default]
    Standard,
    /// FAPI 2.0 Security Profile (Final). See [`ClientProfile`] for what the
    /// switch turns on, and `axiam_oauth2::fapi` for where each constraint is
    /// enforced.
    Fapi2,
}

impl ClientProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Fapi2 => "fapi2",
        }
    }

    /// Parse a stored/wire value. `None` for anything unrecognised — a caller
    /// must fail closed rather than silently degrade an unknown profile to
    /// `Standard`, which would turn a typo into a downgrade.
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "standard" => Some(Self::Standard),
            "fapi2" => Some(Self::Fapi2),
            _ => None,
        }
    }

    /// Whether this profile demands FAPI 2.0's constraint bundle.
    pub const fn is_fapi2(self) -> bool {
        matches!(self, Self::Fapi2)
    }
}

/// Whether this client's authorization requests may carry OpenID Connect's
/// authentication-request parameters, or whether they are ignored (X7.1).
///
/// The bundle this governs is `prompt`, `max_age`, `acr_values`, `claims`,
/// `id_token_hint`, `login_hint`, `display`, `ui_locales` and
/// `claims_locales`. It is **one** field rather than nine booleans for the
/// same reason [`ClientProfile`] is one field rather than a dozen: a client
/// that honours `max_age` but ignores `prompt=none` is not "mostly
/// conformant", it is a client a relying party cannot reason about.
///
/// [`Ignore`](Self::Ignore) is the serde default and is exactly what AXIAM has
/// always done — unknown authorization-request parameters are dropped by the
/// query deserialiser and never reach a decision. Every row written before
/// schema v54 therefore decodes to the behaviour it already had.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum AuthnRequestParamsMode {
    /// Drop them, as every AXIAM client has always done.
    #[default]
    Ignore,
    /// Act on them. Refused for [`ClientProfile::Fapi2`] rows at both the
    /// registration and the request-time gate — see `axiam_oauth2::fapi`.
    Honour,
}

impl AuthnRequestParamsMode {
    /// The stored/wire spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::Honour => "honour",
        }
    }

    /// Parse a stored/wire value. `None` for anything unrecognised — see
    /// [`ClientProfile::from_wire`] for why this does not default. Here the
    /// stakes run the other way round (an unknown value degrading to `Honour`
    /// would act on parameters nobody opted into), which is the same argument
    /// for refusing rather than guessing.
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ignore" => Some(Self::Ignore),
            "honour" => Some(Self::Honour),
            _ => None,
        }
    }

    /// Whether this client opted into the bundle.
    pub const fn is_honour(self) -> bool {
        matches!(self, Self::Honour)
    }
}

/// How many confidential clients hold a given grant, and in how many live
/// tenants (the boot-time device-grant warning, R110W3-02).
///
/// Counts only. It names no client and no tenant: it feeds a log line, and a
/// client id or a tenant name has no business in one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ConfidentialGrantCount {
    /// Confidential clients that hold the grant, across every live tenant.
    pub clients: u64,
    /// Live tenants that hold at least one such client.
    pub tenants: u64,
}

/// Who created a client registration (D5, T21.4).
///
/// The discriminator that separates a registration an administrator made from
/// one that arrived over an open endpoint. Three things read it and each would
/// otherwise have to infer provenance from something that is not provenance:
///
/// * `axiam_oauth2::fapi` refuses a FAPI profile on anything but
///   [`Admin`](Self::Admin) (I5) — a client nobody vetted cannot be
///   financial-grade;
/// * the authorization endpoint forces a consent hop for every other value
///   (D4) — an unrelated party gets a question put to the end user, whatever
///   scopes it asked for;
/// * the T21.4 sweeper deletes only [`Dcr`](Self::Dcr) rows, so an
///   administrator's client is never swept however long it sits unused.
///
/// [`Admin`](Self::Admin) is the serde default and therefore what every row
/// written before T21.4 decodes to, which is the truth: they were all created
/// through `POST /oauth2-clients` by somebody holding
/// `oauth2_clients:create`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ManagedBy {
    /// Created through the authenticated admin API. Every client that existed
    /// before T21.4.
    #[default]
    Admin,
    /// Created through `POST /oauth2/register` (RFC 7591 dynamic client
    /// registration).
    Dcr,
    /// Materialised from a Client ID Metadata Document (T5). Defined here
    /// rather than added later so that the column, its `assert` and the
    /// gates that read it land in one migration; nothing writes this value in
    /// T21.4.
    Cimd,
}

impl ManagedBy {
    /// The stored/wire spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Dcr => "dcr",
            Self::Cimd => "cimd",
        }
    }

    /// Parse a stored/wire value. `None` for anything unrecognised — see
    /// [`ClientProfile::from_wire`]. Failing closed matters more here than
    /// anywhere else in this file: an unknown value degrading to `Admin` would
    /// hand a self-registered client the consent exemption and the FAPI
    /// eligibility of one an administrator created.
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "admin" => Some(Self::Admin),
            "dcr" => Some(Self::Dcr),
            "cimd" => Some(Self::Cimd),
            _ => None,
        }
    }

    /// Whether this registration came from outside — a party AXIAM's operator
    /// did not vet.
    ///
    /// Asked as one question rather than compared against two variants,
    /// because every gate wants the same answer and a third external
    /// mechanism must not need a third call site edited.
    pub const fn is_external(self) -> bool {
        !matches!(self, Self::Admin)
    }
}

impl std::fmt::Display for ManagedBy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a client proves its identity at the token endpoint (RFC 8705 §2,
/// OIDC Core §9 naming).
///
/// Only the methods AXIAM actually implements are representable. `None` — the
/// public-client value — was deliberately absent until T21.2: adding it before
/// the rest of the server understood one would have let an operator register a
/// client whose authentication is silently skipped. The server understands one
/// now (`token.rs`'s `authenticate_client_credential` has an arm that accepts
/// *no* credential and refuses a presented one, the authorization endpoint
/// derives its PKCE requirement from this enum, and the admin API refuses the
/// method alongside any grant or binding that contradicts it), so the variant
/// exists — and only that arm may ever treat a missing credential as success.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMethod {
    /// The shared secret in the request body (RFC 6749 §2.3.1). AXIAM's
    /// historical and default method.
    #[default]
    ClientSecretPost,
    /// The same shared secret, presented in the `Authorization: Basic` header
    /// (RFC 6749 §2.3.1) instead of the request body.
    ///
    /// # Why a second spelling of one credential exists
    ///
    /// It is the *default* client-authentication variant of the OpenID
    /// Foundation's Basic OP certification plan — 37 of its 38 modules use it
    /// — so a server that refuses it cannot be certified, however many
    /// stronger methods it offers. Accepting it was escalated to the
    /// maintainer rather than assumed, and answered yes on 2026-09-07
    /// (`claude_dev/basic-op-gap-plan.md` §10 decision A).
    ///
    /// # Why it is not the recommended one
    ///
    /// The credential is identical; only the channel differs, and the header
    /// channel is the one reverse proxies, load balancers and APM agents log
    /// by default. That is why AXIAM's own SDKs are forbidden from sending it
    /// (`sdks/CONTRACT.md` §5 rule 3) and why [`Self::ClientSecretPost`]
    /// remains the default: this variant exists for third-party relying
    /// parties that can speak nothing else.
    ///
    /// `is_strong()` is false, so FAPI 2.0 refuses it at registration and
    /// again at request time with no new gate code.
    ClientSecretBasic,
    /// PKI-based mutual TLS (RFC 8705 §2.1): the client presents a
    /// certificate issued by a CA the deployment's mTLS listener trusts, and
    /// AXIAM matches the *registered* expected subject DN or SAN against the
    /// certificate rustls already verified during the handshake.
    TlsClientAuth,
    /// Self-signed mutual TLS (RFC 8705 §2.2): the certificate chains to
    /// nothing, so the *certificate itself* is the registered credential —
    /// matched by its SHA-256 thumbprint.
    SelfSignedTlsClientAuth,
    /// Asymmetric client assertion (RFC 7523 §2.2, OIDC Core §9) — X5.1's
    /// second client-authentication family.
    ///
    /// The client signs a short-lived JWT with a private key whose public half
    /// AXIAM holds, either inline in [`OAuth2Client::jwks`] or published at
    /// [`OAuth2Client::jwks_uri`], and posts it as `client_assertion`. Unlike
    /// the mTLS methods this needs no transport-level cooperation at all,
    /// which is the whole reason FAPI 2.0 permits it: a client behind a
    /// TLS-terminating load balancer it does not control can still
    /// authenticate strongly.
    PrivateKeyJwt,
    /// No client authentication at all (RFC 6749 §2.1 "public client", OIDC
    /// Core §9 wire value `none`) — T21.2.
    ///
    /// The client holds no credential because it *cannot*: a desktop MCP
    /// client, a CLI, a single-page application and a mobile app all ship
    /// their configuration to the user, so a secret in it is a secret the user
    /// has. RFC 8252 §8.5 and the OAuth 2.0 Security BCP §2.1.1 answer that by
    /// dropping the credential and replacing what it was protecting — the
    /// binding between the authorization request and the token request — with
    /// PKCE, which is why [`Self::is_public`] and the PKCE gates are the same
    /// decision read twice.
    ///
    /// # What this variant is not
    ///
    /// It is not a fallback. A client registered for any other method that
    /// presents no credential stays `invalid_client`; this variant is reached
    /// only by a registration that *named* it (I4). And a client registered
    /// for it that presents a secret anyway is also refused: a credential on a
    /// public client is a misconfiguration, not a bonus, and accepting it
    /// would recreate the OR over two credentials SEC-093 exists to prevent.
    ///
    /// `is_strong()` is false, so FAPI 2.0 refuses it at registration with no
    /// new gate code (I5), exactly as it refuses `client_secret_basic`.
    None,
}

impl ClientAuthMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientSecretPost => "client_secret_post",
            Self::ClientSecretBasic => "client_secret_basic",
            Self::TlsClientAuth => "tls_client_auth",
            Self::SelfSignedTlsClientAuth => "self_signed_tls_client_auth",
            Self::PrivateKeyJwt => "private_key_jwt",
            Self::None => "none",
        }
    }

    /// Parse a stored/wire value. `None` for anything unrecognised — see
    /// [`ClientProfile::from_wire`] for why this does not default.
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "client_secret_post" => Some(Self::ClientSecretPost),
            "client_secret_basic" => Some(Self::ClientSecretBasic),
            "tls_client_auth" => Some(Self::TlsClientAuth),
            "self_signed_tls_client_auth" => Some(Self::SelfSignedTlsClientAuth),
            "private_key_jwt" => Some(Self::PrivateKeyJwt),
            "none" => Some(Self::None),
            _ => None,
        }
    }

    /// Whether this method authenticates with a client certificate rather
    /// than a shared secret.
    pub const fn is_mtls(self) -> bool {
        matches!(self, Self::TlsClientAuth | Self::SelfSignedTlsClientAuth)
    }

    /// Whether this method authenticates with a signed client assertion
    /// (RFC 7523 §2.2).
    pub const fn is_private_key_jwt(self) -> bool {
        matches!(self, Self::PrivateKeyJwt)
    }

    /// Whether this method authenticates the client with **nothing** — the
    /// public-client registration (T21.2).
    ///
    /// Asked rather than `client_secret_hash.is_empty()` inferred. The two
    /// answered the same question until a public client could exist, and only
    /// one of them is a decision an operator took: an empty hash is a *state*,
    /// reachable by a half-finished migration or a hand-edited row, while this
    /// is what the registration says. Every gate that treats a client as
    /// public — the PKCE requirement at authorize and at the token endpoint,
    /// the credential arm, the admin refusals — asks this.
    pub const fn is_public(self) -> bool {
        matches!(self, Self::None)
    }

    /// Whether this method is one of the two client-authentication *families*
    /// FAPI 2.0 §5.3.1.1 permits.
    ///
    /// The distinction the profile actually draws is "proof of possession of a
    /// private key" versus "presentation of a shared secret", not
    /// method-by-method. Expressing it once here is what lets
    /// `axiam_oauth2::fapi` accept either family without enumerating methods at
    /// each call site — the mistake that would let a fourth method be added and
    /// silently fail the gate.
    pub const fn is_strong(self) -> bool {
        self.is_mtls() || self.is_private_key_jwt()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuth2Client {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub client_id: String,
    /// HMAC-SHA256 hashed client secret.
    pub client_secret_hash: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub scopes: Vec<String>,
    /// B5 — allow-list for RP-initiated logout's `post_logout_redirect_uri`.
    ///
    /// Deliberately separate from [`Self::redirect_uris`] rather than a reuse
    /// of it: one list receives an authorization code, the other receives a
    /// browser after a session has ended, and a deployment routinely wants the
    /// second to be a marketing page that must never be a code destination.
    ///
    /// `serde(default)` because rows written before schema v27 have no such
    /// field, and an empty allow-list is the correct reading of a client that
    /// never registered one — it means "no post-logout redirect is permitted",
    /// which is what the endpoint already does for an unrecognised URI.
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    /// B5 — where OIDC Back-Channel Logout tokens are POSTed for this client.
    /// `None` means the client does not participate; it is skipped rather than
    /// retried.
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    /// B5 — refuse a direct authorization request from this client, requiring
    /// it to push its parameters to `/oauth2/par` first (RFC 9126 §5). This is
    /// the per-client switch the FAPI profile turns on.
    #[serde(default)]
    pub require_par: bool,
    /// X5.1 — the FAPI switch. See [`ClientProfile`].
    #[serde(default)]
    pub profile: ClientProfile,
    /// X5.1 — how this client authenticates at the token endpoint.
    ///
    /// `serde(default)` resolves rows written before schema v38 to
    /// `client_secret_post`, which is exactly what they were doing.
    #[serde(default)]
    pub token_endpoint_auth_method: ClientAuthMethod,
    /// RFC 8705 §2.1.2 `tls_client_auth_subject_dn` — the expected subject
    /// distinguished name, in RFC 4514 string form, of the certificate a
    /// `tls_client_auth` client presents.
    ///
    /// RFC 8705 requires that **exactly one** of the `tls_client_auth_*`
    /// metadata parameters be registered, because two would create an
    /// ambiguity about which one authenticates. [`Self::mtls_binding_count`]
    /// is how that invariant is checked at registration time.
    #[serde(default)]
    pub tls_client_auth_subject_dn: Option<String>,
    /// RFC 8705 §2.1.2 `tls_client_auth_san_dns` — the expected dNSName SAN.
    #[serde(default)]
    pub tls_client_auth_san_dns: Option<String>,
    /// RFC 8705 §2.1.2 `tls_client_auth_san_uri` — the expected
    /// uniformResourceIdentifier SAN.
    #[serde(default)]
    pub tls_client_auth_san_uri: Option<String>,
    /// Certificate thumbprints accepted for `self_signed_tls_client_auth`,
    /// as base64url-encoded SHA-256 digests of the DER certificate — the same
    /// `x5t#S256` encoding RFC 8705 §3.1 uses for token binding.
    ///
    /// RFC 8705 §2.2 registers these as certificates inside the client's
    /// `jwks`/`jwks_uri`. AXIAM stores the thumbprint instead: the comparison
    /// the spec ultimately performs on a self-signed certificate is an
    /// equality check against a registered key, and a thumbprint is that
    /// check with no JWKS parser on the authentication path. The trade-off is
    /// recorded in the operator guide — it means AXIAM cannot rotate a
    /// self-signed client's certificate by having the client republish a
    /// `jwks_uri`; the new thumbprint must be registered. A list rather than a
    /// single value so a rotation can overlap.
    #[serde(default)]
    pub self_signed_tls_client_auth_thumbprints: Vec<String>,
    /// RFC 8705 §3.4 `tls_client_certificate_bound_access_tokens` — when set,
    /// tokens issued to this client carry a `cnf.x5t#S256` confirmation claim
    /// naming the certificate presented at the token endpoint, and are
    /// therefore usable only by the holder of that certificate's private key.
    ///
    /// Independent of [`Self::token_endpoint_auth_method`] on purpose: a
    /// client may authenticate with a secret over an mTLS connection and
    /// still want its tokens bound to the certificate it presented. The FAPI
    /// profile requires this to be true; nothing else does.
    #[serde(default)]
    pub tls_client_certificate_bound_access_tokens: bool,
    /// RFC 7591 `jwks` — the client's public key set, inline, as the raw JSON
    /// document.
    ///
    /// Stored as a string rather than a parsed structure so that a key type
    /// AXIAM does not implement round-trips through the database intact
    /// instead of failing to decode the whole client row. Parsing happens on
    /// the authentication path, where a failure is an authentication failure
    /// and nothing worse.
    ///
    /// Mutually exclusive with [`Self::jwks_uri`] (RFC 7591 §2): two key
    /// sources are two answers to "which keys authenticate this client", and
    /// the union of them is a credential nobody registered. The exclusivity is
    /// enforced by [`count_jwks_sources`] at registration, exactly as
    /// [`count_mtls_bindings`] enforces RFC 8705 §2.1.2's.
    #[serde(default)]
    pub jwks: Option<String>,
    /// RFC 7591 `jwks_uri` — where the client publishes its public key set.
    ///
    /// Fetched through `axiam_federation::jwks_cache::JwksCache`, which is the
    /// same TTL + stale-while-revalidate + SSRF-guarded path a federated IdP's
    /// JWKS goes through. A client-supplied URL AXIAM will fetch on demand is
    /// the same threat surface whichever feature asked for it, so it gets the
    /// same guard rather than a second one.
    #[serde(default)]
    pub jwks_uri: Option<String>,
    /// RFC 9449 §5.2 `dpop_bound_access_tokens` — when set, tokens issued to
    /// this client carry a `cnf.jkt` confirmation naming the key that signed
    /// the DPoP proof presented at the token endpoint.
    ///
    /// The DPoP half of the sender-constraining row, and independent of
    /// [`Self::tls_client_certificate_bound_access_tokens`] for the same reason
    /// that flag is independent of the authentication method: RFC 9449 binds a
    /// token to a *key*, and which key that is has nothing to do with how the
    /// client proved its identity. A client may legitimately want both, and a
    /// token that carries both confirmations must satisfy both.
    #[serde(default)]
    pub dpop_bound_access_tokens: bool,
    /// Whether this client's DPoP proofs must carry a server-issued `nonce`
    /// (RFC 9449 §8).
    ///
    /// Server policy rather than client metadata in the RFC, but per-client
    /// here because the cost is per-client: a nonce turns every first request
    /// into two round trips, which a high-frequency IoT client feels and a
    /// browser-driven one does not.
    ///
    /// # NOT IMPLEMENTED in this build (SEC-097)
    ///
    /// **Nothing reads this field.** `verify_dpop_proof` implements RFC 9449
    /// §8 completely, but the token endpoint passes `require_nonce: false`
    /// unconditionally because this deployment stores no per-client nonce to
    /// compare an echoed one against — so a challenge could prove liveness and
    /// nothing more. Rather than leave a persisted, API-visible security
    /// switch that silently does nothing, the admin API **refuses to set this
    /// to `true`** (`handlers::oauth2_clients`), and every stored row is
    /// therefore `false`. The field is retained rather than removed so the
    /// wire shape stays stable for the seven SDKs; see
    /// `docs/security-profiles.md`.
    ///
    /// The control that actually makes a proof unreplayable here is the
    /// single-use `jti` recorded at the token endpoint, which is the stronger
    /// of the two and is not optional.
    #[serde(default)]
    pub dpop_require_nonce: bool,
    /// X7.1 — whether this client's authorization requests may carry the OIDC
    /// authentication-request parameters. See [`AuthnRequestParamsMode`].
    ///
    /// `serde(default)` resolves rows written before schema v54 to `ignore`,
    /// which is exactly what they were doing.
    #[serde(default)]
    pub authn_request_params: AuthnRequestParamsMode,
    /// X7.3 — whether an unauthenticated authorization request from this
    /// client may be answered with a redirect to the login page rather than
    /// the 401 JSON body AXIAM answers today.
    ///
    /// Nothing reads this field in W1: the login hop it gates does not exist
    /// yet. It is defined here so the column and its default land in one
    /// migration alongside [`Self::authn_request_params`], and so a
    /// registration API that will need it does not change shape twice.
    ///
    /// Unlike `authn_request_params` this is **not** refused on a `fapi2` row:
    /// it relaxes nothing, it only decides how an anonymous browser is
    /// answered, and refusing it would keep the FAPI harness's interactive
    /// modules manual forever for no security property.
    #[serde(default)]
    pub browser_sso: bool,
    /// T21.3 / RFC 8707 §2 — the target services this client may name in a
    /// `resource` parameter, and the only source of truth for what it may.
    ///
    /// Each entry is an absolute URI without a fragment, compared after
    /// RFC 3986 §6.2.2 syntax-based normalisation and **never by prefix** — a
    /// prefix match would let `https://mcp.example.com` authorise
    /// `https://mcp.example.com.attacker.test`, which is the audience
    /// equivalent of the open redirect exact `redirect_uri` matching exists to
    /// prevent. See `axiam_oauth2::resource`.
    ///
    /// Empty for every client registered before T21.3, which is the honest
    /// value and today's behaviour: such a client names no resource, so every
    /// token it obtains carries `axiam:user` or `axiam:m2m` exactly as before
    /// (I2). A `resource` naming anything not on this list is `invalid_target`.
    #[serde(default)]
    pub allowed_resources: Vec<String>,
    /// T21.4 / D5 — who created this registration. See [`ManagedBy`].
    ///
    /// `serde(default)` resolves every row written before schema v64 to
    /// `admin`, which is what they are.
    #[serde(default)]
    pub managed_by: ManagedBy,
    /// SB-04 (C6) — whether this `dcr` registration spent an initial access
    /// token. D-62 admits the CIBA grant only on such a registration, so an
    /// RFC 7592 update that would *add* the grant to a row that does not hold
    /// it is allowed only when this is `true`.
    ///
    /// `false` for every row written before schema v123 and for every row not
    /// created through `POST /oauth2/register`: the claim is "an initial access
    /// token is on record", and for those none is. Never part of an RFC
    /// 7591/7592 response, and never settable by a request body.
    #[serde(default)]
    pub registered_with_initial_access_token: bool,
    /// T21.4 — when this client last had an authorization code issued to it,
    /// for the sweeper that deletes self-registered clients nobody uses.
    ///
    /// Written **only** for a client whose [`Self::managed_by`] is not
    /// `admin`. That is not an optimisation, it is invariant I1 kept exact: an
    /// administrator's client takes byte-for-byte the path it took before this
    /// task, one repository call and no more, because nothing here has any
    /// business stamping a row on its behalf.
    ///
    /// `None` on a swept-eligible client means "never authorized", and the
    /// sweeper falls back to `created_at` — a registration made and abandoned
    /// is exactly what the TTL is for.
    #[serde(default)]
    pub last_authorized_at: Option<DateTime<Utc>>,
    /// G-7 — the CIBA client metadata (CIBA Core §4). Empty for every client
    /// that does not hold the CIBA grant, which is every client registered
    /// before schema v80.
    #[serde(default)]
    pub ciba: crate::models::ciba::CibaClientMetadata,
    /// G-B (#817) — the federation provider this client's sign-in page starts
    /// with when an authorization request carries no `axiam_idp_hint`.
    ///
    /// *The registration decides; the request may only choose among what the
    /// tenant offers.* Validated when it is set — on create and on update — to
    /// name a provider the client's tenant can see (its own enabled configs
    /// plus the organization's enabled, inheritable, unshadowed ones). A
    /// default that stops being valid later (the provider is disabled or
    /// deleted) is not an error anywhere: the authorization endpoint ignores
    /// it exactly as it ignores a hint that names nothing.
    ///
    /// Set by the administrator API only. Dynamic registration (RFC 7591) and
    /// CIMD have no member for it. `None` on every row written before schema
    /// v113, which is the behaviour those clients already had.
    #[serde(default)]
    pub default_idp: Option<Uuid>,
    /// `id_token_signed_response_alg` (#1109): the algorithm of this client's ID
    /// and logout tokens. `None`, as on every row before schema v163: the
    /// deployment's signing key decides. A client whose algorithm no key of the
    /// deployment signs any more gets no token, never one of another algorithm.
    #[serde(default)]
    pub id_token_signed_response_alg: Option<TokenSigningAlg>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// How many of the mutually exclusive `tls_client_auth_*` metadata parameters
/// are registered (RFC 8705 §2.1.2 permits exactly one).
///
/// A free function so that the registered client, a pending registration and a
/// merged update all count the same way. Three copies of this rule would be
/// three chances for the counter and the matcher to disagree about whether
/// `Some("")` is registered — and they must not, because the matcher's `else`
/// branch is reached exactly when the counter said one.
pub fn count_mtls_bindings(
    subject_dn: Option<&str>,
    san_dns: Option<&str>,
    san_uri: Option<&str>,
) -> usize {
    [subject_dn, san_dns, san_uri]
        .iter()
        .filter(|v| v.is_some_and(|s| !s.trim().is_empty()))
        .count()
}

/// How many of the mutually exclusive key sources a `private_key_jwt` client
/// registered (RFC 7591 §2 permits at most one).
///
/// A free function for the same reason [`count_mtls_bindings`] is: the pending
/// registration, the merged update and the stored row must agree on what counts
/// as registered, and a blank string must not count. If they disagreed, a
/// registration could pass validation with one source and then store zero,
/// leaving a client that can authenticate nothing — or two, leaving a client
/// whose credentials are the union of a document it controls and one it
/// publishes.
pub fn count_jwks_sources(jwks: Option<&str>, jwks_uri: Option<&str>) -> usize {
    [jwks, jwks_uri]
        .iter()
        .filter(|v| v.is_some_and(|s| !s.trim().is_empty()))
        .count()
}

impl OAuth2Client {
    /// See [`count_mtls_bindings`].
    pub fn mtls_binding_count(&self) -> usize {
        count_mtls_bindings(
            self.tls_client_auth_subject_dn.as_deref(),
            self.tls_client_auth_san_dns.as_deref(),
            self.tls_client_auth_san_uri.as_deref(),
        )
    }

    /// See [`count_jwks_sources`].
    pub fn jwks_source_count(&self) -> usize {
        count_jwks_sources(self.jwks.as_deref(), self.jwks_uri.as_deref())
    }

    /// Whether tokens issued to this client must carry a confirmation claim of
    /// *some* kind (X5.1).
    ///
    /// The FAPI profile requires sender-constrained tokens without caring which
    /// mechanism supplies the constraint, so the gate asks this rather than
    /// enumerating the two flags — which is what keeps a third mechanism from
    /// having to be added in two places.
    pub const fn is_sender_constrained(&self) -> bool {
        self.tls_client_certificate_bound_access_tokens || self.dpop_bound_access_tokens
    }
}

impl CreateOAuth2Client {
    /// See [`count_mtls_bindings`]. Used to validate a registration *before*
    /// it is written, so an impossible client is never created.
    pub fn mtls_binding_count(&self) -> usize {
        count_mtls_bindings(
            self.tls_client_auth_subject_dn.as_deref(),
            self.tls_client_auth_san_dns.as_deref(),
            self.tls_client_auth_san_uri.as_deref(),
        )
    }

    /// See [`count_jwks_sources`].
    pub fn jwks_source_count(&self) -> usize {
        count_jwks_sources(self.jwks.as_deref(), self.jwks_uri.as_deref())
    }
}

impl UpdateOAuth2Client {
    /// Whether this patch touches any field the security-profile rules read.
    ///
    /// The caller uses it to decide whether validating the update needs the
    /// stored row merged in. A patch that only renames a client cannot change
    /// whether the client satisfies its profile, so it should not pay for a
    /// read.
    pub fn touches_security_profile(&self) -> bool {
        self.profile.is_some()
            || self.token_endpoint_auth_method.is_some()
            || self.require_par.is_some()
            || self.tls_client_certificate_bound_access_tokens.is_some()
            || self.tls_client_auth_subject_dn.is_some()
            || self.tls_client_auth_san_dns.is_some()
            || self.tls_client_auth_san_uri.is_some()
            || self.self_signed_tls_client_auth_thumbprints.is_some()
            || self.jwks.is_some()
            || self.jwks_uri.is_some()
            || self.dpop_bound_access_tokens.is_some()
            || self.dpop_require_nonce.is_some()
            // X7.1: flipping a client to `honour` is exactly the patch the
            // registration gate exists to refuse on a `fapi2` row, so it must
            // pull the stored row in for the merged validation.
            || self.authn_request_params.is_some()
            // `browser_sso` is not refused on any profile, but `scopes` is
            // (X7 G8), and a patch that only edits scopes must still be
            // validated against the row it produces.
            || self.browser_sso.is_some()
            || self.scopes.is_some()
    }
}

impl OAuth2Client {
    /// A copy of this client with `update`'s security-profile fields applied,
    /// for validating a patch against the row it will produce.
    ///
    /// Only the profile-relevant fields are merged — the result exists to be
    /// handed to `axiam_oauth2::fapi::validate_registration`, which reads
    /// nothing else, and merging the rest would invite the copy to be mistaken
    /// for the row that is about to be written.
    ///
    /// The empty-string "clear it" sentinel is honoured here exactly as the
    /// repository honours it, so validation sees the same DN/SAN the write
    /// will store. If these two disagreed, an update that clears the last
    /// `tls_client_auth_*` parameter would validate against the old value and
    /// then store a client that can authenticate nothing.
    pub fn with_update_applied(mut self, update: &UpdateOAuth2Client) -> Self {
        fn merge(current: Option<String>, patch: Option<&String>) -> Option<String> {
            match patch {
                None => current,
                Some(v) if v.trim().is_empty() => None,
                Some(v) => Some(v.clone()),
            }
        }

        if let Some(p) = update.profile {
            self.profile = p;
        }
        if let Some(m) = update.token_endpoint_auth_method {
            self.token_endpoint_auth_method = m;
        }
        if let Some(v) = update.require_par {
            self.require_par = v;
        }
        if let Some(v) = update.tls_client_certificate_bound_access_tokens {
            self.tls_client_certificate_bound_access_tokens = v;
        }
        self.tls_client_auth_subject_dn = merge(
            self.tls_client_auth_subject_dn,
            update.tls_client_auth_subject_dn.as_ref(),
        );
        self.tls_client_auth_san_dns = merge(
            self.tls_client_auth_san_dns,
            update.tls_client_auth_san_dns.as_ref(),
        );
        self.tls_client_auth_san_uri = merge(
            self.tls_client_auth_san_uri,
            update.tls_client_auth_san_uri.as_ref(),
        );
        if let Some(ref t) = update.self_signed_tls_client_auth_thumbprints {
            self.self_signed_tls_client_auth_thumbprints = t.clone();
        }
        self.jwks = merge(self.jwks, update.jwks.as_ref());
        self.jwks_uri = merge(self.jwks_uri, update.jwks_uri.as_ref());
        if let Some(v) = update.dpop_bound_access_tokens {
            self.dpop_bound_access_tokens = v;
        }
        if let Some(v) = update.dpop_require_nonce {
            self.dpop_require_nonce = v;
        }
        if let Some(v) = update.authn_request_params {
            self.authn_request_params = v;
        }
        if let Some(v) = update.browser_sso {
            self.browser_sso = v;
        }
        // X7 G8: the sensitive-scope gate reads `scopes`, so a patch that
        // replaces them must be validated against the list it will store —
        // otherwise adding `address` to a `fapi2` client would be checked
        // against the old list and waved through.
        if let Some(ref v) = update.scopes {
            self.scopes = v.clone();
        }
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateOAuth2Client {
    pub tenant_id: Uuid,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub require_par: bool,
    /// X5.1 — see [`OAuth2Client::profile`].
    #[serde(default)]
    pub profile: ClientProfile,
    #[serde(default)]
    pub token_endpoint_auth_method: ClientAuthMethod,
    #[serde(default)]
    pub tls_client_auth_subject_dn: Option<String>,
    #[serde(default)]
    pub tls_client_auth_san_dns: Option<String>,
    #[serde(default)]
    pub tls_client_auth_san_uri: Option<String>,
    #[serde(default)]
    pub self_signed_tls_client_auth_thumbprints: Vec<String>,
    #[serde(default)]
    pub tls_client_certificate_bound_access_tokens: bool,
    /// X5.1 — see [`OAuth2Client::jwks`].
    #[serde(default)]
    pub jwks: Option<String>,
    /// X5.1 — see [`OAuth2Client::jwks_uri`].
    #[serde(default)]
    pub jwks_uri: Option<String>,
    /// X5.1 — see [`OAuth2Client::dpop_bound_access_tokens`].
    #[serde(default)]
    pub dpop_bound_access_tokens: bool,
    /// X5.1 — see [`OAuth2Client::dpop_require_nonce`].
    #[serde(default)]
    pub dpop_require_nonce: bool,
    /// X7.1 — whether this client's authorization requests may carry the OIDC
    /// authentication-request parameters. See [`AuthnRequestParamsMode`].
    ///
    /// `serde(default)` resolves rows written before schema v54 to `ignore`,
    /// which is exactly what they were doing.
    #[serde(default)]
    pub authn_request_params: AuthnRequestParamsMode,
    /// X7.3 — whether an unauthenticated authorization request from this
    /// client may be answered with a redirect to the login page rather than
    /// the 401 JSON body AXIAM answers today.
    ///
    /// Nothing reads this field in W1: the login hop it gates does not exist
    /// yet. It is defined here so the column and its default land in one
    /// migration alongside [`Self::authn_request_params`], and so a
    /// registration API that will need it does not change shape twice.
    ///
    /// Unlike `authn_request_params` this is **not** refused on a `fapi2` row:
    /// it relaxes nothing, it only decides how an anonymous browser is
    /// answered, and refusing it would keep the FAPI harness's interactive
    /// modules manual forever for no security property.
    #[serde(default)]
    pub browser_sso: bool,
    /// T21.3 — see [`OAuth2Client::allowed_resources`]. Empty is the default
    /// and reproduces every registration that predates RFC 8707 support.
    #[serde(default)]
    pub allowed_resources: Vec<String>,
    /// T21.4 / D5 — see [`OAuth2Client::managed_by`].
    ///
    /// Set by the creating code path, never by a request body: the admin
    /// handler leaves it at `admin` and `POST /oauth2/register` sets `dcr`. It
    /// is deliberately absent from [`UpdateOAuth2Client`] — a registration's
    /// provenance is a fact about how it came to exist, and a field that could
    /// be edited to `admin` would be a field that launders one.
    #[serde(default)]
    pub managed_by: ManagedBy,
    /// SB-04 (C6) — see [`OAuth2Client::registered_with_initial_access_token`].
    /// Set by `POST /oauth2/register` once it has spent the initial access
    /// token, by no other path, and never from a request body.
    #[serde(default)]
    pub registered_with_initial_access_token: bool,
    /// G-7 — see [`OAuth2Client::ciba`].
    #[serde(default)]
    pub ciba: crate::models::ciba::CibaClientMetadata,
    /// G-B (#817) — see [`OAuth2Client::default_idp`]. Only the administrator
    /// handler sets it; the DCR and CIMD paths leave it `None`.
    #[serde(default)]
    pub default_idp: Option<Uuid>,
    /// See [`OAuth2Client::id_token_signed_response_alg`].
    #[serde(default)]
    pub id_token_signed_response_alg: Option<TokenSigningAlg>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpdateOAuth2Client {
    pub name: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub grant_types: Option<Vec<String>>,
    pub scopes: Option<Vec<String>>,
    pub post_logout_redirect_uris: Option<Vec<String>>,
    /// `None` leaves the URI unchanged; `Some("")` clears it.
    ///
    /// The empty string is the sentinel rather than a nested `Option` because
    /// the latter needs a `double_option` serde helper (a new dependency) to
    /// survive a JSON round-trip, and an empty string is not a valid URI so it
    /// cannot collide with a real value. Without *some* way to say "clear it",
    /// a client could be given a back-channel logout URI and never have it
    /// removed — which is the one edit an operator makes when an RP is
    /// decommissioned.
    pub backchannel_logout_uri: Option<String>,
    pub require_par: Option<bool>,
    /// X5.1 — see [`OAuth2Client::profile`].
    pub profile: Option<ClientProfile>,
    pub token_endpoint_auth_method: Option<ClientAuthMethod>,
    /// `Some("")` clears, for the same reason
    /// [`Self::backchannel_logout_uri`] does — an empty DN/SAN is not a legal
    /// value, so it cannot collide with a real one, and without a way to say
    /// "clear it" a client migrated off mTLS would keep a stale expectation.
    pub tls_client_auth_subject_dn: Option<String>,
    pub tls_client_auth_san_dns: Option<String>,
    pub tls_client_auth_san_uri: Option<String>,
    pub self_signed_tls_client_auth_thumbprints: Option<Vec<String>>,
    pub tls_client_certificate_bound_access_tokens: Option<bool>,
    /// X5.1 — see [`OAuth2Client::jwks`]. `Some("")` clears, for the same
    /// reason [`Self::tls_client_auth_subject_dn`] does: without a way to say
    /// "clear it", a client migrated from an inline key set to a `jwks_uri`
    /// would keep both, and RFC 7591 permits at most one.
    pub jwks: Option<String>,
    /// X5.1 — see [`OAuth2Client::jwks_uri`]. `Some("")` clears.
    pub jwks_uri: Option<String>,
    /// X5.1 — see [`OAuth2Client::dpop_bound_access_tokens`].
    pub dpop_bound_access_tokens: Option<bool>,
    /// X5.1 — see [`OAuth2Client::dpop_require_nonce`].
    pub dpop_require_nonce: Option<bool>,
    /// X7.1 — see [`OAuth2Client::authn_request_params`].
    pub authn_request_params: Option<AuthnRequestParamsMode>,
    /// X7.3 — see [`OAuth2Client::browser_sso`].
    pub browser_sso: Option<bool>,
    /// T21.3 — see [`OAuth2Client::allowed_resources`].
    ///
    /// A whole-list replacement rather than an add/remove pair, exactly as
    /// [`Self::redirect_uris`] is: an allow-list edited by two operations is
    /// an allow-list whose current contents nobody can state from one request,
    /// and `Some(vec![])` is how an operator withdraws the last target.
    pub allowed_resources: Option<Vec<String>>,
    /// G-7 — see [`OAuth2Client::ciba`]. A whole replacement of both members;
    /// `Some(CibaClientMetadata::default())` clears them.
    #[serde(default)]
    pub ciba: Option<crate::models::ciba::CibaClientMetadata>,
    /// G-B (#817) — see [`OAuth2Client::default_idp`]. `None` leaves it,
    /// `Some(None)` clears it, `Some(Some(id))` sets it (the caller validates
    /// `id` against the tenant's providers first).
    ///
    /// A nested `Option` rather than an empty-string sentinel: a UUID has no
    /// spare value to mean "clear". This struct is handed to the repository,
    /// never round-tripped through JSON, so the serde collapse of `Some(None)`
    /// to `None` is unreachable; it is skipped when absent so a serialised
    /// patch never claims to clear what it did not touch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_idp: Option<Option<Uuid>>,
    /// See [`OAuth2Client::id_token_signed_response_alg`]. `None` leaves it and
    /// `Some(None)` clears it, as for [`Self::default_idp`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token_signed_response_alg: Option<Option<TokenSigningAlg>>,
}

/// The fields an RFC 7592 `PUT /oauth2/register/{client_id}` may replace on a
/// `dcr` client (T23.4.1).
///
/// A type of its own rather than an [`UpdateOAuth2Client`], because the
/// property worth having is that the *repository* cannot write anything else.
/// `UpdateOAuth2Client` can set `profile`, `authn_request_params`,
/// `browser_sso`, the mTLS bindings and the DPoP flags; a self-service update
/// carried in that type would be one forgotten `None` away from letting a
/// stranger opt a client into the FAPI lane or the login hop. This type has no
/// field for any of them, so `managed_by`, the tenant, the profile, the X7
/// flags and everything else a registration cannot set are left exactly as
/// they are by construction.
///
/// Every field is a whole-value replacement (RFC 7592 §2.2): the request is
/// the client's complete metadata, not a patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DcrRegistrationReplacement {
    /// RFC 7591 §2 `client_name`, as `axiam_oauth2::dcr::validate` resolved it.
    pub name: String,
    /// The redirect URIs, already through the tenant's host allow-list.
    pub redirect_uris: Vec<String>,
    /// The grants, within `{authorization_code, refresh_token}`.
    pub grant_types: Vec<String>,
    /// The scopes, within `dcr_allowed_scopes`.
    pub scopes: Vec<String>,
    /// The client-authentication method. The handler refuses a change, so
    /// this always equals what is stored; it is written so that the row and
    /// the response cannot disagree.
    pub token_endpoint_auth_method: ClientAuthMethod,
    /// RFC 7591 `jwks`, for `private_key_jwt`. `None` clears.
    pub jwks: Option<String>,
    /// RFC 7591 `jwks_uri`, for `private_key_jwt`. `None` clears.
    pub jwks_uri: Option<String>,
    /// The tenant's `external_client_allowed_resources` **as of the update**
    /// (D3). Never the request's.
    pub allowed_resources: Vec<String>,
    /// G-7 — the CIBA metadata, as `validate` resolved it. Replaced whole.
    pub ciba: crate::models::ciba::CibaClientMetadata,
    /// See [`OAuth2Client::id_token_signed_response_alg`]. `None` clears.
    pub id_token_signed_response_alg: Option<TokenSigningAlg>,
}

impl DcrRegistrationReplacement {
    /// The replaceable subset of a validated registration.
    ///
    /// Taking a [`CreateOAuth2Client`] is what makes a `PUT` run through the
    /// same `validate` a registration does: the handler has nothing else to
    /// build this from.
    #[must_use]
    pub fn from_validated(create: &CreateOAuth2Client) -> Self {
        Self {
            name: create.name.clone(),
            redirect_uris: create.redirect_uris.clone(),
            grant_types: create.grant_types.clone(),
            scopes: create.scopes.clone(),
            token_endpoint_auth_method: create.token_endpoint_auth_method,
            jwks: create.jwks.clone(),
            jwks_uri: create.jwks_uri.clone(),
            allowed_resources: create.allowed_resources.clone(),
            ciba: create.ciba.clone(),
            id_token_signed_response_alg: create.id_token_signed_response_alg,
        }
    }
}

/// What a spent authorization code says about a replay of it: the session to
/// revoke, and the bindings its redeemer had to prove (H-013).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayedCode {
    pub session_id: Uuid,
    /// The user the code was issued for, whose session it is.
    pub user_id: Uuid,
    /// The lineage of that session; `None` on a row from before 1.10.0.
    pub lineage_id: Option<Uuid>,
    /// The PKCE `code_challenge` (S256) the code carried, if any.
    pub code_challenge: Option<String>,
    /// The RFC 9449 section 10 DPoP key thumbprint the code was bound to, if any.
    pub dpop_jkt: Option<String>,
}

/// Represents a stored OAuth2 authorization code (short-lived, single-use).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationCode {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub client_id: String,
    pub user_id: Uuid,
    pub code_hash: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    /// OIDC nonce — echoed back in the ID token.
    pub nonce: Option<String>,
    /// B5 — the AXIAM session this code was issued from, carried through to
    /// the token endpoint so the ID token can assert `sid`.
    ///
    /// `Option` because codes predating schema v28 have none, and because the
    /// value is genuinely absent on paths with no browser session behind them.
    #[serde(default)]
    pub session_id: Option<Uuid>,
    /// TA-07 — the lineage of that session, which a console refresh keeps while
    /// it replaces the row. The code is redeemed only while the lineage has a
    /// live session. `None` on a code issued before 1.10.0.
    #[serde(default)]
    pub lineage_id: Option<Uuid>,
    /// X7.2 — when the end user authenticated, snapshotted from the session at
    /// the moment this code was issued (plan §4.3).
    ///
    /// A snapshot rather than a lookup through [`Self::session_id`] because
    /// the session this code was minted from may be gone by the time the code
    /// is redeemed — refresh rotation replaces the row — and an `auth_time`
    /// that cannot be resolved is worse than one that was recorded when it was
    /// still true.
    ///
    /// `None` on a code issued before schema v55, and on any path with no
    /// browser session behind it.
    #[serde(default)]
    pub auth_time: Option<DateTime<Utc>>,
    /// X7.2 — the authentication context class the session satisfied.
    ///
    /// Always `None` in this wave: deriving it is `acr_for`, which belongs to
    /// the honour lane (plan §4.4) and cannot be reached by any client yet.
    /// The column exists now so that opening the lane is a code change and not
    /// a migration.
    #[serde(default)]
    pub acr: Option<String>,
    /// X7.2 — the methods [`Self::auth_time`] refers to, snapshotted with it.
    #[serde(default)]
    pub amr: Vec<Amr>,
    /// RFC 9449 §10 — the DPoP key thumbprint this code is bound to, if any.
    ///
    /// The token endpoint refuses to redeem the code unless the DPoP proof on
    /// the token request is signed by this key. `None` means the client never
    /// pinned one, and the code then redeems against whatever proof its
    /// registration already required — which is the behaviour every code had
    /// before this field existed, and stays correct for a client that does
    /// not use the parameter.
    #[serde(default)]
    pub dpop_jkt: Option<String>,
    /// OIDC Core §5.5 — the UserInfo claims this authorization asked for by
    /// name, over and above what its scopes grant.
    ///
    /// Resolved at the authorization endpoint, where the `claims` request
    /// parameter arrives, and carried here because UserInfo runs on a later
    /// request that holds nothing but an access token. Empty for every request
    /// that sent no `claims` parameter, which is every request a client
    /// written before §5.5 support makes.
    #[serde(default)]
    pub requested_userinfo_claims: Vec<String>,
    /// T21.3 / RFC 8707 — the target service this authorization named, and
    /// therefore the `aud` the access token minted from this code must carry.
    ///
    /// Snapshotted here for the reason `code_challenge` and `dpop_jkt` are:
    /// the client committed to it at the authorization endpoint, and the token
    /// request that redeems this code has to be answered against the
    /// commitment as it stood then rather than against anything it sends now.
    /// A token request that names a *different* resource is `invalid_target`;
    /// one that names none inherits this.
    ///
    /// `None` on every code issued before schema v63 and on every request that
    /// sent no `resource`, which is the same thing said twice: such a code
    /// mints `axiam:user` exactly as it always did (I2).
    #[serde(default)]
    pub resource: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub used: bool,
    pub created_at: DateTime<Utc>,
}

/// Input for creating a new authorization code.
#[derive(Debug, Clone)]
pub struct CreateAuthorizationCode {
    pub tenant_id: Uuid,
    pub client_id: String,
    pub user_id: Uuid,
    pub code_hash: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    /// OIDC nonce — stored with the code so it can be echoed in the ID token.
    pub nonce: Option<String>,
    /// B5 — the AXIAM session this code was issued from.
    pub session_id: Option<Uuid>,
    /// TA-07 — the lineage of that session; see [`AuthorizationCode::lineage_id`].
    pub lineage_id: Option<Uuid>,
    /// X7.2 — see [`AuthorizationCode::auth_time`].
    pub auth_time: Option<DateTime<Utc>>,
    /// X7.2 — see [`AuthorizationCode::acr`]. Always `None` in this wave.
    pub acr: Option<String>,
    /// X7.2 — see [`AuthorizationCode::amr`].
    pub amr: Vec<Amr>,
    /// RFC 9449 §10 — see [`AuthorizationCode::dpop_jkt`].
    pub dpop_jkt: Option<String>,
    /// OIDC Core §5.5 — see [`AuthorizationCode::requested_userinfo_claims`].
    pub requested_userinfo_claims: Vec<String>,
    /// T21.3 / RFC 8707 — see [`AuthorizationCode::resource`].
    pub resource: Option<String>,
    pub expires_at: DateTime<Utc>,
}

/// Persisted refresh token (OAuth2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshToken {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub token_hash: String,
    pub client_id: String,
    pub user_id: Option<Uuid>,
    pub scopes: Vec<String>,
    /// B5 — the AXIAM session this token descends from.
    ///
    /// Carried so that an ID token minted on refresh asserts the *same* `sid`
    /// the RP stored at login. Dropping it on refresh would leave an RP that
    /// only ever sees refreshed ID tokens unable to match a back-channel
    /// logout token to the session it holds.
    #[serde(default)]
    pub session_id: Option<Uuid>,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
    pub created_at: DateTime<Utc>,
    /// T-254 — when this token's successor was issued, if it has one.
    ///
    /// Written by [`RefreshTokenRepository::supersede`] and
    /// [`RefreshTokenRepository::revoke_rotated`], which are the only two ways
    /// a token is retired *because a replacement exists*. Every other
    /// retirement — logout, a password reset, `revoke_all_for_user` — leaves
    /// this `None`, and that difference is the whole point: a presentation of
    /// a token whose `rotated_at` is set is a **replay of a rotated token**,
    /// while a presentation of one that was merely revoked is an ordinary
    /// stale credential.
    ///
    /// `None` for every row written before schema v60, which is the honest
    /// value: nothing recorded whether those tokens were rotated, so nothing
    /// may claim they were.
    ///
    /// [`RefreshTokenRepository::supersede`]: crate::repository::RefreshTokenRepository::supersede
    /// [`RefreshTokenRepository::revoke_rotated`]: crate::repository::RefreshTokenRepository::revoke_rotated
    #[serde(default)]
    pub rotated_at: Option<DateTime<Utc>>,
    /// T-241 — the OIDC Core §5.5 claims this grant asked for by name.
    ///
    /// Carried so that a refreshed access token asserts the *same*
    /// `axiam_requested_claims` the code-exchanged one did. Without it a
    /// client that named claims lost them fifteen minutes after the consent
    /// was given and had to start a whole new authorization, which the end
    /// user experiences as the consent not having worked.
    ///
    /// Copied forward at rotation, exactly as [`Self::session_id`] is. It is a
    /// **request**, not a release decision: the list has already been through
    /// `claims_request::RELEASABLE` at the authorization endpoint, and every
    /// gate UserInfo applies is re-asked on every call — so a row naming a
    /// sensitive claim releases nothing.
    ///
    /// Empty for every row written before schema v61, which is the honest
    /// value and today's behaviour: those grants named no claims.
    #[serde(default)]
    pub requested_userinfo_claims: Vec<String>,
    /// T21.3 / RFC 8707 — the target service the grant behind this token was
    /// issued for, carried so that a refresh re-mints the **same** audience.
    ///
    /// This is what stops a token being widened by refreshing it. A refresh
    /// request may repeat this value or omit it; naming a different one is
    /// `invalid_target`, and naming one at all when this is `None` is
    /// `invalid_target` too — a grant that was never bound to a resource
    /// cannot acquire one at rotation, because nothing at rotation time asked
    /// the end user about it.
    ///
    /// Copied forward on every rotation, exactly as [`Self::session_id`] is.
    /// `None` for every row written before schema v63, which is the honest
    /// value and today's behaviour: those grants named no resource.
    #[serde(default)]
    pub resource: Option<String>,
    /// X7.2 / D-9 — when the end user authenticated, as the authorization code
    /// this grant descends from recorded it. Never read from a live session.
    ///
    /// Carried so that a refreshed ID token on the honour lane asserts the
    /// *same* `auth_time` the code-exchanged one did (OIDC Core §12.2). The
    /// session row the code was issued under does not outlive the browser's
    /// first session rotation — `AuthService::refresh` deletes it — so a refresh
    /// that went looking for it there found nothing and silently dropped the
    /// claim. The snapshot is taken once, at code exchange, from the **code's**
    /// snapshot, and copied verbatim at every OAuth2 rotation.
    ///
    /// `None` for every row written before schema v68, which is the honest
    /// value: the refresh grant then falls back to the live-session lookup it
    /// used before, so a pre-migration grant is no worse off than it was.
    #[serde(default)]
    pub auth_time: Option<DateTime<Utc>>,
    /// X7.2 / D-9 — see [`Self::auth_time`]. Whatever the code recorded, which
    /// is nothing for a client off the honour lane.
    #[serde(default)]
    pub acr: Option<String>,
    /// X7.2 / D-9 — see [`Self::auth_time`]. Empty for a pre-v68 row, and for a
    /// grant with no browser session behind it.
    #[serde(default)]
    pub amr: Vec<Amr>,
    /// #681 / RFC 9449 §5 — the JWK thumbprint (`jkt`) of the DPoP key this
    /// token is bound to.
    ///
    /// Set only for a **public** client registered for DPoP-bound tokens: such
    /// a client has no credential, so without the binding a stolen refresh
    /// token refreshes under the thief's key. The refresh grant then requires a
    /// proof by this key and copies it to the successor. `None` for every
    /// other client, whose refresh is unchanged (a confidential client proves
    /// itself by its credential), and for every row written before schema
    /// v109 — which a public DPoP-bound client's refresh refuses rather than
    /// binds to whichever key presents it first.
    #[serde(default)]
    pub dpop_jkt: Option<String>,
    /// #844 (D-N43) — the lineage of [`Self::session_id`]'s sign-in.
    ///
    /// The session id is the `sid` the grant was issued under and is kept for
    /// that; it stops naming a live session at the first console refresh,
    /// which replaces the row. The lineage does not, and it is what a logout
    /// revokes by. Copied forward at rotation, like `session_id`. `None` for a
    /// grant with no session behind it, and for a row written before schema
    /// v115 — whose lineage is its `session_id`, and which the lineage
    /// revocation matches that way.
    #[serde(default)]
    pub lineage_id: Option<Uuid>,
    /// TA-08 (M-10) — what a replay of this token revokes when the grant has no
    /// session (a device grant): an id that the first token gets and every
    /// rotation copies. Not a lineage, so that nothing takes it for a session
    /// that could be ended or checked. `None` exactly for a grant with a
    /// session, whose family is that session's tokens.
    ///
    /// A row written before schema v157 has none and reads as its `user_id`:
    /// it does not say which token succeeded which, so all such rows of one
    /// user and client are one family. Compare it only together with
    /// [`Self::client_id`].
    #[serde(default)]
    pub family_id: Option<Uuid>,
    /// TA-19 — the user approved this grant on its own, with a device code or a
    /// CIBA request. No consent record was written for it, so a refresh of an
    /// externally registered client does not ask for one. Copied at rotation.
    ///
    /// A row written before schema v162 does not say it. Without a session it
    /// is a device grant and reads `true`; with one it can be a code grant as
    /// well as a CIBA one and reads `false`, which asks for the record.
    #[serde(default)]
    pub approved_singly: bool,
}

/// Input for creating a new refresh token.
#[derive(Debug, Clone)]
pub struct CreateRefreshToken {
    pub tenant_id: Uuid,
    pub token_hash: String,
    pub client_id: String,
    pub user_id: Option<Uuid>,
    pub scopes: Vec<String>,
    /// B5 — see [`RefreshToken::session_id`].
    pub session_id: Option<Uuid>,
    /// T-241 — see [`RefreshToken::requested_userinfo_claims`]. Empty for
    /// every grant that named no claims, which is every grant that sent no
    /// `claims` parameter.
    pub requested_userinfo_claims: Vec<String>,
    /// T21.3 / RFC 8707 — see [`RefreshToken::resource`].
    pub resource: Option<String>,
    /// X7.2 / D-9 — see [`RefreshToken::auth_time`].
    pub auth_time: Option<DateTime<Utc>>,
    /// X7.2 / D-9 — see [`RefreshToken::acr`].
    pub acr: Option<String>,
    /// X7.2 / D-9 — see [`RefreshToken::amr`].
    pub amr: Vec<Amr>,
    /// #681 — see [`RefreshToken::dpop_jkt`].
    pub dpop_jkt: Option<String>,
    /// #844 — see [`RefreshToken::lineage_id`].
    ///
    /// `Some` at rotation (the predecessor's, copied). `None` on every issue
    /// path, where the datastore resolves it from `session_id` in the same
    /// statement: the live session's lineage, else the one the session's
    /// participant record captured when the code was issued — which is what
    /// covers a code redeemed after the browser's session rotated — else
    /// `session_id` itself.
    pub lineage_id: Option<Uuid>,
    /// TA-08 — see [`RefreshToken::family_id`]. `Some` at rotation (the
    /// predecessor's, copied). `None` on every issue path, where the datastore
    /// starts a new family for a grant without a session.
    pub family_id: Option<Uuid>,
    /// TA-19 — see [`RefreshToken::approved_singly`].
    pub approved_singly: bool,
    pub expires_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Device Authorization Grant (RFC 8628) — B2
// ---------------------------------------------------------------------------

/// What became of a user's approval of a device (TA-61).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceApproval {
    /// The grant is approved.
    Recorded,
    /// No such code, or it is expired or already decided.
    NotPending,
    /// The session it was given in has ended; the grant is still undecided.
    SessionEnded,
}

/// Where a device-authorization request has got to.
///
/// The transitions are `Pending → Approved | Denied → Redeemed`, and they are
/// one-way. `Redeemed` exists as a distinct state rather than being modelled by
/// deleting the row, because the difference between "this code was already
/// used" and "this code never existed" is what lets the token endpoint answer
/// a replay with `invalid_grant` instead of silently issuing a second token
/// set for one approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum DeviceGrantStatus {
    /// Issued; the user has not acted yet. The token endpoint answers
    /// `authorization_pending`.
    Pending,
    /// The user approved. The next token poll redeems it.
    Approved,
    /// The user explicitly refused. Distinct from `Pending` so the device can
    /// stop polling immediately (`access_denied`) rather than waiting out the
    /// expiry.
    Denied,
    /// Already exchanged for tokens. Terminal.
    Redeemed,
}

impl DeviceGrantStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Redeemed => "redeemed",
        }
    }

    /// Parse a stored value. `None` for anything unrecognised — the caller
    /// must fail closed rather than default to a state that grants access.
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "denied" => Some(Self::Denied),
            "redeemed" => Some(Self::Redeemed),
            _ => None,
        }
    }
}

/// A pending device authorization (RFC 8628 §3.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceGrant {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub client_id: String,
    /// SHA-256 of the device code. The raw code is returned once and never
    /// stored — same posture as refresh tokens and authorization codes.
    pub device_code_hash: String,
    /// The short code the human types. Stored in normalised form (see
    /// `axiam_oauth2::device`), because a user typing `WXYZ-1234` and
    /// `wxyz1234` means the same thing and must not be a lookup miss.
    pub user_code: String,
    pub scopes: Vec<String>,
    pub status: DeviceGrantStatus,
    /// The user who approved. `None` while pending or denied.
    pub user_id: Option<Uuid>,
    pub expires_at: DateTime<Utc>,
    /// Minimum seconds the device must wait between polls (RFC 8628 §3.5).
    /// Raised by `slow_down`.
    pub interval_secs: u64,
    /// When the device last polled, for interval enforcement.
    pub last_polled_at: Option<DateTime<Utc>>,
    /// T21.3 / RFC 8707 — the target service this device authorization named,
    /// validated at `/oauth2/device_authorization` where the request is made
    /// and carried here because the poll that redeems it sends nothing but a
    /// device code.
    ///
    /// `None` on every grant created before schema v63 and on every request
    /// that sent no `resource`; such a grant mints `axiam:user` exactly as it
    /// always did (I2).
    #[serde(default)]
    pub resource: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Input for creating a device grant.
#[derive(Debug, Clone)]
pub struct CreateDeviceGrant {
    pub tenant_id: Uuid,
    pub client_id: String,
    pub device_code_hash: String,
    pub user_code: String,
    pub scopes: Vec<String>,
    pub expires_at: DateTime<Utc>,
    pub interval_secs: u64,
    /// T21.3 / RFC 8707 — see [`DeviceGrant::resource`].
    pub resource: Option<String>,
}

/// A pushed authorization request (RFC 9126, B5).
///
/// The client POSTs its authorization parameters to `/oauth2/par` — where it
/// authenticates — and receives an opaque `request_uri` to hand to the
/// browser in place of them. The parameters never travel through the user
/// agent, so they cannot be tampered with in transit or logged by anything
/// between the browser and AXIAM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushedAuthRequest {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub client_id: String,
    /// SHA-256 of the `request_uri`'s random component. The plaintext is a
    /// bearer credential for the 60 s it lives, so it is never stored — the
    /// same posture as device codes and refresh tokens.
    pub request_uri_hash: String,
    /// The pushed authorization parameters, verbatim.
    pub params: PushedAuthParams,
    /// Set on first use. The row is marked rather than deleted so that
    /// "already used" and "never existed" stay distinguishable in an audit
    /// trail, even though both answer `invalid_request` on the wire.
    pub consumed: bool,
    pub expires_at: DateTime<Utc>,
    /// When the client pushed the request: for a [`ResumedPush`], the original.
    pub created_at: DateTime<Utc>,
    /// See [`ResumedPush::browser_binding_hash`]. `None` for a request as the
    /// client pushed it.
    #[serde(default)]
    pub browser_binding_hash: Option<String>,
}

/// The authorization parameters carried by a pushed request.
///
/// # Why the OIDC authentication-request parameters live here too (X7.1)
///
/// PAR and the inline query string are the **two carriers** of one request.
/// A parameter added to only one of them is silently lost by every client
/// that uses the other — and for a `require_par` client, PAR is the only
/// carrier there is. So the nine authentication-request parameters are
/// pushed, stored and returned by `consume` exactly like the original seven,
/// whether or not the client that pushed them is on a lane that reads them.
///
/// Each is `#[serde(default)]` because rows written before schema v54 carry
/// none of them, and an absent parameter is indistinguishable from one the
/// client never sent — which is the correct reading in both cases.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct PushedAuthParams {
    pub response_type: String,
    pub redirect_uri: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    /// OIDC Core §3.1.2.1 `prompt`.
    #[serde(default)]
    pub prompt: Option<String>,
    /// OIDC Core §3.1.2.1 `max_age`.
    #[serde(default)]
    pub max_age: Option<String>,
    /// OIDC Core §3.1.2.1 `acr_values`.
    #[serde(default)]
    pub acr_values: Option<String>,
    /// OIDC Core §5.5 `claims`, as the raw JSON document.
    #[serde(default)]
    pub claims: Option<String>,
    /// OIDC Core §3.1.2.1 `id_token_hint`.
    #[serde(default)]
    pub id_token_hint: Option<String>,
    /// OIDC Core §3.1.2.1 `login_hint`.
    #[serde(default)]
    pub login_hint: Option<String>,
    /// OIDC Core §3.1.2.1 `display`.
    #[serde(default)]
    pub display: Option<String>,
    /// OIDC Core §3.1.2.1 `ui_locales`.
    #[serde(default)]
    pub ui_locales: Option<String>,
    /// OIDC Core §5.2 `claims_locales`.
    #[serde(default)]
    pub claims_locales: Option<String>,
    /// RFC 9449 §10 — the DPoP key this authorization is bound to.
    ///
    /// Holds the *effective* binding, not the parameter: it is the explicit
    /// `dpop_jkt` when the client sent one, and otherwise the thumbprint of
    /// the DPoP proof the client presented at the PAR endpoint — §10.1 makes
    /// the second bind just as firmly as the first. Storing the resolution
    /// rather than its two inputs is what lets the token endpoint ask one
    /// question, "does this proof's key match?", instead of re-deriving which
    /// mechanism was in play from evidence it no longer holds.
    ///
    /// `#[serde(default)]` for the reason every field above it carries one: a
    /// row pushed before this field existed has no binding, and an absent
    /// binding reads correctly as "this client pinned no key".
    #[serde(default)]
    pub dpop_jkt: Option<String>,
    /// T21.3 / RFC 8707 — the target service pushed with this request.
    ///
    /// Pushed, stored and returned by `consume` exactly like the parameters
    /// above it, and for the reason this struct's own documentation gives: PAR
    /// and the query string are two carriers of one request, and for a
    /// `require_par` client PAR is the only carrier there is. A `resource`
    /// added to only one of them would be silently lost by exactly the clients
    /// the FAPI profile insists on.
    ///
    /// `#[serde(default)]` because rows pushed before this field existed carry
    /// none, and an absent parameter is indistinguishable from one the client
    /// never sent — the correct reading in both cases.
    #[serde(default)]
    pub resource: Option<String>,
    /// G-B (#817) — AXIAM's `axiam_idp_hint`, pushed with the request.
    ///
    /// Carried for the reason the rest are: for a `require_par` client PAR is
    /// the only carrier, and a hint added to the query string alone would be
    /// lost by exactly those clients. Presentational only — it is resolved
    /// against the tenant's public provider list or ignored, and decides
    /// nothing about what is issued. `#[serde(default)]`: an older row pushed
    /// no hint.
    #[serde(default)]
    pub axiam_idp_hint: Option<String>,
}
crate::redacted_debug!(PushedAuthParams);

/// Input for creating a pushed authorization request.
#[derive(Debug, Clone)]
pub struct CreatePushedAuthRequest {
    pub tenant_id: Uuid,
    pub client_id: String,
    pub request_uri_hash: String,
    pub params: PushedAuthParams,
    pub expires_at: DateTime<Utc>,
    /// Set when AXIAM stores a request again that it sent the browser away for.
    pub resumed: Option<ResumedPush>,
}

/// A pushed request stored again under a new `request_uri`, because the browser
/// was sent to the sign-in or consent page after the client's own was spent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumedPush {
    /// When the client pushed it.
    pub pushed_at: DateTime<Utc>,
    /// SHA-256 (hex) of the binding cookie of the browser it was sent to; no
    /// other browser can use it.
    pub browser_binding_hash: String,
}

// ---------------------------------------------------------------------------
// Session/client participation — back-channel logout (B5)
// ---------------------------------------------------------------------------

/// A record that `client_id` participated in `session_id`.
///
/// Written when an authorization code is issued, which is the moment a client
/// actually joins the session. Back-channel logout iterates these rather than
/// every client in the tenant: broadcasting to clients that were never part of
/// the session would tell them a session they had no involvement in just
/// ended.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionClient {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub session_id: Uuid,
    pub client_id: String,
    pub user_id: Uuid,
    pub created_at: DateTime<Utc>,
    /// #844 — the lineage of [`Self::session_id`] when the client joined,
    /// which is what a logout of a later, rotated row of the same sign-in
    /// finds this record by. Resolved by the datastore from the live session
    /// at write time; a record written before schema v115 reads as
    /// `session_id`, the key of the lineage it belonged to.
    #[serde(default)]
    pub lineage_id: Uuid,
    /// The issuer the client signed in under, which its logout token must name.
    /// `None` on a record written before schema v161.
    #[serde(default)]
    pub issuer: Option<String>,
}

/// Input for recording participation.
#[derive(Debug, Clone)]
pub struct CreateSessionClient {
    pub tenant_id: Uuid,
    pub session_id: Uuid,
    pub client_id: String,
    pub user_id: Uuid,
    /// The issuer of the endpoint the client used.
    pub issuer: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // Wire-value parsing.
    //
    // Every `from_wire` here refuses an unrecognised value instead of
    // defaulting, and each doc comment says why: a typo that degraded to the
    // permissive variant would be a silent security downgrade. Both halves of
    // that contract are asserted — the values that MUST parse, and the ones
    // that must NOT — because a `_ => None` arm is only as good as the list
    // above it, and a missing arm looks identical to a rejected value until
    // someone registers a `fapi2` client that comes back `Standard`.
    // -----------------------------------------------------------------------

    #[test]
    fn client_profile_round_trips_through_its_wire_form() {
        for profile in [ClientProfile::Standard, ClientProfile::Fapi2] {
            assert_eq!(ClientProfile::from_wire(profile.as_str()), Some(profile));
        }
        // Stored values arrive with whatever casing and padding a migration or
        // a hand-edited row left behind; none of that changes the profile.
        assert_eq!(
            ClientProfile::from_wire("  FAPI2 "),
            Some(ClientProfile::Fapi2)
        );
        assert_eq!(
            ClientProfile::from_wire("Standard"),
            Some(ClientProfile::Standard)
        );
    }

    #[test]
    fn an_unrecognised_profile_is_refused_rather_than_downgraded() {
        // The failure this prevents: `fapi_2` silently becoming `Standard`
        // turns a typo into a client that no longer has to satisfy any FAPI
        // constraint, and nothing downstream can tell that happened.
        for raw in ["fapi_2", "fapi", "fapi3", "", "   ", "standard!", "null"] {
            assert_eq!(ClientProfile::from_wire(raw), None, "raw = {raw:?}");
        }
    }

    #[test]
    fn only_fapi2_reports_itself_as_fapi2() {
        assert!(ClientProfile::Fapi2.is_fapi2());
        assert!(!ClientProfile::Standard.is_fapi2());
        // The default must be the RESTRICTIVE-to-adopt one: a row written
        // before the column existed is a pre-FAPI client.
        assert_eq!(ClientProfile::default(), ClientProfile::Standard);
    }

    #[test]
    fn client_auth_method_round_trips_through_its_wire_form() {
        for method in [
            ClientAuthMethod::ClientSecretPost,
            ClientAuthMethod::ClientSecretBasic,
            ClientAuthMethod::TlsClientAuth,
            ClientAuthMethod::SelfSignedTlsClientAuth,
            ClientAuthMethod::PrivateKeyJwt,
        ] {
            assert_eq!(ClientAuthMethod::from_wire(method.as_str()), Some(method));
        }
        assert_eq!(
            ClientAuthMethod::from_wire("  PRIVATE_KEY_JWT  "),
            Some(ClientAuthMethod::PrivateKeyJwt)
        );
    }

    #[test]
    fn an_unrecognised_auth_method_is_refused() {
        // W8 — a deliberate, reviewed reversal. `client_secret_basic` used to
        // head this list, with the comment "a real RFC 6749 method that this
        // server does NOT implement, so accepting it as anything would claim
        // support that does not exist". The server now implements it
        // (maintainer decision A, 2026-09-07), so the claim is true and the
        // value moves to the accepted list below.
        //
        // T21.2 — the same reversal, for the same reason, on `none`. It headed
        // this list after W8 with the comment "there is still no public-client
        // story"; there is one now (the public arm of
        // `authenticate_client_credential`, the PKCE gates at both ends of the
        // code flow, and the admin API's refusals), so refusing to parse the
        // value would mean a stored `none` row reading back as an unknown
        // method. The list keeps its point: every entry below is a spelling of
        // a real method that this parser must NOT guess at, plus the empty
        // string.
        for raw in [
            "client-secret-basic",
            "private-key-jwt",
            "tls_client_auth ",
            "",
        ] {
            if raw.trim() == "tls_client_auth" {
                continue; // trimmed, this one is legitimate
            }
            assert_eq!(ClientAuthMethod::from_wire(raw), None, "raw = {raw:?}");
        }
        assert_eq!(
            ClientAuthMethod::from_wire("client_secret_basic"),
            Some(ClientAuthMethod::ClientSecretBasic),
        );
        // Both spellings of the shared secret are weak, and neither is an
        // mTLS method: this is the whole reason the FAPI gate needed no new
        // code for the new variant.
        assert!(!ClientAuthMethod::ClientSecretBasic.is_strong());
        assert!(!ClientAuthMethod::ClientSecretBasic.is_mtls());
        assert!(!ClientAuthMethod::ClientSecretBasic.is_private_key_jwt());
        // Pre-v38 rows have no column at all, and were doing client_secret_post.
        assert_eq!(
            ClientAuthMethod::default(),
            ClientAuthMethod::ClientSecretPost
        );
    }

    /// T21.2 — the public-client variant round-trips and is weak.
    ///
    /// `none` must never become the default by accident: a row with no stored
    /// method is a pre-v38 confidential client, and reading it as public would
    /// switch client authentication off for every one of them at once.
    #[test]
    fn the_public_client_method_round_trips_and_is_never_the_default() {
        assert_eq!(ClientAuthMethod::None.as_str(), "none");
        assert_eq!(
            ClientAuthMethod::from_wire("none"),
            Some(ClientAuthMethod::None)
        );
        assert_eq!(
            ClientAuthMethod::from_wire("  NONE "),
            Some(ClientAuthMethod::None)
        );
        assert_ne!(ClientAuthMethod::default(), ClientAuthMethod::None);

        // `is_public` is the only predicate it answers yes to. `is_strong` in
        // particular stays false, which is the whole of FAPI's refusal (I5).
        assert!(ClientAuthMethod::None.is_public());
        assert!(!ClientAuthMethod::None.is_strong());
        assert!(!ClientAuthMethod::None.is_mtls());
        assert!(!ClientAuthMethod::None.is_private_key_jwt());

        // And nothing else is public — the predicate is not "has no secret".
        for m in [
            ClientAuthMethod::ClientSecretPost,
            ClientAuthMethod::ClientSecretBasic,
            ClientAuthMethod::TlsClientAuth,
            ClientAuthMethod::SelfSignedTlsClientAuth,
            ClientAuthMethod::PrivateKeyJwt,
        ] {
            assert!(!m.is_public(), "{m:?} must not be public");
        }
    }

    /// The wire spelling serde produces must be the one `as_str` promises:
    /// the admin API deserialises this enum from JSON and the repository
    /// persists `as_str`, so a disagreement would store a value the reader
    /// cannot parse back.
    #[test]
    fn the_public_client_method_serialises_as_its_wire_value() {
        assert_eq!(
            serde_json::to_value(ClientAuthMethod::None).unwrap(),
            serde_json::json!("none"),
        );
        assert_eq!(
            serde_json::from_value::<ClientAuthMethod>(serde_json::json!("none")).unwrap(),
            ClientAuthMethod::None,
        );
    }

    #[test]
    fn device_grant_status_round_trips_and_refuses_the_unknown() {
        for status in [
            DeviceGrantStatus::Pending,
            DeviceGrantStatus::Approved,
            DeviceGrantStatus::Denied,
            DeviceGrantStatus::Redeemed,
        ] {
            assert_eq!(DeviceGrantStatus::from_wire(status.as_str()), Some(status));
        }
        assert_eq!(
            DeviceGrantStatus::from_wire(" APPROVED "),
            Some(DeviceGrantStatus::Approved)
        );
        // Failing closed matters most here: a status that defaulted to
        // `Approved` would hand out tokens for a grant nobody approved.
        for raw in ["approve", "granted", "", "pending "] {
            if raw.trim() == "pending" {
                continue;
            }
            assert_eq!(DeviceGrantStatus::from_wire(raw), None, "raw = {raw:?}");
        }
    }

    // -----------------------------------------------------------------------
    // The mutually-exclusive registration counters.
    //
    // Both counters exist so that the pending registration, the merged update
    // and the stored row cannot disagree about what "registered" means. The
    // blank-string case is the whole point: `Some("")` is how the API says
    // "clear this", and if the counter treated it as present, a client could
    // pass validation with one binding and be stored with none.
    // -----------------------------------------------------------------------

    #[test]
    fn mtls_binding_count_ignores_absent_and_blank_parameters() {
        assert_eq!(count_mtls_bindings(None, None, None), 0);
        assert_eq!(count_mtls_bindings(Some("CN=a"), None, None), 1);
        assert_eq!(count_mtls_bindings(None, Some("a.test"), None), 1);
        assert_eq!(count_mtls_bindings(None, None, Some("https://a.test")), 1);
        // Blank and whitespace-only are NOT registered parameters.
        assert_eq!(count_mtls_bindings(Some(""), Some("   "), Some("\t")), 0);
        // RFC 8705 permits exactly one; the counter is what makes two visible.
        assert_eq!(count_mtls_bindings(Some("CN=a"), Some("a.test"), None), 2);
        assert_eq!(
            count_mtls_bindings(Some("CN=a"), Some("a.test"), Some("https://a.test")),
            3
        );
        // A blank alongside a real one still counts one, not two.
        assert_eq!(count_mtls_bindings(Some("CN=a"), Some(" "), None), 1);
    }

    #[test]
    fn jwks_source_count_ignores_absent_and_blank_sources() {
        assert_eq!(count_jwks_sources(None, None), 0);
        assert_eq!(count_jwks_sources(Some("{\"keys\":[]}"), None), 1);
        assert_eq!(count_jwks_sources(None, Some("https://a.test/jwks")), 1);
        assert_eq!(count_jwks_sources(Some(""), Some("  ")), 0);
        // Two sources means the client's credentials are the union of a
        // document it controls and one it publishes — RFC 7591 permits one.
        assert_eq!(
            count_jwks_sources(Some("{\"keys\":[]}"), Some("https://a.test/jwks")),
            2
        );
    }

    // -----------------------------------------------------------------------
    // Fixtures for the struct-level helpers.
    // -----------------------------------------------------------------------

    fn client() -> OAuth2Client {
        OAuth2Client {
            id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            client_id: "client-1".into(),
            client_secret_hash: "hash".into(),
            name: "Client One".into(),
            redirect_uris: vec!["https://rp.test/cb".into()],
            grant_types: vec!["authorization_code".into()],
            scopes: vec!["openid".into()],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            require_par: false,
            profile: ClientProfile::Standard,
            token_endpoint_auth_method: ClientAuthMethod::ClientSecretPost,
            tls_client_auth_subject_dn: None,
            tls_client_auth_san_dns: None,
            tls_client_auth_san_uri: None,
            self_signed_tls_client_auth_thumbprints: Vec::new(),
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
            managed_by: ManagedBy::Admin,
            registered_with_initial_access_token: false,
            last_authorized_at: None,
            ciba: Default::default(),
            default_idp: None,
            id_token_signed_response_alg: None,
        }
    }

    fn create() -> CreateOAuth2Client {
        CreateOAuth2Client {
            tenant_id: Uuid::new_v4(),
            name: "Client One".into(),
            redirect_uris: vec!["https://rp.test/cb".into()],
            grant_types: vec!["authorization_code".into()],
            scopes: vec!["openid".into()],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            require_par: false,
            profile: ClientProfile::Standard,
            token_endpoint_auth_method: ClientAuthMethod::ClientSecretPost,
            tls_client_auth_subject_dn: None,
            tls_client_auth_san_dns: None,
            tls_client_auth_san_uri: None,
            self_signed_tls_client_auth_thumbprints: Vec::new(),
            tls_client_certificate_bound_access_tokens: false,
            jwks: None,
            jwks_uri: None,
            dpop_bound_access_tokens: false,
            dpop_require_nonce: false,
            authn_request_params: AuthnRequestParamsMode::Ignore,
            browser_sso: false,
            allowed_resources: Vec::new(),
            managed_by: ManagedBy::Admin,
            registered_with_initial_access_token: false,
            ciba: Default::default(),
            default_idp: None,
            id_token_signed_response_alg: None,
        }
    }

    #[test]
    fn the_counters_read_the_same_way_from_a_row_and_from_a_pending_registration() {
        // The invariant the free functions exist to protect: a registration
        // that validates as "exactly one binding" must still count one after
        // it has been stored. Asserting them separately would let the two
        // drift; asserting them against each other is the actual contract.
        let mut c = create();
        c.tls_client_auth_san_dns = Some("a.test".into());
        c.jwks_uri = Some("https://a.test/jwks".into());

        let mut row = client();
        row.tls_client_auth_san_dns = c.tls_client_auth_san_dns.clone();
        row.jwks_uri = c.jwks_uri.clone();

        assert_eq!(c.mtls_binding_count(), row.mtls_binding_count());
        assert_eq!(c.jwks_source_count(), row.jwks_source_count());
        assert_eq!(row.mtls_binding_count(), 1);
        assert_eq!(row.jwks_source_count(), 1);

        // ...and a blank clears it on both sides identically.
        c.tls_client_auth_san_dns = Some("  ".into());
        row.tls_client_auth_san_dns = Some("  ".into());
        assert_eq!(c.mtls_binding_count(), 0);
        assert_eq!(row.mtls_binding_count(), 0);
    }

    #[test]
    fn sender_constrained_asks_the_question_rather_than_enumerating_mechanisms() {
        let mut c = client();
        assert!(!c.is_sender_constrained());
        c.tls_client_certificate_bound_access_tokens = true;
        assert!(c.is_sender_constrained());
        c.tls_client_certificate_bound_access_tokens = false;
        c.dpop_bound_access_tokens = true;
        assert!(c.is_sender_constrained());
        // Both at once is not a contradiction — it is still constrained.
        c.tls_client_certificate_bound_access_tokens = true;
        assert!(c.is_sender_constrained());
    }

    // -----------------------------------------------------------------------
    // Update patches.
    // -----------------------------------------------------------------------

    #[test]
    fn touches_security_profile_is_false_only_for_a_patch_that_cannot_change_it() {
        // A rename must not force the caller to read the stored row back.
        let patch = UpdateOAuth2Client::default();
        assert!(!patch.touches_security_profile());

        // Every field the profile rules read must flip it. Listing them here
        // is the point: a field added to the struct but forgotten in
        // `touches_security_profile` would let a patch change the client's
        // security posture while being validated against the OLD row.
        type Patch = Box<dyn Fn(&mut UpdateOAuth2Client)>;
        let cases: Vec<Patch> = vec![
            Box::new(|u| u.profile = Some(ClientProfile::Fapi2)),
            Box::new(|u| u.token_endpoint_auth_method = Some(ClientAuthMethod::PrivateKeyJwt)),
            Box::new(|u| u.require_par = Some(true)),
            Box::new(|u| u.tls_client_certificate_bound_access_tokens = Some(true)),
            Box::new(|u| u.tls_client_auth_subject_dn = Some("CN=a".into())),
            Box::new(|u| u.tls_client_auth_san_dns = Some("a.test".into())),
            Box::new(|u| u.tls_client_auth_san_uri = Some("https://a.test".into())),
            Box::new(|u| u.self_signed_tls_client_auth_thumbprints = Some(vec!["ab".into()])),
            Box::new(|u| u.jwks = Some("{}".into())),
            Box::new(|u| u.jwks_uri = Some("https://a.test/jwks".into())),
            Box::new(|u| u.dpop_bound_access_tokens = Some(true)),
            Box::new(|u| u.dpop_require_nonce = Some(true)),
            // X7.1 — both new fields, and `scopes`, which the sensitive-scope
            // arm now reads.
            Box::new(|u| u.authn_request_params = Some(AuthnRequestParamsMode::Honour)),
            Box::new(|u| u.browser_sso = Some(true)),
            Box::new(|u| u.scopes = Some(vec!["openid".into(), "address".into()])),
        ];
        for (i, set) in cases.iter().enumerate() {
            let mut u = UpdateOAuth2Client::default();
            set(&mut u);
            assert!(u.touches_security_profile(), "case {i} did not flip it");
        }
    }

    #[test]
    fn with_update_applied_merges_only_the_profile_relevant_fields() {
        let mut row = client();
        row.name = "original".into();
        row.tls_client_auth_subject_dn = Some("CN=old".into());

        let patch = UpdateOAuth2Client {
            profile: Some(ClientProfile::Fapi2),
            token_endpoint_auth_method: Some(ClientAuthMethod::PrivateKeyJwt),
            require_par: Some(true),
            tls_client_certificate_bound_access_tokens: Some(true),
            tls_client_auth_subject_dn: Some("CN=new".into()),
            self_signed_tls_client_auth_thumbprints: Some(vec!["aabb".into()]),
            jwks: Some("{\"keys\":[]}".into()),
            dpop_bound_access_tokens: Some(true),
            dpop_require_nonce: Some(true),
            authn_request_params: None,
            browser_sso: None,
            ..Default::default()
        };
        let merged = row.clone().with_update_applied(&patch);

        assert_eq!(merged.profile, ClientProfile::Fapi2);
        assert_eq!(
            merged.token_endpoint_auth_method,
            ClientAuthMethod::PrivateKeyJwt
        );
        assert!(merged.require_par);
        assert!(merged.tls_client_certificate_bound_access_tokens);
        assert_eq!(merged.tls_client_auth_subject_dn.as_deref(), Some("CN=new"));
        assert_eq!(merged.self_signed_tls_client_auth_thumbprints, vec!["aabb"]);
        assert_eq!(merged.jwks.as_deref(), Some("{\"keys\":[]}"));
        assert!(merged.dpop_bound_access_tokens);
        assert!(merged.dpop_require_nonce);

        // Deliberately NOT merged: the result exists only to be validated, and
        // carrying the rest would invite it to be mistaken for the row about
        // to be written.
        assert_eq!(merged.name, "original");
    }

    #[test]
    fn with_update_applied_leaves_untouched_fields_alone() {
        let mut row = client();
        row.profile = ClientProfile::Fapi2;
        row.require_par = true;
        row.tls_client_auth_san_dns = Some("keep.test".into());
        row.jwks_uri = Some("https://keep.test/jwks".into());

        let merged = row
            .clone()
            .with_update_applied(&UpdateOAuth2Client::default());

        assert_eq!(merged.profile, ClientProfile::Fapi2);
        assert!(merged.require_par);
        assert_eq!(merged.tls_client_auth_san_dns.as_deref(), Some("keep.test"));
        assert_eq!(merged.jwks_uri.as_deref(), Some("https://keep.test/jwks"));
    }

    #[test]
    fn an_empty_string_in_a_patch_clears_the_field_exactly_as_the_write_will() {
        // This is the case the doc comment singles out. If validation saw the
        // OLD DN while the repository stored `None`, an update that clears the
        // last `tls_client_auth_*` parameter would pass validation and then
        // store a client that can authenticate nothing.
        let mut row = client();
        row.token_endpoint_auth_method = ClientAuthMethod::TlsClientAuth;
        row.tls_client_auth_subject_dn = Some("CN=old".into());
        row.jwks = Some("{\"keys\":[]}".into());
        assert_eq!(row.mtls_binding_count(), 1);

        let patch = UpdateOAuth2Client {
            tls_client_auth_subject_dn: Some(String::new()),
            jwks: Some("   ".into()),
            ..Default::default()
        };
        let merged = row.with_update_applied(&patch);

        assert_eq!(merged.tls_client_auth_subject_dn, None);
        assert_eq!(merged.jwks, None);
        // ...and the counter agrees, which is the invariant that matters:
        // validation now sees zero bindings and can refuse the update.
        assert_eq!(merged.mtls_binding_count(), 0);
        assert_eq!(merged.jwks_source_count(), 0);
    }

    // -- X7.1: the two new fields, and the pre-migration decode -----------

    #[test]
    fn authn_request_params_mode_round_trips_through_its_wire_form() {
        for mode in [
            AuthnRequestParamsMode::Ignore,
            AuthnRequestParamsMode::Honour,
        ] {
            assert_eq!(AuthnRequestParamsMode::from_wire(mode.as_str()), Some(mode));
        }
        // Case and surrounding whitespace are an operator's typing, not a
        // different policy — the same tolerance `ClientProfile` allows.
        assert_eq!(
            AuthnRequestParamsMode::from_wire("  HONOUR "),
            Some(AuthnRequestParamsMode::Honour)
        );
    }

    /// An unrecognised value must not resolve to either lane. Guessing
    /// `Honour` would act on parameters nobody opted into; guessing `Ignore`
    /// would hide the fact that this binary is older than the row.
    #[test]
    fn an_unrecognised_authn_request_params_mode_is_refused() {
        for bad in ["", "honor", "yes", "true", "ignore-ish"] {
            assert_eq!(
                AuthnRequestParamsMode::from_wire(bad),
                None,
                "{bad:?} must not resolve to a lane"
            );
        }
    }

    #[test]
    fn the_stricter_lane_is_the_default() {
        assert_eq!(
            AuthnRequestParamsMode::default(),
            AuthnRequestParamsMode::Ignore
        );
        assert!(!AuthnRequestParamsMode::default().is_honour());
    }

    /// **Invariant 4's compatibility half.** A client row serialised before
    /// schema v54 carries neither new field. It must decode to exactly the
    /// behaviour it had: parameters ignored, no login hop.
    ///
    /// Asserted against a JSON document with the fields *absent* rather than
    /// against `Default`, because absence is the case that actually occurs in
    /// a database and the one a `#[serde(default)]` that went missing would
    /// break.
    #[test]
    fn a_pre_v54_client_row_decodes_to_todays_behaviour() {
        let pre_v54 = serde_json::json!({
            "id": Uuid::new_v4(),
            "tenant_id": Uuid::new_v4(),
            "client_id": "oa_legacy",
            "client_secret_hash": "hash",
            "name": "a client registered before X7.1",
            "redirect_uris": ["https://rp.example/cb"],
            "grant_types": ["authorization_code"],
            "scopes": ["openid"],
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        });
        let c: OAuth2Client = serde_json::from_value(pre_v54).expect("a pre-v54 row must decode");
        assert_eq!(c.authn_request_params, AuthnRequestParamsMode::Ignore);
        assert!(!c.browser_sso);
    }

    /// The same for a pending registration: an admin API caller that has never
    /// heard of the fields registers a client that behaves as before.
    #[test]
    fn a_registration_omitting_the_new_fields_gets_the_stricter_lane() {
        let create: CreateOAuth2Client = serde_json::from_value(serde_json::json!({
            "tenant_id": Uuid::new_v4(),
            "name": "n",
            "redirect_uris": ["https://rp.example/cb"],
            "grant_types": ["authorization_code"],
            "scopes": ["openid"],
        }))
        .expect("a registration without the new fields must decode");
        assert_eq!(create.authn_request_params, AuthnRequestParamsMode::Ignore);
        assert!(!create.browser_sso);
    }

    /// A pushed request stored before schema v54 has none of the nine
    /// parameters, and must not fail to decode because of it.
    #[test]
    fn a_pre_v54_pushed_request_decodes_with_no_authn_parameters() {
        let p: PushedAuthParams = serde_json::from_value(serde_json::json!({
            "response_type": "code",
            "redirect_uri": "https://rp.example/cb",
            "scope": "openid",
            "state": null,
            "code_challenge": null,
            "code_challenge_method": null,
            "nonce": null,
        }))
        .expect("a pre-v54 pushed request must decode");
        assert_eq!(p.prompt, None);
        assert_eq!(p.max_age, None);
        assert_eq!(p.acr_values, None);
        assert_eq!(p.claims, None);
        assert_eq!(p.id_token_hint, None);
        assert_eq!(p.login_hint, None);
        assert_eq!(p.display, None);
        assert_eq!(p.ui_locales, None);
        assert_eq!(p.claims_locales, None);
    }

    /// The merge must carry both new fields and `scopes`, or an update
    /// validated against the merged row would be validated against the wrong
    /// one.
    #[test]
    fn with_update_applied_merges_the_new_fields() {
        let stored = client();
        assert_eq!(stored.authn_request_params, AuthnRequestParamsMode::Ignore);

        let merged = stored.clone().with_update_applied(&UpdateOAuth2Client {
            authn_request_params: Some(AuthnRequestParamsMode::Honour),
            browser_sso: Some(true),
            scopes: Some(vec!["openid".into(), "address".into()]),
            ..Default::default()
        });
        assert_eq!(merged.authn_request_params, AuthnRequestParamsMode::Honour);
        assert!(merged.browser_sso);
        assert_eq!(merged.scopes, ["openid", "address"]);

        // A patch that says nothing changes nothing.
        let untouched = stored
            .clone()
            .with_update_applied(&UpdateOAuth2Client::default());
        assert_eq!(untouched.authn_request_params, stored.authn_request_params);
        assert_eq!(untouched.browser_sso, stored.browser_sso);
        assert_eq!(untouched.scopes, stored.scopes);
    }
}
