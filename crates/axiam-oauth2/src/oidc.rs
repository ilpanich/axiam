//! OpenID Connect Discovery, JWKS, and UserInfo types.

use axiam_auth::keyring::{JwtKey, JwtKeyring, JwtPublicKey};
use axiam_core::models::oauth2_client::TokenSigningAlg;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Discovery Document (RFC 8414 / OpenID Connect Discovery 1.0)
// ---------------------------------------------------------------------------

/// RFC 8705 §5 `mtls_endpoint_aliases` — the endpoints re-based on the host
/// that performs the mutual-TLS handshake.
///
/// Present only when the deployment configured a separate mTLS host
/// (`AXIAM__AUTH__OAUTH2_MTLS_BASE_URL`); a client doing mTLS MUST prefer an
/// alias over the top-level endpoint of the same name.
//
// The rest of the rationale is deliberately NOT a doc comment: utoipa lifts a
// doc block verbatim into the OpenAPI `description`, and eleven SDK repos
// vendor `sdks/openapi.json` byte-for-byte. A design argument belongs in the
// source, where it is read by whoever changes this; a two-kilobyte markdown
// table belongs in neither a generated client nor eleven re-vendor rounds.
// Same reasoning as the F3 note on `handlers::oauth2::jwks`.
//
// # What is aliased, and what deliberately is not
//
// An endpoint belongs here exactly when reaching it over mTLS is meaningful —
// either the authorization server authenticates the client there (§2), or the
// caller presents a certificate-bound token there (§3.2):
//
// | Endpoint | Why it is aliased |
// |---|---|
// | `token_endpoint` | client authentication, and where a bound token is minted |
// | `revocation_endpoint` | client authentication (RFC 7009 §2.1) |
// | `introspection_endpoint` | client authentication (RFC 7662 §2.1) |
// | `device_authorization_endpoint` | client authentication (RFC 8628 §3.1) |
// | `pushed_authorization_request_endpoint` | client authentication (RFC 9126 §2) |
// | `backchannel_authentication_endpoint` | client authentication (CIBA Core §7.1) — a `tls_client_auth` CIBA client, the FAPI-CIBA shape, has no other way to present its certificate (D-61; contract §21.3.1 vector A amended to seven) |
// | `userinfo_endpoint` | a `cnf`-bound access token is refused unless presented on the connection it is bound to |
//
// Three endpoints AXIAM publishes are absent, and their absence is the design
// rather than an omission:
//
// - `authorization_endpoint` and `end_session_endpoint` are front-channel: the
//   visitor is a browser, the authorization server authenticates the *user*
//   there and never the client, and prompting a browser for a client
//   certificate produces a native chooser dialog most users cannot answer.
// - `jwks_uri` is unauthenticated public key material. Putting it behind a
//   handshake gains nothing and costs every client that only wanted to verify a
//   signature.
//
// `issuer` is absent for a different reason again: it is an identifier, not an
// endpoint. OIDC Core §2 requires it to match the `iss` of every token exactly,
// so a per-transport `issuer` would break token validation on the transport
// that got the alias.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct MtlsEndpointAliases {
    /// RFC 8705 §2 and §3 — client authentication and the mint of a
    /// certificate-bound token.
    pub token_endpoint: String,
    /// OIDC Core §5.3, reached with an access token that may carry `cnf`.
    pub userinfo_endpoint: String,
    /// RFC 7009 §2.1 — authenticates the client.
    pub revocation_endpoint: String,
    /// RFC 7662 §2.1 — authenticates the caller.
    pub introspection_endpoint: String,
    /// RFC 8628 §3.1 — authenticates the client.
    pub device_authorization_endpoint: String,
    /// RFC 9126 §2 — authenticates the client.
    pub pushed_authorization_request_endpoint: String,
    /// CIBA Core §7.1 — authenticates the client.
    pub backchannel_authentication_endpoint: String,
}

/// The authentication context class reference for a single-factor login
/// (X7 G3/G4).
///
/// An AXIAM URN rather than one of the several competing registries because
/// the value must mean exactly one thing across every deployment: an operator
/// who can configure the string can configure it to say `mfa` for a password
/// login, and an `acr` an RP cannot trust is worse than none.
pub const ACR_SINGLE_FACTOR: &str = "urn:axiam:acr:1fa";

/// The authentication context class reference for a login that completed a
/// second factor (X7 G3/G4). See [`ACR_SINGLE_FACTOR`].
pub const ACR_MULTI_FACTOR: &str = "urn:axiam:acr:mfa";

/// OpenID Connect Discovery 1.0 metadata document.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct OidcDiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub revocation_endpoint: String,
    pub introspection_endpoint: String,
    /// RFC 8628 §4 — B2. Advertised unconditionally because the grant is
    /// always mounted; a device that reads discovery is exactly the client
    /// that cannot be told the URL out of band.
    pub device_authorization_endpoint: String,
    /// RFC 9126 §5 — B5. Advertised unconditionally because the endpoint is
    /// always mounted.
    pub pushed_authorization_request_endpoint: String,
    /// The **server-wide** default, which is `false`: PAR is available to
    /// every client but demanded of none. Per-client enforcement is
    /// `require_par` on the registration and is deliberately not discoverable
    /// — RFC 9126 §5 scopes this metadata to the server, and publishing a
    /// per-client answer here would leak one client's posture to every other
    /// reader of the document.
    pub require_pushed_authorization_requests: bool,
    /// CIBA Core §4 — G-7. Advertised unconditionally because the endpoint
    /// is always mounted; whether a client may use it is its registration.
    pub backchannel_authentication_endpoint: String,
    /// CIBA Core §4 — `poll` and `ping`. `push` is not offered.
    pub backchannel_token_delivery_modes_supported: Vec<String>,
    /// CIBA Core §4 — `false`: AXIAM accepts no `user_code`.
    pub backchannel_user_code_parameter_supported: bool,
    /// CIBA Core §4 — the algorithms a signed authentication request
    /// (§7.1.1) may use: `PS256`, `ES256`, `EdDSA`. Never `none`. Omitted
    /// without a usable issuer, where every signed request is refused (#1115).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub backchannel_authentication_request_signing_alg_values_supported: Vec<String>,
    /// OIDC RP-Initiated Logout 1.0 §3 — B5.
    pub end_session_endpoint: String,
    /// Back-Channel Logout 1.0 §3.
    pub backchannel_logout_supported: bool,
    /// The claim that AXIAM puts `sid` in its logout tokens — which it does,
    /// unconditionally. An RP reads this to know it can match a logout token
    /// to one session rather than having to end every session for the subject.
    pub backchannel_logout_session_supported: bool,
    pub response_types_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    /// RFC 8414 §2 — #526 (P23W2-06). The token endpoint's list: revocation
    /// authenticates the client by the same code, public clients included
    /// (RFC 7009 §2.1). Absent, RFC 8414 reads it as `client_secret_basic`
    /// alone.
    pub revocation_endpoint_auth_methods_supported: Vec<String>,
    /// RFC 8414 §2 — #526 (P23W2-06). The token endpoint's list without
    /// `none`: introspection refuses a public client (RFC 7662 §2.1).
    pub introspection_endpoint_auth_methods_supported: Vec<String>,
    pub claims_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    /// RFC 9207 §3 — X5.1. AXIAM emits `iss` on **every** authorization
    /// response, success and error alike, for every client, so this is
    /// unconditionally true. See `handlers::oauth2::append_issuer` for why it
    /// is not made conditional.
    pub authorization_response_iss_parameter_supported: bool,
    /// RFC 8705 §3.3 — X5.1. Certificate-bound access tokens are available;
    /// whether a given client *gets* them is that client's
    /// `tls_client_certificate_bound_access_tokens` registration, which is
    /// deliberately not discoverable for the same reason `require_par` is not:
    /// this document is scoped to the server, and a per-client answer here
    /// would leak one client's posture to every reader.
    pub tls_client_certificate_bound_access_tokens: bool,
    /// OIDC Discovery §3 — X7 G12. `false`, and truthfully so: AXIAM accepts
    /// no request object by value (see `authorize::RequestObject` for why it
    /// never will).
    ///
    /// `request_uri_parameter_supported` is deliberately **absent** rather
    /// than `false`: its default is `true`, and that is the truthful answer —
    /// AXIAM does accept `request_uri`, for the PAR handles RFC 9126 defines.
    /// Publishing `false` would tell a conforming client not to use PAR.
    pub request_parameter_supported: bool,
    /// OIDC Discovery §3 — X7. `true`: the `userinfo` member of the `claims`
    /// document is honoured on every lane (`crate::claims_request`), and the
    /// `id_token.acr` member on the honour lane. A `fapi2` client asking for
    /// `id_token.acr`, or for `id_token.auth_time` as essential, is refused
    /// `invalid_request` rather than having the member dropped
    /// (`crate::fapi::enforce_authorization_request`).
    pub claims_parameter_supported: bool,
    /// OIDC Discovery §3 — X7 G3/G4. The authentication context class
    /// references AXIAM can assert.
    ///
    /// A capability statement, not a promise about any particular client: a
    /// client on the `ignore` lane (every client today) receives no `acr`
    /// claim at all. Two fixed URNs rather than operator-defined strings so
    /// that an ACR cannot be configured to mean whatever an echo of the
    /// request said it meant.
    pub acr_values_supported: Vec<String>,
    /// RFC 9449 §5.1 — X5.1 second half. The JWS algorithms AXIAM accepts on a
    /// DPoP proof.
    ///
    /// Its **presence** is what tells a client DPoP is supported at all; RFC
    /// 9449 defines no separate boolean. The list is the profile's three, and
    /// notably excludes `RS256` — the omission a client library defaulting to
    /// RSA will hit first, and the reason advertising the list matters rather
    /// than merely advertising support.
    pub dpop_signing_alg_values_supported: Vec<String>,
    /// RFC 8414 §2 / RFC 7636 §4.3 — the PKCE transformations AXIAM accepts.
    ///
    /// `S256`, and only `S256`: `authorize` refuses `plain` outright, so a
    /// list carrying it would be a lie the client discovers one redirect
    /// later.
    ///
    /// Its **absence** was a real finding of the first FAPI 2.0 conformance
    /// run (`EnsureServerConfigurationSupportsCodeChallengeMethodS256`
    /// reported NOT FOUND). RFC 8414 defines no default for this member, so
    /// silence does not mean "S256" — it means a conforming client cannot
    /// establish that PKCE is available at all, which for a profile that
    /// *requires* PKCE is a failed check rather than a cosmetic omission.
    pub code_challenge_methods_supported: Vec<String>,
    /// RFC 8414 §2 — the JWS algorithms AXIAM accepts on a `private_key_jwt`
    /// client assertion.
    ///
    /// Derived from [`crate::jose::permitted_algorithm_names`] rather than
    /// written out here, so the advertisement cannot drift from the verifier
    /// that has to honour it.
    ///
    /// Also absent until the first conformance run named it
    /// (`FAPI2CheckDiscEndpointTokenEndpointAuthSigningAlgValuesSupported`).
    /// The member is required once an assertion-based method is advertised,
    /// and `token_endpoint_auth_methods_supported` above advertises
    /// `private_key_jwt` wherever the issuer is usable. Without one (#1115)
    /// neither the method nor these three members are published.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub token_endpoint_auth_signing_alg_values_supported: Vec<String>,
    /// RFC 8414 §2 — the `private_key_jwt` assertion algorithms at the
    /// revocation endpoint; required because the method is listed there.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub revocation_endpoint_auth_signing_alg_values_supported: Vec<String>,
    /// RFC 8414 §2 — as for revocation, at the introspection endpoint.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub introspection_endpoint_auth_signing_alg_values_supported: Vec<String>,
    /// RFC 8705 §5 — the mTLS-specific endpoint URLs, when this deployment
    /// terminates mutual TLS somewhere other than the issuer's own host.
    /// Absent (not `null`) when it does not.
    //
    // The `skip_serializing_if` is load-bearing, not cosmetic: a *present*
    // member tells a conforming client it MUST switch hosts. Serialising
    // `"mtls_endpoint_aliases": null` on the single-listener deployment would
    // hand every mTLS client a member to interpret where the RFC wants none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtls_endpoint_aliases: Option<MtlsEndpointAliases>,
    /// RFC 7591 §2 / RFC 8414 §2 `registration_endpoint` — T21.4.
    ///
    /// Present **only** when the tenant this document describes has dynamic
    /// client registration enabled. That is the same per-tenant conditionality
    /// the two sensitive-scope members already have, and I7 is why it is
    /// phrased that way rather than as a per-client one: this is a statement
    /// about what the deployment will do for the tenant named in the request,
    /// not about any client's posture.
    ///
    /// `Option` with `skip_serializing_if`, not an empty string, and the
    /// distinction is load-bearing for I1: a tenant on the default policy
    /// receives a document with the member **absent**, byte-identical to the
    /// one served before T21.4. RFC 8414 §2 makes the member OPTIONAL and
    /// defines no default, so absence is the truthful way to say "this server
    /// does not register clients for you" — where an empty or present-but-dead
    /// URL would be a value a conforming client would try.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    /// `client_id_metadata_document_supported` —
    /// `draft-ietf-oauth-client-id-metadata-document` (T21.5).
    ///
    /// Present, and `true`, **only** when the tenant this document describes
    /// has the mechanism enabled; the same per-tenant conditionality
    /// `registration_endpoint` has, for the same reason (I7). `Option` with
    /// `skip_serializing_if` rather than a plain `false`, and the distinction
    /// is I1: a tenant on the default policy receives a document with the
    /// member **absent**, byte-identical to the one served before this task.
    ///
    /// A `false` would also be a slightly different claim from an absence —
    /// "this server has considered your URL-shaped client_id and will not
    /// resolve it" rather than "this server says nothing about it" — and the
    /// second is the truthful one for a deployment that has never heard of the
    /// draft.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id_metadata_document_supported: Option<bool>,
}

/// Build the endpoint paths for a base URL.
///
/// The single place the endpoint *paths* are written down, so a top-level
/// endpoint and its RFC 8705 §5 alias cannot drift apart. They did in the first
/// draft of this change — a `/oauth2/device_authorization` alias against a
/// `/oauth2/device_authorization` top-level is easy to keep in step by hand
/// right up until one of them is renamed.
macro_rules! endpoint {
    ($base:expr, $path:literal) => {
        format!("{}{}", $base, $path)
    };
}

/// Append `?tenant_id=<uuid>` to an endpoint URL, when this document describes
/// one tenant.
///
/// # Why an endpoint URL carries a query string at all
///
/// Because AXIAM's OAuth2 endpoints need one, and OIDC Discovery exists so that
/// a relying party needs nothing else. Every endpoint that authenticates a
/// *client* — token, PAR, introspection, revocation, device authorization,
/// end-session — takes a **required** `tenant_id`, and `/oauth2/authorize`
/// needs one for a request with no principal, which is every browser arriving
/// from a relying party. Until this function existed the document advertised
/// all of them bare, so a client that followed the document exactly got
/// `400 Query deserialize error: missing field tenant_id` at the token
/// endpoint. That is what the first OpenID Foundation conformance run hit, and
/// it is equally what any third-party client would hit.
///
/// RFC 6749 §3.1 and §3.2 both allow these endpoints to include a query
/// component and require the client to **retain** it when adding parameters of
/// its own, so this is the mechanism the specification provides rather than a
/// workaround for the lack of one.
///
/// `userinfo_endpoint` and `jwks_uri` are deliberately NOT passed through here:
/// UserInfo resolves the tenant from the bearer token that authenticates the
/// call, and a JWKS is a deployment-wide document. Adding a parameter neither
/// reads would be noise a client has to carry.
fn tenant_scoped(url: String, tenant_id: Option<Uuid>) -> String {
    match tenant_id {
        // Every caller passes a URL this module just built from a validated
        // issuer, so none of them already carries a query — `?` is correct and
        // `&` would be wrong. Asserted by
        // `every_tenant_scoped_endpoint_has_exactly_one_query_string`.
        Some(id) => format!("{url}?tenant_id={id}"),
        None => url,
    }
}

/// Build the RFC 8705 §5 aliases for a base URL, or `None` when there is no
/// separate mTLS host.
///
/// `Err` when `mtls_base_url` is `Some` but not an absolute URL. That is a
/// deliberate refusal rather than a silent `None`: the whole point of the
/// member is to stop an mTLS client using the conventional endpoints, so
/// dropping it on a typo would produce exactly the failure the operator
/// configured it to prevent — and would do so invisibly, since a client cannot
/// tell an absent alias from one the server meant to send.
fn build_mtls_aliases(
    mtls_base_url: Option<&str>,
    tenant_id: Option<Uuid>,
) -> Result<Option<MtlsEndpointAliases>, String> {
    let Some(base) = mtls_base_url else {
        return Ok(None);
    };
    let base = base.trim_end_matches('/');

    // `Url::parse` accepts only absolute URLs, which is the property wanted
    // here: a relative alias is not resolvable against anything a client holds.
    let parsed = url::Url::parse(base).map_err(|e| format!("not a valid absolute URL: {e}"))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        // `http` is tolerated for the same reason the rest of the test and
        // compose topology tolerates it, and for no other; mutual TLS over
        // cleartext is a contradiction, so a deployment reaching this with
        // `http` has a configuration error the operator needs to see rather
        // than a document to serve.
        return Err(format!(
            "scheme must be https (or http for local development), got {:?}",
            parsed.scheme()
        ));
    }
    // A base URL is concatenated with an endpoint path, so a query or fragment
    // on it lands in the middle of the result:
    // `https://mtls.example.com?x=1` + `/oauth2/token` is a URL that parses and
    // points nowhere. Refusing is the same fail-closed call as the scheme
    // check — a malformed alias is worse than no alias, because a client will
    // dutifully try it.
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(
            "must be a bare base URL: a query string or fragment cannot carry an endpoint path"
                .to_owned(),
        );
    }

    // An alias must be usable on arrival, and every one of these but UserInfo
    // authenticates a client and therefore needs the tenant. An alias that
    // omitted it would be strictly worse than no alias: RFC 8705 §5 tells an
    // mTLS client it MUST use these, so it would follow a URL that cannot work
    // and would have no conventional endpoint to fall back to.
    Ok(Some(MtlsEndpointAliases {
        token_endpoint: tenant_scoped(endpoint!(base, "/oauth2/token"), tenant_id),
        userinfo_endpoint: endpoint!(base, "/oauth2/userinfo"),
        revocation_endpoint: tenant_scoped(endpoint!(base, "/oauth2/revoke"), tenant_id),
        introspection_endpoint: tenant_scoped(endpoint!(base, "/oauth2/introspect"), tenant_id),
        device_authorization_endpoint: tenant_scoped(
            endpoint!(base, "/oauth2/device_authorization"),
            tenant_id,
        ),
        pushed_authorization_request_endpoint: tenant_scoped(
            endpoint!(base, "/oauth2/par"),
            tenant_id,
        ),
        backchannel_authentication_endpoint: tenant_scoped(
            endpoint!(base, "/oauth2/bc-authorize"),
            tenant_id,
        ),
    }))
}

/// Build a fully-populated OIDC discovery document for the given issuer URL, of
/// a deployment that signs with its default algorithm.
///
/// `mtls_base_url` is the deployment's separate mutual-TLS host, when it has
/// one; `None` omits RFC 8705 §5 `mtls_endpoint_aliases` from the document.
///
/// # Errors
///
/// Only when `mtls_base_url` is `Some` and not a usable absolute URL. Every
/// other field is derived from `issuer`, whose validation is the caller's —
/// the discovery handler parses it before calling and answers `500` itself, and
/// that check predates this one.
pub fn build_discovery_document(
    issuer: &str,
    mtls_base_url: Option<&str>,
) -> Result<OidcDiscoveryDocument, String> {
    build_discovery_document_for(
        issuer,
        mtls_base_url,
        TenantCapabilities::default(),
        None,
        &[TokenSigningAlg::EdDsa],
    )
}

/// [`build_discovery_document`], told whether the tenant this document
/// describes has the X7 G8 sensitive scopes enabled (W7, plan §6).
///
/// # The plan assumed a tenant-scoped document; there is not one
///
/// Plan §6 heads its table "tenant-scoped discovery document" and gates two
/// rows on the tenant switch. `GET /.well-known/openid-configuration` takes no
/// tenant: it is registered at the host root, reads only `AuthConfig`, and
/// describes the deployment. So the gate had to be built rather than used, and
/// `false` — omit the two scopes — is what a caller that names no tenant gets.
///
/// That default is the honest answer rather than a cautious one. Discovery
/// says what a relying party may ask for, and with no tenant named the server
/// genuinely does not know: one tenant may have the capability on and the next
/// may not. Advertising it unconditionally would tell every relying party in
/// every tenant that `address` is available, and most of them would be refused
/// `invalid_scope` on the first request.
///
/// Note the contrast with `auth_time`/`acr`/`amr`, added to `claims_supported`
/// by W1 *unconditionally* with the argument that "discovery describes the
/// server's capabilities, not any one client's grant". That argument holds
/// there and not here, and the difference is who decides: those three are a
/// per-**client** registration, and this is a per-**tenant** switch. A document
/// that cannot name the client is still truthful about what the server can do
/// for some client; a document that cannot name the tenant cannot say whether
/// the capability exists at all in the deployment the caller is talking to.
/// [`build_discovery_document_for`]'s per-tenant capability inputs.
///
/// A struct rather than a growing tail of `bool` parameters: there are two
/// today and T5 adds a third, and three adjacent booleans at a call site is
/// three chances to transpose two of them.
#[derive(Debug, Clone, Copy, Default)]
pub struct TenantCapabilities {
    /// X7 G8 (W7) — whether `address` and `phone` are available to this
    /// tenant.
    pub sensitive_scopes_enabled: bool,
    /// T21.4 — whether `POST /oauth2/register` will do anything for this
    /// tenant. `false` omits `registration_endpoint` entirely.
    pub dynamic_registration_enabled: bool,
    /// T21.5 — whether a URL-shaped `client_id` is resolved for this tenant.
    /// `false` omits `client_id_metadata_document_supported` entirely.
    pub cimd_enabled: bool,
}

/// `signing_algs` is what the deployment signs ID tokens with
/// ([`JwtKeyring::signing_algs`]): a client may register any of them.
pub fn build_discovery_document_for(
    issuer: &str,
    mtls_base_url: Option<&str>,
    capabilities: TenantCapabilities,
    tenant_id: Option<Uuid>,
    signing_algs: &[TokenSigningAlg],
) -> Result<OidcDiscoveryDocument, String> {
    let TenantCapabilities {
        sensitive_scopes_enabled,
        dynamic_registration_enabled,
        cimd_enabled,
    } = capabilities;
    let issuer = issuer.trim_end_matches('/');
    let mtls_endpoint_aliases = build_mtls_aliases(mtls_base_url, tenant_id)?;
    // #1115 — a `private_key_jwt` assertion names this server in `aud`, so
    // without an absolute issuer URL the verifier refuses every one
    // (`private_key_jwt::JwksAssertionVerifier`, H-014).
    let assertions_verifiable = crate::private_key_jwt::is_usable_issuer(issuer);
    // RFC 8414 §3.2: a member with no values is omitted, so an empty list here
    // leaves the three signing-alg members out.
    // A signed CIBA request names the issuer in `aud` too
    // (`ciba_signed_request`), so the same applies to its algorithms.
    let ciba_signing_algorithms = if assertions_verifiable {
        crate::ciba_signed_request::supported_algorithm_names()
    } else {
        Vec::new()
    };
    let assertion_algorithms = if assertions_verifiable {
        crate::jose::permitted_algorithm_names()
    } else {
        Vec::new()
    };
    // The order is the operator's recommendation, and the three endpoints that
    // authenticate a client with it publish it (or, for introspection, all of
    // it but `none`) below.
    let mut token_endpoint_auth_methods: Vec<String> = vec![
        "client_secret_post".into(),
        // W8 / RFC 6749 §2.3.1. Advertised unconditionally, like the two
        // mTLS methods and for a narrower version of the same reason:
        // whether a *particular* client may use it is decided by its
        // registration, and this document describes the deployment's
        // capabilities rather than any one client's. A `fapi2` client
        // reading this list still cannot register for the method —
        // `validate_registration` refuses it — which is the intended
        // shape: the server can speak Basic, and the FAPI profile will
        // not let a client that must not, do so.
        //
        // Listed second rather than first: the order is the operator's
        // recommendation, and `client_secret_post` remains it (the header
        // channel is the one intermediaries log). SDKs are forbidden from
        // sending Basic at all — `sdks/CONTRACT.md` §5 rule 3.
        "client_secret_basic".into(),
        // X5.1 / RFC 8705 §2. Advertised unconditionally: whether a mTLS
        // handshake is actually available is a deployment's listener
        // configuration (the p3 profile), and a client that cannot reach
        // an mTLS listener discovers that at connect time rather than by
        // reading a metadata field that would have to lie one way or the
        // other on a multi-listener deployment.
        "tls_client_auth".into(),
        "self_signed_tls_client_auth".into(),
        // X5.1 second half / RFC 7523 §2.2. Needs nothing from the
        // deployment's listeners, only a usable issuer: removed below
        // without one (#1115).
        "private_key_jwt".into(),
        // T21.2 / RFC 6749 §2.1, OIDC Core §9. Listed LAST, because the
        // order is the operator's recommendation and no deployment should
        // reach for the method that authenticates nothing while one of the
        // five above fits. It is advertised for the same reason as the
        // others — this document states what the DEPLOYMENT can serve, not
        // what any one client may use (I7) — and a client registered for a
        // credential still cannot fall back to it: the registration
        // decides, and `none` is only ever reached by a registration that
        // named it (I4).
        //
        // MCP clients (Claude Code, VS Code, MCP Inspector) read this
        // member to decide whether they can register at all; before T21.2
        // the truthful answer was no.
        "none".into(),
    ];
    token_endpoint_auth_methods
        .retain(|method| assertions_verifiable || method != "private_key_jwt");
    let mut doc = OidcDiscoveryDocument {
        issuer: issuer.to_string(),
        // `tenant_scoped` on everything that authenticates a client, and its
        // doc comment is where the argument lives. UserInfo and the JWKS are
        // bare on purpose: one resolves the tenant from its bearer token, the
        // other is deployment-wide.
        authorization_endpoint: tenant_scoped(format!("{issuer}/oauth2/authorize"), tenant_id),
        token_endpoint: tenant_scoped(endpoint!(issuer, "/oauth2/token"), tenant_id),
        userinfo_endpoint: endpoint!(issuer, "/oauth2/userinfo"),
        jwks_uri: jwks_uri(issuer),
        revocation_endpoint: tenant_scoped(endpoint!(issuer, "/oauth2/revoke"), tenant_id),
        introspection_endpoint: tenant_scoped(endpoint!(issuer, "/oauth2/introspect"), tenant_id),
        device_authorization_endpoint: tenant_scoped(
            endpoint!(issuer, "/oauth2/device_authorization"),
            tenant_id,
        ),
        pushed_authorization_request_endpoint: tenant_scoped(
            endpoint!(issuer, "/oauth2/par"),
            tenant_id,
        ),
        require_pushed_authorization_requests: false,
        // G-7 — CIBA Core §4.
        backchannel_authentication_endpoint: tenant_scoped(
            endpoint!(issuer, "/oauth2/bc-authorize"),
            tenant_id,
        ),
        backchannel_token_delivery_modes_supported: vec!["poll".into(), "ping".into()],
        backchannel_user_code_parameter_supported: false,
        backchannel_authentication_request_signing_alg_values_supported: ciba_signing_algorithms,
        end_session_endpoint: tenant_scoped(format!("{issuer}/oauth2/end_session"), tenant_id),
        backchannel_logout_supported: true,
        backchannel_logout_session_supported: true,
        response_types_supported: vec!["code".into()],
        subject_types_supported: vec!["public".into()],
        id_token_signing_alg_values_supported: signing_algs
            .iter()
            .map(ToString::to_string)
            .collect(),
        scopes_supported: {
            // SA-18 (N15) — `roles` adds the access token's `roles` claim; a
            // client still obtains it only when registered for it.
            let mut scopes = vec![
                "openid".into(),
                "profile".into(),
                "email".into(),
                crate::roles_claim::ROLES_SCOPE.into(),
            ];
            if sensitive_scopes_enabled {
                scopes.extend(crate::sensitive::SENSITIVE_SCOPES.map(String::from));
            }
            scopes
        },
        token_endpoint_auth_methods_supported: token_endpoint_auth_methods.clone(),
        // #526 (P23W2-06) / RFC 8414 §2. Revocation and introspection
        // authenticate the caller through the token endpoint's own
        // `TokenService::authenticate_client`, so they accept the same
        // methods; RFC 8414 defaults both members to `client_secret_basic`
        // alone when absent, which told a literal reader not to use the other
        // five. Derived rather than restated so the lists cannot drift.
        // Introspection drops `none`: `introspect_token` refuses a public
        // client (RFC 7662 §2.1 wants an authenticated caller), while
        // revocation serves one (RFC 7009 §2.1).
        revocation_endpoint_auth_methods_supported: token_endpoint_auth_methods.clone(),
        introspection_endpoint_auth_methods_supported: token_endpoint_auth_methods
            .iter()
            .filter(|method| method.as_str() != "none")
            .cloned()
            .collect(),
        claims_supported: vec![
            "sub".into(),
            "iss".into(),
            "aud".into(),
            "exp".into(),
            "iat".into(),
            "nonce".into(),
            "email".into(),
            // OIDC Core §5.1 — advertised because UserInfo releases it
            // whenever it releases `email`, and a relying party reading
            // `claims_supported` to decide whether it can trust an address
            // needs to know the verification status is available.
            "email_verified".into(),
            "preferred_username".into(),
            // The `profile` scope's claims, all of which AXIAM can now hold
            // and release — see `axiam_core::models::user::ProfileClaims` for
            // where each is stored. Advertised because a relying party reads
            // `claims_supported` to decide what it can ask for; a claim listed
            // here is one AXIAM *can* assert, not one every subject has, and
            // §5.3.2 governs the difference at release time.
            "name".into(),
            "given_name".into(),
            "family_name".into(),
            "middle_name".into(),
            "nickname".into(),
            "profile".into(),
            "picture".into(),
            "website".into(),
            "gender".into(),
            "birthdate".into(),
            "zoneinfo".into(),
            "locale".into(),
            "updated_at".into(),
            "tenant_id".into(),
            "org_id".into(),
            // X7 — the three authentication-evidence claims. Advertised as
            // claims AXIAM *can* assert; which clients receive them is their
            // own `authn_request_params` registration, and in this wave the
            // answer is none of them. Discovery describes the server's
            // capabilities, not any one client's grant — the same distinction
            // `require_pushed_authorization_requests` above draws.
            "auth_time".into(),
            "acr".into(),
            "amr".into(),
            // SA-18 (N15) — an access-token claim, emitted only for the
            // `roles` scope; never in an ID token or UserInfo.
            crate::roles_claim::ROLES_CLAIM.into(),
        ],
        // X7 G8 (W7). Appended after the closing bracket above rather than
        // inside it because these three are conditional and the ten are not —
        // and a `Vec` built by one expression with an `if` in the middle of it
        // is a `Vec` whose unconditional members are hard to read off.
        grant_types_supported: vec![
            "authorization_code".into(),
            "client_credentials".into(),
            "refresh_token".into(),
            // B2: the URN is the grant's identifier on the wire; a device
            // matches on this exact string, so it is spelled out rather than
            // referenced, and the constant it must equal
            // (`device_service::DEVICE_CODE_GRANT_TYPE`) is asserted against
            // it in this module's tests.
            "urn:ietf:params:oauth:grant-type:device_code".into(),
            // B3 / RFC 8693. Advertised so a mesh service can discover that
            // narrowing a token is possible here rather than being told out
            // of band; whether a given client MAY exchange is still its own
            // registration's business.
            "urn:ietf:params:oauth:grant-type:token-exchange".into(),
            // G-7 / CIBA Core §10.1; asserted against
            // `axiam_core::models::ciba::CIBA_GRANT_TYPE` in the tests.
            "urn:openid:params:grant-type:ciba".into(),
            // D-N15 / G-A. A native app discovers the sign-in-with-a-provider
            // -ID-token grant here; the URN is `crate::provider_id_token::
            // PROVIDER_ID_TOKEN_GRANT_TYPE`, asserted against it in the tests.
            // Whether a given client holds it is still its own registration.
            crate::provider_id_token::PROVIDER_ID_TOKEN_GRANT_TYPE.into(),
        ],
        authorization_response_iss_parameter_supported: true,
        request_parameter_supported: false,
        // OIDC Core §5.5. `true` since AXIAM honours the `userinfo` member of
        // the `claims` parameter — see `crate::claims_request`, which also
        // documents the claims it will and will not unlock. Advertising this
        // is what tells a relying party it may ask for a claim by name instead
        // of asking for the scope that bundles it.
        claims_parameter_supported: true,
        acr_values_supported: vec![ACR_SINGLE_FACTOR.into(), ACR_MULTI_FACTOR.into()],
        tls_client_certificate_bound_access_tokens: true,
        dpop_signing_alg_values_supported: crate::jose::permitted_algorithm_names(),
        code_challenge_methods_supported: vec!["S256".into()],
        token_endpoint_auth_signing_alg_values_supported: assertion_algorithms.clone(),
        // RFC 8414 §2 requires these once `private_key_jwt` is listed for the
        // endpoint, and the assertion is verified by the same code.
        revocation_endpoint_auth_signing_alg_values_supported: assertion_algorithms.clone(),
        introspection_endpoint_auth_signing_alg_values_supported: assertion_algorithms,
        mtls_endpoint_aliases,
        // T21.4. `tenant_scoped` like every other endpoint that needs to know
        // which tenant it is acting for: the registration endpoint takes
        // `?tenant_id=`, and an MCP client that follows this document must not
        // have to be told the parameter out of band — which is the same
        // failure the first conformance run hit at the token endpoint.
        registration_endpoint: dynamic_registration_enabled
            .then(|| tenant_scoped(endpoint!(issuer, "/oauth2/register"), tenant_id)),
        // T21.5. A capability rather than an endpoint: there is nothing to
        // publish a URL for, because the client's own `client_id` is the URL.
        client_id_metadata_document_supported: cimd_enabled.then_some(true),
    };
    if sensitive_scopes_enabled {
        doc.claims_supported
            .extend(["phone_number", "phone_number_verified", "address"].map(String::from));
    }
    Ok(doc)
}

// ---------------------------------------------------------------------------
// JWKS (RFC 7517)
// ---------------------------------------------------------------------------

/// JSON Web Key per RFC 7517.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Jwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    /// The second coordinate of an `EC` key. An `OKP` key has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    pub kid: String,
    #[serde(rename = "use")]
    pub use_: String,
    pub alg: String,
}

/// JSON Web Key Set document.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct JwksDocument {
    pub keys: Vec<Jwk>,
}

impl From<&JwtKey> for Jwk {
    fn from(key: &JwtKey) -> Self {
        match key.public() {
            JwtPublicKey::Ed25519(raw) => Self {
                kty: "OKP".into(),
                crv: "Ed25519".into(),
                x: URL_SAFE_NO_PAD.encode(raw),
                y: None,
                kid: key.kid().to_owned(),
                use_: "sig".into(),
                alg: "EdDSA".into(),
            },
            // The point is `0x04 || x || y`, 48 bytes each (RFC 7518 §6.2.1).
            JwtPublicKey::P384(point) => Self {
                kty: "EC".into(),
                crv: "P-384".into(),
                x: URL_SAFE_NO_PAD.encode(&point[1..49]),
                y: Some(URL_SAFE_NO_PAD.encode(&point[49..])),
                kid: key.kid().to_owned(),
                use_: "sig".into(),
                alg: "ES384".into(),
            },
        }
    }
}

/// The address of the deployment's key set under `issuer`: the `jwks_uri` of
/// every discovery document (OpenID, SSF, UMA).
pub fn jwks_uri(issuer: &str) -> String {
    format!("{issuer}/oauth2/jwks")
}

/// The JWKS document at `now`: the active signing key first, then the
/// second one (#1109), the next and the previous ones around a key change (#1104). Exactly the keys whose tokens
/// the server accepts, each under the `kid` it stamps into a token's header.
pub fn build_jwks(ring: &JwtKeyring, now: DateTime<Utc>) -> JwksDocument {
    JwksDocument {
        keys: ring.published(now).map(Jwk::from).collect(),
    }
}

// ---------------------------------------------------------------------------
// UserInfo Response (OIDC Core 5.3)
// ---------------------------------------------------------------------------

/// OIDC UserInfo response.
///
/// # The three W7 claims are absent unless four gates all said yes
///
/// `phone_number`, `phone_number_verified` and `address` (X7 G8) are the only
/// members of this type that are not derivable from the token alone. They are
/// present only when the tenant switch is on, the access token carries the
/// scope, the relying party the token names holds a live consent record, and
/// that relying party is not on the `fapi2` profile — see
/// `crate::sensitive` for why each of the four exists and who closes it.
///
/// `Debug` is manual so that neither value can reach a log line through the
/// most natural diagnostic anybody writes, the same rule
/// `axiam_core::models::user::User` follows.
#[derive(Serialize, utoipa::ToSchema)]
pub struct UserInfoResponse {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Whether [`Self::email`] has been verified (OIDC Core §5.1).
    ///
    /// Emitted only alongside the address, for [`Self::phone_number_verified`]'s
    /// reason: it is a statement *about* a value, and making it about one the
    /// relying party was not given asserts nothing it can act on.
    ///
    /// `email` scope promises both members, and the OIDF suite says so —
    /// `VerifyScopesReturnedInUserInfoClaims` listed `email_verified` as
    /// missing while `email` itself was released. AXIAM has always held the
    /// fact (`User::email_verified_at`); it simply had nowhere to put it.
    ///
    /// `false` rather than omitted when the address is present and
    /// unverified. AXIAM does run an email verification ceremony, so unlike
    /// the telephone case this is a claim with a real ceremony behind it, and
    /// "we have not verified this" is the answer a relying party needs in
    /// order to decide whether to trust the address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    /// OIDC Core §5.1 `name`, released under the `profile` scope.
    ///
    /// This and the eleven that follow are
    /// `axiam_core::models::user::ProfileClaims`, which documents where each
    /// one is stored. Every one is omitted rather than `null` when AXIAM holds
    /// nothing: §5.3.2 says a claim the OP cannot assert is simply absent, and
    /// a `null` would be AXIAM asserting the subject has no name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// OIDC Core §5.1 `given_name` — SCIM `name.givenName`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
    /// OIDC Core §5.1 `family_name` — SCIM `name.familyName`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family_name: Option<String>,
    /// OIDC Core §5.1 `middle_name` — SCIM `name.middleName`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub middle_name: Option<String>,
    /// OIDC Core §5.1 `nickname` — SCIM `nickName`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nickname: Option<String>,
    /// OIDC Core §5.1 `profile` — SCIM `profileUrl`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// OIDC Core §5.1 `picture` — SCIM `photos`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    /// OIDC Core §5.1 `website` — `metadata.oidc.website`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    /// OIDC Core §5.1 `gender` — `metadata.oidc.gender`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gender: Option<String>,
    /// OIDC Core §5.1 `birthdate` — `metadata.oidc.birthdate`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub birthdate: Option<String>,
    /// OIDC Core §5.1 `zoneinfo` — SCIM `timezone`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zoneinfo: Option<String>,
    /// OIDC Core §5.1 `locale` — SCIM `locale`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    /// OIDC Core §5.1 `updated_at` — seconds since the epoch.
    ///
    /// From `User::updated_at`, a column, and deliberately not from metadata:
    /// it says when AXIAM last changed the row, which is not something a
    /// provisioning client should be able to assert about AXIAM.
    ///
    /// A NumericDate, per §5.1's own table — an RFC 3339 string here is the
    /// obvious and wrong thing, and `EnsureUserInfoUpdatedAtValid` is the
    /// module that says so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<i64>,
    /// OIDC Core §5.1, released under the `phone` scope (X7 G8).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_number: Option<String>,
    /// Whether [`Self::phone_number`] has been verified out of band.
    ///
    /// Emitted **only alongside** the number, per OIDC Core §5.1: a
    /// `phone_number_verified` with no `phone_number` asserts something about
    /// a value the relying party was not given. `false` rather than omitted
    /// when the number is present and unverified — that is a statement AXIAM
    /// is answerable for, and the honest one for a verification that never
    /// happened.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_number_verified: Option<bool>,
    /// OIDC Core §5.1.1, released under the `address` scope (X7 G8).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<axiam_core::models::user::Address>,
    pub tenant_id: String,
    pub org_id: String,
}

impl std::fmt::Debug for UserInfoResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserInfoResponse")
            .field("sub", &self.sub)
            .field("email", &self.email)
            .field("email_verified", &self.email_verified)
            .field("preferred_username", &self.preferred_username)
            .field("name", &self.name)
            .field("given_name", &self.given_name)
            .field("family_name", &self.family_name)
            .field("middle_name", &self.middle_name)
            .field("nickname", &self.nickname)
            .field("profile", &self.profile)
            .field("picture", &self.picture)
            .field("website", &self.website)
            .field("gender", &self.gender)
            // A date of birth is personal data in the GDPR sense, so it gets
            // `phone_number`'s treatment rather than `given_name`'s.
            .field("birthdate", &self.birthdate.as_ref().map(|_| "<redacted>"))
            .field("zoneinfo", &self.zoneinfo)
            .field("locale", &self.locale)
            .field("updated_at", &self.updated_at)
            .field(
                "phone_number",
                &self.phone_number.as_ref().map(|_| "<redacted>"),
            )
            .field("phone_number_verified", &self.phone_number_verified)
            .field("address", &self.address.as_ref().map(|_| "<redacted>"))
            .field("tenant_id", &self.tenant_id)
            .field("org_id", &self.org_id)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUER: &str = "https://auth.example.com";
    const MTLS: &str = "https://mtls.auth.example.com";

    fn doc(mtls: Option<&str>) -> OidcDiscoveryDocument {
        build_discovery_document(ISSUER, mtls).expect("valid inputs build a document")
    }

    const TENANT: Uuid = Uuid::from_u128(0x01a0813a_cd24_7632_9d6f_439f872d861e);

    fn doc_for_tenant(mtls: Option<&str>) -> OidcDiscoveryDocument {
        build_discovery_document_for(
            ISSUER,
            mtls,
            TenantCapabilities::default(),
            Some(TENANT),
            &[TokenSigningAlg::EdDsa],
        )
        .expect("valid inputs build a document")
    }

    /// G-7 — discovery lists exactly what CIBA implements: the endpoint (with
    /// the tenant, like every client-authenticating endpoint), poll and ping,
    /// no user code, the grant type, the three signing algorithms a signed
    /// authentication request may use (D-61) — and the endpoint as an mTLS
    /// alias, since a `tls_client_auth` CIBA client authenticates there.
    #[test]
    fn discovery_lists_the_provider_id_token_grant() {
        let doc = super::tests::doc(None);
        assert!(
            doc.grant_types_supported
                .iter()
                .any(|g| g == crate::provider_id_token::PROVIDER_ID_TOKEN_GRANT_TYPE)
        );
        assert_eq!(
            crate::provider_id_token::PROVIDER_ID_TOKEN_GRANT_TYPE,
            "urn:axiam:params:oauth:grant-type:provider-id-token"
        );
    }

    #[test]
    fn discovery_lists_exactly_the_ciba_that_is_implemented() {
        let tenant_doc = doc_for_tenant(Some(MTLS));
        let doc = &tenant_doc;
        assert_eq!(
            doc.backchannel_authentication_endpoint,
            format!("{ISSUER}/oauth2/bc-authorize?tenant_id={TENANT}")
        );
        assert_eq!(
            doc.backchannel_token_delivery_modes_supported,
            ["poll", "ping"]
        );
        assert!(!doc.backchannel_user_code_parameter_supported);
        assert!(
            doc.grant_types_supported
                .iter()
                .any(|g| g == axiam_core::models::ciba::CIBA_GRANT_TYPE)
        );
        let json = serde_json::to_value(doc).unwrap();
        assert_eq!(
            json["backchannel_authentication_request_signing_alg_values_supported"],
            serde_json::json!(["PS256", "ES256", "EdDSA", "ES384"])
        );
        assert_eq!(
            json["mtls_endpoint_aliases"]["backchannel_authentication_endpoint"],
            format!("{MTLS}/oauth2/bc-authorize?tenant_id={TENANT}")
        );
        // The root form carries no tenant.
        assert_eq!(
            super::tests::doc(None).backchannel_authentication_endpoint,
            format!("{ISSUER}/oauth2/bc-authorize")
        );
    }

    /// The endpoints that authenticate a **client** all take a required
    /// `tenant_id`, and `/oauth2/authorize` needs one for a request with no
    /// principal — which is every browser arriving from a relying party.
    /// Publishing them bare is what made the first conformance run unable to
    /// complete a single authorization: a client that did exactly what OIDC
    /// Discovery says to do got `400 missing field tenant_id`.
    #[test]
    fn every_client_authenticating_endpoint_carries_the_tenant() {
        let doc = doc_for_tenant(None);
        let expected = format!("?tenant_id={TENANT}");

        for (name, url) in [
            ("authorization_endpoint", &doc.authorization_endpoint),
            ("token_endpoint", &doc.token_endpoint),
            ("revocation_endpoint", &doc.revocation_endpoint),
            ("introspection_endpoint", &doc.introspection_endpoint),
            (
                "device_authorization_endpoint",
                &doc.device_authorization_endpoint,
            ),
            (
                "pushed_authorization_request_endpoint",
                &doc.pushed_authorization_request_endpoint,
            ),
            (
                "backchannel_authentication_endpoint",
                &doc.backchannel_authentication_endpoint,
            ),
            ("end_session_endpoint", &doc.end_session_endpoint),
        ] {
            assert!(
                url.ends_with(&expected),
                "{name} must name the tenant it belongs to, got {url}"
            );
        }
    }

    /// UserInfo resolves the tenant from the bearer token that authenticates
    /// the call, and a JWKS is deployment-wide. Neither reads the parameter, so
    /// neither should carry it — and the `issuer` must stay bare or it stops
    /// matching the `iss` of every token AXIAM mints.
    #[test]
    fn userinfo_jwks_and_the_issuer_stay_bare() {
        let doc = doc_for_tenant(Some(MTLS));

        for (name, url) in [
            ("issuer", &doc.issuer),
            ("userinfo_endpoint", &doc.userinfo_endpoint),
            ("jwks_uri", &doc.jwks_uri),
            (
                "mtls userinfo_endpoint",
                &doc.mtls_endpoint_aliases
                    .as_ref()
                    .expect("aliases present")
                    .userinfo_endpoint,
            ),
        ] {
            assert!(
                !url.contains("tenant_id"),
                "{name} does not read tenant_id and must not carry it: {url}"
            );
        }
    }

    /// Contract §21.3.1 vector A pins a member set, and an SDK that pins it
    /// fails against a server that grows an eighth. The seven here are the
    /// endpoints where reaching the mTLS host is meaningful — the server
    /// authenticates the client there (§2), or a certificate-bound token is
    /// presented there (§3.2) — and the three absent ones are absent by
    /// design, not by omission. The seventh, CIBA's
    /// `backchannel_authentication_endpoint`, joined with D-61 (contract 1.58,
    /// vector A amended in place).
    ///
    /// This asserts the **serialised** object rather than the struct, because
    /// what an SDK pins is the JSON.
    #[test]
    fn the_alias_object_has_exactly_the_seven_members_the_contract_names() {
        let doc = doc_for_tenant(Some(MTLS));
        let json = serde_json::to_value(&doc).expect("document serialises");
        let mut members: Vec<&str> = json["mtls_endpoint_aliases"]
            .as_object()
            .expect("the aliases are an object")
            .keys()
            .map(String::as_str)
            .collect();
        members.sort_unstable();
        assert_eq!(
            members,
            vec![
                "backchannel_authentication_endpoint",
                "device_authorization_endpoint",
                "introspection_endpoint",
                "pushed_authorization_request_endpoint",
                "revocation_endpoint",
                "token_endpoint",
                "userinfo_endpoint",
            ],
            "contract §21.3.1 vector A pins this set; an eighth member breaks \
             every SDK that pinned it, and the three front-channel endpoints \
             must never appear"
        );
        for never in [
            "authorization_endpoint",
            "end_session_endpoint",
            "jwks_uri",
            "issuer",
        ] {
            assert!(
                json["mtls_endpoint_aliases"].get(never).is_none(),
                "{never} must never be aliased — sending a browser to an mTLS \
                 host raises a certificate chooser, and an aliased issuer would \
                 stop matching every token's `iss`"
            );
        }
    }

    /// Contract §21.3.1 vector C, from the server's side: an unusable alias is
    /// refused at the source rather than published for a client to refuse.
    /// Both defects the vector names are refusals here — a relative URL, and a
    /// scheme that is not `https` — so no conformant deployment can serve
    /// vector C, and an SDK's refusal is defence in depth rather than the only
    /// line.
    #[test]
    fn an_unusable_mtls_base_is_refused_rather_than_published() {
        for bad in [
            "/oauth2",
            "mtls.example.test",
            "ftp://mtls.example.test",
            "https://mtls.example.test?x=1",
            "https://mtls.example.test#frag",
        ] {
            assert!(
                build_discovery_document_for(
                    ISSUER,
                    Some(bad),
                    TenantCapabilities::default(),
                    Some(TENANT),
                    &[TokenSigningAlg::EdDsa],
                )
                .is_err(),
                "{bad:?} must fail the document rather than be published"
            );
        }
    }

    /// RFC 8705 §5 tells an mTLS client it MUST use these, so an alias that
    /// omitted the tenant would be strictly worse than no alias at all: the
    /// client would follow a URL that cannot work, with no conventional
    /// endpoint left to fall back to.
    #[test]
    fn the_mtls_aliases_carry_the_tenant_too() {
        let aliases = doc_for_tenant(Some(MTLS))
            .mtls_endpoint_aliases
            .expect("aliases present");
        let expected = format!("?tenant_id={TENANT}");

        for (name, url) in [
            ("token", &aliases.token_endpoint),
            ("revocation", &aliases.revocation_endpoint),
            ("introspection", &aliases.introspection_endpoint),
            (
                "device_authorization",
                &aliases.device_authorization_endpoint,
            ),
            ("par", &aliases.pushed_authorization_request_endpoint),
            ("bc-authorize", &aliases.backchannel_authentication_endpoint),
        ] {
            assert!(
                url.starts_with(MTLS) && url.ends_with(&expected),
                "the {name} alias must be on the mTLS host AND name the tenant, got {url}"
            );
        }
    }

    /// T-244's follow-up: an operator who set the variable to something that
    /// is not a UUID gets a `WARN` at boot — and the document is still exactly
    /// the one an unconfigured deployment serves. The warning changed what the
    /// operator is told and nothing about what a relying party receives.
    ///
    /// Asserted over the **whole serialized document**, byte for byte, rather
    /// than over the endpoints it was expected to affect: the value reaches
    /// the builder through one resolution step, and the way this could go
    /// wrong is for something other than the endpoint URLs to start varying
    /// with it.
    #[test]
    fn an_unparseable_default_tenant_serves_the_unconfigured_document() {
        use axiam_auth::config::AuthConfig;

        let resolve = |value: &str| {
            // Exactly what `handlers::oauth2::discovery` does: the caller's
            // `tenant_id` if there is one, else the configured default.
            AuthConfig {
                oauth2_default_tenant_id: value.to_owned(),
                ..AuthConfig::default()
            }
            .default_tenant_id()
        };

        let misconfigured = build_discovery_document_for(
            ISSUER,
            Some(MTLS),
            TenantCapabilities::default(),
            resolve("not-a-uuid"),
            &[TokenSigningAlg::EdDsa],
        )
        .expect("an ignored default still builds a document");
        let unset = build_discovery_document_for(
            ISSUER,
            Some(MTLS),
            TenantCapabilities::default(),
            resolve(""),
            &[TokenSigningAlg::EdDsa],
        )
        .expect("an unset default builds a document");

        assert_eq!(
            serde_json::to_string(&misconfigured).unwrap(),
            serde_json::to_string(&unset).unwrap(),
            "a deployment whose default tenant does not parse must serve the \
             document it served before the setting existed"
        );
    }

    /// Naming no tenant must reproduce the document exactly as it was before
    /// this change — that is what every multi-tenant deployment keeps getting,
    /// and it is the property that makes the new setting safe to leave unset.
    #[test]
    fn a_document_that_names_no_tenant_carries_no_query_string() {
        let doc = doc(Some(MTLS));
        let json = serde_json::to_value(&doc).expect("document serialises");

        for (key, value) in json.as_object().expect("an object") {
            let Some(text) = value.as_str() else { continue };
            assert!(
                !text.contains('?'),
                "{key} gained a query string on the tenantless document: {text}"
            );
        }
    }

    /// `tenant_scoped` appends with `?`, which is only correct because every
    /// URL handed to it was built here from a bare issuer. This is the test
    /// that fails if somebody gives one of them a query string of its own and
    /// produces `...?a=1?tenant_id=...`, which parses as a path and points
    /// nowhere.
    #[test]
    fn every_tenant_scoped_endpoint_has_exactly_one_query_string() {
        let doc = doc_for_tenant(Some(MTLS));
        let json = serde_json::to_value(&doc).expect("document serialises");

        let mut urls: Vec<String> = json
            .as_object()
            .expect("an object")
            .values()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        urls.extend(
            json["mtls_endpoint_aliases"]
                .as_object()
                .expect("aliases object")
                .values()
                .filter_map(|v| v.as_str().map(str::to_owned)),
        );

        for url in urls {
            assert!(
                url.matches('?').count() <= 1,
                "more than one query separator in {url}"
            );
            if url.contains('?') {
                let parsed = url::Url::parse(&url).expect("a tenant-scoped endpoint parses");
                let pairs: Vec<_> = parsed.query_pairs().collect();
                assert_eq!(pairs.len(), 1, "exactly one parameter in {url}");
                assert_eq!(pairs[0].0, "tenant_id");
                assert_eq!(pairs[0].1, TENANT.to_string());
            }
        }
    }

    #[test]
    fn discovery_document_has_required_fields() {
        let doc = doc(None);
        assert_eq!(doc.issuer, ISSUER);
        assert_eq!(
            doc.authorization_endpoint,
            "https://auth.example.com/oauth2/authorize"
        );
        assert!(doc.response_types_supported.contains(&"code".into()));
        assert!(doc.scopes_supported.contains(&"openid".into()));
    }

    /// The two members the first FAPI 2.0 conformance run reported NOT FOUND
    /// (`fapi2-security-profile-final-discovery-end-point-verification`,
    /// 2026-09-08). Pinned together because they failed together and because
    /// each is a *required* member of a profile AXIAM already implements —
    /// the code was conformant, the document describing it was not.
    #[test]
    fn discovery_advertises_pkce_and_assertion_signing_algorithms() {
        let doc = doc(None);

        assert_eq!(
            doc.code_challenge_methods_supported,
            ["S256"],
            "authorize refuses `plain`, so S256 alone is the truthful list"
        );
        assert_eq!(
            doc.token_endpoint_auth_signing_alg_values_supported,
            crate::jose::permitted_algorithm_names(),
            "the advertisement must be the verifier's own profile, not a copy of it"
        );

        // Advertising an assertion-signing profile is only required because a
        // method that uses one is advertised. If that ever stops being true
        // this test should be the thing that notices.
        assert!(
            doc.token_endpoint_auth_methods_supported
                .contains(&"private_key_jwt".to_string()),
            "the signing-alg member exists to serve private_key_jwt"
        );
    }

    /// #1115 — without an absolute issuer URL the token endpoint refuses every
    /// `private_key_jwt` assertion, so discovery must not offer the method,
    /// nor the signing algorithms that only exist for it.
    #[test]
    fn private_key_jwt_is_listed_only_with_a_usable_issuer() {
        for issuer in ["axiam:local", "localhost:8090", "urn:axiam"] {
            let json = serde_json::to_value(
                build_discovery_document(issuer, None).expect("document builds"),
            )
            .expect("document serialises");
            for endpoint in ["token", "revocation", "introspection"] {
                let methods = json[format!("{endpoint}_endpoint_auth_methods_supported")]
                    .as_array()
                    .expect("methods are an array");
                assert!(
                    !methods.iter().any(|m| m == "private_key_jwt"),
                    "{endpoint} with issuer {issuer:?}"
                );
                assert!(methods.iter().any(|m| m == "client_secret_post"));
                // RFC 8414 §3.2: a member with no values is omitted.
                let algs = format!("{endpoint}_endpoint_auth_signing_alg_values_supported");
                assert!(json.get(&algs).is_none(), "{algs} with issuer {issuer:?}");
            }
            // A signed CIBA request names the issuer in `aud` too, so none is
            // accepted without one.
            let ciba = "backchannel_authentication_request_signing_alg_values_supported";
            assert!(json.get(ciba).is_none(), "{ciba} with issuer {issuer:?}");
        }
    }

    /// Both members must survive serialisation as JSON arrays. RFC 8414 gives
    /// neither a default, so a client reads absence as "unsupported" — which
    /// is exactly the failure this pair of members was added to fix, and would
    /// be reintroduced by a stray `skip_serializing_if`.
    #[test]
    fn the_new_members_are_present_in_the_serialised_document() {
        let json = serde_json::to_value(doc(None)).expect("document serialises");

        for member in [
            "code_challenge_methods_supported",
            "token_endpoint_auth_signing_alg_values_supported",
        ] {
            let value = json
                .get(member)
                .unwrap_or_else(|| panic!("{member} must be present: {json}"));
            let array = value
                .as_array()
                .unwrap_or_else(|| panic!("{member} must be a JSON array, got {value}"));
            assert!(!array.is_empty(), "{member} must not be empty");
        }
    }

    /// RFC 8705 §5 makes the member OPTIONAL, and a *present* one is an
    /// instruction to switch hosts. A deployment with one listener must
    /// therefore emit no member at all — not an empty object, and not `null`,
    /// either of which a strict client is entitled to reject.
    #[test]
    fn no_mtls_host_omits_the_member_entirely() {
        let doc = doc(None);
        assert!(doc.mtls_endpoint_aliases.is_none());

        let json = serde_json::to_value(&doc).expect("document serialises");
        assert!(
            json.get("mtls_endpoint_aliases").is_none(),
            "the key must be absent, not null: {json}"
        );
    }

    #[test]
    fn mtls_host_aliases_every_endpoint_that_authenticates_a_client() {
        let aliases = doc(Some(MTLS))
            .mtls_endpoint_aliases
            .expect("a configured mTLS host produces aliases");

        assert_eq!(
            aliases.token_endpoint,
            "https://mtls.auth.example.com/oauth2/token"
        );
        assert_eq!(
            aliases.userinfo_endpoint,
            "https://mtls.auth.example.com/oauth2/userinfo"
        );
        assert_eq!(
            aliases.revocation_endpoint,
            "https://mtls.auth.example.com/oauth2/revoke"
        );
        assert_eq!(
            aliases.introspection_endpoint,
            "https://mtls.auth.example.com/oauth2/introspect"
        );
        assert_eq!(
            aliases.device_authorization_endpoint,
            "https://mtls.auth.example.com/oauth2/device_authorization"
        );
        assert_eq!(
            aliases.pushed_authorization_request_endpoint,
            "https://mtls.auth.example.com/oauth2/par"
        );
        assert_eq!(
            aliases.backchannel_authentication_endpoint,
            "https://mtls.auth.example.com/oauth2/bc-authorize"
        );
    }

    /// The front-channel and public endpoints are absent by construction — the
    /// type has no field for them. This pins the *serialised* shape, which is
    /// what a client actually reads, so adding a field later is a deliberate
    /// act rather than a silent one.
    #[test]
    fn aliases_carry_exactly_the_seven_intended_keys() {
        let doc = doc(Some(MTLS));
        let json = serde_json::to_value(&doc).expect("document serialises");
        let aliases = json["mtls_endpoint_aliases"]
            .as_object()
            .expect("aliases serialise as an object");

        let mut keys: Vec<&str> = aliases.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "backchannel_authentication_endpoint",
                "device_authorization_endpoint",
                "introspection_endpoint",
                "pushed_authorization_request_endpoint",
                "revocation_endpoint",
                "token_endpoint",
                "userinfo_endpoint",
            ]
        );

        for forbidden in [
            "authorization_endpoint",
            "end_session_endpoint",
            "jwks_uri",
            "issuer",
        ] {
            assert!(
                !aliases.contains_key(forbidden),
                "{forbidden} must not be aliased: see MtlsEndpointAliases' docs"
            );
        }
    }

    /// An alias must name the *same* endpoint as the top-level entry, only
    /// re-based. Deriving both from one macro is what guarantees it; this is
    /// the test that would fail if somebody inlined one of them again.
    #[test]
    fn each_alias_is_its_top_level_endpoint_re_based() {
        let doc = doc(Some(MTLS));
        let aliases = doc.mtls_endpoint_aliases.as_ref().expect("aliases present");

        for (top, alias) in [
            (&doc.token_endpoint, &aliases.token_endpoint),
            (&doc.userinfo_endpoint, &aliases.userinfo_endpoint),
            (&doc.revocation_endpoint, &aliases.revocation_endpoint),
            (&doc.introspection_endpoint, &aliases.introspection_endpoint),
            (
                &doc.device_authorization_endpoint,
                &aliases.device_authorization_endpoint,
            ),
            (
                &doc.pushed_authorization_request_endpoint,
                &aliases.pushed_authorization_request_endpoint,
            ),
            (
                &doc.backchannel_authentication_endpoint,
                &aliases.backchannel_authentication_endpoint,
            ),
        ] {
            let top_path = top
                .strip_prefix(ISSUER)
                .expect("top-level endpoint is under the issuer");
            let alias_path = alias
                .strip_prefix(MTLS)
                .expect("alias is under the mTLS host");
            assert_eq!(top_path, alias_path, "alias path diverged from {top}");
        }
    }

    /// The issuer keeps its own value even when aliases are present: OIDC Core
    /// §2 requires it to equal every token's `iss` exactly, and a token minted
    /// at the alias endpoint still carries the issuer.
    #[test]
    fn aliases_never_move_the_issuer_or_the_front_channel() {
        let doc = doc(Some(MTLS));
        assert_eq!(doc.issuer, ISSUER);
        assert_eq!(
            doc.authorization_endpoint,
            "https://auth.example.com/oauth2/authorize"
        );
        assert_eq!(
            doc.end_session_endpoint,
            "https://auth.example.com/oauth2/end_session"
        );
        assert_eq!(doc.jwks_uri, "https://auth.example.com/oauth2/jwks");
    }

    #[test]
    fn trailing_slashes_do_not_double_up() {
        let aliases = build_discovery_document(ISSUER, Some("https://mtls.auth.example.com///"))
            .expect("trailing slashes are tolerated")
            .mtls_endpoint_aliases
            .expect("aliases present");
        assert_eq!(
            aliases.token_endpoint,
            "https://mtls.auth.example.com/oauth2/token"
        );
    }

    /// A typo must not degrade into "no aliases" — see `build_mtls_aliases`.
    #[test]
    fn an_unusable_mtls_base_url_is_an_error_not_a_silent_omission() {
        for bad in [
            "mtls.auth.example.com",  // no scheme: not absolute
            "/oauth2",                // relative
            "ftp://mtls.example.com", // wrong scheme
            "not a url at all",
            // A base URL is concatenated with an endpoint path, so a query or
            // fragment would land in the middle of every alias.
            "https://mtls.example.com?tenant=acme",
            "https://mtls.example.com#frag",
        ] {
            assert!(
                build_discovery_document(ISSUER, Some(bad)).is_err(),
                "{bad:?} should have been refused"
            );
        }
    }

    fn jwks_of(pem: &str) -> JwksDocument {
        let config = axiam_auth::AuthConfig {
            jwt_public_key_pem: pem.into(),
            ..Default::default()
        };
        build_jwks(&config.keyring().expect("a good key"), Utc::now())
    }

    /// Without the settings of a key change the document is, byte for byte, the
    /// one 1.8 serves for this key.
    #[test]
    fn a_single_key_is_published_as_in_1_8() {
        let pem = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=
-----END PUBLIC KEY-----";
        assert_eq!(
            serde_json::to_string(&jwks_of(pem)).unwrap(),
            r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"cweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs","kid":"2f3403f5b7be848d","use":"sig","alg":"EdDSA"}]}"#
        );
    }

    /// #1109 — a P-384 key is published with both coordinates, as RFC 7518
    /// §6.2.1 has them, and a client reads back the key that signs.
    #[test]
    fn a_p384_key_is_published_with_both_coordinates() {
        // Coordinates `01 02 …` would be no point, so a real key is used.
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let point = pair.public_key_raw();
        let jwks = jwks_of(&pair.public_key_pem());
        let (x, y) = (
            URL_SAFE_NO_PAD.encode(&point[1..49]),
            URL_SAFE_NO_PAD.encode(&point[49..]),
        );
        let kid = &jwks.keys[0].kid;
        assert_eq!(
            serde_json::to_string(&jwks).unwrap(),
            format!(
                r#"{{"keys":[{{"kty":"EC","crv":"P-384","x":"{x}","y":"{y}","kid":"{kid}","use":"sig","alg":"ES384"}}]}}"#
            )
        );
        let read: jsonwebtoken::jwk::JwkSet =
            serde_json::from_value(serde_json::to_value(&jwks).unwrap()).unwrap();
        assert_eq!(
            crate::jose::algorithm_for_key(&read.keys[0]),
            Ok(jsonwebtoken::Algorithm::ES384)
        );
    }

    /// #1109 — discovery lists what the deployment signs ID tokens with, the
    /// active key's algorithm first. An announced key adds nothing.
    #[test]
    fn discovery_lists_the_algorithms_of_the_signing_keys() {
        let pem = |alg| {
            let pair = rcgen::KeyPair::generate_for(alg).unwrap();
            (pair.serialize_pem(), pair.public_key_pem())
        };
        let (ed, ec) = (
            pem(&rcgen::PKCS_ED25519),
            pem(&rcgen::PKCS_ECDSA_P384_SHA384),
        );
        let listed = |active: &(String, String), second: Option<&(String, String)>, next: &str| {
            let second = second.cloned().unwrap_or_default();
            let config = axiam_auth::AuthConfig {
                jwt_private_key_pem: active.0.clone(),
                jwt_public_key_pem: active.1.clone(),
                jwt_second_private_key_pem: second.0,
                jwt_second_public_key_pem: second.1,
                jwt_next_public_keys_pem: next.into(),
                ..Default::default()
            };
            let algs = config.keyring().unwrap().signing_algs();
            let caps = TenantCapabilities::default();
            build_discovery_document_for(ISSUER, None, caps, None, &algs)
                .unwrap()
                .id_token_signing_alg_values_supported
        };
        assert_eq!(listed(&ed, None, &ec.1), ["EdDSA"]);
        assert_eq!(listed(&ed, Some(&ec), ""), ["EdDSA", "ES384"]);
        assert_eq!(listed(&ec, Some(&ed), ""), ["ES384", "EdDSA"]);
        assert_eq!(listed(&ec, None, &ed.1), ["ES384"]);
    }

    #[test]
    fn jwks_parses_ed25519_pem() {
        let pem = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=
-----END PUBLIC KEY-----";
        let jwks = jwks_of(pem);
        assert_eq!(jwks.keys.len(), 1);
        assert_eq!(jwks.keys[0].kty, "OKP");
        assert_eq!(jwks.keys[0].crv, "Ed25519");
        assert_eq!(jwks.keys[0].alg, "EdDSA");
        assert_eq!(jwks.keys[0].use_, "sig");
        assert!(!jwks.keys[0].x.is_empty());
        assert!(!jwks.keys[0].kid.is_empty());
    }

    #[test]
    fn jwk_kid_is_deterministic() {
        let pem = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=
-----END PUBLIC KEY-----";
        let jwks1 = jwks_of(pem);
        let jwks2 = jwks_of(pem);
        assert_eq!(jwks1.keys[0].kid, jwks2.keys[0].kid);
    }

    // -- X7: discovery statics --------------------------------------------

    /// The capability statements, and the one that is deliberately **absent**.
    /// `request_uri_parameter_supported` defaults to `true`, which
    /// is the truthful answer — AXIAM does accept `request_uri`, for the PAR
    /// handles RFC 9126 defines — so publishing `false` would tell a
    /// conforming client not to use PAR, which FAPI 2.0 requires of it.
    #[test]
    fn discovery_tells_the_truth_about_request_objects_and_claims() {
        let doc = doc(None);
        assert!(!doc.request_parameter_supported);
        assert!(doc.claims_parameter_supported);

        let json = serde_json::to_value(&doc).expect("the document serialises");
        assert_eq!(
            json["request_parameter_supported"],
            serde_json::json!(false)
        );
        // OIDC Core §5.5 is implemented for the `userinfo` member — see
        // `crate::claims_request` — so this now publishes `true`. It is
        // asserted on the serialised document as well as the struct because a
        // relying party reads the JSON, and a `skip_serializing_if` added here
        // by accident would make the capability invisible.
        assert_eq!(json["claims_parameter_supported"], serde_json::json!(true));
        assert!(
            json.get("request_uri_parameter_supported").is_none(),
            "request_uri_parameter_supported must be omitted, not published false: \
             AXIAM accepts request_uri for PAR handles"
        );
        assert!(
            json.get("request_object_signing_alg_values_supported")
                .is_none(),
            "advertising request-object algorithms would claim support that does not exist"
        );
    }

    #[test]
    fn discovery_advertises_the_two_axiam_acr_urns() {
        let doc = doc(None);
        assert_eq!(
            doc.acr_values_supported,
            [ACR_SINGLE_FACTOR, ACR_MULTI_FACTOR]
        );
        // A fixed vocabulary, not an operator-configurable one: an ACR whose
        // meaning a deployment can edit is one a relying party cannot trust.
        assert!(
            doc.acr_values_supported
                .iter()
                .all(|v| v.starts_with("urn:axiam:acr:"))
        );
    }

    #[test]
    fn discovery_advertises_the_three_authentication_evidence_claims() {
        let doc = doc(None);
        for claim in ["auth_time", "acr", "amr"] {
            assert!(
                doc.claims_supported.iter().any(|c| c == claim),
                "{claim} must be advertised"
            );
        }
        // ...without disturbing the claims that were already there.
        for claim in ["sub", "iss", "aud", "exp", "iat", "nonce", "email"] {
            assert!(
                doc.claims_supported.iter().any(|c| c == claim),
                "{claim} lost"
            );
        }
    }

    /// Escalation B was answered **no**: no RSA key enters the JWKS, and this
    /// wave must not be the thing that widens the list. Pinned next to the new
    /// statics because that is where a well-meaning "while we are here" edit
    /// would land.
    #[test]
    fn the_default_id_token_algorithm_list_is_still_eddsa_only() {
        assert_eq!(doc(None).id_token_signing_alg_values_supported, ["EdDSA"]);
    }

    /// X7 §1.3 — the JWKS `kid` and the `kid` stamped into every signed header
    /// come from **one** derivation. A JWKS publishing one `kid` while the
    /// tokens name another is worse than no `kid` at all: the relying party
    /// looks up a key that is not there and rejects a good signature.
    #[test]
    fn the_published_kid_is_the_one_the_signer_stamps() {
        let pem = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=
-----END PUBLIC KEY-----";
        let published = jwks_of(pem).keys[0].kid.clone();
        let stamped =
            axiam_auth::token::ed25519_jwk_kid(pem).expect("a valid Ed25519 SPKI yields a kid");
        assert_eq!(published, stamped);
        // 64 bits of SHA-256, hex-encoded.
        assert_eq!(published.len(), 16);
        assert!(published.chars().all(|c| c.is_ascii_hexdigit()));
    }

    /// A PEM that is no key has no `kid` and no key ring, so nothing is
    /// published or signed with it.
    #[test]
    fn an_unusable_pem_yields_no_kid_rather_than_an_error() {
        for bad in [
            "",
            "not a pem",
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
        ] {
            assert_eq!(axiam_auth::token::ed25519_jwk_kid(bad), None, "{bad:?}");
            let config = axiam_auth::AuthConfig {
                jwt_public_key_pem: bad.into(),
                ..Default::default()
            };
            assert!(config.keyring().is_err(), "{bad:?} must publish nothing");
        }
    }
}
