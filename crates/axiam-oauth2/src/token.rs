//! OAuth2 token exchange — supports authorization_code, client_credentials,
//! and refresh_token grant types. Also provides revocation (RFC 7009) and
//! introspection (RFC 7662).

use axiam_auth::client_secret::{self, ClientSecretVerdict};
use axiam_auth::config::AuthConfig;
use axiam_auth::pre_issue::{ExtClaims, PreIssueExtra, pre_issue_verdict};
use axiam_auth::token::{
    AccessTokenSpec, IdTokenEvidence, generate_refresh_token, hash_refresh_token, issue_id_token,
};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::oauth2_client::{ClientAuthMethod, CreateRefreshToken, OAuth2Client};
use axiam_core::models::reactor::SharedReactorGate;
use axiam_core::models::service_account::{SERVICE_ACCOUNT_CLIENT_ID_PREFIX, ServiceAccount};
use axiam_core::models::tenant::Tenant;
use axiam_core::models::tenant_settings::SharedTenantSettings;
use axiam_core::models::uma::RptPermission;
use axiam_core::models::user::{User, UserStatus};
use axiam_core::repository::{
    AuditLogRepository, AuthorizationCodeRepository, ClientLookup, OAuth2ClientRepository,
    RefreshTokenRepository, ServiceAccountRepository, TenantRepository, UserRepository,
};
use axiam_core::session_end::SessionEnd;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::OAuth2Error;
use crate::mtls::PresentedCertificate;
use crate::pkce;

/// G-7 — the CIBA grant. A child module so that it issues through this
/// module's private machinery rather than a copy of it.
#[path = "token_ciba.rs"]
mod ciba_grant;

/// #635 — the device grant's client authentication. A child module for the
/// same reason as the CIBA grant's.
#[path = "token_device.rs"]
mod device_grant;

/// G-A (W2.3) — native sign-in with a provider ID token. A child module, as
/// the CIBA grant is, so that it issues through this module's private
/// machinery; re-exported at the crate root as `crate::provider_id_token`.
#[path = "provider_id_token.rs"]
pub mod provider_id_token;

/// The single `error_description` every token-endpoint client-authentication
/// failure returns, whatever actually went wrong (SEC-086).
///
/// The `invalid_client` error *code* was already uniform across "no such
/// client" and "wrong secret". The *description* was not: an unknown client
/// said `"client not found"`, which let an unauthenticated caller probe
/// whether a given `client_id` — including an `sa_…` service-account id —
/// exists. The masquerade the QUAL-03/D-11 comments describe was applied to
/// the code and not to the message; this constant applies it to both.
///
/// The `NotFound`-versus-other-error distinction those comments protect is
/// unaffected: it stays internal, mapping to `invalid_client` versus
/// `server_error`, so a DB outage still never reads as bad credentials. Only
/// the caller-visible wording is collapsed.
///
/// Deliberately **not** used at the authorization endpoint
/// (`authorize.rs`): there `client_id` is public by construction, RFC 6749
/// §4.1.2.1 requires informing the resource owner directly rather than
/// redirecting, and no credential is presented — so "invalid client
/// credentials" would be actively misleading there.
///
/// W8 made it `pub`: the REST layer now refuses a malformed
/// `Authorization: Basic` header before `TokenService` is ever reached, and
/// that refusal must be worded identically to the ones raised here. A second
/// copy of the string in `axiam-api-rest` would be a second thing to keep
/// equal, and SEC-086's whole property is that these answers are
/// indistinguishable.
pub const CLIENT_AUTH_FAILED: &str = "invalid client credentials";

/// How long a rotated refresh token stays usable after its successor is
/// issued — for the clients that get a grace window at all.
///
/// Re-exported rather than defined here since the T-254 decision: the window
/// is a **`fapi2`-profile behaviour**, and profile-dependent behaviour is
/// decided in one place ([`crate::fapi`]) so that a second mechanism cannot
/// grow up beside it. Ask [`crate::fapi::refresh_rotation_grace_secs`] whether
/// a given client gets one; this constant is only how long it lasts when it
/// does.
pub use crate::fapi::FAPI2_REFRESH_ROTATION_GRACE_SECS as REFRESH_ROTATION_GRACE_SECS;

/// The audit action a refresh-token replay is recorded under (T-254).
///
/// Its own name in the `oauth2.*` family rather than a metadata key on
/// `oauth2.token_endpoint`, for the same reason `oauth2.client_auth_failed`
/// has one: an operator alerts on an action, and an event that can only be
/// found by filtering the metadata of a name that fires on every token request
/// is an event nobody alerts on.
///
/// One name for both dispositions, not two. A refusal and a grace-accepted
/// retry are the same event — a rotated refresh token was presented again —
/// and separating them into two actions would mean an operator who wants "all
/// replays" has to know both. The `disposition` metadata key tells them apart,
/// and `outcome` follows the request.
pub const REFRESH_REPLAY_AUDIT_ACTION: &str = "oauth2.refresh_token_replayed";

/// What a refused refresh-token replay did, as the `response` key of its
/// [`REFRESH_REPLAY_AUDIT_ACTION`] row records it (G-C, #818).
///
/// An authorization-code replay's revocation logs its outcome in the same
/// vocabulary (`revoked_session` or `revocation_failed`, with
/// `failed_writes`), D-N41 (#842).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefusedReplayResponse {
    /// The session the token named was invalidated and its refresh tokens
    /// revoked.
    RevokedSession,
    /// The token's grant has no session (a device grant): every refresh token
    /// of its family was revoked (TA-08, M-10).
    RevokedFamily,
    /// Refused only: the tenant's policy is `refuse`.
    Refused,
    /// The revocation was due and at least one of its two writes failed
    /// (F4-W1-02, #822): the session may still be live, or its refresh tokens
    /// — the successor an attacker may hold among them — may be. Logged at
    /// `error`, kept distinct from [`Self::Refused`] so an operator can find
    /// the replays that were *not* contained, and never sent to the client.
    RevocationFailed {
        /// `SessionRepository::invalidate` failed.
        session: bool,
        /// `RefreshTokenRepository::revoke_all_for_session` or
        /// `revoke_family` failed.
        refresh_tokens: bool,
    },
    /// Refused, and nothing revoked, because the presenter was not proven to
    /// be the token's holder of record (F4-W1-01, #821): the authenticated
    /// client is not the client the rotated token was issued to, or the
    /// request failed the sender-constraint check the successful refresh
    /// path runs on that token. The leak signal is kept — the row is written
    /// and the session marked — but a stray copy of a rotated token's bytes is
    /// not a session kill switch.
    RefusedUnverifiedPresenter,
}

impl RefusedReplayResponse {
    const fn as_str(self) -> &'static str {
        match self {
            Self::RevokedSession => "revoked_session",
            Self::RevokedFamily => "revoked_family",
            Self::Refused => "refused",
            Self::RefusedUnverifiedPresenter => "refused_unverified_presenter",
            Self::RevocationFailed { .. } => "revocation_failed",
        }
    }

    /// The writes that failed, for the audit row's `failed_writes`; `None`
    /// unless the response is [`Self::RevocationFailed`].
    fn failed_writes(self) -> Option<Vec<&'static str>> {
        match self {
            Self::RevocationFailed {
                session,
                refresh_tokens,
            } => Some(
                [
                    session.then_some("session_invalidate"),
                    refresh_tokens.then_some("refresh_tokens_revoke"),
                ]
                .into_iter()
                .flatten()
                .collect(),
            ),
            _ => None,
        }
    }
}

/// How long a refresh-token row outlives its own `expires_at` (T-254, #753).
///
/// A replay is recognised by the row, not by a clock: `find_rotated` reads a
/// rotated token's row whatever its `revoked` and `expires_at`, so the sweep
/// must never remove a row whose token is still redeemable *or* whose replay
/// still tells the operator something. A rotated token is dead the moment it is
/// rotated (or, on a `fapi2` client, sixty seconds later), so the evidence is
/// the audited `oauth2.refresh_token_replayed` row, and a presentation
/// of a token that expired a week ago adds nothing to the verdict the session
/// already carries. Seven days past expiry keeps every row a live or just-lapsed
/// token can name, and bounds the table by the token lifetime plus a week.
pub const REFRESH_REPLAY_RETENTION_SECS: i64 = 7 * 24 * 60 * 60;

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

/// Token request parameters (from form body).
#[derive(Deserialize, utoipa::ToSchema)]
pub struct TokenRequest {
    pub grant_type: String,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub scope: Option<String>,
    /// B2 — the secret a device polls with, for
    /// `grant_type=urn:ietf:params:oauth:grant-type:device_code`
    /// (RFC 8628 §3.4). Present only on that grant; the REST layer routes it
    /// to [`crate::device_service::DeviceAuthorizationService`] rather than
    /// to [`TokenService::exchange`], which never sees it.
    pub device_code: Option<String>,

    // --- B3 / RFC 8693 token exchange -----------------------------------
    //
    // Carried here rather than in a second form type because actix
    // deserializes one body once, and the token endpoint cannot know which
    // grant it is serving until it has read `grant_type` out of that body.
    // `exchange_request()` below projects them into the shape the exchange
    // service takes, so the grant's own module never sees these Options.
    pub subject_token: Option<String>,
    pub subject_token_type: Option<String>,
    pub requested_token_type: Option<String>,
    pub actor_token: Option<String>,
    pub actor_token_type: Option<String>,
    pub audience: Option<String>,
    pub resource: Option<String>,

    // --- X2 / UMA 2.0 ticket grant --------------------------------------
    /// The permission ticket minted by `/uma2/perm`, for
    /// `grant_type=urn:ietf:params:oauth:grant-type:uma-ticket`.
    pub ticket: Option<String>,
    /// The requesting party's identity, as an AXIAM access token.
    ///
    /// UMA 2.0 §3.3.1 makes this optional because a client may instead present
    /// its own RPT for incremental authorization, which v1 does not implement.
    /// With claims-gathering also deferred, this is the only channel through
    /// which a requesting party can be named — so the grant requires it and
    /// says so, rather than resolving to some default subject.
    pub claim_token: Option<String>,
    /// Declared format of `claim_token`. Only the AXIAM access-token URN is
    /// accepted in v1; anything else is refused rather than guessed at.
    pub claim_token_format: Option<String>,

    // --- X5.1 / RFC 7521 §4.2 client assertion ---------------------------
    /// The signed JWT a `private_key_jwt` client authenticates with.
    ///
    /// Carried here rather than in a second form type for the same reason the
    /// RFC 8693 parameters are: actix deserializes one body once, and the
    /// token endpoint cannot know which client-authentication method applies
    /// until it has read `client_id` out of that body and loaded the
    /// registration.
    pub client_assertion: Option<String>,
    /// Must be `urn:ietf:params:oauth:client-assertion-type:jwt-bearer`.
    pub client_assertion_type: Option<String>,

    // --- G-7 / CIBA Core §10.1 -------------------------------------------
    /// The `auth_req_id` a CIBA client received from `/oauth2/bc-authorize`,
    /// for `grant_type=urn:openid:params:grant-type:ciba`. The REST layer
    /// routes that grant to `TokenService::exchange_ciba`.
    pub auth_req_id: Option<String>,

    // --- G-A / native sign-in with a provider ID token (W2.3) ------------
    /// The federation provider that issued `id_token`: its UUID or its
    /// `provider_slug`, for
    /// `grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`.
    pub provider: Option<String>,
    /// The ID token the provider issued to the native app.
    pub id_token: Option<String>,
    /// The raw nonce the app generated. The app gave the provider's SDK its
    /// SHA-256 hex (either case), and the ID token's `nonce` claim must equal
    /// that hash; a claim equal to this value unhashed is refused.
    pub nonce: Option<String>,
}
axiam_core::redacted_debug!(TokenRequest);

impl TokenRequest {
    /// Project the RFC 8693 parameters, or `None` when the two mandatory ones
    /// are absent.
    ///
    /// Returning `None` rather than a half-populated request means the caller
    /// answers `invalid_request` naming what is missing, instead of the
    /// exchange service reporting a confusing downstream failure about a
    /// token it was handed as an empty string.
    pub fn exchange_request(&self) -> Option<crate::token_exchange::TokenExchangeRequest> {
        let subject_token = self.subject_token.clone().filter(|t| !t.is_empty())?;
        let subject_token_type = self.subject_token_type.clone().filter(|t| !t.is_empty())?;
        Some(crate::token_exchange::TokenExchangeRequest {
            subject_token,
            subject_token_type,
            requested_token_type: self.requested_token_type.clone().filter(|t| !t.is_empty()),
            actor_token: self.actor_token.clone().filter(|t| !t.is_empty()),
            actor_token_type: self.actor_token_type.clone().filter(|t| !t.is_empty()),
            scope: self.scope.clone(),
            audience: self.audience.clone().filter(|t| !t.is_empty()),
            resource: self.resource.clone().filter(|t| !t.is_empty()),
        })
    }
}

/// Token response per RFC 6749.
#[derive(Serialize, utoipa::ToSchema)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
}
axiam_core::redacted_debug!(TokenResponse);

/// RFC 7009 token revocation request.
///
/// `client_secret` is optional and the two RFC 7521 assertion parameters are
/// present because RFC 7009 §2.1 says this endpoint authenticates the client
/// "the same way as the token endpoint" — and since SEC-093 it genuinely does.
/// A client registered for `private_key_jwt` posts `client_assertion` here and
/// no secret; one registered for `tls_client_auth` posts neither and is
/// authenticated by the certificate on the connection.
///
/// `client_id` is optional for the same reason it is at the token endpoint
/// (#526, P23W2-06): a `client_secret_basic` client names itself in the
/// `Authorization` header (RFC 6749 §2.3.1) and a `private_key_jwt` client in
/// its assertion (RFC 7521 §4.2), and discovery now publishes both methods for
/// this endpoint. [`resolve_client_id`] decides, and refuses a disagreement.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct RevokeRequest {
    pub token: String,
    pub token_type_hint: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub client_assertion: Option<String>,
    pub client_assertion_type: Option<String>,
}
axiam_core::redacted_debug!(RevokeRequest);

/// RFC 7662 token introspection request.
///
/// Same credential shape, and for the same reason, as [`RevokeRequest`].
#[derive(Deserialize, utoipa::ToSchema)]
pub struct IntrospectRequest {
    pub token: String,
    pub token_type_hint: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub client_assertion: Option<String>,
    pub client_assertion_type: Option<String>,
}
axiam_core::redacted_debug!(IntrospectRequest);

/// RFC 7662 token introspection response.
#[derive(Debug, Default, Serialize, utoipa::ToSchema)]
pub struct IntrospectionResponse {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    /// UMA 2.0 `permissions` (X2) — present only when the introspected token
    /// is an RPT.
    ///
    /// Keycloak's authorization services put the same array under the same key
    /// in an introspection response, so a resource server migrating from
    /// Keycloak reads an AXIAM RPT without a translation layer.
    ///
    /// This is **echoed from the token, not re-evaluated**. Introspection
    /// answers "what does this token say", and the permissions claim is a
    /// record of a decision made when the RPT was minted. A resource server
    /// that needs a live answer must ask the authorization endpoints — which is
    /// why RPT lifetime is bounded rather than long.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<RptPermission>>,
    /// RFC 8705 §3.3 `cnf` — present only when the introspected token is
    /// certificate-bound (X5.1).
    ///
    /// RFC 8705 requires the authorization server to expose the confirmation
    /// through introspection, because a resource server doing token
    /// introspection rather than local JWT validation has no other way to
    /// learn that the token it is holding is not a bearer token. Omitting it
    /// would leave every introspecting resource server treating bound tokens
    /// as unbound — the exact failure the binding exists to prevent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnf: Option<axiam_auth::token::CnfClaim>,
    /// RFC 7662 §2.2 `aud` — who the token is for (T21.3).
    ///
    /// Echoed from the token, like `permissions` and `cnf`. RFC 7662 lists it
    /// as an optional top-level member, and it stopped being optional in
    /// practice the moment RFC 8707 let a token be minted for a resource
    /// server that is not AXIAM: such a server's whole audience check is
    /// "is this token for me", and an introspecting one has no other way to
    /// ask.
    ///
    /// `None` on a refresh token (an opaque server-stored value with no
    /// audience) and on a pre-Phase-4 access token that carries no `aud`.
    /// Absent rather than `""`, so a resource server cannot read "no audience"
    /// as "an audience that is not mine" or the other way round.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
}

/// What the token endpoint knows about the **connection** a request arrived
/// on, as opposed to its body (X5.1).
///
/// Exists so `TokenService` can authenticate a client by certificate without
/// depending on actix, rustls, or the REST layer's extractor types. The REST
/// handler builds one from `HttpRequest::conn_data::<VerifiedClientCert>()`;
/// a test builds one from a certificate it generated.
///
/// [`Default`] is "no certificate", which is what a plaintext or
/// server-only-TLS connection legitimately has. Every path that *needs* a
/// certificate checks for it explicitly; nothing infers authentication from
/// this type's absence.
#[derive(Clone, Default)]
pub struct TokenRequestContext {
    /// The client certificate rustls verified during the TLS handshake, if
    /// this connection carried one.
    ///
    /// **Only** ever populated from a verified peer chain. See
    /// `crate::mtls`'s module docs for why the `X-Client-Certificate` proxy
    /// header is deliberately not a source here.
    pub client_certificate: Option<PresentedCertificate>,
    /// A DPoP proof that has **already been verified** for this request (X5.1,
    /// RFC 9449). Its `jti` is recorded where the client has authenticated,
    /// before any grant is looked at (`authenticate_client_credential_with`,
    /// TA-27).
    ///
    /// The same discipline as [`Self::client_certificate`] and for the same
    /// reason: this field carries a *conclusion*, never an input. The REST
    /// layer verifies the `DPoP` header against the actual method and URI —
    /// which only it knows — and hands the result here. A caller that
    /// populated this from an unverified header would have turned DPoP into a
    /// self-signed permission slip, which is why the type holds a
    /// `VerifiedDpopProof` and not a `String`.
    pub dpop_proof: Option<crate::dpop::PresentedDpopProof>,
    /// The `client_assertion` form parameter, verbatim (RFC 7521 §4.2).
    ///
    /// Unlike the two fields above this is a request *body* parameter, not a
    /// property of the connection, and it is carried here rather than passed
    /// down from the form because `authenticate_client_credential` is reached
    /// from four grants that share no request type. It is deliberately the raw
    /// string: nothing has verified it at this point, and the type says so.
    pub client_assertion: Option<String>,
    /// The `client_assertion_type` form parameter.
    pub client_assertion_type: Option<String>,
    /// W8 — the credentials decoded from an `Authorization: Basic` header
    /// (RFC 6749 §2.3.1), if this request carried a well-formed one.
    ///
    /// The same discipline as [`Self::client_certificate`] and
    /// [`Self::dpop_proof`]: the REST layer reads the header, hands it to
    /// [`crate::client_secret_basic::parse_authorization_header`], and puts
    /// the *decoded* result here. A malformed header never reaches this field
    /// — it is answered at the edge with `invalid_client` and a
    /// `WWW-Authenticate: Basic` challenge — so `None` unambiguously means
    /// "no Basic credentials were presented" rather than "some were, badly".
    ///
    /// Presence here authenticates nothing on its own. Only a client whose
    /// *registration* names `client_secret_basic` is authenticated from it
    /// (SEC-093); for every other client this field is inert, and the
    /// `client_secret_post` case logs a `warn` saying so.
    pub basic_credentials: Option<crate::client_secret_basic::BasicCredentials>,
    /// The `sub` of [`Self::client_assertion`], for RFC 7521 §4.2's fallback.
    ///
    /// Derived by [`Self::with_assertion`] and by nothing else, so that it
    /// cannot be set independently of the assertion it is supposed to describe.
    /// It answers "which client row should be loaded" and never "which client
    /// is authenticated" — see
    /// [`crate::private_key_jwt::unverified_client_id`].
    pub assertion_client_id: Option<String>,
    /// T21.6 — the issuer identifier this request arrived under, when it
    /// arrived on a per-tenant path (`{root}/t/{tenant_id}`).
    ///
    /// `None` on every request to the deployment-wide `/oauth2/token`, which
    /// is every request on a deployment that has not set
    /// `AXIAM__AUTH__TENANT_ISSUER_PATHS` — so `Default` reproduces today's
    /// behaviour exactly, and so does every test that builds a context
    /// without naming this field.
    ///
    /// It belongs on the *connection* context rather than on `TokenRequest`
    /// for the same reason the certificate does: it is a property of where the
    /// request arrived, never of what its body said. A client cannot put it in
    /// a form field, which is what keeps `iss` from being caller-chosen.
    pub issuer: Option<String>,
}
axiam_core::redacted_debug!(TokenRequestContext);

/// Which client id a token request is for, given a body parameter that may be
/// absent and an `Authorization: Basic` header that may name one (W8, RFC 6749
/// §2.3.1).
///
/// # Why the header may supply it at all
///
/// RFC 6749 §2.3.1 makes the body's `client_id` **optional** for a client
/// authenticating with the header, and the OpenID Foundation's Basic OP suite
/// takes it up: 37 of its 38 modules send the id only in the header. AXIAM's
/// three grants each required `req.client_id`, so without this the new method
/// would have been unusable by exactly the clients it was added for. The plan
/// (§4.7) did not mention it; the tree did. See the W8 amendment in
/// `claude_dev/basic-op-gap-plan.md` §4.7.
///
/// # Why disagreement is `invalid_request` and not a preference
///
/// A request naming `a` in the header and `b` in the body has made two claims
/// of identity, and any rule for picking a winner is a rule an attacker can
/// aim: whichever half a proxy, a log or an audit record reads, the other is
/// the one that authenticated. Refusing is the only answer that cannot be
/// exploited by arranging for the two readers to disagree.
///
/// It is refused **before** the client lookup, and that placement is load
/// bearing: the question "do these two strings differ" is answered from the
/// request alone, so it creates no client-existence oracle and SEC-086's
/// ordering property is untouched.
pub fn resolve_client_id<'a>(
    from_body: Option<&'a str>,
    ctx: &'a TokenRequestContext,
) -> Result<&'a str, OAuth2Error> {
    match (from_body, ctx.basic_client_id()) {
        (Some(body), Some(header)) if body != header => Err(OAuth2Error::InvalidRequest(
            "client_id in the Authorization header and in the request body disagree".into(),
        )),
        (Some(body), _) => Ok(body),
        (None, Some(header)) => Ok(header),
        // RFC 7521 §4.2: "The `client_id` parameter is optional when using an
        // assertion for client authentication." OIDC Core §9 then makes the
        // assertion's `sub` the client identifier, so a `private_key_jwt`
        // client that sends only `client_assertion` — which is what the OIDF
        // FAPI 2.0 plan's DPoP lane does on every request — is identifying
        // itself perfectly well and was being answered "client_id is required".
        //
        // The value routes the lookup and authenticates nothing:
        // `authenticate_client_credential` still verifies the assertion against
        // the loaded client's registered key and still requires `iss` and `sub`
        // to equal that client's id, so naming somebody else here only picks
        // the key the forgery is checked against.
        (None, None) => ctx
            .assertion_client_id()
            .ok_or_else(|| OAuth2Error::InvalidRequest("client_id is required".into())),
    }
}

impl TokenRequestContext {
    /// The `x5t#S256` thumbprint of the presented certificate, if any.
    pub fn certificate_thumbprint(&self) -> Option<&str> {
        self.client_certificate
            .as_ref()
            .map(|c| c.thumbprint_s256.as_str())
    }

    /// The `jkt` of the verified DPoP proof, if any.
    pub fn dpop_thumbprint(&self) -> Option<&str> {
        self.dpop_proof.as_ref().map(|p| p.jkt())
    }

    /// Spend the DPoP proof of this request, if it carries one. Called once,
    /// right after the client or service account has authenticated.
    async fn spend_dpop_proof(&self, tenant_id: Uuid) -> Result<(), OAuth2Error> {
        match &self.dpop_proof {
            Some(proof) => proof.spend(tenant_id).await,
            None => Ok(()),
        }
    }

    /// The `client_id` an `Authorization: Basic` header named, if any.
    ///
    /// Deliberately *not* paired with a `basic_secret()` sibling: the client
    /// id is a routing key that several call sites legitimately need, while
    /// the secret has exactly one reader and reaches it through
    /// [`crate::client_secret_basic::BasicCredentials::client_secret`].
    pub fn basic_client_id(&self) -> Option<&str> {
        self.basic_credentials.as_ref().map(|c| c.client_id())
    }

    /// Whether this request carries **no** client credential of any kind.
    ///
    /// The guard three grants run before they look a client up, in one place.
    ///
    /// # Why it has to be one place
    ///
    /// It has been widened three times. X5.1 added the client certificate,
    /// because an mTLS client sends no secret at all; W8 added the
    /// `Authorization: Basic` header; and the third widening — the assertion —
    /// was missed at all three sites at once, so a `private_key_jwt` client
    /// presenting a perfectly good `client_assertion` and nothing else was
    /// refused `invalid_client: client authentication is required` before
    /// anything looked at it. `private_key_jwt` verification had been
    /// implemented and wired; this guard sat in front of it. It cost every
    /// module of the OIDF FAPI 2.0 DPoP lane.
    ///
    /// # What it still does not do
    ///
    /// It asks only what the REQUEST carries, never what the client
    /// registered, so it stays decidable before the lookup and SEC-086's
    /// property holds: a caller with no credential gets the same answer whether
    /// or not the client id exists. Presence of a credential here authenticates
    /// nothing — `authenticate_client_credential` decides that, against the
    /// registration.
    pub fn carries_no_client_credential(&self, body_secret: Option<&str>) -> bool {
        body_secret.is_none()
            && self.client_certificate.is_none()
            && self.basic_credentials.is_none()
            && self.client_assertion.is_none()
    }

    /// The client id an attached assertion claims, for routing only.
    ///
    /// See `crate::private_key_jwt::unverified_client_id` for why an unverified
    /// value may be used to decide *which* client to load and for nothing else.
    pub fn assertion_client_id(&self) -> Option<&str> {
        self.assertion_client_id.as_deref()
    }

    /// Attach credentials decoded from an `Authorization: Basic` header.
    ///
    /// A builder method rather than a public field write at four call sites,
    /// for the reason [`Self::with_assertion_from`] gives: a credential that
    /// four endpoints must each remember to wire is one that three of them
    /// eventually will not.
    #[must_use]
    pub fn with_basic_credentials(
        mut self,
        credentials: Option<crate::client_secret_basic::BasicCredentials>,
    ) -> Self {
        self.basic_credentials = credentials;
        self
    }

    /// Copy the RFC 7521 assertion parameters out of a decoded token request.
    ///
    /// A method rather than a field the REST layer sets by hand, so that
    /// adding a third assertion parameter cannot be half-wired at one of the
    /// endpoints that build a context.
    #[must_use]
    pub fn with_assertion_from(self, req: &TokenRequest) -> Self {
        self.with_assertion(
            req.client_assertion.as_deref(),
            req.client_assertion_type.as_deref(),
        )
    }

    /// Same as [`Self::with_assertion_from`], for the endpoints whose request
    /// body is not a [`TokenRequest`] — revoke, introspect and PAR (SEC-093).
    ///
    /// One implementation, so the "empty string is not a credential" filter
    /// cannot be present at one endpoint and missing at another.
    #[must_use]
    pub fn with_assertion(
        mut self,
        client_assertion: Option<&str>,
        client_assertion_type: Option<&str>,
    ) -> Self {
        self.client_assertion = client_assertion
            .filter(|a| !a.is_empty())
            .map(str::to_owned);
        self.client_assertion_type = client_assertion_type
            .filter(|t| !t.is_empty())
            .map(str::to_owned);
        // Derived here, once, so that every endpoint that attaches an assertion
        // gets the RFC 7521 §4.2 fallback without four call sites remembering
        // to — the same argument this builder exists for.
        self.assertion_client_id = self
            .client_assertion
            .as_deref()
            .and_then(crate::private_key_jwt::unverified_client_id);
        self
    }

    /// What this request actually proved, for `crate::fapi`'s gate.
    pub fn evidence(&self) -> crate::fapi::TokenRequestEvidence {
        crate::fapi::TokenRequestEvidence {
            presented_certificate: self.client_certificate.is_some(),
            verified_dpop_proof: self.dpop_proof.is_some(),
        }
    }
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

/// The ID-token claims an authorization code's snapshot would produce (X7.2).
///
/// Pure, and deliberately the *only* conversion from stored evidence to
/// emitted claims: `auth_time` is the snapshot's instant as a NumericDate,
/// `amr` its RFC 8176 spellings, `acr` whatever the code recorded — which is
/// nothing at all until the honour lane derives one.
///
/// Nothing calls it with a client on the emitting lane in this wave, because
/// there is no such client. It exists — and is unit-tested — so that when one
/// appears, what it receives is already decided and already pinned.
fn session_evidence_of(
    code: &axiam_core::models::oauth2_client::AuthorizationCode,
) -> IdTokenEvidence {
    evidence_from_snapshot(code.auth_time, code.acr.as_deref(), &code.amr)
}

/// The claims an evidence snapshot produces — the one conversion, shared by the
/// authorization code's snapshot and the refresh token's copy of it (D-9), so
/// the two cannot come to mean different things in the ID token.
fn evidence_from_snapshot(
    auth_time: Option<chrono::DateTime<Utc>>,
    acr: Option<&str>,
    amr: &[axiam_core::models::session::Amr],
) -> IdTokenEvidence {
    IdTokenEvidence {
        auth_time: auth_time.map(|t| t.timestamp()),
        acr: acr.map(str::to_owned),
        amr: axiam_core::models::session::Amr::encode_list(amr),
    }
}

/// OAuth2 token service — handles token exchange, revocation, and
/// introspection.
#[derive(Clone)]
pub struct TokenService<OC, AC, TR, RT, UR, SA, SR, AR> {
    client_repo: OC,
    /// X5.1 — resolves a `private_key_jwt` client's keys, verifies its
    /// assertion, and records the `jti`.
    ///
    /// `None` means no client may authenticate with `private_key_jwt` in this
    /// deployment — a refusal for clients registered for the method, never a
    /// fallback to a weaker credential. See
    /// [`crate::private_key_jwt::ClientAssertionVerifier`].
    assertion_verifier: Option<std::sync::Arc<dyn crate::private_key_jwt::ClientAssertionVerifier>>,
    /// #565 (T-102) — where an mTLS client's certificate is looked up by
    /// fingerprint, so one AXIAM issued and revoked authenticates nothing.
    ///
    /// A required argument of [`Self::new`], not a builder like the verifier
    /// above: an unwired verifier refuses its method, but an unwired status
    /// check would *admit* a revoked certificate, and a security check whose
    /// absence is silent is one the next composition root forgets.
    issued_certificates: std::sync::Arc<dyn crate::mtls::IssuedCertificateLookup>,
    /// Service-account repository (client-credentials for `sa_…` clients).
    service_account_repo: SA,
    code_repo: AC,
    tenant_repo: TR,
    refresh_token_repo: RT,
    user_repo: UR,
    /// W4 — the sessions behind refresh grants (plan §4.3).
    ///
    /// A repository rather than a snapshot on the refresh-token row because
    /// the authentication event lives on the session and refresh rotation
    /// **copies** it there (`axiam_auth::service`, X7.2): reading it is
    /// therefore reading the same value the authorization code recorded, and
    /// storing a second copy per refresh token would be a second thing that
    /// can drift from it.
    ///
    /// Read on one path only — re-issuing an ID token for a client on the
    /// honour lane — and a failed read yields no evidence rather than an
    /// error, so no grant that works today can start failing because of it.
    session_repo: SR,
    /// T-254 — where a refresh-token replay is recorded.
    ///
    /// A repository rather than a callback handed down from the REST layer,
    /// because the replay is detected *here*: the token endpoint is the only
    /// place that knows a presented token had already been rotated, and
    /// reporting the fact outward so somebody else could write the row would
    /// put the marker and the audit entry in two crates for one event.
    ///
    /// Every write through it is fire-and-forget. A token request must not
    /// fail because the audit sink is unavailable (T-15-04), which is the same
    /// rule `oauth2.client_auth_failed` follows in `axiam-api-rest`.
    audit_repo: AR,
    auth_config: AuthConfig,
    refresh_token_lifetime_secs: i64,
    /// #1166 — each tenant's effective lifetimes; `None` (a harness) applies
    /// the deployment's.
    tenant_settings: Option<SharedTenantSettings>,
    /// X1 — the `token.pre_issue` interceptor chain.
    ///
    /// A field rather than a seventh type parameter, and never an `Option`;
    /// see `axiam_auth::service::AuthService::reactor_gate` for why. A
    /// deployment without reactors holds the no-op gate, so every grant runs
    /// the same code.
    reactor_gate: SharedReactorGate,
    /// #613 (T-289) — the tenant's effective `dcr_allowed_scopes`, the ceiling
    /// on what an externally registered client may obtain. Read only for a
    /// `dcr` or `cimd` client; see [`crate::scope_ceiling`].
    ///
    /// Builder-installed like the reactor gate, but **not** silent when left
    /// out: the default refuses every read, so an unwired composition root
    /// answers every external client's grant with `server_error` rather than
    /// quietly trusting the client row.
    scope_policy: crate::scope_ceiling::SharedScopePolicy,
    /// G-C (#818) — the tenant's effective `oauth2.refresh_reuse_response`,
    /// read only after a refresh-token replay has been refused. Defaults to
    /// the system default, `revoke_session`; see [`crate::refresh_reuse`].
    refresh_reuse_policy: crate::refresh_reuse::SharedRefreshReusePolicy,
    /// SA-18 (N15) — where the subject's global role names are read for the
    /// `roles` claim. Read only when a grant carries the `roles` scope; left
    /// unwired, such a grant is refused with `server_error` rather than minted
    /// with a claim nobody computed. See [`crate::roles_claim`].
    role_source: crate::roles_claim::SharedRoleSource,
    /// TA-19 — the users' consents to externally registered clients. Like
    /// `scope_policy`, unwired it refuses those clients. See
    /// [`crate::grant_consent`].
    client_consents: crate::grant_consent::SharedClientConsents,
}

/// A well-formed current-scheme client-secret hash that no secret produces
/// (it would take an HMAC-SHA256 tag of all zero bytes).
///
/// Verified against when the client a caller named does not exist, so that the
/// refusal costs the HMAC a wrong secret costs. It is a `v2` hash on purpose:
/// that is the branch of `ClientSecretHasher::verify` every client created or
/// rotated since OBS-1 takes, and the one that also computes the previous
/// pepper's candidate during a rotation.
pub(crate) const UNKNOWN_CLIENT_SECRET_HASH: &str =
    "v2.hs256$0000000000000000000000000000000000000000000000000000000000000000";

/// Run the one client-secret verify a refusal that has no row to verify
/// against must still cost (§10: every refusal of a credential check costs
/// one verify, #679).
///
/// Against [`UNKNOWN_CLIENT_SECRET_HASH`], with whatever secret the request
/// carried in either channel; nothing when it carried none, which is what a
/// known client presenting no secret costs too. The verdict is discarded —
/// it is always a mismatch — and kept opaque to the optimiser.
pub(crate) fn spend_one_verify(client_secret: Option<&str>, ctx: &TokenRequestContext) {
    let presented = client_secret.or_else(|| {
        ctx.basic_credentials
            .as_ref()
            .map(crate::client_secret_basic::BasicCredentials::client_secret)
    });
    spend_verify_on(presented);
}

/// [`spend_one_verify`] for a caller that holds the secret itself and has no
/// request context (the `sa_…` branch, which authenticates from the body alone).
pub(crate) fn spend_verify_on(presented: Option<&str>) {
    let Some(presented) = presented else {
        return;
    };
    if let Ok(hasher) = client_secret::global() {
        verify_probe::record();
        std::hint::black_box(hasher.verify(presented, UNKNOWN_CLIENT_SECRET_HASH));
    }
}

/// Counts the client-secret verifies one thread performs, so a test can assert
/// that a refusal cost exactly one. Compiled for unit tests and, through the
/// crate's own dev-dependency, for `tests/`; absent from every other build.
#[cfg(any(test, feature = "verify-probe"))]
#[doc(hidden)]
pub mod verify_probe {
    use std::cell::Cell;

    thread_local! {
        static VERIFIES: Cell<u32> = const { Cell::new(0) };
    }

    pub(crate) fn record() {
        VERIFIES.with(|c| c.set(c.get() + 1));
    }

    /// Verifies this thread has performed since the last [`reset`].
    pub fn count() -> u32 {
        VERIFIES.with(Cell::get)
    }

    /// Zero this thread's count.
    pub fn reset() {
        VERIFIES.with(|c| c.set(0));
    }
}

#[cfg(not(any(test, feature = "verify-probe")))]
mod verify_probe {
    pub(crate) fn record() {}
}

impl<OC, AC, TR, RT, UR, SA, SR, AR> TokenService<OC, AC, TR, RT, UR, SA, SR, AR>
where
    OC: OAuth2ClientRepository,
    SA: ServiceAccountRepository,
    AC: AuthorizationCodeRepository,
    TR: TenantRepository,
    RT: RefreshTokenRepository,
    UR: UserRepository,
    SR: axiam_core::repository::SessionRepository,
    AR: AuditLogRepository,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        client_repo: OC,
        service_account_repo: SA,
        code_repo: AC,
        tenant_repo: TR,
        refresh_token_repo: RT,
        user_repo: UR,
        session_repo: SR,
        audit_repo: AR,
        auth_config: AuthConfig,
        refresh_token_lifetime_secs: i64,
        issued_certificates: std::sync::Arc<dyn crate::mtls::IssuedCertificateLookup>,
    ) -> Self {
        Self {
            client_repo,
            assertion_verifier: None,
            issued_certificates,
            service_account_repo,
            code_repo,
            tenant_repo,
            refresh_token_repo,
            user_repo,
            session_repo,
            audit_repo,
            auth_config,
            refresh_token_lifetime_secs,
            tenant_settings: None,
            reactor_gate: axiam_core::models::reactor::noop_reactor_gate(),
            scope_policy: crate::scope_ceiling::unwired(),
            refresh_reuse_policy: crate::refresh_reuse::default_policy(),
            role_source: crate::roles_claim::unwired(),
            client_consents: crate::grant_consent::unwired(),
        }
    }

    /// Install the source of client consents (TA-19). See the
    /// `client_consents` field.
    #[must_use]
    pub fn with_client_consents(
        mut self,
        consents: crate::grant_consent::SharedClientConsents,
    ) -> Self {
        self.client_consents = consents;
        self
    }

    /// Install the role source for the `roles` claim (SA-18). See the
    /// `role_source` field.
    #[must_use]
    pub fn with_role_source(mut self, source: crate::roles_claim::SharedRoleSource) -> Self {
        self.role_source = source;
        self
    }

    /// The `roles` claim for a token granted `scopes` (SA-18): absent unless
    /// `roles` is among them, and then read now for `subject`.
    pub(crate) async fn roles_claim_for(
        &self,
        tenant_id: Uuid,
        subject: crate::roles_claim::RolesSubject,
        scopes: &[String],
    ) -> Result<Option<Vec<String>>, OAuth2Error> {
        crate::roles_claim::roles_claim(self.role_source.as_ref(), tenant_id, subject, scopes).await
    }

    /// The config every token minted for **this** request is signed under
    /// (T21.6, #1166): `tenant_id`'s lifetimes and, on a `/t/{tenant_id}`
    /// path, its issuer.
    ///
    /// `Borrowed` — and therefore free, and therefore byte-identical to the
    /// code that predates both — for a request without a tenant path in a
    /// tenant that shortens nothing. With a tenant issuer the access token's
    /// `iss`, the ID token's `iss` and the discovery document a client read
    /// all say the same thing, which OIDC Core §2 requires and RFC 9207 makes
    /// a client check.
    ///
    /// Only *minting* reads this. Every validation decision keeps reading
    /// `self.auth_config`, whose `root_issuer` is the deployment's and cannot
    /// be moved by a request. One grant takes it once, so that `exp`,
    /// `expires_in` and the refresh row agree.
    pub(crate) async fn minting_config<'a>(
        &'a self,
        tenant_id: Uuid,
        issuer: Option<&str>,
    ) -> std::borrow::Cow<'a, AuthConfig> {
        let config = axiam_auth::tenant_config::config_for_tenant(
            self.tenant_settings.as_ref(),
            &self.auth_config,
            tenant_id,
        )
        .await;
        match issuer {
            None => config,
            Some(issuer) => std::borrow::Cow::Owned(AuthConfig {
                request_issuer: Some(issuer.to_owned()),
                ..config.into_owned()
            }),
        }
    }

    /// The refresh token lifetime under `config`, in seconds: never above the
    /// deployment's, which the service was built with.
    pub(crate) fn refresh_lifetime_secs(&self, config: &AuthConfig) -> i64 {
        self.refresh_token_lifetime_secs
            .min(i64::try_from(config.refresh_token_lifetime_secs).unwrap_or(i64::MAX))
    }

    /// Give each tenant's grants its own lifetimes (#1166).
    pub fn with_tenant_settings(mut self, source: SharedTenantSettings) -> Self {
        self.tenant_settings = Some(source);
        self
    }

    /// Refuse a user-bound grant whose account may no longer act (F4 P23W1-01).
    ///
    /// Locking, deactivating or soft-deleting a user revokes no credential: the
    /// session refresh path and `/oauth2/authorize` (T23.1.3) re-read the
    /// account instead. The two OAuth2 grants that mint tokens *for a user* are
    /// the other places a long-lived credential turns back into a principal — a
    /// refresh token stamps a fresh `expires_at` at every rotation, so without
    /// this read a relying party holding a suspended user's grant kept minting
    /// access and ID tokens for as long as it kept refreshing. The rule is
    /// `axiam_auth::service::account_may_act`, the one `/oauth2/authorize`
    /// uses, so the places cannot disagree. It does not refuse
    /// `PendingVerification` (P23W1-03): every federated account holds that
    /// status for life.
    ///
    /// The refusal is `invalid_grant` whatever the reason — RFC 6749 §5.2's
    /// "revoked" — and a removed account reads as one. Nothing is revoked:
    /// reactivating the account restores the grant, as it restores the session.
    /// A read that fails for any other reason is a server error, never a grant.
    async fn ensure_account_may_act(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> Result<(), OAuth2Error> {
        self.ensure_account_may_act_since(tenant_id, user_id, None)
            .await
    }

    /// [`Self::ensure_account_may_act`] for a grant issued at `issued_at`
    /// (`Some`): it is also refused when the user's credential changed at or
    /// after that instant (SA-06, SR17-1; a tie refuses: see
    /// [`crate::credential_epoch`] and `User::credential_changed_since`). One
    /// read answers both questions.
    ///
    /// A status check of an already-authenticated grant: through the record
    /// cache, ≤ TTL old (`axiam_db::record_cache`). A credential change made
    /// through this process drops the cached account at once; one made on
    /// another replica is seen within the TTL.
    async fn ensure_account_may_act_since(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        issued_at: Option<chrono::DateTime<Utc>>,
    ) -> Result<(), OAuth2Error> {
        account_may_act_outcome(
            tenant_id,
            user_id,
            issued_at,
            self.user_repo.get_by_id_cached(tenant_id, user_id).await,
        )
    }

    /// [`Self::introspected_account_may_act`] over an account already read —
    /// in introspection's client-lookup round trip — instead of reading it.
    fn introspected_account_may_act_read(
        tenant_id: Uuid,
        user_id: Uuid,
        read: AxiamResult<User>,
    ) -> Result<bool, OAuth2Error> {
        match account_may_act_outcome(tenant_id, user_id, None, read) {
            Ok(()) => Ok(true),
            Err(OAuth2Error::InvalidGrant(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// SA-41 — whether the session a token's `sid` names is still live: a
    /// missing or expired row is not, nor is one that is not the token's
    /// subject's (H-041). A read that fails otherwise is a server error, not a
    /// guess.
    async fn introspected_session_is_live(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        subject: &str,
    ) -> Result<bool, OAuth2Error> {
        match self.session_repo.get_by_id(tenant_id, session_id).await {
            Ok(session) => {
                Ok(session.expires_at > chrono::Utc::now()
                    && session.user_id.to_string() == subject)
            }
            Err(AxiamError::NotFound { .. }) => Ok(false),
            Err(e) => Err(OAuth2Error::ServerError(e.to_string())),
        }
    }

    /// Whether the account behind an introspected token may still act
    /// (#520, P23W1-12).
    ///
    /// [`Self::ensure_account_may_act`] answered as a yes/no: introspection
    /// does not refuse, it reports `active: false` (RFC 7662 §2.2 — a token
    /// whose authorization has been withdrawn is not active). A read that
    /// fails for any other reason stays a server error rather than a guess
    /// in either direction.
    async fn introspected_account_may_act(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> Result<bool, OAuth2Error> {
        match self.ensure_account_may_act(tenant_id, user_id).await {
            Ok(()) => Ok(true),
            Err(OAuth2Error::InvalidGrant(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// The evidence a refreshed ID token carries (W4, plan §4.3; D-9).
    ///
    /// Read from the **snapshot on the refresh token**, which the code exchange
    /// wrote from the authorization code's snapshot and every OAuth2 rotation
    /// copied forward. Two things are worth saying about what comes back:
    ///
    /// - **`auth_time` equals the original's**, which is what OIDC Core §12.2
    ///   requires and what `OIDCCRefreshToken` compares — by construction, not
    ///   by the session row surviving. It used to be read from the session
    ///   behind `stored.session_id`, and `AuthService::refresh` deletes that
    ///   row at every browser-session rotation, so after the first one the
    ///   claim vanished (T23.1.2, F-1).
    /// - **`acr` and `amr` are the original's too**, verbatim: a refresh is not
    ///   an authentication and carries no request to re-derive anything from.
    ///
    /// A grant issued before schema v68 has no snapshot and falls back to the
    /// live-session lookup this method did before, which reports the class the
    /// session proves. **A session that cannot be read yields no evidence at
    /// all** on that path, never an error and never a guess: a refresh that
    /// works today must not begin to fail because a session row was reaped.
    async fn session_evidence_for_refresh(
        &self,
        tenant_id: Uuid,
        stored: &axiam_core::models::oauth2_client::RefreshToken,
    ) -> IdTokenEvidence {
        // D-9: the snapshot the grant carries is the answer whenever there is
        // one. It was taken from the authorization code at exchange and copied
        // at every rotation, so it equals the original by construction and does
        // not depend on a session row that browser-session rotation deletes.
        if stored.auth_time.is_some() {
            return evidence_from_snapshot(stored.auth_time, stored.acr.as_deref(), &stored.amr);
        }
        // A grant issued before schema v68 carries no snapshot. It falls back
        // to the live-session lookup this method always did, so it is no worse
        // off than it was — and no better: nothing recorded what it
        // authenticated with, and none is invented.
        let session_id = stored.session_id;
        let Some(session_id) = session_id else {
            return IdTokenEvidence::NONE;
        };
        match self.session_repo.get_by_id(tenant_id, session_id).await {
            Ok(session) => IdTokenEvidence {
                auth_time: Some(session.authenticated_at.timestamp()),
                acr: Some(crate::acr::acr_for(&session.amr).as_str().to_owned()),
                amr: axiam_core::models::session::Amr::encode_list(&session.amr),
            },
            Err(e) => {
                tracing::debug!(
                    error = %e,
                    %session_id,
                    "no session row behind this refresh grant; the re-issued ID token \
                     carries no authentication evidence"
                );
                IdTokenEvidence::NONE
            }
        }
    }

    /// The already-rotated row behind a refresh token the read path refused,
    /// if there is one (T-254).
    ///
    /// Never an error and never a reason to answer differently: a lookup that
    /// fails yields `None`, so a database fault costs the marker and the audit
    /// row rather than turning an `invalid_grant` into a `500`. The refusal
    /// itself has already been decided by the time this is asked.
    async fn rotated_predecessor(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> Option<axiam_core::models::oauth2_client::RefreshToken> {
        match self
            .refresh_token_repo
            .find_rotated(tenant_id, token_hash)
            .await
        {
            Ok(found) => found,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "oauth2: could not determine whether a refused refresh token had been \
                     rotated; the replay marker and audit record for this request are lost"
                );
                None
            }
        }
    }

    /// Make a refresh-token replay visible (T-254).
    ///
    /// Two records, because they answer different questions and are read by
    /// different people:
    ///
    /// - **A marker on the session** the token names, which is what an
    ///   administrator looking at an account sees. Counted per outcome so that
    ///   "a FAPI client retried a lost rotation" and "a rotated token was
    ///   presented where no window would accept it" are not one number.
    /// - **An `oauth2.refresh_token_replayed` audit row**, which is what an
    ///   operator queries across a tenant, and what survives the session being
    ///   reaped.
    ///
    /// Both are fire-and-forget. A refresh that works today must not begin to
    /// fail because a marker could not be written, and a refusal must not
    /// become a `500` for the same reason (T-15-04) — so every error here is
    /// logged and swallowed.
    ///
    /// A **refused** replay also gets the tenant's response to it (G-C, #818),
    /// applied between the two records by [`Self::respond_to_refused_replay`]
    /// so the audit row can say what was done: `response` is
    /// `revoked_session`, `revoked_family` (TA-08), `refused`,
    /// `refused_unverified_presenter` (#821) or
    /// `revocation_failed` (#822, with `failed_writes` naming which of
    /// `session_invalidate` and `refresh_tokens_revoke` failed), and absent
    /// (`null`) on a presentation the `fapi2` grace accepted, where there is
    /// nothing to respond to. `token_client_id` names the client the
    /// rotated token was issued to, beside `client_id`, the client that
    /// presented it — they differ exactly when a token turned up in the wrong
    /// client's hands.
    ///
    /// **The token value is never recorded, in any form** — not the raw token,
    /// not its hash. The row names the client, the session and the outcome,
    /// which is everything an investigation needs and nothing that would make
    /// the audit log a place to steal a credential from.
    async fn record_refresh_replay(
        &self,
        tenant_id: Uuid,
        client: &OAuth2Client,
        replayed: &axiam_core::models::oauth2_client::RefreshToken,
        accepted_under_grace: bool,
        ctx: &TokenRequestContext,
    ) {
        // The `warn` rather than `info`: on `standard` nothing legitimate
        // produces one, and on `fapi2` it is at least worth knowing how often
        // the grace is being leaned on.
        tracing::warn!(
            client_id = %client.client_id,
            profile = client.profile.as_str(),
            session_id = ?replayed.session_id,
            accepted_under_grace,
            "oauth2: a refresh token was presented after it had already been rotated (T-254)"
        );

        if let Some(session_id) = replayed.session_id
            && let Err(e) = self
                .session_repo
                .mark_refresh_replay(tenant_id, session_id, accepted_under_grace)
                .await
        {
            tracing::error!(
                error = %e,
                %session_id,
                "oauth2: failed to mark a refresh-token replay on its session"
            );
        }

        // G-C — after the marker, so a `refuse` tenant's session carries it
        // exactly as before; under `revoke_session` the marker goes with the
        // session row and the audit row below is what survives, which is the
        // record T-254 already named as the one that outlives the session.
        let response = if accepted_under_grace {
            None
        } else {
            Some(
                self.respond_to_refused_replay(tenant_id, client, replayed, ctx)
                    .await,
            )
        };

        let outcome = if accepted_under_grace {
            // The request succeeded, and saying otherwise would make every
            // conformant FAPI retry look like a failure in the audit log.
            AuditOutcome::Success
        } else {
            AuditOutcome::Failure
        };
        if let Err(e) = self
            .audit_repo
            .append(CreateAuditLogEntry {
                tenant_id,
                // The client authenticated, but it is not a user; the same
                // reasoning `oauth2.client_auth_failed` applies, and the
                // identity goes to the metadata where it is evidence.
                actor_id: replayed.user_id.unwrap_or_else(Uuid::nil),
                actor_type: if replayed.user_id.is_some() {
                    ActorType::User
                } else {
                    ActorType::System
                },
                action: REFRESH_REPLAY_AUDIT_ACTION.into(),
                resource_id: replayed.session_id,
                outcome,
                ip_address: None,
                metadata: Some(serde_json::json!({
                    "client_id": client.client_id,
                    // #821 — the client the rotated token was issued to. Equal
                    // to `client_id` on an ordinary replay; different when the
                    // token's bytes surfaced through another client, which is
                    // the leak an investigation wants to see.
                    "token_client_id": replayed.client_id,
                    "client_profile": client.profile.as_str(),
                    "session_id": replayed.session_id.map(|id| id.to_string()),
                    // The discriminator, spelled out rather than left to be
                    // inferred from `outcome`: an operator filtering the audit
                    // log must be able to separate the retry the FAPI window
                    // exists for from a refusal without reading the code.
                    "disposition": if accepted_under_grace {
                        "accepted_under_fapi_grace"
                    } else {
                        "refused"
                    },
                    "rotated_at": replayed.rotated_at.map(|t| t.to_rfc3339()),
                    // G-C (#818) — what the refusal did: `revoked_session`,
                    // `revoked_family`, `refused`, `refused_unverified_presenter` (#821) or
                    // `revocation_failed` (#822); `null` on an accepted
                    // presentation. Names an outcome, never the token or its
                    // digest.
                    "response": response.map(RefusedReplayResponse::as_str),
                    // #822 — on `revocation_failed`, which writes failed
                    // (`session_invalidate`, `refresh_tokens_revoke`);
                    // `null` otherwise.
                    "failed_writes": response.and_then(RefusedReplayResponse::failed_writes),
                })),
                organization_id: None,
            })
            .await
        {
            tracing::error!(
                error = %e,
                %tenant_id,
                "oauth2: failed to write the {REFRESH_REPLAY_AUDIT_ACTION} audit log"
            );
        }
    }

    /// Apply the tenant's response to a **refused** refresh-token replay
    /// (G-C, #818), and say which response was applied.
    ///
    /// Under `revoke_session` — the default — this does what
    /// [`Self::revoke_after_code_replay`] does for an authorization code:
    /// invalidate the session the replayed token names (which drops the
    /// validity cache and publishes to the revocation feed, so every access
    /// token carrying that `sid` stops at its next request) and revoke every
    /// refresh token issued under it, the successor an attacker may hold
    /// included. Only that session: another session of the same user, on the
    /// same client or another, is untouched.
    ///
    /// A grant without a session, which is a device grant, has a family of its
    /// own instead, and every refresh token of it is revoked (TA-08, M-10). Its
    /// access token names no session and ends with its lifetime.
    ///
    /// # Only the token's own, proven client revokes (#821)
    ///
    /// The revocation runs only when the presenter is the token's holder of
    /// record, as the authorization-code replay path's does
    /// ([`Self::revoke_after_code_replay`] asks only for a code issued to the
    /// presenting client): see [`Self::presenter_may_revoke`]. Otherwise the
    /// answer is the same `invalid_grant`, the marker and the audit row are
    /// written as for any refused replay, nothing is revoked, and the row's
    /// `response` is `refused_unverified_presenter`. A copy of a rotated
    /// token's bytes — out of a log, a crash dump, a proxy — is therefore
    /// evidence, not a way to sign the user out through some other client of
    /// the tenant, and a sender-constrained token stays worthless without its
    /// key. The order is policy, then presenter, so the value
    /// says the presenter was what stopped a revocation that would otherwise
    /// have run.
    ///
    /// # A failed revocation does not fail the request
    ///
    /// The code-replay path answers the same `invalid_grant` whether or not
    /// `invalidate` succeeded, logging the failure; this matches it. The
    /// refusal is already decided and is what protects this request; turning
    /// it into a `500` would tell the presenter that its replay reached a
    /// revocation (an oracle the code path also declines to offer) and would
    /// protect nothing more. The two writes are attempted independently, each
    /// failure is logged at `error`, and the audit row then says
    /// `revocation_failed`, with `failed_writes` naming the write(s) that
    /// failed (F4-W1-02, #822) — distinct from `refused`, which is policy, so
    /// a replay that was *not* contained can be found in the audit log.
    async fn respond_to_refused_replay(
        &self,
        tenant_id: Uuid,
        client: &OAuth2Client,
        replayed: &axiam_core::models::oauth2_client::RefreshToken,
        ctx: &TokenRequestContext,
    ) -> RefusedReplayResponse {
        let policy =
            crate::refresh_reuse::resolve(self.refresh_reuse_policy.as_ref(), tenant_id).await;
        if !policy.revokes_session() {
            return RefusedReplayResponse::Refused;
        }
        if !self.presenter_may_revoke(client, replayed, ctx) {
            tracing::warn!(
                session_id = ?replayed.session_id,
                client_id = %client.client_id,
                "oauth2: refresh-token replay refused; the presenter is not the token's own, \
                 proven client, so its session or family is left alone (#821)"
            );
            return RefusedReplayResponse::RefusedUnverifiedPresenter;
        }
        let Some(session_id) = replayed.session_id else {
            return match self.refresh_token_repo.revoke_family(replayed).await {
                Ok(count) => {
                    tracing::warn!(
                        client_id = %client.client_id,
                        refresh_tokens_revoked = count,
                        "oauth2: refresh-token replay refused; revoked the token's family (TA-08)"
                    );
                    RefusedReplayResponse::RevokedFamily
                }
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        client_id = %client.client_id,
                        "oauth2: refresh-token replay refused but the token's family could not \
                         be revoked; the request is still denied"
                    );
                    RefusedReplayResponse::RevocationFailed {
                        session: false,
                        refresh_tokens: true,
                    }
                }
            };
        };

        let invalidated = match self
            .session_repo
            .invalidate_for(tenant_id, session_id, SessionEnd::RefreshTokenReplay)
            .await
        {
            Ok(()) => true,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    %session_id,
                    "oauth2: refresh-token replay refused but its session could not be revoked; \
                     the request is still denied"
                );
                false
            }
        };
        let revoked = match self
            .refresh_token_repo
            .revoke_all_for_session(tenant_id, session_id)
            .await
        {
            Ok(count) => {
                tracing::warn!(
                    %session_id,
                    refresh_tokens_revoked = count,
                    "oauth2: refresh-token replay refused; revoked the session it was issued \
                     under (G-C)"
                );
                true
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    %session_id,
                    "oauth2: refresh-token replay refused but the session's refresh tokens \
                     could not be revoked; the request is still denied"
                );
                false
            }
        };
        if invalidated && revoked {
            RefusedReplayResponse::RevokedSession
        } else {
            RefusedReplayResponse::RevocationFailed {
                session: !invalidated,
                refresh_tokens: !revoked,
            }
        }
    }

    /// Whether the presenter of a refused replay is the rotated token's holder
    /// of record, and so may trigger the G-C revocation (F4-W1-01, #821).
    ///
    /// Two conditions, both the ones the successful refresh path applies to a
    /// live token, and no new one:
    ///
    /// 1. **The token's own client.** The authenticated (or, for a public
    ///    client, `client_id`-identified) client is the client the row was
    ///    issued to — the live path's `stored.client_id != client_id` check.
    /// 2. **The token's sender constraint.** The request satisfies the binding
    ///    the live path would demand before redeeming it: the certificate- and
    ///    DPoP-binding requirements of the registration
    ///    ([`Self::certificate_binding_for`]) and, for a public DPoP-bound
    ///    client, a proof by the key the row is bound to
    ///    ([`crate::dpop::enforce_refresh_token_binding`] against `dpop_jkt`).
    ///    A refresh-token row carries no certificate thumbprint — a
    ///    certificate-bound client proves itself by its client authentication,
    ///    which has already run — so for mTLS the check is the registration's.
    ///
    /// A bearer refresh token of a public client identified by its
    /// `client_id` alone therefore still revokes when that is the token's own
    /// client: the standard lane, where the BCP reasoning holds.
    fn presenter_may_revoke(
        &self,
        client: &OAuth2Client,
        replayed: &axiam_core::models::oauth2_client::RefreshToken,
        ctx: &TokenRequestContext,
    ) -> bool {
        if replayed.client_id != client.client_id {
            return false;
        }
        let Ok(cnf) = self.certificate_binding_for(client, ctx) else {
            return false;
        };
        crate::dpop::enforce_refresh_token_binding(
            client,
            replayed.dpop_jkt.as_deref(),
            cnf.as_ref(),
        )
        .is_ok()
    }

    /// Attach the reactor gate (X1).
    ///
    /// Builder-style for the same reason [`Self::with_assertion_verifier`] is:
    /// every existing construction site keeps compiling and keeps its current
    /// behaviour.
    #[must_use]
    pub fn with_reactor_gate(mut self, gate: SharedReactorGate) -> Self {
        self.reactor_gate = gate;
        self
    }

    /// Install the tenant scope policy (#613). See the `scope_policy`
    /// field documentation for why the default refuses.
    #[must_use]
    pub fn with_scope_policy(mut self, policy: crate::scope_ceiling::SharedScopePolicy) -> Self {
        self.scope_policy = policy;
        self
    }

    /// Install the tenant refresh-reuse policy (G-C, #818). Left out, every
    /// tenant gets the system default, `revoke_session`.
    #[must_use]
    pub fn with_refresh_reuse_policy(
        mut self,
        policy: crate::refresh_reuse::SharedRefreshReusePolicy,
    ) -> Self {
        self.refresh_reuse_policy = policy;
        self
    }

    /// Narrow an authenticated client's scopes to its tenant's current
    /// `dcr_allowed_scopes` (#613), for the endpoints that authenticate a
    /// client through [`Self::authenticate_client`] and then hand it to
    /// another service — `/oauth2/bc-authorize` and the token-exchange grant.
    ///
    /// Separate from [`Self::authenticate_client`] on purpose: revocation,
    /// introspection and PAR authenticate through it too and decide nothing
    /// from the client's scopes, so they should not pay the policy read.
    ///
    /// A no-op for an administrator's client.
    ///
    /// # Errors
    ///
    /// `server_error` when an external client's policy cannot be read.
    pub async fn apply_scope_ceiling(&self, client: &mut OAuth2Client) -> Result<(), OAuth2Error> {
        crate::scope_ceiling::apply_to_client(self.scope_policy.as_ref(), client)
            .await
            .map(|_| ())
    }

    /// Run `token.pre_issue` and return the `ext` claims to mint with.
    ///
    /// Every grant that mints an access token goes through [`run_pre_issue_gate`],
    /// which is the point: the grants share one hook, so a new grant added
    /// later cannot quietly skip it by forgetting to copy the block. This method
    /// is the form the [`TokenService`] grants (authorization code, refresh,
    /// client credentials, CIBA, native provider ID token) call; the grants that
    /// live in other services — token exchange (both paths), the device grant
    /// and the UMA ticket grant's RPT — call the function directly with the gate
    /// they hold (SB-18, N17: they minted tokens no reactor was asked about until
    /// they did).
    ///
    /// A veto surfaces as `invalid_grant` — the plan's pinned mapping, and the
    /// right one: RFC 6749 §5.2 `invalid_grant` is "the grant is not valid for
    /// this request", which is exactly what a reactor is saying. The reactor's
    /// reason is **not** echoed to the client (it is third-party text on an
    /// endpoint reachable with a client credential); the gate has already
    /// written it to the audit trail with the reactor's id.
    async fn pre_issue_ext_claims(
        &self,
        tenant_id: Uuid,
        subject: &str,
        subject_kind: &'static str,
        client_id: &str,
        scopes: &[String],
    ) -> Result<Option<ExtClaims>, OAuth2Error> {
        run_pre_issue_gate(
            &self.reactor_gate,
            tenant_id,
            subject,
            subject_kind,
            client_id,
            scopes,
            None,
        )
        .await
    }

    /// Enable `private_key_jwt` client authentication (X5.1).
    ///
    /// Builder-style rather than a ninth `new` parameter so every existing
    /// construction site keeps compiling and keeps its current behaviour —
    /// which is the same property `issue_access_token_bound`'s extra parameter
    /// preserves in `axiam-auth`, and for the same reason: X5.1 must be
    /// invisible to a deployment that does not ask for it.
    #[must_use]
    pub fn with_assertion_verifier(
        mut self,
        verifier: std::sync::Arc<dyn crate::private_key_jwt::ClientAssertionVerifier>,
    ) -> Self {
        self.assertion_verifier = Some(verifier);
        self
    }

    /// Verify a presented client secret against the stored hash — the single
    /// point at which every grant authenticates a confidential client.
    ///
    /// The comparison is constant-time and keyed (HMAC-SHA256 under the server
    /// pepper, `axiam_auth::client_secret`). A pre-OBS-1 row still stored as a
    /// bare SHA-256 digest verifies against the legacy scheme and is then
    /// **transparently upgraded**: the replacement hash is written back with a
    /// compare-and-swap so a concurrent rotation is never clobbered.
    ///
    /// Two properties this function exists to guarantee:
    ///
    /// - the upgrade is driven by [`ClientSecretVerdict::MatchNeedsUpgrade`],
    ///   which the hasher only ever returns on a **successful** verification —
    ///   a wrong secret can never cause a write; and
    /// - a failed *write* never becomes a failed *authentication*. The client
    ///   proved possession of the secret; losing the migration is a warning,
    ///   and the next request simply retries it.
    ///
    /// Cost on the hot path: one HMAC-SHA256 over the secret into a stack
    /// buffer, plus an `OnceLock` acquire load. No heap allocation and no lock
    /// — strictly less than the `String` the previous `hash_client_secret`
    /// allocated per request. The DB write happens at most once per legacy
    /// client, on its first authentication after the upgrade.
    async fn verify_client_secret(
        &self,
        tenant_id: Uuid,
        client: &OAuth2Client,
        presented: &str,
    ) -> Result<(), OAuth2Error> {
        let hasher =
            client_secret::global().map_err(|e| OAuth2Error::ServerError(e.to_string()))?;

        verify_probe::record();
        match hasher.verify(presented, &client.client_secret_hash) {
            ClientSecretVerdict::Match => Ok(()),
            ClientSecretVerdict::MatchNeedsUpgrade { upgraded_hash } => {
                match self
                    .client_repo
                    .upgrade_client_secret_hash(
                        tenant_id,
                        &client.client_id,
                        &client.client_secret_hash,
                        &upgraded_hash,
                    )
                    .await
                {
                    Ok(true) => tracing::info!(
                        client_id = %client.client_id,
                        "upgraded legacy client-secret hash to the peppered scheme (OBS-1)"
                    ),
                    Ok(false) => tracing::debug!(
                        client_id = %client.client_id,
                        "legacy client-secret hash upgrade skipped — a concurrent write won \
                         the compare-and-swap"
                    ),
                    Err(e) => tracing::warn!(
                        client_id = %client.client_id,
                        error = %e,
                        "failed to persist the legacy client-secret hash upgrade (OBS-1); \
                         authentication succeeded, the upgrade will be retried"
                    ),
                }
                Ok(())
            }
            ClientSecretVerdict::Mismatch => {
                Err(OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()))
            }
        }
    }

    /// Authenticate a registered client by whichever credential its
    /// registration says it uses (X5.1).
    ///
    /// The **registration** decides, not the request. A client registered for
    /// `tls_client_auth` is authenticated by its certificate even if it also
    /// posted a `client_secret`, and a client registered for
    /// `client_secret_post` is authenticated by its secret even over an mTLS
    /// connection. Letting the request choose would turn the two methods into
    /// an OR: an attacker holding either credential could authenticate, which
    /// is strictly weaker than holding the one the operator registered.
    ///
    /// This preserves every ordering property SEC-086 established for the
    /// secret path — see [`Self::verify_client_secret`] and the callers, where
    /// the *presence* of a credential is still checked before the client
    /// lookup so that "no such client" and "client lacks this grant" stay
    /// indistinguishable.
    async fn authenticate_client_credential(
        &self,
        tenant_id: Uuid,
        client: &OAuth2Client,
        presented_secret: Option<&str>,
        ctx: &TokenRequestContext,
    ) -> Result<Tenant, OAuth2Error> {
        // R1W1-03 (#601, T-472): a credential proves the client is who it says
        // it is; it says nothing about whether the tenant the client belongs to
        // is still there. The client row survives a tenant tombstone until the
        // purge, so without this read a tombstoned tenant's clients kept
        // authenticating at every endpoint that is not itself a minting path:
        // `bc-authorize` stored a request and mailed the user, introspection
        // reported the tenant's unexpired access tokens `active`, revocation
        // and PAR wrote rows.
        //
        // After the credential, not before: a caller who has not proven
        // possession of anything costs no extra read (the SEC-086 ordering —
        // one answer, one cost, whatever was wrong), and the refusal is the
        // same `invalid_client` a wrong secret gets, so it is not an oracle for
        // "this tenant was deleted". The read is `get_by_id`, which already
        // filters `deleted_at = NONE`, so the tombstone is seen the instant the
        // `204` returns; there is no cache on this path to lag behind it.
        //
        // The tenant is returned so the grants, which need it for `org_id`,
        // do not read it a second time.
        self.authenticate_client_credential_with(tenant_id, client, presented_secret, ctx, None)
            .await
    }

    /// [`Self::authenticate_client_credential`], with the tenant already read
    /// in the client lookup's round trip
    /// (`OAuth2ClientRepository::get_by_client_id_with_context`).
    ///
    /// The prefetched tenant is consulted at exactly the point the read used to
    /// happen — after the credential has been verified — and answers exactly as
    /// that read would: a tombstoned tenant is the same `invalid_client`, a
    /// datastore fault the same `server_error`. It is used only when it is the
    /// client's own tenant (the lookup is tenant-scoped, so it always is);
    /// otherwise, and when there is none, the tenant is read as before.
    ///
    /// TA-27 (H-018): the request's DPoP proof is spent here, last. Every grant
    /// gets its tenant, and with it the `org_id` of its tokens, from this
    /// method, so none can issue before the `jti` is recorded; and a caller who
    /// did not authenticate neither burns a proof nor writes a row. The client
    /// credentials of a service account are checked elsewhere, and spend the
    /// proof there. A public client has nothing to authenticate with: for it
    /// the proof is spent once the registration is known.
    async fn authenticate_client_credential_with(
        &self,
        tenant_id: Uuid,
        client: &OAuth2Client,
        presented_secret: Option<&str>,
        ctx: &TokenRequestContext,
        prefetched_tenant: Option<AxiamResult<Tenant>>,
    ) -> Result<Tenant, OAuth2Error> {
        let read_by_tls = self
            .verify_client_credential(tenant_id, client, presented_secret, ctx)
            .await?;
        let tenant = match (read_by_tls, prefetched_tenant) {
            (Some(tenant), _) => tenant,
            (None, Some(tenant)) if client.tenant_id == tenant_id => {
                admitted_tenant_outcome(tenant)?
            }
            (None, _) => self.live_tenant(client.tenant_id).await?,
        };
        ctx.spend_dpop_proof(tenant_id).await?;
        Ok(tenant)
    }

    /// The tenant, if it is still there; `invalid_client` if it is not.
    ///
    /// `NotFound` is a tombstoned or purged tenant (`get_by_id` filters
    /// `deleted_at = NONE`) and reads as the same `invalid_client` a wrong
    /// credential does. Any other error is a datastore fault and stays a
    /// `server_error`, never masquerading as bad client credentials.
    ///
    /// SA-13 (N16, D-3): and `tenant_suspended` if the tenant no longer admits
    /// its principals (`tenant_accepts_principals`). Every grant authenticates
    /// its client through here — code, refresh, client credentials (clients
    /// and service accounts), device, CIBA, UMA, token exchange and the native
    /// provider ID token — after the credential, so no grant of a suspended
    /// tenant mints a token.
    async fn live_tenant(&self, tenant_id: Uuid) -> Result<Tenant, OAuth2Error> {
        // Through the record cache: liveness ≤ TTL old, dropped at once by a
        // suspension or deletion through this process (`axiam_db::record_cache`).
        admitted_tenant_outcome(self.tenant_repo.get_by_id_cached(tenant_id).await)
    }

    /// The credential check proper, split out of
    /// [`Self::authenticate_client_credential`] so that method can add the
    /// tenant's liveness without every early `return Ok(())` below having to
    /// remember it. Returns the tenant only when this check already had to read
    /// it (`tls_client_auth`), so the wrapper does not read it twice.
    async fn verify_client_credential(
        &self,
        tenant_id: Uuid,
        client: &OAuth2Client,
        presented_secret: Option<&str>,
        ctx: &TokenRequestContext,
    ) -> Result<Option<Tenant>, OAuth2Error> {
        // T21.2 — the public-client arm, first, because it is the one arm
        // that may succeed with no credential at all and the reader should
        // not have to establish that the other five cannot.
        //
        // Two rules, and the second is the one that keeps this from being a
        // hole. A client registered for `none` authenticates with nothing, so
        // nothing is what it must present: a secret, a Basic header, a client
        // assertion or a client certificate arriving on a request from a
        // public client is refused, not ignored. RFC 6749 §2.3 permits exactly
        // one authentication method per request and this registration names
        // none of them, so a credential here is either a misconfigured client
        // — pointing at the wrong registration, or at a `client_id` it does
        // not own — or somebody probing with one. Accepting it would make the
        // registration an OR over "nothing" and "whatever was sent", which is
        // strictly weaker than either, and it is the shape SEC-093 exists to
        // prevent.
        if client.token_endpoint_auth_method.is_public() {
            if !ctx.carries_no_client_credential(presented_secret) {
                tracing::warn!(
                    client_id = %client.client_id,
                    "a credential was presented for a client registered as public \
                     (token_endpoint_auth_method: none); the request is refused rather than \
                     authenticated, because a public registration names no credential to check \
                     it against (T21.2)"
                );
                // The refusal verifies nothing of its own; it must still cost
                // what a wrong secret costs (#679).
                spend_one_verify(presented_secret, ctx);
                return Err(OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()));
            }
            return Ok(None);
        }

        if client.token_endpoint_auth_method.is_mtls() {
            crate::mtls::authenticate_mtls_client(client, ctx.client_certificate.as_ref())?;
            // #565 (T-102): matched, so a certificate is present; refuse it if
            // AXIAM issued it and has since revoked it. Read only after the
            // match, so a certificate that authenticates nothing costs no
            // lookup.
            let Some(cert) = ctx.client_certificate.as_ref() else {
                return Err(OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()));
            };
            let standing = crate::mtls::refuse_a_certificate_axiam_revoked(
                client,
                cert,
                self.issued_certificates.as_ref(),
            )
            .await?;
            // R1W1-02: under `tls_client_auth` the certificate must also be the
            // client's organization's — issued in its tenant, or verified
            // through a chain its organization's anchor ends. The tenant is
            // read for its organization; a deleted one authenticates nothing.
            if client.token_endpoint_auth_method == ClientAuthMethod::TlsClientAuth {
                let tenant = self.live_tenant(client.tenant_id).await?;
                crate::mtls::refuse_a_certificate_from_outside_the_clients_organization(
                    client,
                    tenant.organization_id,
                    cert,
                    standing,
                    self.issued_certificates.as_ref(),
                )
                .await?;
                return Ok(Some(tenant));
            }
            return Ok(None);
        }

        if client.token_endpoint_auth_method.is_private_key_jwt() {
            return self
                .authenticate_client_assertion(tenant_id, client, ctx)
                .await
                .map(|()| None);
        }

        if client.token_endpoint_auth_method == ClientAuthMethod::ClientSecretBasic {
            return self
                .authenticate_client_secret_basic(tenant_id, client, presented_secret, ctx)
                .await
                .map(|()| None);
        }

        // `client_secret_post`. W8: a Basic header on this client is **not** a
        // second way in. It is ignored — the registration decided which
        // channel carries the credential — and said out loud, because the
        // silent version of this is indistinguishable from the bug where the
        // header quietly wins.
        if ctx.basic_credentials.is_some() {
            tracing::warn!(
                client_id = %client.client_id,
                "an Authorization header using the Basic scheme was presented by a client \
                 registered for client_secret_post; it is ignored and the request is \
                 authenticated by the form-body secret (SEC-093: the registration \
                 decides). If this client meant to use HTTP Basic, register it for \
                 client_secret_basic"
            );
        }

        let secret = presented_secret
            .ok_or_else(|| OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()))?;
        self.verify_client_secret(tenant_id, client, secret)
            .await
            .map(|()| None)
    }

    /// `client_secret_basic` client authentication (W8, RFC 6749 §2.3.1).
    ///
    /// The credential is the same peppered-hash comparison
    /// [`Self::verify_client_secret`] performs for `client_secret_post` — one
    /// secret, two spellings — so this branch adds no cryptography and no new
    /// rate-limit bucket. What it adds is the RFC's two negative rules.
    ///
    /// # The body secret is refused, *after* the header is verified
    ///
    /// RFC 6749 §2.3 forbids a client from using more than one
    /// authentication method in one request, so a `client_secret` in the body
    /// of a `client_secret_basic` client is `invalid_request`. The plan
    /// (§4.7) specified that refusal; it did not specify where in the order it
    /// goes, and the obvious placement — first — reopens SEC-086. `invalid_request`
    /// would then be reachable *only* for a client that exists and is
    /// registered for Basic, making both facts decidable by an unauthenticated
    /// caller who sends a junk secret in each channel. Verifying the header
    /// credential first means the malformed-request answer is only ever given
    /// to a caller who has already proven possession of the secret, and
    /// everybody else gets the same uniform `invalid_client`. See the W8
    /// amendment in `claude_dev/basic-op-gap-plan.md` §4.7.
    ///
    /// # The header's client id must be the one being authenticated
    ///
    /// A header naming `a` and a body naming `b` is two claims of identity in
    /// one request. It is refused *before* the lookup — see
    /// [`resolve_client_id`], where it is decidable from the request alone —
    /// so this method only ever sees an agreeing pair, and the equality check
    /// here is the defence-in-depth restatement of that.
    async fn authenticate_client_secret_basic(
        &self,
        tenant_id: Uuid,
        client: &OAuth2Client,
        presented_secret: Option<&str>,
        ctx: &TokenRequestContext,
    ) -> Result<(), OAuth2Error> {
        let Some(credentials) = ctx.basic_credentials.as_ref() else {
            // Registered for Basic, presented no Basic header. The body secret
            // it may have sent instead is deliberately not consulted: that
            // would be the OR over two credentials SEC-093 exists to prevent.
            //
            // It does cost the verify a wrong secret costs (#679): without
            // one, "registered for Basic" would be readable off the clock by
            // anyone who sends a body secret and no header.
            spend_one_verify(presented_secret, ctx);
            return Err(OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()));
        };

        if credentials.client_id() != client.client_id {
            return Err(OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()));
        }

        self.verify_client_secret(tenant_id, client, credentials.client_secret())
            .await?;

        if presented_secret.is_some() {
            tracing::warn!(
                client_id = %client.client_id,
                "a client_secret_basic client presented a client_secret in the request body as \
                 well as in the Authorization header; RFC 6749 §2.3 permits exactly one \
                 authentication method per request, so the request is refused"
            );
            return Err(OAuth2Error::InvalidRequest(
                "a client may use only one authentication method per request (RFC 6749 §2.3): \
                 remove client_secret from the request body"
                    .into(),
            ));
        }

        Ok(())
    }

    /// `private_key_jwt` client authentication (X5.1, RFC 7523 §2.2).
    ///
    /// The assertion comes from the request body, which is why it is read out
    /// of [`TokenRequestContext`]'s sibling — the form — rather than the
    /// context: unlike a certificate or a DPoP proof, it is not a property of
    /// the connection. Everything else about the shape matches the mTLS branch
    /// exactly: the **registration** decides the method, the credential is
    /// checked against what the client registered, and every failure answers
    /// the same `invalid_client`.
    async fn authenticate_client_assertion(
        &self,
        tenant_id: Uuid,
        client: &OAuth2Client,
        ctx: &TokenRequestContext,
    ) -> Result<(), OAuth2Error> {
        let Some(verifier) = self.assertion_verifier.as_ref() else {
            tracing::error!(
                client_id = %client.client_id,
                "a client is registered for private_key_jwt but this deployment has no assertion \
                 verifier configured; refusing rather than falling back to another credential"
            );
            return Err(OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()));
        };

        let Some(assertion) = ctx.client_assertion.as_deref() else {
            return Err(OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()));
        };
        crate::private_key_jwt::check_assertion_type(ctx.client_assertion_type.as_deref())
            .map_err(OAuth2Error::from)?;

        verifier.verify(tenant_id, client, assertion).await
    }

    /// Decide the `cnf` confirmation claim for a token about to be issued
    /// (X5.1, RFC 8705 §3).
    ///
    /// Returns `Ok(None)` for every client that has not asked for binding —
    /// which is every client that existed before X5.1 — so this is a branch
    /// predictor's dream and costs nothing on the ordinary path.
    ///
    /// When a client *has* asked for binding and no certificate is present,
    /// this **refuses** rather than issuing an unbound token. Silently
    /// downgrading would be the worst possible behaviour: the operator
    /// configured binding, the resource servers were told to expect it, and
    /// the one request that arrives without a certificate would be the one
    /// that gets a bearer token.
    /// SEC-096: `pub` because the token-exchange and uma-ticket grants are
    /// dispatched from `axiam-api-rest` rather than through
    /// [`Self::exchange`], and they must reach the same decision. A second
    /// copy of this rule in the handler is how one of the two ends up
    /// silently issuing an unbound token.
    pub fn certificate_binding_for(
        &self,
        client: &OAuth2Client,
        ctx: &TokenRequestContext,
    ) -> Result<Option<axiam_auth::token::CnfClaim>, OAuth2Error> {
        let mut cnf: Option<axiam_auth::token::CnfClaim> = None;

        if crate::fapi::wants_certificate_binding(client) {
            let Some(thumbprint) = ctx.certificate_thumbprint() else {
                tracing::warn!(
                    client_id = %client.client_id,
                    "client requires certificate-bound access tokens but presented no client \
                     certificate; refusing rather than issuing an unbound token"
                );
                return Err(OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()));
            };
            cnf = Some(axiam_auth::token::CnfClaim::from_certificate_thumbprint(
                thumbprint,
            ));
        }

        if crate::fapi::wants_dpop_binding(client) {
            let Some(jkt) = ctx.dpop_thumbprint() else {
                tracing::warn!(
                    client_id = %client.client_id,
                    "client requires DPoP-bound access tokens but presented no verified DPoP \
                     proof; refusing rather than issuing an unbound token"
                );
                return Err(OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()));
            };
            // A client that asked for both gets both, in one `cnf`. The
            // resource server then has to satisfy both — see
            // `axiam_auth::token::verify_token_binding`, where "both present"
            // is a conjunction.
            cnf = Some(match cnf {
                Some(existing) => existing.with_dpop_thumbprint(jkt),
                None => axiam_auth::token::CnfClaim::from_dpop_thumbprint(jkt),
            });
        }

        Ok(cnf)
    }

    /// Client-credentials for a **service account** (`sa_…` client id).
    ///
    /// Service accounts are AXIAM's machine principal, and until now the only
    /// way one could authenticate in a running server was mTLS
    /// (`POST /api/v1/auth/device`). `create`/`rotate_secret` handed the
    /// operator a `client_secret` that **no flow accepted** — this is the path
    /// that makes it usable.
    ///
    /// Three deliberate differences from the `oauth2_client` branch:
    ///
    /// 1. **The secret is verified BEFORE the status check.** Rejecting a
    ///    disabled account without verifying would let an unauthenticated
    ///    caller distinguish "exists but disabled" from "does not exist" by
    ///    timing. Verifying first means status is only ever consulted for a
    ///    caller who already proved possession of the secret — and even then
    ///    the error returned is the same generic `invalid_client`.
    /// 2. **No scope may be requested.** A service account registers no scopes,
    ///    and the `oauth2_client` branch's rule is that a requested scope must
    ///    be a subset of the registered ones. With an empty registered set the
    ///    only subset is the empty one, so any requested scope is
    ///    `invalid_scope`. Authorization for a service account comes from the
    ///    roles assigned to its subject, exactly as on the mTLS path.
    /// 3. **The token's `sub` is the service-account id**, not the client id,
    ///    so the RBAC engine resolves the same principal whether the account
    ///    authenticated by certificate or by secret.
    async fn handle_client_credentials_service_account(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        client_secret: &str,
        requested_scope: Option<&str>,
        started: std::time::Instant,
        // For the tenant issuer (T21.6) and the DPoP proof; an `sa_…` id
        // authenticates from the body alone (RFC 6749 §4.4).
        ctx: &TokenRequestContext,
    ) -> Result<TokenResponse, OAuth2Error> {
        let t_client_lookup = std::time::Instant::now();
        let sa = self
            .service_account_repo
            .get_by_client_id(tenant_id, client_id)
            .await
            .map_err(|e| match e {
                // Same taxonomy as the oauth2_client branch: only a genuinely
                // unknown client is `invalid_client`; a DB outage must never
                // masquerade as bad credentials (error-oracle, QUAL-03/D-11).
                // The description is CLIENT_AUTH_FAILED here too, so an
                // unauthenticated caller cannot learn whether an `sa_…`
                // client id exists (SEC-086). Nor can it learn it from the
                // clock: the refusal costs the verify a wrong secret costs
                // (#679).
                AxiamError::NotFound { .. } => {
                    spend_verify_on(Some(client_secret));
                    OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into())
                }
                other => OAuth2Error::ServerError(other.to_string()),
            })?;
        let client_lookup_us = t_client_lookup.elapsed().as_micros() as u64;

        // Defence in depth (§17.2 residual 6). The lookup above is already
        // tenant-scoped in SQL, so this can only fire if that predicate is
        // ever dropped or a repository implementation ignores `tenant_id` —
        // exactly the regression the assertion exists to catch. Without it the
        // cross-tenant property of this grant lives entirely in a `WHERE`
        // clause two crates away, and no test in this crate can prove it
        // because the mocks do not filter by tenant.
        //
        // Deliberately checked *before* the secret is verified: a row from the
        // wrong tenant must not have its secret compared at all, and the
        // presented client id is the caller's own input, so refusing early
        // leaks nothing it did not already know.
        if sa.tenant_id != tenant_id {
            spend_verify_on(Some(client_secret));
            tracing::error!(
                requested_tenant = %tenant_id,
                account_tenant = %sa.tenant_id,
                "service-account lookup returned a row from another tenant — refusing; \
                 this indicates a dropped tenant predicate in the repository layer"
            );
            return Err(OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()));
        }

        let t_secret_verify = std::time::Instant::now();
        let secret_result = self
            .verify_service_account_secret(tenant_id, &sa, client_secret)
            .await;
        let secret_verify_us = t_secret_verify.elapsed().as_micros() as u64;
        secret_result?;

        // Only now — see point 1 in the doc comment.
        if sa.status != UserStatus::Active {
            tracing::info!(
                client_id = %sa.client_id,
                status = ?sa.status,
                "service-account client-credentials refused: account is not active"
            );
            return Err(OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()));
        }

        // #1112: a token issued in the second of the rotation is refused, so a
        // sign-in with a secret that is that new waits for the next one.
        axiam_auth::machine::await_token_validity(&sa)
            .await
            .map_err(|e| OAuth2Error::ServerError(e.to_string()))?;

        // #641 (W3.7, T-472): the account row survives a tenant tombstone until
        // the purge, so a verified secret proves nothing about the tenant. It
        // is read here — after the secret and the status, as the client path
        // reads it after its credential (R1W1-03), so a tombstoned tenant costs
        // exactly the one verify every other refusal costs and no answer or
        // cost tells it from a wrong secret — and before the scope check, so
        // that check is not an oracle for a tenant that is gone. `live_tenant`
        // answers the same `invalid_client`; the earlier `invalid_request`
        // ("unknown tenant") was distinguishable from every other refusal.
        let t_tenant_lookup = std::time::Instant::now();
        let tenant = self.live_tenant(tenant_id).await?;
        let tenant_lookup_us = t_tenant_lookup.elapsed().as_micros() as u64;
        // TA-27: as for a client, after authentication and before anything is
        // issued.
        ctx.spend_dpop_proof(tenant_id).await?;

        // SA-18 (N15) — a service account registers no scopes, so the one it
        // may ask for is `roles`: a statement about its own assignments, which
        // is all its authority already is. Every other scope is refused as it
        // always was.
        let scopes: Vec<String> = match requested_scope.filter(|s| !s.trim().is_empty()) {
            None => Vec::new(),
            Some(scope) => {
                let invalid: Vec<&str> = scope
                    .split_whitespace()
                    .filter(|s| *s != crate::roles_claim::ROLES_SCOPE)
                    .collect();
                if !invalid.is_empty() {
                    return Err(OAuth2Error::InvalidScope(format!(
                        "unregistered scopes: {} — a service account registers no scopes; \
                         its authorization comes from the roles assigned to it",
                        invalid.join(", ")
                    )));
                }
                vec![crate::roles_claim::ROLES_SCOPE.to_owned()]
            }
        };

        let t_token_mint = std::time::Instant::now();
        let minting = self.minting_config(tenant_id, ctx.issuer.as_deref()).await;
        // X1 — the fourth issuance path, hooked like the other three.
        let ext = self
            .pre_issue_ext_claims(
                tenant_id,
                &sa.id.to_string(),
                "service_account",
                &sa.client_id,
                &scopes,
            )
            .await?;
        let roles = self
            .roles_claim_for(
                tenant_id,
                crate::roles_claim::RolesSubject::Principal(sa.id),
                &scopes,
            )
            .await?;
        // #1112: the reactors can take seconds. A secret rotated in the meantime
        // is not the one verified above, and the token would postdate it.
        if t_client_lookup.elapsed() >= axiam_auth::machine::ACCOUNT_READ_VALID_FOR {
            let now = match self.service_account_repo.get_by_id(tenant_id, sa.id).await {
                Ok(now) => now,
                Err(AxiamError::NotFound { .. }) => {
                    return Err(OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()));
                }
                Err(e) => return Err(OAuth2Error::ServerError(e.to_string())),
            };
            if now.status != UserStatus::Active || now.tokens_valid_after != sa.tokens_valid_after {
                tracing::info!(
                    client_id = %sa.client_id,
                    "service-account client-credentials refused: the secret was rotated or the \
                     account disabled while the sign-in was under way"
                );
                return Err(OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()));
            }
        }
        let access_token = AccessTokenSpec::service_account(
            sa.id,
            tenant_id,
            tenant.organization_id,
            uuid::Uuid::new_v4().to_string(),
        )
        .scopes(&scopes)
        .roles(roles)
        .ext(ext)
        // No binding on this grant: it authenticates by client secret, and
        // a client whose registered posture wants certificate or DPoP
        // binding is served by `certificate_binding_for` on the general
        // client-credentials path. Stamping a `cnf` here from a
        // certificate the client did not register against would bind a
        // token nobody asked to have bound.
        .issue(&minting)
        .map_err(|e| OAuth2Error::ServerError(e.to_string()))?;
        let token_mint_us = t_token_mint.elapsed().as_micros() as u64;

        let span = tracing::Span::current();
        span.record("client_lookup_us", client_lookup_us);
        span.record("secret_verify_us", secret_verify_us);
        span.record("tenant_lookup_us", tenant_lookup_us);
        span.record("token_mint_us", token_mint_us);
        span.record("handler_total_us", started.elapsed().as_micros() as u64);

        Ok(TokenResponse {
            access_token,
            token_type: "Bearer".to_string(),
            expires_in: minting.access_token_lifetime_secs,
            refresh_token: None,
            scope: (!scopes.is_empty()).then(|| scopes.join(" ")),
            id_token: None,
        })
    }

    /// [`Self::verify_client_secret`] for a service account.
    ///
    /// Same contract, against the service-account table: the upgrade is driven
    /// only by `MatchNeedsUpgrade` (so a wrong secret can never cause a write),
    /// and a failed write is a warning rather than a failed authentication.
    ///
    /// This is also what makes the §15.2 Obs 4 lazy migration *reachable*: with
    /// no verification path, `upgrade_client_secret_hash` could never fire for a
    /// service account, so legacy rows could not drain. They can now.
    async fn verify_service_account_secret(
        &self,
        tenant_id: Uuid,
        sa: &ServiceAccount,
        presented: &str,
    ) -> Result<(), OAuth2Error> {
        let hasher =
            client_secret::global().map_err(|e| OAuth2Error::ServerError(e.to_string()))?;

        verify_probe::record();
        match hasher.verify(presented, &sa.client_secret_hash) {
            ClientSecretVerdict::Match => Ok(()),
            ClientSecretVerdict::MatchNeedsUpgrade { upgraded_hash } => {
                match self
                    .service_account_repo
                    .upgrade_client_secret_hash(
                        tenant_id,
                        &sa.client_id,
                        &sa.client_secret_hash,
                        &upgraded_hash,
                    )
                    .await
                {
                    Ok(true) => tracing::info!(
                        client_id = %sa.client_id,
                        "upgraded legacy service-account secret hash to the peppered scheme"
                    ),
                    Ok(false) => tracing::debug!(
                        client_id = %sa.client_id,
                        "legacy service-account secret-hash upgrade skipped — a concurrent \
                         write won the compare-and-swap"
                    ),
                    Err(e) => tracing::warn!(
                        client_id = %sa.client_id,
                        error = %e,
                        "failed to persist the legacy service-account secret-hash upgrade; \
                         authentication succeeded, the upgrade will be retried"
                    ),
                }
                Ok(())
            }
            ClientSecretVerdict::Mismatch => {
                Err(OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()))
            }
        }
    }

    /// Dispatch a token request to the appropriate grant handler.
    ///
    /// `ctx` carries what the transport knows (X5.1) — today, the client
    /// certificate rustls verified during the handshake. Pass
    /// [`TokenRequestContext::default()`] on a connection that has none; every
    /// path that requires a certificate checks for it rather than assuming.
    pub async fn exchange(
        &self,
        tenant_id: Uuid,
        req: TokenRequest,
        ctx: &TokenRequestContext,
    ) -> Result<TokenResponse, OAuth2Error> {
        match req.grant_type.as_str() {
            "authorization_code" => self.handle_authorization_code(tenant_id, req, ctx).await,
            "client_credentials" => self.handle_client_credentials(tenant_id, req, ctx).await,
            "refresh_token" => self.handle_refresh_token(tenant_id, req, ctx).await,
            _ => Err(OAuth2Error::UnsupportedGrantType),
        }
    }

    /// Exchange an authorization code for tokens (RFC 6749 section 4.1.3).
    /// Revoke what a replayed authorization code minted (RFC 6749 §10.5).
    ///
    /// # What gets revoked, and why it is the session
    ///
    /// The spec says "all tokens previously issued based on that authorization
    /// code". An AXIAM access token is a stateless EdDSA JWT — there is
    /// nothing to delete — but every resource request already checks that the
    /// session named by the token's `sid` is still live
    /// (`is_session_active`, on the hot path and cached). Invalidating that
    /// session therefore stops the minted access token at the next request,
    /// with no new store and no new per-request read.
    ///
    /// # And the session's refresh tokens (D-N41, #842)
    ///
    /// The refresh grant does not ask whether a token's session is still
    /// live, so invalidating the session left the refresh token the code
    /// minted — and every other refresh token issued under the same session,
    /// to this client or a sibling — able to mint fresh access tokens. They
    /// are revoked with [`RefreshTokenRepository::revoke_all_for_lineage`], the
    /// scope of a logout (D-N39, D-N43): the tokens of that sign-in for every
    /// client, and nothing wider. A token
    /// revoked here is not stamped `rotated_at`, so presenting it later is a
    /// stale credential, not a refresh-token replay.
    ///
    /// # A failed revocation does not fail the request
    ///
    /// As on the G-C path: the refusal is already decided, and a `500` would
    /// tell the presenter its replay reached a revocation. The two writes are
    /// attempted independently, each failure is logged at `error`, and the
    /// outcome is logged in G-C's vocabulary — `response` `revoked_session` or
    /// `revocation_failed`, with `failed_writes` naming `session_invalidate`
    /// and/or `refresh_tokens_revoke`.
    ///
    /// # The two costs, stated plainly
    ///
    /// The session is the **browser** session the authorization happened in,
    /// so revoking it signs the user out of everything that session reaches,
    /// AXIAM's own admin UI included. And a legitimate client that retries
    /// after losing a `200` response replays a code exactly as an attacker
    /// does — the server cannot tell them apart, which is precisely why
    /// §10.5's answer is to revoke rather than to guess.
    ///
    /// # Who may trigger it (H-013)
    ///
    /// A confidential client has authenticated by now. A public client has not,
    /// and its code alone must not end anybody's session, so its replay revokes
    /// only when it proves every binding the code carries: the PKCE verifier and
    /// the DPoP key. Anything less is refused and logged, a code that carries no
    /// PKCE challenge included: its replay has nothing to prove.
    ///
    /// # Not an oracle
    ///
    /// Both branches return the same `invalid_grant` from the caller, and a
    /// hash naming no row revokes nothing. A replay does cost one extra read
    /// and two writes, so the two are distinguishable by timing — to an
    /// attacker who already holds a real authorization code, which is the
    /// position this whole path exists to answer.
    async fn revoke_after_code_replay(
        &self,
        tenant_id: Uuid,
        code_hash: &str,
        client: &OAuth2Client,
        redirect_uri: &str,
        code_verifier: Option<&str>,
        presented_jkt: Option<&str>,
    ) {
        let client_id = client.client_id.as_str();
        let replayed = match self
            .code_repo
            .replayed_session(tenant_id, code_hash, client_id, redirect_uri)
            .await
        {
            Ok(Some(replayed)) => replayed,
            // Nothing to revoke: an unknown code, or one issued with no
            // session behind it. Not a replay worth reporting.
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "could not check whether a refused authorization code was a replay; \
                     the redemption is still denied"
                );
                return;
            }
        };

        let proven = !client.token_endpoint_auth_method.is_public()
            || (replayed
                .dpop_jkt
                .as_deref()
                .is_none_or(|jkt| presented_jkt == Some(jkt))
                && replayed.code_challenge.as_deref().is_some_and(|challenge| {
                    code_verifier.is_some_and(|v| pkce::verify_pkce(v, challenge))
                }));
        let session_id = replayed.session_id;
        if !proven {
            tracing::warn!(
                client_id = %client_id,
                session_id = %session_id,
                "authorization code replayed without the public client's PKCE verifier or \
                 DPoP key; refused, nothing revoked"
            );
            return;
        }

        // D-N41 (#842): the session's refresh tokens go with it, as a refused
        // refresh-token replay (G-C) and a logout (D-N39) already do. The two
        // writes are attempted independently, so one failing does not stop
        // the other, and the outcome is named in G-C's vocabulary.
        //
        // TA-61: the scope is the session's lineage, as at a logout. The row the
        // code names is gone after the first console refresh. A lineage that
        // cannot be read leaves the code's own session id.
        let lineage = match replayed.lineage_id {
            Some(lineage_id) => Ok(lineage_id),
            None => self
                .session_repo
                .lineage_of(tenant_id, session_id)
                .await
                .map(|l| l.map_or(session_id, |l| l.lineage_id)),
        };
        let lineage_id = *lineage.as_ref().unwrap_or(&session_id);
        let own = self.session_repo.invalidate(tenant_id, session_id).await;
        let rest = self
            .session_repo
            .invalidate_lineage(tenant_id, lineage_id, replayed.user_id, Some(session_id))
            .await;
        let invalidated = match own.and(rest).and(lineage) {
            Ok(_) => true,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    client_id = %client_id,
                    session_id = %session_id,
                    "authorization code replay detected but the session could not be revoked; \
                     the redemption is still denied"
                );
                false
            }
        };
        let revoked = match self
            .refresh_token_repo
            .revoke_all_for_lineage(tenant_id, lineage_id, session_id)
            .await
        {
            Ok(count) => Some(count),
            Err(e) => {
                tracing::error!(
                    error = %e,
                    client_id = %client_id,
                    session_id = %session_id,
                    "authorization code replay detected but the session's refresh tokens could \
                     not be revoked; the redemption is still denied"
                );
                None
            }
        };
        let response = if invalidated && revoked.is_some() {
            RefusedReplayResponse::RevokedSession
        } else {
            RefusedReplayResponse::RevocationFailed {
                session: !invalidated,
                refresh_tokens: revoked.is_none(),
            }
        };
        match response.failed_writes() {
            None => tracing::warn!(
                client_id = %client_id,
                session_id = %session_id,
                refresh_tokens_revoked = revoked.unwrap_or_default(),
                response = response.as_str(),
                "authorization code replay detected; revoked the session it was issued from \
                 and the session's refresh tokens (RFC 6749 §10.5, D-N41)"
            ),
            Some(failed_writes) => tracing::error!(
                client_id = %client_id,
                session_id = %session_id,
                response = response.as_str(),
                ?failed_writes,
                "authorization code replay detected but the revocation did not complete; \
                 the redemption is still denied (both writes are idempotent)"
            ),
        }
    }

    async fn handle_authorization_code(
        &self,
        tenant_id: Uuid,
        req: TokenRequest,
        ctx: &TokenRequestContext,
    ) -> Result<TokenResponse, OAuth2Error> {
        let code = req
            .code
            .as_deref()
            .ok_or_else(|| OAuth2Error::InvalidRequest("code is required".into()))?;
        let redirect_uri = req
            .redirect_uri
            .as_deref()
            .ok_or_else(|| OAuth2Error::InvalidRequest("redirect_uri is required".into()))?;
        let client_id = resolve_client_id(req.client_id.as_deref(), ctx)?;

        // Require client_secret — all clients are confidential (no
        // public-client distinction exists yet).
        //
        // SEC-086 (second pass): this check MUST precede the client lookup.
        // When it ran after, a caller posting no `client_secret` at all got
        // three distinguishable answers — `invalid_client`/generic for an
        // unknown client, `unauthorized_client` for a client lacking the
        // grant, and `invalid_client`/"client_secret is required" for a
        // client that had it — so client existence stayed decidable on this
        // grant even after the description was unified everywhere else.
        // `client_credentials` and `refresh_token` already ordered it this
        // way; only this grant did not.
        //
        // X5.1 widens "presented a client_secret" to "presented *a*
        // credential", because an mTLS client sends no secret at all. W8
        // widens it once more, for the client that sent its secret in the
        // `Authorization` header instead of the body. The widened check is
        // still decidable **before** the lookup — it asks only what this
        // request carries, never what this client registered — so SEC-086's
        // property is preserved exactly: a caller with no credential gets one
        // answer regardless of whether the client id exists.
        //
        // T21.2 moves the *answer* after the lookup without moving the
        // *question*. A public client presents no credential by construction,
        // so the refusal can no longer be decided from the request alone — but
        // it must still be indistinguishable for everybody else. It is: both
        // the unknown-client branch below and the confidential-client branch
        // after it answer `invalid_client: client authentication is required`,
        // the same error, in the same order, that this early return produced
        // for both cases before. What changed is that a client registered for
        // `none` now reaches its grant instead, which is the whole feature and
        // is exactly as decidable as the existence of a public client already
        // is at `/oauth2/authorize`.
        let client_secret = req.client_secret.as_deref();
        let carries_no_credential = ctx.carries_no_client_credential(client_secret);
        let no_credential_error =
            || OAuth2Error::InvalidClient("client authentication is required".into());

        // Authenticate client
        let client = self
            .client_repo
            .get_by_client_id(tenant_id, client_id)
            .await
            .map_err(|e| match e {
                // T21.2: an unknown client that presented no credential keeps
                // the answer the pre-lookup check gave it, byte for byte.
                AxiamError::NotFound { .. } if carries_no_credential => no_credential_error(),
                // QUAL-03/D-11: only a genuinely-unknown client maps to
                // invalid_client. Any other error (e.g. a DB outage) must
                // surface as a distinct server error, never masquerade as
                // bad client credentials (error-oracle). The distinction is
                // internal only — the caller-visible description is
                // CLIENT_AUTH_FAILED either way, so it cannot be used to
                // probe which client ids exist (SEC-086).
                AxiamError::NotFound { .. } => {
                    // #679: a secret was presented, so the refusal costs the
                    // verify a wrong one costs.
                    spend_one_verify(client_secret, ctx);
                    OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into())
                }
                other => OAuth2Error::ServerError(other.to_string()),
            })?;

        // T21.2: and a *known* client that presented no credential is refused
        // here unless its registration says it has none to present.
        if carries_no_credential && !client.token_endpoint_auth_method.is_public() {
            return Err(no_credential_error());
        }

        // Secret verification must also precede the grant-type check, and for
        // the same reason: `unauthorized_client` is only reachable by a caller
        // who has *already proven possession of the secret*. Ordered the other
        // way, supplying any dummy secret still separated "client exists but
        // lacks this grant" from "no such client" — a second oracle on the
        // same grant, which moving the presence check alone does not close.
        // Both safe grants verify first; this now matches them exactly.
        //
        // X5.1: the profile gate runs *after* authentication, for the same
        // reason. `enforce_token_request` reports a fact about the client's
        // registration (its profile, its auth method), and reporting that to a
        // caller who has not proven possession of a credential would be a new
        // oracle on a path that just spent three comment blocks closing one.
        let tenant = self
            .authenticate_client_credential(tenant_id, &client, client_secret, ctx)
            .await?;
        crate::fapi::enforce_token_request(&client, ctx.evidence())?;

        // Verify client is authorized for authorization_code grant
        if !client.grant_types.iter().any(|s| s == "authorization_code") {
            return Err(OAuth2Error::UnauthorizedClient(
                "client not authorized for authorization_code grant".into(),
            ));
        }
        crate::id_token_alg::ensure_client_served(&client, &self.auth_config)?;

        // Look up the authorization code without consuming it so we
        // can verify PKCE *before* marking it as used.  This prevents
        // an attacker from burning a valid code by intentionally
        // failing PKCE verification.
        let code_hash = crate::authorize::hash_code(code);
        let auth_code = match self
            .code_repo
            .get_by_hash(tenant_id, &code_hash, client_id, redirect_uri)
            .await
        {
            Ok(row) => row,
            Err(_) => {
                // RFC 6749 §10.5's revocation belongs HERE, not only on the
                // `consume` failure below — and putting it only there made it
                // unreachable for the case it was written for.
                //
                // `get_by_hash` requires `used = false`. A replayed code is
                // therefore refused by this lookup and never reaches `consume`,
                // so the revocation guarded by `consume` fired for a race and
                // for nothing else. The observable consequence was that an
                // access token minted from a replayed code kept working:
                // `oidcc-codereuse-30seconds` and
                // `fapi2-security-profile-final-attempt-reuse-authorization-code-after-one-second`
                // both call the resource endpoint afterwards expecting 4xx and
                // both got 200, and the server logged nothing at all — the
                // revocation was running, finding no row, and returning quietly.
                //
                // Safe to call on every lookup failure, including the two that
                // are not replays. `replayed_session` matches `used = true`
                // together with the same client and redirect_uri pair, so an
                // unknown or merely expired code selects nothing and revokes
                // nothing; the cost is one read on a request that has already
                // failed.
                self.revoke_after_code_replay(
                    tenant_id,
                    &code_hash,
                    &client,
                    redirect_uri,
                    req.code_verifier.as_deref(),
                    ctx.dpop_thumbprint(),
                )
                .await;
                return Err(OAuth2Error::InvalidGrant(
                    "authorization code is invalid, expired, or already used".into(),
                ));
            }
        };

        // T21.2 — PKCE is required of a public client HERE as well as at
        // `/oauth2/authorize`.
        //
        // The authorization endpoint refuses a public client's request that
        // carries no `code_challenge` (step 2b there), so a code with no
        // stored challenge should not exist for such a client. "Should not
        // exist" is the part worth checking: a code predating the client's
        // registration change, a row written by another path, or a bug in that
        // gate all produce one, and redeeming it would complete the flow with
        // the code as the only credential — which is precisely the attack PKCE
        // replaces the client secret with, for a client that has no secret.
        //
        // `invalid_grant` rather than `invalid_request`: what is wrong is the
        // grant being presented, not the shape of this request. The client
        // cannot fix it by adding a parameter; it has to start a new
        // authorization, which is what this error tells it to do.
        if client.token_endpoint_auth_method.is_public() && auth_code.code_challenge.is_none() {
            tracing::warn!(
                client_id = %client.client_id,
                "a public client presented an authorization code that carries no PKCE \
                 challenge; refused (T21.2, OAuth 2.0 Security BCP §2.1.1)"
            );
            return Err(OAuth2Error::InvalidGrant(
                "this authorization code was issued without PKCE and cannot be redeemed by a \
                 public client (RFC 7636)"
                    .into(),
            ));
        }

        // SA-41 (RFC 9700 §2.1.1) — a `code_verifier` for a code that carries
        // no stored challenge is a PKCE downgrade attempt: the client believes
        // the flow is PKCE-protected, the code is not. Refuse rather than
        // silently ignoring it.
        if auth_code.code_challenge.is_none() && req.code_verifier.is_some() {
            return Err(OAuth2Error::InvalidGrant(
                "code_verifier presented, but the authorization request carried no \
                 code_challenge (RFC 9700 §2.1.1)"
                    .into(),
            ));
        }

        // Verify PKCE before consuming the code
        if let Some(ref challenge) = auth_code.code_challenge {
            let verifier = req.code_verifier.as_deref().ok_or_else(|| {
                OAuth2Error::InvalidGrant("code_verifier required for PKCE".into())
            })?;
            if !pkce::verify_pkce(verifier, challenge) {
                return Err(OAuth2Error::InvalidGrant("PKCE verification failed".into()));
            }
        }

        // RFC 9449 §10, and beside PKCE for the same reason PKCE is here.
        //
        //   When a token request is received, the authorization server computes
        //   the JWK Thumbprint of the proof-of-possession public key in the DPoP
        //   proof and verifies that it matches the dpop_jkt parameter value in
        //   the authorization request.  If they do not match, it MUST reject
        //   the request.
        //
        // `auth_code.dpop_jkt` is that parameter value as it stood when the
        // client committed to it — whether it arrived as the `dpop_jkt`
        // parameter or as the thumbprint of a DPoP proof presented at the PAR
        // endpoint, which §10.1 says binds identically ("behave as if the
        // contained public key's thumbprint was provided using dpop_jkt").
        //
        // Three cases, and only the first is new behaviour:
        //
        //   - bound, and the proof's key differs (or there is no proof at all)
        //     — refuse. A code pinned to a key is worthless to whoever holds
        //     the code without the key, which is the entire point of §10.
        //   - bound, and the keys match — proceed.
        //   - not bound — proceed, and let `certificate_binding_for` apply
        //     whatever the *registration* requires. A client that never used
        //     the parameter sees exactly the answer it saw before §10 existed.
        //
        // `invalid_grant` rather than `invalid_dpop_proof`: the proof is
        // perfectly valid — `dpop_from_request` already verified its
        // signature, `htm`, `htu` and freshness — and what fails is the
        // *grant*, which is bound to a key this caller has not demonstrated.
        // Saying `invalid_dpop_proof` would send an honest client debugging
        // its proof generation over a code it should simply push again.
        if let Some(ref bound_jkt) = auth_code.dpop_jkt {
            let presented = ctx.dpop_thumbprint();
            if presented != Some(bound_jkt.as_str()) {
                tracing::debug!(
                    client_id = %client_id,
                    presented = presented.unwrap_or("<none>"),
                    "authorization code is bound to a DPoP key the token request did not prove"
                );
                return Err(OAuth2Error::InvalidGrant(
                    "this authorization code is bound to a DPoP key (RFC 9449 §10); the token \
                     request must carry a DPoP proof for that same key"
                        .into(),
                ));
            }
        }

        // #613 (T-289) — a code is the scopes `/oauth2/authorize` admitted, and
        // for an externally registered client those were bounded by the
        // tenant's `dcr_allowed_scopes` *then*. A scope withdrawn while the
        // code was in flight is dropped here, before the code is spent, so a
        // policy read that fails refuses without burning it. No read at all
        // for an administrator's client.
        let mut auth_code = auth_code;
        if let Some(ceiling) =
            crate::scope_ceiling::ceiling_for(self.scope_policy.as_ref(), &client).await?
        {
            crate::scope_ceiling::narrow(&mut auth_code.scopes, &ceiling);
        }
        // TA-19 — the consent the code was issued under. Before the code is
        // spent, as a failed read refuses here too.
        let consent = crate::grant_consent::require_live(
            self.client_consents.as_ref(),
            &client,
            auth_code.user_id,
        )
        .await?;

        // Now atomically consume (mark as used) the code.
        if self
            .code_repo
            .consume(tenant_id, &code_hash, client_id, redirect_uri)
            .await
            .is_err()
        {
            // RFC 6749 §10.5: a code used more than once must be denied — the
            // `Err` above already does that — and the server "SHOULD revoke
            // (when possible) all tokens previously issued based on that
            // authorization code".
            //
            // Best-effort and never fatal: the denial is the guarantee, the
            // revocation is the clean-up, and a caller must not learn from a
            // 500 that its replay found something.
            self.revoke_after_code_replay(
                tenant_id,
                &code_hash,
                &client,
                redirect_uri,
                req.code_verifier.as_deref(),
                ctx.dpop_thumbprint(),
            )
            .await;
            return Err(OAuth2Error::InvalidGrant(
                "authorization code is invalid, expired, or already used".into(),
            ));
        }

        // F4 P23W1-01 — after the code is spent, so a refused account burns it.
        //
        // SA-06 (SR17-1): and a code issued before the user's last credential
        // change is refused here too. A reset revokes sessions and refresh
        // tokens but cannot reach a code that has not been redeemed yet, and
        // the refresh token minted from it would be created after that
        // revocation and pass the refresh grant's own check.
        self.ensure_account_may_act_since(tenant_id, auth_code.user_id, Some(auth_code.created_at))
            .await?;
        // TA-07: and a code whose session has ended, by a logout, an MFA reset,
        // an administrator or a suspension, none of which can reach a code.
        let lineage_id = crate::grant_session::require_live(
            &self.session_repo,
            tenant_id,
            auth_code.user_id,
            auth_code.lineage_id,
            auth_code.session_id,
        )
        .await?;

        // `org_id` comes from the tenant `authenticate_client_credential` already
        // read (and found live); a second read would be a second round trip.
        // Issue access token (include scopes from the authorization code).
        // OAuth2 auth-code flow has no persistent session row — use random jti.
        //
        // X5.1: `cnf` is `None` for every client that has not asked for
        // certificate binding, which makes this byte-identical to what the
        // pre-X5 call produced.
        let cnf = self.certificate_binding_for(&client, ctx)?;
        // Read before `cnf` is moved into the claims. RFC 9449 §5: a DPoP-bound
        // token is announced as such, and everything else stays `Bearer`.
        let token_type = crate::dpop::token_type_for(cnf.as_ref());
        // #681 — and a public client's refresh token is bound to the same key.
        let refresh_jkt = crate::dpop::refresh_token_binding(&client, cnf.as_ref());
        // X1 — the code has already been consumed at this point, so a veto
        // costs the caller the code. That is the correct order: the code is
        // single-use and PKCE-verified, and leaving it spendable while an
        // external process decides would hand an attacker a retry window.
        let ext = self
            .pre_issue_ext_claims(
                tenant_id,
                &auth_code.user_id.to_string(),
                "user",
                client_id,
                &auth_code.scopes,
            )
            .await?;
        // W7 — the token names the relying party it was granted to
        // (RFC 9068 §2.2). UserInfo needs it to know *whose* consent record to
        // look for before releasing `phone_number` or `address`, and to
        // recognise a `fapi2`-issued token at a point where no authorization
        // request is in hand. See `AccessTokenClaims::client_id`.
        //
        // Built from `AccessTokenSpec` rather than through
        // `issue_access_token_for_client`, which every other issuance site
        // still uses. That wrapper already carries eleven parameters, and OIDC
        // Core §5.5 would have made twelve — the builder exists so that a
        // capability only this path needs does not become an argument every
        // caller has to pass `None` for.
        // T21.3 / RFC 8707 §2 — the audience is the resource this
        // authorization was issued for, which the code carries. The token
        // request may repeat it or omit it; naming a different one is
        // `invalid_target`, because a grant's audience is decided when the
        // grant is made and not when the code is spent
        // (`crate::resource::resolve_bound`).
        //
        // The client's `allowed_resources` is deliberately NOT re-consulted
        // here: it was consulted at the authorization endpoint, and asking
        // again would let a registration edited in the fifteen seconds since
        // change what an outstanding code means.
        //
        // `None` for every code issued without a `resource`, and
        // `unwrap_or(AUD_USER)` below then mints exactly the token this grant
        // has always minted (I2).
        let resource =
            crate::resource::resolve_bound(auth_code.resource.as_deref(), req.resource.as_deref())?;
        let audience = resource
            .as_deref()
            .unwrap_or(axiam_auth::token::AUD_USER)
            .to_owned();
        // SA-18 (N15) — the `roles` claim, only when the code carries the
        // `roles` scope; read now, so it reflects the assignments at mint time.
        let roles = self
            .roles_claim_for(
                tenant_id,
                crate::roles_claim::RolesSubject::Principal(auth_code.user_id),
                &auth_code.scopes,
            )
            .await?;
        let minting = self.minting_config(tenant_id, ctx.issuer.as_deref()).await;
        let access_token = axiam_auth::token::AccessTokenSpec::user(
            auth_code.user_id,
            tenant_id,
            tenant.organization_id,
            uuid::Uuid::new_v4().to_string(),
        )
        .aud(&audience)
        .scopes(&auth_code.scopes)
        .roles(roles)
        .cnf(cnf)
        .ext(ext)
        .client_id(Some(client_id))
        // The session this authorization was performed in. `jti` stays a
        // unique per-token id; the session travels in `sid`, which is what
        // the session-revocation check reads. Without it this token is
        // refused at every session-validated endpoint, UserInfo included.
        .session(auth_code.session_id)
        // OIDC Core §5.5 — the claims this authorization asked for by name,
        // resolved at the authorization endpoint and carried on the code.
        // Empty for every grant that sent no `claims` parameter, and an empty
        // list leaves the token byte-identical to what it was before §5.5.
        .requested_userinfo_claims(&auth_code.requested_userinfo_claims)
        .issue(&minting)
        .map_err(|e| OAuth2Error::ServerError(e.to_string()))?;

        // Only issue a refresh token when the client is authorized
        // for the refresh_token grant type.
        let refresh_token = if client.grant_types.iter().any(|s| s == "refresh_token") {
            let raw_refresh = generate_refresh_token();
            let refresh_hash = hash_refresh_token(&raw_refresh);
            let minted_hash = refresh_hash.clone();
            let refresh_expires =
                Utc::now() + chrono::Duration::seconds(self.refresh_lifetime_secs(&minting));

            self.refresh_token_repo
                .create(CreateRefreshToken {
                    tenant_id,
                    token_hash: refresh_hash,
                    client_id: client_id.to_string(),
                    user_id: Some(auth_code.user_id),
                    scopes: auth_code.scopes.clone(),
                    session_id: auth_code.session_id,
                    // T-241 — the claims this authorization asked for by name
                    // travel with the grant, not with the one access token
                    // that happened to be minted first. Without this the
                    // client's second token, fifteen minutes later, releases
                    // nothing it consented to and it must re-authorize.
                    requested_userinfo_claims: auth_code.requested_userinfo_claims.clone(),
                    // T21.3 / RFC 8707 — the target travels with the grant,
                    // so a refresh re-mints the SAME audience. Without this a
                    // resource-bound token would silently become an
                    // `axiam:user` token fifteen minutes later, which is a
                    // widening performed by the server.
                    resource: resource.clone(),
                    // X7.2 / D-9 — the authentication this grant descends from,
                    // taken from the **code's** snapshot and not from the live
                    // session. The session row does not survive the browser's
                    // first session rotation, and a refreshed ID token must
                    // still carry the original `auth_time` (OIDC Core §12.2).
                    // Stored whatever the client's lane is — emission is gated
                    // where the ID token is minted, as it is for the code.
                    auth_time: auth_code.auth_time,
                    acr: auth_code.acr.clone(),
                    amr: auth_code.amr.clone(),
                    // #681 / RFC 9449 §5 — the key this request proved, for a
                    // public DPoP-bound client; `None` for every other client.
                    dpop_jkt: refresh_jkt,
                    expires_at: refresh_expires,
                    lineage_id: Some(lineage_id),
                    family_id: None,
                    approved_singly: false,
                })
                .await
                .map_err(|e| OAuth2Error::ServerError(e.to_string()))?;
            // SA-06 (SR17-1): a reset can land between the pre-check above and
            // this write, with its `revoke_all_for_user` already run. Re-read
            // the user; a later change revokes the token just written.
            crate::credential_epoch::recheck_after_mint(
                &self.user_repo,
                &self.refresh_token_repo,
                tenant_id,
                auth_code.user_id,
                auth_code.created_at,
                &minted_hash,
                crate::credential_epoch::REFUSED,
            )
            .await?;
            // TA-07: the same for the session, which can end in that window too.
            crate::grant_session::recheck_after_mint(
                &self.session_repo,
                &self.refresh_token_repo,
                tenant_id,
                auth_code.user_id,
                lineage_id,
                &minted_hash,
            )
            .await?;
            // TA-19: and for the consent.
            crate::grant_consent::recheck_after_mint(
                self.client_consents.as_ref(),
                &self.refresh_token_repo,
                &client,
                auth_code.user_id,
                &consent,
                &minted_hash,
            )
            .await?;
            Some(raw_refresh)
        } else {
            None
        };

        // Issue an ID token when the `openid` scope was requested.
        let id_token = if auth_code.scopes.iter().any(|s| s == "openid") {
            let user = self
                .user_repo
                .get_by_id(tenant_id, auth_code.user_id)
                .await
                .map_err(|e| OAuth2Error::ServerError(e.to_string()))?;
            // X7.2 — the evidence the code was issued with, released only to a
            // client on the lane that asked for it. `emits_session_evidence`
            // answers `false` for every client in this wave, so this is
            // `NONE` and the claim set is what it has always been.
            let evidence = if crate::fapi::emits_session_evidence(&client) {
                session_evidence_of(&auth_code)
            } else {
                IdTokenEvidence::NONE
            };
            Some(
                issue_id_token(
                    auth_code.user_id,
                    client_id,
                    auth_code.nonce.as_deref(),
                    user.username_for_relying_parties(),
                    &auth_code.scopes,
                    &minting,
                    auth_code.session_id,
                    &evidence,
                    client.id_token_signed_response_alg,
                )
                .map_err(|e| OAuth2Error::ServerError(e.to_string()))?,
            )
        } else {
            None
        };

        let scope = if auth_code.scopes.is_empty() {
            None
        } else {
            Some(auth_code.scopes.join(" "))
        };

        Ok(TokenResponse {
            access_token,
            token_type,
            expires_in: minting.access_token_lifetime_secs,
            refresh_token,
            scope,
            id_token,
        })
    }

    /// Client credentials grant (RFC 6749 section 4.4).
    ///
    /// Machine-to-machine flow — no user context, no refresh token.
    ///
    /// # Per-stage timing (I5)
    ///
    /// This handler is the subject of the run-4 TLS plateau investigation, so it
    /// carries a stage breakdown on its span: `client_lookup_us`,
    /// `secret_verify_us`, `tenant_lookup_us`, `token_mint_us` and
    /// `handler_total_us`, recorded on the `oauth2.client_credentials` span and
    /// re-emitted as one DEBUG event on `target: "axiam::perf"`.
    ///
    /// **Cost, and why it is left permanently on:** five `Instant::now()` calls
    /// (~20 ns each on a `clock_gettime` vDSO read) and five
    /// `Span::record` calls that are no-ops when no subscriber is interested —
    /// together well under 0.1 % of the ~370 µs this handler takes even in the
    /// *fast* (plaintext, 2 727 req/s) configuration. No flag gates the
    /// measurement; only the *reporting* is gated, by the ordinary tracing
    /// level (`RUST_LOG=axiam_oauth2=debug`, or any subscriber that samples the
    /// span's fields).
    ///
    /// There is deliberately **no "token persist" stage**: the
    /// `client_credentials` grant issues no refresh token and writes nothing —
    /// the only DB work is the two reads below. That, plus the fact that the
    /// client secret is verified with a single keyed HMAC-SHA256 rather than
    /// Argon2id (see `axiam_auth::client_secret`), is why this endpoint
    /// measures 2 727 req/s where password login measures 69. The OBS-1
    /// remediation deliberately kept this MAC-bound rather than KDF-bound:
    /// client secrets are 256-bit CSPRNG values *and* the digest is now keyed,
    /// so the offline-guessing threat a KDF defends against does not apply.
    #[tracing::instrument(
        name = "oauth2.client_credentials",
        skip(self, req),
        fields(
            client_lookup_us = tracing::field::Empty,
            secret_verify_us = tracing::field::Empty,
            tenant_lookup_us = tracing::field::Empty,
            token_mint_us = tracing::field::Empty,
            handler_total_us = tracing::field::Empty,
        )
    )]
    async fn handle_client_credentials(
        &self,
        tenant_id: Uuid,
        req: TokenRequest,
        ctx: &TokenRequestContext,
    ) -> Result<TokenResponse, OAuth2Error> {
        let started = std::time::Instant::now();
        let client_id = resolve_client_id(req.client_id.as_deref(), ctx)?;
        // X5.1: as on the authorization-code grant, "presented a client_secret"
        // widens to "presented a credential", so an mTLS client that sends no
        // secret is not turned away before its certificate is ever looked at,
        // and (W8) neither is a client whose secret arrived in the
        // `Authorization` header. Still decidable from the request alone, so
        // no client-existence oracle is created.
        let client_secret = req.client_secret.as_deref();
        if ctx.carries_no_client_credential(client_secret) {
            return Err(OAuth2Error::InvalidClient(
                "client authentication is required".into(),
            ));
        }

        // Service accounts are the other machine principal in AXIAM and live in
        // their own table. Both client-id families are **server-generated** with
        // disjoint prefixes (`oa_` for `oauth2_client`, `sa_` for
        // `service_account`), so the prefix selects the table unambiguously and
        // keeps this path at one lookup.
        //
        // The prefix is NOT a security decision: it only picks which table to
        // look in. The presented secret must still verify against the row that
        // is actually found, so guessing a prefix only routes a caller to a
        // table where their `client_id` does not exist — an `invalid_client`,
        // exactly as before.
        if client_id.starts_with(SERVICE_ACCOUNT_CLIENT_ID_PREFIX) {
            // A service account has no `token_endpoint_auth_method` — it is a
            // different table with a different lifecycle, and its mTLS story is
            // the device-auth path (`POST /api/v1/auth/device`), not RFC 8705.
            // So this branch still requires a secret. The error is the generic
            // one rather than "client_secret is required", because by this
            // point the caller has named an `sa_…` id and a specific message
            // would confirm that the id belongs to the service-account family.
            let Some(client_secret) = client_secret else {
                return Err(OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()));
            };
            return self
                .handle_client_credentials_service_account(
                    tenant_id,
                    client_id,
                    client_secret,
                    req.scope.as_deref(),
                    started,
                    ctx,
                )
                .await;
        }

        // Stage 1 — client lookup (DB round-trip #1).
        let t_client_lookup = std::time::Instant::now();
        let ClientLookup {
            client,
            tenant: prefetched_tenant,
            ..
        } = self
            .client_repo
            .get_by_client_id_with_context(tenant_id, client_id, None)
            .await
            .map_err(|e| match e {
                // QUAL-03/D-11: only a genuinely-unknown client maps to
                // invalid_client. Any other error (e.g. a DB outage) must
                // surface as a distinct server error, never masquerade as
                // bad client credentials (error-oracle). The distinction is
                // internal only — the caller-visible description is
                // CLIENT_AUTH_FAILED either way, so it cannot be used to
                // probe which client ids exist (SEC-086).
                AxiamError::NotFound { .. } => {
                    // #679: a secret was presented, so the refusal costs the
                    // verify a wrong one costs.
                    spend_one_verify(client_secret, ctx);
                    OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into())
                }
                other => OAuth2Error::ServerError(other.to_string()),
            })?;
        let client_lookup_us = t_client_lookup.elapsed().as_micros() as u64;

        // T21.2 — a public client has no business here. The admin API refuses
        // to register `none` together with `client_credentials`, so this is
        // the second gate rather than the first: a row that acquired the
        // combination some other way must not be able to mint a machine token
        // on the strength of its `client_id` alone, which is all a public
        // client has. The grant-type check further down would also refuse it,
        // and this says why.
        if client.token_endpoint_auth_method.is_public() {
            return Err(OAuth2Error::UnauthorizedClient(
                "a public client (token_endpoint_auth_method: none) cannot use the \
                 client_credentials grant: it has no credential to present"
                    .into(),
            ));
        }

        // Stage 2 — client-secret verification. Keyed HMAC-SHA256 into a stack
        // buffer + constant-time compare (`axiam_auth::client_secret`); no heap
        // allocation, no lock, and this does NOT touch the Argon2id
        // `crypto_semaphore` that bounds password verification. A pre-OBS-1
        // row additionally costs one SHA-256 and, once, one DB write to
        // migrate; the timing recorded here therefore includes that one-off
        // upgrade for a legacy client's first authentication.
        //
        // X5.1: for an mTLS client this stage is a string comparison against
        // the certificate rustls already verified during the handshake — no
        // cryptography at all, since the signature check happened once per
        // connection rather than once per request. That is the mechanical
        // reason certificate-bound tokens are cheap here, and what
        // `bench-quick` measures.
        let t_secret_verify = std::time::Instant::now();
        let secret_result = self
            .authenticate_client_credential_with(
                tenant_id,
                &client,
                client_secret,
                ctx,
                prefetched_tenant,
            )
            .await;
        let secret_verify_us = t_secret_verify.elapsed().as_micros() as u64;
        let tenant = secret_result?;
        crate::fapi::enforce_token_request(&client, ctx.evidence())?;

        // Verify grant type is allowed
        if !client.grant_types.iter().any(|s| s == "client_credentials") {
            return Err(OAuth2Error::UnauthorizedClient(
                "client not authorized for client_credentials grant".into(),
            ));
        }

        // #613 (T-289) — for an externally registered client, "the client's
        // scopes" are the row's scopes within the tenant's current
        // `dcr_allowed_scopes`. A no-op, and no read, for an administrator's
        // client.
        let mut client = client;
        crate::scope_ceiling::apply_to_client(self.scope_policy.as_ref(), &mut client).await?;

        // Resolve scopes: use requested scope if provided, else client's.
        // Validate requested scopes are a subset of the client's allowed
        // scopes to prevent minting tokens with arbitrary privileges.
        let scopes = match req.scope.as_deref() {
            Some(s) => {
                let requested: Vec<String> = s.split_whitespace().map(String::from).collect();
                let invalid: Vec<&str> = requested
                    .iter()
                    .filter(|sc| !client.scopes.contains(sc))
                    .map(String::as_str)
                    .collect();
                if !invalid.is_empty() {
                    return Err(OAuth2Error::InvalidScope(format!(
                        "unregistered scopes: {}",
                        invalid.join(", ")
                    )));
                }
                requested
            }
            None => client.scopes.clone(),
        };

        // Stage 3 — tenant lookup, for the `org_id` claim. R1W1-03 (#601): the
        // read now happens inside client authentication (a tombstoned tenant's
        // client must not authenticate), so its cost is part of
        // `secret_verify_us` and this stage is reported as 0. The field stays so
        // that dashboards and the run-5 runbook's breakdown keep their shape;
        // `client_lookup_us + secret_verify_us` is the figure to compare with
        // runs that predate this change.
        let tenant_lookup_us = 0u64;

        // Stage 4 — token mint + EdDSA (Ed25519) signature. No refresh token is
        // issued for client_credentials, so there is no persist stage.
        let t_token_mint = std::time::Instant::now();
        let cnf = self.certificate_binding_for(&client, ctx)?;
        // Read before `cnf` is moved into the claims. RFC 9449 §5: a DPoP-bound
        // token is announced as such, and everything else stays `Bearer`.
        let token_type = crate::dpop::token_type_for(cnf.as_ref());
        // X1. Deliberately measured INSIDE `token_mint_us` rather than as its
        // own stage: this is the number the R2.4 bench cell compares against an
        // unhooked run, and splitting it out would let the hooked and unhooked
        // figures be read from different clocks.
        let ext = self
            .pre_issue_ext_claims(tenant_id, client_id, "oauth2_client", client_id, &scopes)
            .await?;
        // T21.3 / RFC 8707 §2 — the machine grant is the one grant with no
        // earlier credential to inherit a target from, so this is where the
        // client's allow-list is consulted (`resolve_requested`) rather than a
        // stored binding (`resolve_bound`). There is no end user to widen
        // anything on behalf of: the client is asking for a token for itself,
        // and what bounds it is its own registration.
        //
        // Absent — which is every client-credentials request in every
        // deployment today — mints `axiam:m2m`, byte for byte (I2).
        let resource =
            crate::resource::resolve_requested(&client.allowed_resources, req.resource.as_deref())?;
        // SA-18 (N15) — an OAuth2 client holds no roles: a granted `roles`
        // scope yields `[]`, an absent one no claim.
        let roles = self
            .roles_claim_for(tenant_id, crate::roles_claim::RolesSubject::Client, &scopes)
            .await?;
        let spec = AccessTokenSpec::oauth2_client(client_id, tenant_id, tenant.organization_id)
            .scopes(&scopes)
            .cnf(cnf)
            .ext(ext)
            .roles(roles);
        let minting = self.minting_config(tenant_id, ctx.issuer.as_deref()).await;
        let access_token = match resource.as_deref() {
            Some(aud) => spec.aud(aud),
            None => spec,
        }
        .issue(&minting)
        .map_err(|e| OAuth2Error::ServerError(e.to_string()))?;
        let token_mint_us = t_token_mint.elapsed().as_micros() as u64;

        let scope = if scopes.is_empty() {
            None
        } else {
            Some(scopes.join(" "))
        };

        let handler_total_us = started.elapsed().as_micros() as u64;
        let span = tracing::Span::current();
        span.record("client_lookup_us", client_lookup_us);
        span.record("secret_verify_us", secret_verify_us);
        span.record("tenant_lookup_us", tenant_lookup_us);
        span.record("token_mint_us", token_mint_us);
        span.record("handler_total_us", handler_total_us);
        tracing::debug!(
            target: "axiam::perf",
            stage = "oauth2.client_credentials",
            client_lookup_us,
            secret_verify_us,
            tenant_lookup_us,
            token_mint_us,
            handler_total_us,
            access_token_len = access_token.len(),
            "client_credentials stage timings (I5)"
        );

        Ok(TokenResponse {
            access_token,
            token_type,
            expires_in: minting.access_token_lifetime_secs,
            refresh_token: None,
            scope,
            id_token: None,
        })
    }

    /// Refresh token grant (RFC 6749 section 6).
    ///
    /// Single-use rotation: the old refresh token is revoked and a new one
    /// is issued alongside a fresh access token.
    async fn handle_refresh_token(
        &self,
        tenant_id: Uuid,
        req: TokenRequest,
        ctx: &TokenRequestContext,
    ) -> Result<TokenResponse, OAuth2Error> {
        let raw_token = req
            .refresh_token
            .as_deref()
            .ok_or_else(|| OAuth2Error::InvalidRequest("refresh_token is required".into()))?;
        let client_id = resolve_client_id(req.client_id.as_deref(), ctx)?;

        // Authenticate client BEFORE looking up the refresh token to
        // avoid a token-validity oracle (different error for valid vs
        // invalid tokens when client auth fails).
        //
        // X5.1: widened from "a client_secret" to "a credential" so an mTLS
        // client is not turned away before its certificate is consulted; W8
        // widens it again for a secret carried in the `Authorization` header.
        // Still answered from the request alone, so the oracle this ordering
        // exists to close stays closed.
        //
        // T21.2 defers the answer past the lookup for the same reason, and
        // with the same care, as the authorization-code grant above: a public
        // client must be able to refresh the tokens it was legitimately
        // issued — that is how a desktop MCP client stays signed in — and
        // every other caller keeps the answer it got before.
        let client_secret_val = req.client_secret.as_deref();
        let carries_no_credential = ctx.carries_no_client_credential(client_secret_val);
        let no_credential_error =
            || OAuth2Error::InvalidClient("client authentication is required".into());

        let ClientLookup {
            client,
            tenant: prefetched_tenant,
            ..
        } = self
            .client_repo
            .get_by_client_id_with_context(tenant_id, client_id, None)
            .await
            .map_err(|e| match e {
                // T21.2, as above: unchanged for a caller with no credential.
                AxiamError::NotFound { .. } if carries_no_credential => no_credential_error(),
                // QUAL-03/D-11: only a genuinely-unknown client maps to
                // invalid_client. Any other error (e.g. a DB outage) must
                // surface as a distinct server error, never masquerade as
                // bad client credentials (error-oracle). The distinction is
                // internal only — the caller-visible description is
                // CLIENT_AUTH_FAILED either way, so it cannot be used to
                // probe which client ids exist (SEC-086).
                AxiamError::NotFound { .. } => {
                    // #679: a secret was presented, so the refusal costs the
                    // verify a wrong one costs.
                    spend_one_verify(client_secret_val, ctx);
                    OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into())
                }
                other => OAuth2Error::ServerError(other.to_string()),
            })?;

        if carries_no_credential && !client.token_endpoint_auth_method.is_public() {
            return Err(no_credential_error());
        }

        let tenant = self
            .authenticate_client_credential_with(
                tenant_id,
                &client,
                client_secret_val,
                ctx,
                prefetched_tenant,
            )
            .await?;
        crate::fapi::enforce_token_request(&client, ctx.evidence())?;

        // Verify client is authorized for refresh_token grant
        if !client.grant_types.iter().any(|s| s == "refresh_token") {
            return Err(OAuth2Error::UnauthorizedClient(
                "client not authorized for refresh_token grant".into(),
            ));
        }
        crate::id_token_alg::ensure_client_served(&client, &self.auth_config)?;

        // Look up the refresh token by hash (after client auth)
        let token_hash = hash_refresh_token(raw_token);
        let stored = match self
            .refresh_token_repo
            .get_by_token_hash(tenant_id, &token_hash)
            .await
        {
            Ok(stored) => stored,
            Err(_) => {
                // T-254 — before answering, find out *why* there was no live
                // row. A token that had already been rotated is a replay, and
                // a replay is marked and audited whatever the window; a token
                // that was revoked at logout or simply ran out is an ordinary
                // stale credential and stays the one-line refusal it has
                // always been.
                //
                // The second read runs only on this branch, so the grant that
                // succeeds pays nothing for it.
                //
                // G-C (#818): on this branch — every `standard` replay, and a
                // `fapi2` replay after its grace ran out — the refusal also
                // revokes the session under the tenant's default policy, when
                // the presenter is the token's own client and passes its
                // sender constraint (#821; see `respond_to_refused_replay`).
                // The answer is the same `invalid_grant` either way.
                if let Some(rotated) = self.rotated_predecessor(tenant_id, &token_hash).await {
                    self.record_refresh_replay(tenant_id, &client, &rotated, false, ctx)
                        .await;
                    return Err(OAuth2Error::InvalidGrant(
                        "refresh token already consumed".into(),
                    ));
                }
                return Err(OAuth2Error::InvalidGrant(
                    "refresh token is invalid, expired, or revoked".into(),
                ));
            }
        };

        // Verify client ownership
        if stored.client_id != client_id {
            // F4-W1-07 (#824) — a live row that already carries `rotated_at`
            // (a `fapi2` row inside its grace, or a superseded row whose
            // client has since left `fapi2`) is a rotated token, so its
            // presentation through another client is a replay and the leak
            // is recorded exactly as on the not-found branch: the session
            // marked and the row audited with `token_client_id`. The
            // presenter is not the token's client, so `presenter_may_revoke`
            // fails and nothing is revoked (`refused_unverified_presenter`,
            // or `refused` under a `refuse` policy).
            // The answer is unchanged. A live row never rotated is not a
            // replay and stays the plain refusal it has always been.
            if stored.rotated_at.is_some() {
                self.record_refresh_replay(tenant_id, &client, &stored, false, ctx)
                    .await;
            }
            return Err(OAuth2Error::InvalidGrant(
                "refresh token was not issued to this client".into(),
            ));
        }

        // T-254 — a live row that already carries `rotated_at` is a
        // presentation of a token whose successor has been issued. Only the
        // FAPI grace lane can produce one (`supersede` leaves the row
        // redeemable; `revoke_rotated` does not), and only a `fapi2`
        // registration may be answered from one.
        //
        // The second half of that sentence is why the profile is asked again
        // here rather than inferred from the row's existence: a registration
        // moved off `fapi2` between the rotation and the replay leaves a
        // superseded row behind it, and the client's registration *now* is
        // what decides — never the request, and never a window it used to
        // have.
        if stored.rotated_at.is_some() {
            let accepted = crate::fapi::refresh_rotation_grace_secs(&client).is_some();
            self.record_refresh_replay(tenant_id, &client, &stored, accepted, ctx)
                .await;
            if !accepted {
                return Err(OAuth2Error::InvalidGrant(
                    "refresh token already consumed".into(),
                ));
            }
        }

        // F4 P23W1-01 — the account behind the grant, re-read before anything
        // is minted or rotated, exactly as the session refresh path does.
        if let Some(user_id) = stored.user_id {
            self.ensure_account_may_act(tenant_id, user_id).await?;
        }

        // TA-19 — and the user's consent to a client that registered itself. A
        // token refused for it is revoked, so that a later consent does not
        // bring an old grant back.
        let consent = match stored.user_id {
            Some(user_id) if !stored.approved_singly => {
                match crate::grant_consent::require_live(
                    self.client_consents.as_ref(),
                    &client,
                    user_id,
                )
                .await
                {
                    Ok(consent) => consent,
                    Err(refusal) => {
                        if matches!(refusal, OAuth2Error::InvalidGrant(_)) {
                            crate::grant_session::revoke_minted(
                                &self.refresh_token_repo,
                                tenant_id,
                                &token_hash,
                            )
                            .await;
                        }
                        return Err(refusal);
                    }
                }
            }
            _ => crate::grant_consent::Standing::EXEMPT,
        };

        // #520, P23W1-13 — the grant is narrowed to what the client may still
        // be granted. The stored scopes were checked against the client's
        // registration when the grant was made (`crate::authorize` step 5,
        // and the device and CIBA grants likewise); a registration narrowed
        // since — an RFC 7592 `PUT`, an administrator's update, a CIMD
        // document re-materialised under a tenant policy that withdrew a
        // scope — must narrow every outstanding grant at its next refresh,
        // or the refresh token keeps the old registration alive for its
        // whole rotating lifetime. Intersected against `client.scopes`, the
        // set the authorization endpoint checks, so the two cannot disagree;
        // the order of the grant is kept. Only ever narrows: a scope the
        // registration gained is not added, because nobody asked the end
        // user about it (the rule `resolve_bound` applies to the resource
        // below). Everything minted from here — the access token, the rotated
        // refresh token, the ID token and the response's `scope` — uses this.
        //
        // #613 (T-289) — and for an externally registered client "the client's
        // scopes" are bounded by the tenant's `dcr_allowed_scopes` as it is
        // *now*, not as it was when the row was last written. A tenant that
        // withdraws a scope from the list therefore narrows every outstanding
        // refresh grant of every `dcr`/`cimd` client at its next use, without
        // waiting for the client to re-register. Read before the predecessor
        // is rotated, so a failed read refuses without spending it; no read at
        // all for an administrator's client.
        let mut client = client;
        crate::scope_ceiling::apply_to_client(self.scope_policy.as_ref(), &mut client).await?;
        let scopes: Vec<String> = stored
            .scopes
            .iter()
            .filter(|s| client.scopes.contains(s))
            .cloned()
            .collect();
        if scopes.len() != stored.scopes.len() {
            tracing::info!(
                %tenant_id,
                client_id = %client_id,
                granted = %stored.scopes.join(" "),
                kept = %scopes.join(" "),
                "refresh: narrowing a grant to the client's current registered scopes"
            );
        }

        // `org_id` comes from the tenant `authenticate_client_credential` already
        // read (and found live); a second read would be a second round trip.
        // Issue new access token.
        // OAuth2 refresh flow has no persistent session row — use random jti.
        //
        // X5.1: the binding is re-derived from the certificate presented on
        // THIS connection, never copied from the token being refreshed. A
        // refresh is a fresh proof of possession — carrying the old `cnf`
        // forward would let a client that has lost its certificate keep
        // renewing tokens bound to it, and would survive a certificate
        // rotation the operator performed precisely to revoke access.
        let cnf = self.certificate_binding_for(&client, ctx)?;
        // #681 / RFC 9449 §5 — a public DPoP-bound client's refresh token is
        // redeemed only by a proof with the key it was bound to; the
        // successor is bound to the same key. Asked of the registration *now*,
        // as `cnf` is: every other client reads no binding, and its refresh is
        // what it was. Decided before the reactor hook runs and before
        // anything is minted or rotated, so a refusal spends nothing.
        crate::dpop::enforce_refresh_token_binding(
            &client,
            stored.dpop_jkt.as_deref(),
            cnf.as_ref(),
        )?;
        let refresh_jkt = crate::dpop::refresh_token_binding(&client, cnf.as_ref());
        // Read before `cnf` is moved into the claims. RFC 9449 §5: a DPoP-bound
        // token is announced as such, and everything else stays `Bearer`.
        let token_type = crate::dpop::token_type_for(cnf.as_ref());
        // X1 — a refresh mints a new access token, so it is an issuance and it
        // is hooked. Enrichment is re-derived here rather than copied from the
        // token being refreshed, for the same reason `cnf` is: a claim a
        // reactor added fifteen minutes ago is not evidence that it would add
        // it now, and carrying it forward would let a revoked enrichment
        // survive every rotation.
        let ext = self
            .pre_issue_ext_claims(
                tenant_id,
                &stored
                    .user_id
                    .map_or_else(|| client_id.to_string(), |u| u.to_string()),
                if stored.user_id.is_some() {
                    "user"
                } else {
                    "oauth2_client"
                },
                client_id,
                &scopes,
            )
            .await?;
        // T21.3 / RFC 8707 §2 — **the rule that stops a token being widened by
        // refreshing it.** The refresh token carries the target the grant was
        // made for; this request may repeat it or omit it, and anything else —
        // a different resource, or a resource on a grant that has none — is
        // `invalid_target`.
        //
        // `resolve_bound` and not `resolve_requested`, deliberately: the
        // client's allow-list is not consulted here at all. A client whose
        // registration gained a resource yesterday must not be able to
        // re-address an outstanding refresh token at it today, because nobody
        // asked the end user about that resource when the grant was made.
        let resource =
            crate::resource::resolve_bound(stored.resource.as_deref(), req.resource.as_deref())?;
        let minting = self.minting_config(tenant_id, ctx.issuer.as_deref()).await;
        let access_token = if let Some(user_id) = stored.user_id {
            // W7 — carried across the rotation, because the grant it names is
            // the same grant. A refreshed token that lost the claim would lose
            // access to consented claims at UserInfo fifteen minutes after the
            // consent was given, which the end user would experience as the
            // consent not having worked.
            // SA-18 (N15) — recomputed at every rotation, never carried from
            // the previous token: a role change shows in the next token.
            let roles = self
                .roles_claim_for(
                    tenant_id,
                    crate::roles_claim::RolesSubject::Principal(user_id),
                    &scopes,
                )
                .await?;
            AccessTokenSpec::user(
                user_id,
                tenant_id,
                tenant.organization_id,
                uuid::Uuid::new_v4().to_string(),
            )
            // RFC 8707 — the SAME audience the grant was issued for.
            // `None` for every grant that named no resource, which mints
            // `axiam:user` exactly as this path always did (I2).
            .aud(resource.as_deref().unwrap_or(axiam_auth::token::AUD_USER))
            .scopes(&scopes)
            .roles(roles)
            .cnf(cnf)
            .ext(ext)
            .client_id(Some(client_id))
            // Rotation carries the session forward. A refreshed token that
            // dropped `sid` would stop working at UserInfo the moment it
            // replaced the one that did, which the end user would
            // experience as the session silently ending mid-flow.
            .session(stored.session_id)
            // And the claims request, for exactly the same reason (T-241).
            // Empty for every grant that sent no `claims` parameter, and
            // an empty list leaves this token byte-identical to what it
            // was before §5.5.
            .requested_userinfo_claims(&stored.requested_userinfo_claims)
            .issue(&minting)
            .map_err(|e| OAuth2Error::ServerError(e.to_string()))?
        } else {
            // Client-credentials-originated refresh (shouldn't normally
            // happen, but handle gracefully). SA-18: a client holds no roles.
            let roles = self
                .roles_claim_for(tenant_id, crate::roles_claim::RolesSubject::Client, &scopes)
                .await?;
            let spec = AccessTokenSpec::oauth2_client(client_id, tenant_id, tenant.organization_id)
                .scopes(&scopes)
                .roles(roles)
                .cnf(cnf)
                .ext(ext);
            // RFC 8707 — carried across the rotation on this branch too.
            match resource.as_deref() {
                Some(aud) => spec.aud(aud),
                None => spec,
            }
            .issue(&minting)
            .map_err(|e| OAuth2Error::ServerError(e.to_string()))?
        };

        // Refresh token rotation: create new token BEFORE revoking
        // the old one. If `create` fails the old token remains valid
        // and the client can retry; if `revoke` fails after `create`
        // we have a brief window with two valid tokens (less harmful
        // than zero tokens forcing a full re-auth).
        let new_raw_refresh = generate_refresh_token();
        let new_refresh_hash = hash_refresh_token(&new_raw_refresh);
        let refresh_expires =
            Utc::now() + chrono::Duration::seconds(self.refresh_lifetime_secs(&minting));

        self.refresh_token_repo
            .create(CreateRefreshToken {
                tenant_id,
                token_hash: new_refresh_hash.clone(),
                client_id: client_id.to_string(),
                user_id: stored.user_id,
                // P23W1-13: the narrowed set, so the successor cannot carry
                // a scope its predecessor's grant no longer has.
                scopes: scopes.clone(),
                // Rotation preserves the session: the new token descends from
                // the same login, so it must carry the same `sid`.
                session_id: stored.session_id,
                // And the claims request, for the same reason and by the same
                // rule (T-241): the successor names the grant its predecessor
                // named. Copied, never widened — the list has already been
                // through `claims_request::RELEASABLE` at the authorization
                // endpoint, and UserInfo re-asks every gate on every call.
                requested_userinfo_claims: stored.requested_userinfo_claims.clone(),
                // T21.3 / RFC 8707 — and the target, by exactly the same rule.
                // The successor is bound to the resource its predecessor was
                // bound to, so an unbounded chain of refreshes can never
                // reach an audience the original grant did not name.
                resource: resource.clone(),
                // X7.2 / D-9 — and the authentication evidence, verbatim. A
                // refresh is not an authentication: the successor attests the
                // same event its predecessor did, however many rotations
                // separate it from the original code. A pre-v68 predecessor
                // carries none, so its successor carries none and keeps the
                // live-session fallback — copied, never invented.
                auth_time: stored.auth_time,
                acr: stored.acr.clone(),
                amr: stored.amr.clone(),
                // #681 — the key the predecessor was bound to, which this
                // request has just proved; `None` for every other client.
                dpop_jkt: refresh_jkt,
                expires_at: refresh_expires,
                // #844: and the lineage, copied rather than re-resolved — the
                // session `stored.session_id` names may be long gone, and the
                // lineage it belonged to is what a logout ends.
                lineage_id: stored.lineage_id,
                family_id: stored.family_id,
                approved_singly: stored.approved_singly,
            })
            .await
            .map_err(|e| OAuth2Error::ServerError(e.to_string()))?;

        // SA-06 (N7, SR16-1) — a rotation is a mint, and a credential change
        // revokes every refresh token of the user: `revoke_all_for_user` after
        // a reset, a password change or a SCIM password write. That revocation
        // can land between this request's read of the token and the `create`
        // above, finding nothing of ours to remove, and the successor would
        // then outlive the credential change.
        //
        // The check is a re-read AFTER the successor is written, against the
        // predecessor's own `created_at`: a credential write commits BEFORE its
        // revocation, so either the write is already visible here (and the
        // successor is removed below), or it commits later and its revocation
        // runs after the `create` and removes the successor itself. A
        // predecessor written after the last credential change always passes,
        // so a refresh token issued under the current credential is never
        // affected; every token a credential change would have revoked
        // predates it.
        //
        // No stored credential version is used: unlike a session, a refresh
        // token has no column for one, and the comparison needs none, because
        // `credential_changed_at` is stamped in the same transaction as every
        // credential write.
        if let Some(user_id) = stored.user_id {
            // The shared helper (`crate::credential_epoch`), with this grant's
            // own refusal text.
            crate::credential_epoch::recheck_after_mint(
                &self.user_repo,
                &self.refresh_token_repo,
                tenant_id,
                user_id,
                stored.created_at,
                &new_refresh_hash,
                "refresh token is invalid, expired, or revoked",
            )
            .await?;
            crate::grant_consent::recheck_after_mint(
                self.client_consents.as_ref(),
                &self.refresh_token_repo,
                &client,
                user_id,
                &consent,
                &new_refresh_hash,
            )
            .await?;
        }

        // Now retire the old refresh token — on one of two lanes, chosen by
        // the client's registration and by nothing else (T-254).
        //
        // **`fapi2`: supersede.** FAPI 2.0 Security Profile §5.3.2.1-9 says an
        // authorization server that rotates refresh tokens shall keep
        // accepting the previous one for a short period after issuing its
        // successor. That is the only recovery a client has from a rotation
        // whose response it never received: under immediate revocation it
        // holds a token the server has destroyed, has not been given the
        // replacement, and can do nothing but start a whole new authorization.
        // The old token therefore stays usable for the grace period and then
        // expires on the read path's existing expiry check.
        //
        // **Everything else: revoke.** The window costs a replay window, and
        // it is only affordable where every token is sender-constrained —
        // replaying a `fapi2` refresh token inside the window needs the
        // client's private key as well. On `standard` the token *is* the
        // credential, so the predecessor is revoked at rotation and a second
        // presentation is refused, exactly as it was before 065f37c.
        //
        // Both lanes stamp `rotated_at`, so a later presentation of either is
        // recognisable as a replay rather than as an ordinary stale
        // credential.
        //
        // The failure handling below is unchanged, including its NotFound
        // case: both methods report NotFound on exactly the condition `revoke`
        // did — no live row matched — so a genuinely concurrent second use is
        // still caught and still answered "already consumed".
        //
        // TA-08: the retirement is also what keeps a successor from outliving a
        // revocation of its session or family that ran since the predecessor
        // was read. That revocation took the predecessor, so it is not found
        // here and the successor goes too; no second look is needed.
        let retirement = match crate::fapi::refresh_rotation_grace_secs(&client) {
            Some(grace_secs) => {
                self.refresh_token_repo
                    .supersede(
                        tenant_id,
                        &token_hash,
                        Utc::now() + chrono::Duration::seconds(grace_secs),
                    )
                    .await
            }
            None => {
                self.refresh_token_repo
                    .revoke_rotated(tenant_id, &token_hash)
                    .await
            }
        };
        if let Err(revoke_err) = retirement {
            // Best-effort: delete the newly-created token so it
            // doesn't linger as an orphan.
            if let Err(cleanup_err) = self
                .refresh_token_repo
                .revoke(tenant_id, &new_refresh_hash)
                .await
            {
                tracing::warn!(
                    error = %cleanup_err,
                    "token: failed to revoke orphaned refresh token; token may linger"
                );
            }

            return if matches!(revoke_err, AxiamError::NotFound { .. }) {
                // N-096 — the token was live when this request read it. If it
                // was rotated since, two requests used it at once, and which of
                // them a thief sent cannot be told: a replay like any later one
                // (RFC 9700 §4.14.2). The winner wrote its successor before it
                // retired the token, so the revocation finds it. A token that a
                // logout took says no `rotated_at` and is no replay; neither is
                // one that was already accepted, and recorded, under the
                // `fapi2` grace and has expired since.
                if stored.rotated_at.is_none()
                    && let Some(rotated) = self.rotated_predecessor(tenant_id, &token_hash).await
                {
                    self.record_refresh_replay(tenant_id, &client, &rotated, false, ctx)
                        .await;
                }
                Err(OAuth2Error::InvalidGrant(
                    "refresh token already consumed".into(),
                ))
            } else {
                Err(OAuth2Error::ServerError(
                    "failed to revoke old refresh token".into(),
                ))
            };
        }

        // Re-issue an ID token when the original grant included `openid`.
        let id_token = if scopes.iter().any(|s| s == "openid") {
            if let Some(uid) = stored.user_id {
                let user = self
                    .user_repo
                    .get_by_id(tenant_id, uid)
                    .await
                    .map_err(|e| OAuth2Error::ServerError(e.to_string()))?;
                // W4 — the same gate as the code-exchange path above. For a
                // client on the honour lane the evidence is resolved from the
                // session behind `stored.session_id`, which refresh rotation
                // preserves precisely so that OIDC Core §12.2 holds: the
                // `auth_time` of a refreshed ID token equals the original's,
                // and a freshly-stamped one would be a lie that grows younger
                // with every refresh.
                let evidence = if crate::fapi::emits_session_evidence(&client) {
                    self.session_evidence_for_refresh(tenant_id, &stored).await
                } else {
                    IdTokenEvidence::NONE
                };
                Some(
                    issue_id_token(
                        uid,
                        client_id,
                        None,
                        user.username_for_relying_parties(),
                        &scopes,
                        &minting,
                        // The same session the original login created: an RP
                        // that only ever sees refreshed ID tokens must still
                        // be able to match a logout token to its session.
                        stored.session_id,
                        &evidence,
                        client.id_token_signed_response_alg,
                    )
                    .map_err(|e| OAuth2Error::ServerError(e.to_string()))?,
                )
            } else {
                None
            }
        } else {
            None
        };

        let scope = if scopes.is_empty() {
            None
        } else {
            Some(scopes.join(" "))
        };

        Ok(TokenResponse {
            access_token,
            token_type,
            expires_in: minting.access_token_lifetime_secs,
            refresh_token: Some(new_raw_refresh),
            scope,
            id_token,
        })
    }

    /// Revoke a token per RFC 7009.
    ///
    /// Always returns `Ok(())` — invalid tokens are silently ignored.
    pub async fn revoke_token(
        &self,
        tenant_id: Uuid,
        req: RevokeRequest,
        ctx: &TokenRequestContext,
    ) -> Result<(), OAuth2Error> {
        // Authenticate the client making the revocation request, by whichever
        // credential its REGISTRATION names (SEC-093) — not by whichever one
        // the request happened to carry.
        let ctx = ctx.clone().with_assertion(
            req.client_assertion.as_deref(),
            req.client_assertion_type.as_deref(),
        );
        let client_id = resolve_client_id(req.client_id.as_deref(), &ctx)?.to_owned();
        let client = self
            .authenticate_client(tenant_id, &client_id, req.client_secret.as_deref(), &ctx)
            .await?;

        // D-17 (T23.1.5) — the profile's client-authentication rule, at
        // request time, after the client has authenticated and before anything
        // is revoked. A `fapi2` row edited to a shared-secret method is
        // refused here as it is at the token endpoint. RFC 7009 §2.2's "an
        // invalid token is a 200" is untouched: this fires on the client, never
        // on the token, and never for a strong `fapi2` client.
        crate::fapi::enforce_client_authentication(&client)?;

        // Try revoking as a refresh token (hash-based lookup).
        // For access tokens (short-lived JWTs), revocation is a no-op —
        // they expire naturally within minutes.
        let token_hash = hash_refresh_token(&req.token);

        // Look up the token first to verify client ownership.
        // Only revoke if found and belongs to the requesting client;
        // otherwise treat as unknown per RFC 7009.
        if let Ok(stored) = self
            .refresh_token_repo
            .get_by_token_hash(tenant_id, &token_hash)
            .await
            && stored.client_id == client_id
        {
            self.refresh_token_repo
                .revoke(tenant_id, &token_hash)
                .await
                .map_err(|e| OAuth2Error::ServerError(e.to_string()))?;
        }

        Ok(())
    }

    /// Introspect a token per RFC 7662.
    pub async fn introspect_token(
        &self,
        tenant_id: Uuid,
        req: IntrospectRequest,
        ctx: &TokenRequestContext,
    ) -> Result<IntrospectionResponse, OAuth2Error> {
        // Authenticate the client making the introspection request, by
        // whichever credential its REGISTRATION names (SEC-093).
        let ctx = ctx.clone().with_assertion(
            req.client_assertion.as_deref(),
            req.client_assertion_type.as_deref(),
        );
        let client_id = resolve_client_id(req.client_id.as_deref(), &ctx)?.to_owned();
        // The account a user access token names, so the client lookup can read
        // it in the same round trip. Only a hint: the token is decoded again,
        // in its place below, and the account read is used only for the user
        // that decode names; a token that does not decode here reads nothing
        // extra. Nothing about the account reaches the caller before the client
        // has authenticated.
        let token_user =
            axiam_auth::token::decode_access_token_any_audience(&req.token, &self.auth_config)
                .ok()
                .filter(|claims| {
                    claims.sub_kind == axiam_auth::token::SubjectKind::User
                        && claims.tenant_id.parse::<Uuid>().ok() == Some(tenant_id)
                })
                .and_then(|claims| claims.sub.parse::<Uuid>().ok());
        let (client, mut prefetched_user) = self
            .authenticate_client_with_context(
                tenant_id,
                &client_id,
                req.client_secret.as_deref(),
                &ctx,
                token_user,
            )
            .await?;

        // D-17 (T23.1.5) — as at revoke: the profile's client-authentication
        // rule, after authentication and before anything is revealed.
        crate::fapi::enforce_client_authentication(&client)?;

        // T21.2 — a public client may not introspect.
        //
        // RFC 7662 §2.1: "the endpoint MUST also require some form of
        // authorization to access this endpoint". A public client presents
        // nothing, so its `client_id` — a value that travels in every browser
        // redirect it makes — would be the whole of the authorization, and
        // this endpoint answers questions about tokens belonging to anyone in
        // the tenant. That is a token-metadata oracle for whoever reads one
        // authorization URL, so it is refused here rather than served.
        //
        // Revocation is deliberately NOT refused: RFC 7009 §2.1 contemplates
        // public clients explicitly, and `revoke_token` acts only on a token
        // the requesting client already owns, so the worst a caller who
        // guessed a public `client_id` can do is destroy a token they already
        // hold.
        if client.token_endpoint_auth_method.is_public() {
            return Err(OAuth2Error::InvalidClient(
                "a public client (token_endpoint_auth_method: none) cannot introspect tokens \
                 (RFC 7662 §2.1 requires an authenticated caller)"
                    .into(),
            ));
        }

        // First try: decode as JWT access token.
        //
        // T21.3 — `decode_access_token_any_audience`, NOT
        // `validate_access_token`. The two differ in exactly one respect: this
        // one does not pin `aud` to AXIAM's own two audiences. Everything else
        // a token must satisfy — the EdDSA signature, the issuer, the expiry,
        // the tenant check two lines below — is unchanged.
        //
        // This is the one place in the codebase where that is the right call,
        // and I3 is why. AXIAM's own extractors and `validate_access_token`
        // stay pinned, so a token minted for an MCP server is refused at
        // `/users/me` and at `CheckAccess`. Introspection is not admitting a
        // caller, it is **describing a token to an already-authenticated
        // resource server** (RFC 7662), and a server that cannot be told what
        // a token's audience is cannot perform the audience check RFC 8707
        // exists to make possible. Refusing here would have made every
        // resource-bound token look *inactive* — the one answer that is
        // actively misleading, because `active: false` means "revoked,
        // expired or never issued" and this token is none of those.
        if let Ok(claims) =
            axiam_auth::token::decode_access_token_any_audience(&req.token, &self.auth_config)
        {
            let claims = &claims;

            // Verify the token belongs to this tenant to prevent
            // cross-tenant introspection / metadata leaks.
            let token_tenant = claims.tenant_id.parse::<Uuid>().unwrap_or(Uuid::nil());
            if token_tenant != tenant_id {
                return Ok(IntrospectionResponse {
                    active: false,
                    ..Default::default()
                });
            }

            // SA-41 — and only while the session the token names is still
            // live: a token of a logged-out or expired session is inactive at
            // once, not at `exp`.
            //
            // The session is named by `sid`, else by `jti`
            // (`AccessTokenClaims::session_reference`, the rule the REST
            // extractor applies): a first-party sign-in token (password, OPAQUE,
            // TOTP, WebAuthn, directory) carries its session id in `jti` and no
            // `sid`. Only a user token can name a session. A client-credentials
            // or service-account token is not tied to one (its `jti` is minted
            // fresh), and neither is a token of a grant that names none
            // (exchanged, RPT, device), which `session_reference` answers
            // `None` for. A user token whose reference is not a session id
            // cannot be live.
            if claims.sub_kind == axiam_auth::token::SubjectKind::User
                && let Some(reference) = claims.session_reference()
                && !match Uuid::parse_str(reference) {
                    Ok(sid) => {
                        self.introspected_session_is_live(tenant_id, sid, &claims.sub)
                            .await?
                    }
                    Err(_) => false,
                }
            {
                return Ok(IntrospectionResponse {
                    active: false,
                    ..Default::default()
                });
            }

            // #520, P23W1-12 — introspection is the "immediate revocation"
            // answer (T-39), so it re-reads the account a user's token names
            // and reports a suspended one's token inactive, by the rule every
            // grant and `/oauth2/authorize` apply (`account_may_act`). Only a
            // user token names an account; a client-credentials or service
            // account token does not, and its `sub` is not a user id. One
            // indexed user read per call: this endpoint is a resource
            // server's occasional question, not the authorization hot path
            // (that is local verification or `CheckAccess`).
            if claims.sub_kind == axiam_auth::token::SubjectKind::User
                && let Ok(user_id) = claims.sub.parse::<Uuid>()
                && !match prefetched_user.take() {
                    Some(read) if token_user == Some(user_id) => {
                        Self::introspected_account_may_act_read(tenant_id, user_id, read)?
                    }
                    _ => {
                        self.introspected_account_may_act(tenant_id, user_id)
                            .await?
                    }
                }
            {
                return Ok(IntrospectionResponse {
                    active: false,
                    ..Default::default()
                });
            }

            // H-026, #1112 — the same for the machine principals a token names:
            // one whose service account is disabled or gone or had its secret
            // rotated since, and any token whose client is deleted, is inactive
            // at once. No read for a user token that names no client.
            match axiam_auth::machine::machine_may_act(
                &self.service_account_repo,
                &self.client_repo,
                tenant_id,
                axiam_auth::machine::TokenPrincipal::of(claims),
            )
            .await
            {
                Ok(()) => {}
                Err(AxiamError::AuthenticationFailed { .. }) => {
                    return Ok(IntrospectionResponse {
                        active: false,
                        ..Default::default()
                    });
                }
                Err(e) => return Err(OAuth2Error::ServerError(e.to_string())),
            }

            return Ok(IntrospectionResponse {
                active: true,
                scope: claims.scope.clone(),
                // RFC 7662 §2.2 — echoed from RFC 9068's `client_id` claim,
                // which the code, refresh, CIBA and device grants stamp and,
                // since #819, the token exchange (naming the exchanging
                // client). Never derived from `sub`: a token without the claim
                // (a console sign-in, a client-credentials token) reports
                // none rather than a user id that could pass for a client.
                client_id: claims.client_id.clone(),
                sub: Some(claims.sub.clone()),
                exp: Some(claims.exp),
                iat: Some(claims.iat),
                token_type: Some("Bearer".into()),
                permissions: claims.permissions.clone(),
                // RFC 8705 §3.3 — echoed from the token, like `permissions`.
                // A resource server that introspects rather than validating
                // locally learns from this field, and only from this field,
                // that the token in its hand is not a bearer token.
                cnf: claims.cnf.clone(),
                // RFC 7662 §2.2 / RFC 8707 — echoed for the same reason, and
                // the reason this endpoint decodes without pinning the
                // audience in the first place.
                aud: claims.aud.clone(),
            });
        }

        // Second try: look up as refresh token
        let token_hash = hash_refresh_token(&req.token);
        if let Ok(stored) = self
            .refresh_token_repo
            .get_by_token_hash(tenant_id, &token_hash)
            .await
        {
            // Only introspect tokens belonging to the requesting
            // client — prevent cross-client information leaks.
            if stored.client_id != client_id {
                return Ok(IntrospectionResponse {
                    active: false,
                    ..Default::default()
                });
            }

            // #520, P23W1-12 — the refresh grant refuses a suspended account's
            // token (P23W1-01), so introspection must not call it active.
            if let Some(user_id) = stored.user_id
                && !self
                    .introspected_account_may_act(tenant_id, user_id)
                    .await?
            {
                return Ok(IntrospectionResponse {
                    active: false,
                    ..Default::default()
                });
            }

            let scope = if stored.scopes.is_empty() {
                None
            } else {
                Some(stored.scopes.join(" "))
            };
            return Ok(IntrospectionResponse {
                active: true,
                scope,
                client_id: Some(stored.client_id),
                sub: stored.user_id.map(|u| u.to_string()),
                exp: Some(stored.expires_at.timestamp()),
                iat: Some(stored.created_at.timestamp()),
                token_type: Some("refresh_token".into()),
                // A refresh token is never an RPT: the uma-ticket grant issues
                // no refresh token, precisely so that an RPT cannot be renewed
                // past the ticket that authorised it.
                permissions: None,
                // A refresh token is not sender-constrained in AXIAM: it is an
                // opaque server-stored value, single-use with rotation, and it
                // is presented at the token endpoint where the client
                // re-authenticates. Its constraint is client authentication,
                // not `cnf`, and the certificate binding of the ACCESS token it
                // mints is re-derived from that fresh authentication (see
                // `handle_refresh_token`).
                cnf: None,
                // A refresh token is not addressed at anybody: it is redeemed
                // at AXIAM's token endpoint and nowhere else. The resource it
                // is *bound* to is deliberately not reported — it is not this
                // token's audience, it is the audience of a token this one
                // will mint, and RFC 7662's `aud` describes the token being
                // introspected.
                aud: None,
            });
        }

        // Token is not recognised — return inactive per RFC 7662
        Ok(IntrospectionResponse {
            active: false,
            ..Default::default()
        })
    }

    /// Verify client credentials and return the authenticated registration.
    ///
    /// Shared by every client-authenticating endpoint that is not one of the
    /// three grants dispatched inside [`Self::exchange`]: revoke, introspect,
    /// PAR, the token-exchange grant and the uma-ticket grant. The first two
    /// discard the returned row; the others need it, because the client's
    /// registered scopes bound what an exchange may grant and its registered
    /// URIs bound which audiences it may address.
    ///
    /// # SEC-093 — the registration decides here too
    ///
    /// This used to call [`Self::verify_client_secret`] directly, so those
    /// five endpoints authenticated by shared secret **whatever
    /// `token_endpoint_auth_method` the client registered**. Because
    /// `SurrealOAuth2ClientRepository::create` mints a secret for every client
    /// unconditionally, a FAPI client registered for `tls_client_auth` — whose
    /// registration validation explicitly *forbids* shared-secret
    /// authentication — nonetheless held a live password-equivalent credential
    /// that worked at PAR, revoke, introspect, token-exchange and uma-ticket.
    /// The operator's model was "this client authenticates with a
    /// certificate"; the reality was an OR over two credentials, one of which
    /// they were told to discard at creation time.
    ///
    /// It now delegates to [`Self::authenticate_client_credential`], the same
    /// method the authorization_code / client_credentials / refresh_token
    /// grants use — deliberately *reused* rather than reimplemented, because a
    /// second copy of this rule is how the two drifted apart in the first
    /// place. `client_secret` is `Option` because a client registered for a
    /// strong method has none to present.
    ///
    /// # R1W1-03 — the tenant must still be there
    ///
    /// A credential that checks out is not enough: the client row outlives a
    /// tenant tombstone until the purge, so the tenant is read too (inside
    /// [`Self::authenticate_client_credential`]) and one that is gone is the
    /// `invalid_client` a wrong credential gets. Revocation, introspection, PAR,
    /// `bc-authorize`, token exchange and the UMA ticket grant therefore stop
    /// at the `204` that deletes the tenant (T-472).
    pub async fn authenticate_client(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        client_secret: Option<&str>,
        ctx: &TokenRequestContext,
    ) -> Result<OAuth2Client, OAuth2Error> {
        self.authenticate_client_with_context(tenant_id, client_id, client_secret, ctx, None)
            .await
            .map(|(client, _)| client)
    }

    /// [`Self::authenticate_client`], reading the client's tenant — and the
    /// account `user_id` names, when there is one — in the client lookup's
    /// round trip (`OAuth2ClientRepository::get_by_client_id_with_context`).
    ///
    /// Authentication is unchanged and comes first: the tenant is consulted
    /// where it always was, after the credential, and the account is handed
    /// back only to a caller whose client authenticated. A refused client is
    /// told exactly what it was told before.
    async fn authenticate_client_with_context(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        client_secret: Option<&str>,
        ctx: &TokenRequestContext,
        user_id: Option<Uuid>,
    ) -> Result<(OAuth2Client, Option<AxiamResult<User>>), OAuth2Error> {
        let ClientLookup {
            client,
            tenant: prefetched_tenant,
            user: prefetched_user,
        } = self
            .client_repo
            .get_by_client_id_with_context(tenant_id, client_id, user_id)
            .await
            .map_err(|e| match e {
                // QUAL-03/D-11: only a genuinely-unknown client maps to
                // invalid_client. Any other error (e.g. a DB outage) must
                // surface as a distinct server error, never masquerade as
                // bad client credentials (error-oracle). The distinction is
                // internal only — the caller-visible description is
                // CLIENT_AUTH_FAILED either way, so it cannot be used to
                // probe which client ids exist (SEC-086).
                AxiamError::NotFound { .. } => {
                    // #679: a secret was presented, so the refusal costs the
                    // verify a wrong one costs.
                    spend_one_verify(client_secret, ctx);
                    OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into())
                }
                other => OAuth2Error::ServerError(other.to_string()),
            })?;

        // Defence in depth. The lookup above is tenant-scoped in SQL, so this
        // can only fire if that predicate is dropped or a repository
        // implementation ignores `tenant_id` — which is exactly the
        // regression worth catching, since otherwise the cross-tenant
        // property lives entirely in a WHERE clause two crates away.
        if client.tenant_id != tenant_id {
            spend_one_verify(client_secret, ctx);
            return Err(OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()));
        }

        self.authenticate_client_credential_with(
            tenant_id,
            &client,
            client_secret,
            ctx,
            prefetched_tenant,
        )
        .await?;

        Ok((client, prefetched_user))
    }
}

/// What a read of the account behind a grant means for that grant (#519,
/// #520; SA-06 with `issued_at`): the account may act, or `invalid_grant` — a
/// removed account, or one whose credential changed at or after `issued_at`,
/// reads as one — or, for any other failure of the read, a `server_error`.
fn account_may_act_outcome(
    tenant_id: Uuid,
    user_id: Uuid,
    issued_at: Option<chrono::DateTime<Utc>>,
    read: AxiamResult<User>,
) -> Result<(), OAuth2Error> {
    let refused = || OAuth2Error::InvalidGrant(crate::credential_epoch::REFUSED.into());
    let user = match read {
        Ok(user) => user,
        Err(AxiamError::NotFound { .. }) => return Err(refused()),
        Err(e) => return Err(OAuth2Error::ServerError(e.to_string())),
    };
    if issued_at.is_some_and(|at| crate::credential_epoch::changed_since(&user, at)) {
        tracing::info!(
            %tenant_id,
            %user_id,
            "refusing an OAuth2 grant: the user's credential changed at or after it was issued"
        );
        return Err(refused());
    }
    axiam_auth::service::account_may_act(&user).map_err(|reason| {
        tracing::info!(
            %tenant_id,
            %user_id,
            reason = %reason,
            "refusing an OAuth2 grant (or reporting its token inactive): its account may \
             no longer sign in"
        );
        refused()
    })
}

/// What a read of the client's tenant means for client authentication
/// (R1W1-03): the tenant, or — tombstoned or purged — the same
/// `invalid_client` a wrong credential gets; any other failure is a datastore
/// fault and stays a `server_error`, never masquerading as bad credentials.
///
/// Client authentication does not call this directly: it calls
/// [`admitted_tenant_outcome`], which adds the suspension check.
fn live_tenant_outcome(read: AxiamResult<Tenant>) -> Result<Tenant, OAuth2Error> {
    read.map_err(|e| match e {
        AxiamError::NotFound { .. } => OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()),
        other => OAuth2Error::ServerError(other.to_string()),
    })
}

/// [`live_tenant_outcome`], and SA-13: `tenant_suspended` when the tenant no
/// longer admits its principals.
///
/// Every read of a client's tenant during client authentication goes through
/// this one function, whether the tenant was read on its own
/// ([`TokenService::live_tenant`]) or in the client lookup's round trip
/// (`authenticate_client_credential_with`). Keeping the check here, rather than
/// at each read site, means a new way of reading the tenant cannot skip it.
fn admitted_tenant_outcome(read: AxiamResult<Tenant>) -> Result<Tenant, OAuth2Error> {
    let tenant = live_tenant_outcome(read)?;
    if !axiam_core::models::tenant::tenant_accepts_principals(&tenant) {
        return Err(OAuth2Error::TenantSuspended);
    }
    Ok(tenant)
}

/// The `token.pre_issue` hook of an OAuth2 grant (X1, SB-18):
/// [`axiam_auth::pre_issue::pre_issue_verdict`], a refusal answered
/// `invalid_grant`.
///
/// [`TokenService`]'s own grants reach it through their `pre_issue_ext_claims`
/// method; the grants that live in other services — token exchange, the device
/// grant, and the UMA ticket grant at the REST layer — call it directly with
/// the gate they hold. Only a token exchange has a `client_ip_unverified`
/// (H-149).
pub async fn run_pre_issue_gate(
    gate: &SharedReactorGate,
    tenant_id: Uuid,
    subject: &str,
    subject_kind: &'static str,
    client_id: &str,
    scopes: &[String],
    client_ip_unverified: Option<&str>,
) -> Result<Option<ExtClaims>, OAuth2Error> {
    pre_issue_verdict(
        gate,
        tenant_id,
        subject,
        subject_kind,
        client_id,
        scopes,
        PreIssueExtra {
            door: None,
            client_ip_unverified,
        },
    )
    .await
    .map_err(|_| OAuth2Error::InvalidGrant("token issuance was refused by policy".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axiam_core::models::oauth2_client::AuthorizationCode;
    use axiam_core::models::session::Amr;
    use chrono::{TimeZone, Utc};

    fn code_with(
        auth_time: Option<chrono::DateTime<Utc>>,
        acr: Option<&str>,
        amr: Vec<Amr>,
    ) -> AuthorizationCode {
        AuthorizationCode {
            id: uuid::Uuid::new_v4(),
            tenant_id: uuid::Uuid::new_v4(),
            client_id: "oa_test".into(),
            user_id: uuid::Uuid::new_v4(),
            code_hash: "hash".into(),
            redirect_uri: "https://rp.example/cb".into(),
            scopes: vec!["openid".into()],
            code_challenge: None,
            code_challenge_method: None,
            nonce: None,
            session_id: None,
            lineage_id: None,
            auth_time,
            acr: acr.map(str::to_owned),
            amr,
            dpop_jkt: None,
            requested_userinfo_claims: Vec::new(),
            expires_at: Utc::now(),
            used: false,
            created_at: Utc::now(),
            resource: None,
        }
    }

    /// X7.2 — the one conversion from stored evidence to emitted claims, in
    /// the units OIDC Core §2 asks for: `auth_time` is a NumericDate (seconds
    /// since the epoch), not an RFC 3339 string and not milliseconds.
    ///
    /// Nothing on the emitting lane calls this yet, which is precisely why it
    /// is pinned here: when the lane opens, what a client receives will have
    /// been decided by this test rather than by whichever mint site is edited
    /// first.
    #[test]
    fn a_codes_snapshot_becomes_the_three_claims_in_their_oidc_units() {
        let instant = Utc.with_ymd_and_hms(2026, 9, 7, 8, 30, 0).unwrap();
        let evidence = session_evidence_of(&code_with(
            Some(instant),
            Some("urn:axiam:acr:mfa"),
            vec![Amr::Pwd, Amr::Otp, Amr::Mfa],
        ));

        assert_eq!(evidence.auth_time, Some(instant.timestamp()));
        assert_eq!(evidence.acr.as_deref(), Some("urn:axiam:acr:mfa"));
        assert_eq!(evidence.amr, ["pwd", "otp", "mfa"]);
    }

    /// A code with no evidence — every code issued before schema v55, and
    /// every grant with no browser session behind it — converts to exactly
    /// nothing, so it could not add a claim even if the lane were open.
    #[test]
    fn a_code_without_evidence_converts_to_nothing() {
        let evidence = session_evidence_of(&code_with(None, None, vec![]));
        assert!(evidence.is_empty());
        assert_eq!(evidence, IdTokenEvidence::NONE);
    }
}
