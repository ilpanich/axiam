//! OAuth2 authorization and token endpoints.

use actix_web::{HttpMessage, HttpRequest, HttpResponse, web};
use axiam_auth::config::AuthConfig;
use axiam_core::models::ciba::CIBA_GRANT_TYPE;
use axiam_core::models::uma::{UMA_CLAIM_TOKEN_FORMAT, UMA_TICKET_GRANT_TYPE};
use axiam_core::repository::{
    OAuth2ClientRepository, SessionClientRepository, SessionRepository, UserRepository,
};
use axiam_oauth2::authn_params::{AuthnRequestParams, RawAuthnParams};
use axiam_oauth2::authorize::{AuthorizeRequest, RequestObject, SessionEvidence};
use axiam_oauth2::client_secret_basic::BasicCredentials;
use axiam_oauth2::device_service::{
    DEVICE_CODE_GRANT_TYPE, DeviceAuthorizationRequest, DeviceAuthorizationResponse,
};
use axiam_oauth2::error::OAuth2Error;
use axiam_oauth2::jwks_cache::JwksCacheResponse;
use axiam_oauth2::mtls::PresentedCertificate;
use axiam_oauth2::oidc::{
    JwksDocument, OidcDiscoveryDocument, UserInfoResponse, build_discovery_document_for,
};
use axiam_oauth2::provider_id_token::{
    NATIVE_LOGIN_AUDIT_ACTION, PROVIDER_ID_TOKEN_GRANT_TYPE, PUBLIC_REFUSAL_DESCRIPTION,
};
use axiam_oauth2::redirect_uri::any_redirect_uri_matches;
use axiam_oauth2::token::{
    CLIENT_AUTH_FAILED, IntrospectRequest, IntrospectionResponse, RevokeRequest, TokenRequest,
    TokenRequestContext, TokenResponse,
};
use axiam_oauth2::token_exchange::TOKEN_EXCHANGE_GRANT_TYPE;
use axiam_oauth2::uma::UmaError;
use serde::{Deserialize, Serialize};
use surrealdb::Connection;
use uuid::Uuid;

use axiam_core::error::AxiamError;
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::repository::{AuditLogRepository, TenantRepository};
use axiam_db::{SurrealAuditLogRepository, SurrealTenantRepository};

use crate::extractors::auth::{AuthenticatedUser, MaybeAuthenticatedUser};
use crate::extractors::cert_auth::VerifiedClientCert;
use crate::extractors::client_info::{client_ip, peer_ip};
use crate::login_hop_record::{NewHop, SentAway, browser_bindings, clear_binding, resume_pushed};
use crate::state::AppState;

/// Cap for the caller-supplied `client_id` recorded in a failed-client-auth
/// audit row (SEC-087). Server-generated ids are `oa_`/`sa_` + a 32-char
/// encoding, so this leaves generous headroom for a legitimate value while
/// bounding what an anonymous caller can push into the log.
const MAX_CLIENT_ID_LEN: usize = 128;

/// Truncate to at most [`MAX_CLIENT_ID_LEN`] **bytes**, cutting on a character
/// boundary so the result is still valid UTF-8.
///
/// §22.3 residual 3: the previous `chars().take(N)` capped code points, not
/// bytes, so a multibyte id could still store 4× the intended size. The cap
/// exists to bound what an anonymous caller can push into an append-only log,
/// and a bound expressed in the wrong unit is not the bound that was intended.
fn truncate_bytes_on_char_boundary(s: &str) -> String {
    if s.len() <= MAX_CLIENT_ID_LEN {
        return s.to_owned();
    }
    let mut end = MAX_CLIENT_ID_LEN;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

/// Query parameters for the authorization endpoint.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct AuthorizeQuery {
    /// Required unless `request_uri` is present (B5 / RFC 9126 §4).
    pub response_type: Option<String>,
    pub client_id: String,
    /// Required unless `request_uri` is present.
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    /// B5 — a `urn:ietf:params:oauth:request_uri:` value obtained from
    /// `/oauth2/par`. Mutually exclusive with the inline parameters above.
    pub request_uri: Option<String>,
    /// X7 G12 — RFC 9101 `request`, a request object by value. AXIAM does not
    /// accept one; the field exists so the refusal can name the right error
    /// code (`request_not_supported`) instead of the parameter being dropped
    /// by serde and the request quietly succeeding without it.
    pub request: Option<String>,
    // X7.1 — the nine OIDC authentication-request parameters (OIDC Core
    // §3.1.2.1, §5.2, §5.5). Declared so they can be *parsed*; whether any of
    // them is acted on is the client's `authn_request_params` registration,
    // and in this wave the answer is "none of them, for anybody".
    //
    // Adding them here is the one change in this file that alters what serde
    // accepts. It cannot change what a request *does*: previously they were
    // dropped as unknown parameters, and the golden-path tests (P1) assert
    // that a standard client sending all nine still gets a byte-identical
    // redirect, token response and ID token.
    pub prompt: Option<String>,
    pub max_age: Option<String>,
    pub acr_values: Option<String>,
    pub claims: Option<String>,
    pub id_token_hint: Option<String>,
    pub login_hint: Option<String>,
    pub display: Option<String>,
    pub ui_locales: Option<String>,
    pub claims_locales: Option<String>,
    /// RFC 9449 §10 — the JWK thumbprint of the key the client will prove
    /// possession of at the token endpoint.
    ///
    /// Declared here as well as on the PAR body because §10 defines it as an
    /// *authorization request* parameter, and Figure 25 shows it on a plain
    /// `GET /authorize`. It is read only on the inline branch: beside a
    /// `request_uri` the pushed copy wins, like every other parameter, so a
    /// browser cannot re-pin somebody's pushed request to a key of its own.
    pub dpop_jkt: Option<String>,
    /// T21.3 / RFC 8707 §2 — the target service this authorization is for.
    ///
    /// Read only on the inline branch: beside a `request_uri` the pushed copy
    /// wins, exactly as `state`, `nonce` and `dpop_jkt` do, so a browser
    /// cannot re-address somebody's pushed request at a resource of its own.
    ///
    /// A single value. RFC 8707 §2 permits the parameter to repeat; AXIAM
    /// issues a token for one target service, so a second value is
    /// `invalid_target`. That refusal is answered before this struct is built
    /// — see `duplicate_resource_response` below — because the deserializer
    /// rejects a repeated key first.
    pub resource: Option<String>,
    /// W3 — which tenant this authorization request is for, read **only** when
    /// the request carries no authenticated principal (plan §4.0).
    ///
    /// Every session, client and code in AXIAM is tenant-scoped, and until this
    /// wave the tenant came exclusively from the caller's own access token. An
    /// anonymous browser has no token, so the login hop cannot even look up the
    /// client whose `browser_sso` field decides how to answer it — hence a
    /// parameter, the same way `/oauth2/end_session` and `/oauth2/token` already
    /// take one, and the same way the tenant-scoped discovery document is
    /// fetched.
    ///
    /// **Ignored whenever a principal was resolved from a token**, which is
    /// every request that works today: the token's tenant wins, unconditionally,
    /// exactly as before. A request that omits it and has no principal is
    /// answered with today's 401 — so a client registered today, which has never
    /// sent it, cannot observe that it exists.
    pub tenant_id: Option<Uuid>,
    /// W3 — the login hop's loop guard (`axiam_login_hop`).
    ///
    /// Set by this server inside the `return_to` it builds, and read here to
    /// recognise the return leg. See `axiam_oauth2::login_hop` for why its
    /// presence bounds the hop at one redirect, and for why a browser that
    /// strips it harms only itself.
    #[serde(rename = "axiam_login_hop")]
    pub login_hop: Option<String>,
    /// W7 — the **consent** hop's loop guard (`axiam_consent_hop`).
    ///
    /// A second marker rather than a reuse of the one above, because the two
    /// ceremonies answer different questions and a request can need both. See
    /// `axiam_oauth2::login_hop::CONSENT_HOP_MARKER`.
    #[serde(rename = "axiam_consent_hop")]
    pub consent_hop: Option<String>,
    /// The sign-in page's Cancel, coming back (`axiam_user_declined`).
    ///
    /// Read on the anonymous path only, and answered with `access_denied` to a
    /// registered `redirect_uri`. See
    /// `axiam_oauth2::login_hop::USER_DECLINED_MARKER` for why refusing is a
    /// protocol outcome rather than an abandoned tab.
    #[serde(rename = "axiam_user_declined")]
    pub user_declined: Option<String>,
    /// G-B (#817) — which federation provider the sign-in page should start
    /// with: a provider's UUID, its `provider_slug`, or a branded provider
    /// kind name (`google`, `github`, `facebook`, `apple`, `microsoft`; ASCII
    /// case-insensitive) when exactly one provider of that kind is offered.
    ///
    /// `axiam_`-prefixed by the vendor-namespace rule `axiam_login_hop` states
    /// (`axiam_oauth2::login_hop::LOGIN_HOP_MARKER`); there is no
    /// `kc_idp_hint` alias (D-N3). Read on every lane, because it is not one
    /// of the OIDC parameters `authn_request_params` governs and it changes
    /// nothing that is issued. Resolved on the server against the request
    /// tenant's effective, enabled provider list — the list
    /// `GET /api/v1/auth/federation/providers` already shows — and only the
    /// matched provider's id reaches the sign-in page (`idp=<uuid>`). A hint
    /// that matches nothing, or matches more than one provider, is ignored:
    /// the response is byte-identical to a request without one. Beside a
    /// `request_uri` the pushed copy is used and this one is ignored. Moot when
    /// the browser already holds an OP session and no sign-in is needed.
    pub axiam_idp_hint: Option<String>,
}

/// Query parameter for the token endpoint tenant routing.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct TenantQuery {
    pub tenant_id: Uuid,
}

/// RFC 6749 error response body.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct OAuth2ErrorResponse {
    pub error: String,
    pub error_description: String,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// Read the authentication behind this request's session (X7.2, plan §4.3).
///
/// The evidence is snapshotted onto the authorization code, so it has to be
/// read here, while the session still exists: refresh rotation replaces the
/// row, and by the time the code is redeemed the session it was minted from
/// may be a different row with a different id.
///
/// # It never fails the request
///
/// A session that cannot be read yields empty evidence and a `debug!` line,
/// not an error. Two reasons, and both are invariant 4: an authorization
/// request that works today must not start failing because of a column added
/// this wave, and the principal on this path is not always a browser session
/// at all (a bearer token minted for a service, a session already rotated
/// away). Empty evidence is also the strict reading — a code with no
/// `auth_time` can never present as fresh.
async fn resolve_session_evidence<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    session_id: Uuid,
) -> SessionEvidence {
    match state.session_repo.get_by_id(tenant_id, session_id).await {
        Ok(session) => SessionEvidence {
            auth_time: Some(session.authenticated_at),
            amr: session.amr,
            lineage_id: Some(session.lineage_id),
        },
        Err(e) => {
            tracing::debug!(
                error = %e,
                %session_id,
                "no session row behind this authorization request; the code is issued \
                 without authentication evidence"
            );
            SessionEvidence::default()
        }
    }
}

/// G-5 (D-53 (1)): remember a step-up the honour lane is sending `user_id` to
/// perform — the session they hold and the `acr` it achieved — for the return
/// leg to consume. One record per `(tenant, user)`, the latest replacing the
/// earlier, ten minutes.
///
/// Written only when some stream would carry `assurance-level-change` (a tenant
/// with SSF off, or nobody subscribed, keeps nothing), and never fails the
/// request: a record that could not be written costs one event, not a sign-in.
async fn ssf_step_up_begin<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
    previous: axiam_oauth2::acr::Acr,
) {
    use axiam_core::models::ssf::{SsfEventType, SsfStepUp};
    use axiam_core::repository::SsfStepUpRepository as _;

    if !state
        .ssf
        .emitter
        .carries(tenant_id, SsfEventType::AssuranceLevelChange)
        .await
    {
        return;
    }
    let record = SsfStepUp {
        tenant_id,
        user_id,
        previous_session_id: session_id,
        previous_acr: previous.as_str().to_owned(),
    };
    if let Err(error) = state
        .ssf
        .step_up_repo
        .put(&record, chrono::Utc::now())
        .await
    {
        tracing::warn!(
            target: "axiam::ssf",
            %tenant_id,
            %user_id,
            %error,
            "a step-up could not be remembered; its assurance-level-change will not be sent"
        );
    }
}

/// G-5 (D-53 (1)): the return leg of a login hop. Consume the user's step-up
/// record (single use, whatever comes of it) and, when this request's session is
/// a **new** one whose `acr` differs from the recorded one, tell SSF receivers
/// the assurance level changed (`previous_level` the recorded class,
/// `change_direction` from the published order, `initiating_entity: user`).
///
/// Nothing is told for: no record (never written, another user's, expired or
/// already consumed), the same session coming back (nothing was stepped up, and
/// the record is left for the real return leg), a request with no readable
/// session (the new level is unknown), or an equal `acr`. Nothing travels in
/// `return_to`, so there is nothing for a relying party to forge or replay; the
/// marker query parameter only says a return leg is being made, the record it
/// can consume is the caller's own, and the caller runs this only for a request
/// the authorization service accepted (F4 W4 P23W4-02).
///
/// Never fails the request.
async fn ssf_step_up_return_leg<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
    current: Option<axiam_oauth2::acr::Acr>,
) {
    use axiam_core::models::ssf::SsfEventType;
    use axiam_core::repository::SsfStepUpRepository as _;
    use axiam_oauth2::ssf::AssuranceLevel;

    if !state
        .ssf
        .emitter
        .carries(tenant_id, SsfEventType::AssuranceLevelChange)
        .await
    {
        return;
    }
    // Taken only by a return leg in **another** session than the one the
    // step-up was asked of (F4 W4 P23W4-02): the same session coming back has
    // stepped nothing up, and must not spend the record the real return leg
    // will need.
    let record = match state
        .ssf
        .step_up_repo
        .take(tenant_id, user_id, session_id, chrono::Utc::now())
        .await
    {
        Ok(Some(record)) => record,
        Ok(None) => return,
        Err(error) => {
            tracing::warn!(
                target: "axiam::ssf",
                %tenant_id,
                %user_id,
                %error,
                "a step-up record could not be read; its assurance-level-change will not be sent"
            );
            return;
        }
    };
    let (Some(current), Some(previous)) = (current, AssuranceLevel::from_urn(&record.previous_acr))
    else {
        return;
    };
    if record.previous_session_id == session_id {
        // Unreachable through `take`, which leaves such a record in place; kept
        // so the rule does not depend on the repository alone.
        return;
    }
    state
        .ssf
        .emitter
        .assurance_level_changed(
            tenant_id,
            user_id,
            previous,
            AssuranceLevel::from_acr(current),
        )
        .await;
}

/// Record the outcome of a `prompt=none` authorization request (W4, plan §4.2).
///
/// `prompt=none` is a **silent-authentication oracle**: a registered relying
/// party learns, without any interaction, whether this browser is signed in.
/// That is inherent to the parameter and it is accepted — it is bounded to
/// clients registered in this tenant with exact `redirect_uri` matching, and
/// nothing but one bit crosses — but "accepted" and "invisible" are different
/// things. One audit row per outcome is what makes abuse of it something an
/// operator can see and count rather than something they have to be told about
/// by the party doing it.
///
/// Three actions are emitted: `oauth2.prompt_none.code`,
/// `oauth2.prompt_none.login_required`, and `oauth2.prompt_none.refused` for
/// every other refusal. The plan names a fourth,
/// `oauth2.prompt_none.consent_required`, which is **not** written: W4 could
/// not raise `consent_required` at all (it needs a consent-gated scope), and
/// since W7 defined `address` and `phone` a silent request for them without a
/// recorded consent *is* refused `consent_required` — but it is audited as
/// `oauth2.prompt_none.refused`, the error code in the row's `error` metadata
/// being what distinguishes it. A dedicated action would be a one-line match
/// arm below, and has not been needed.
///
/// Never fails the request. An audit sink that is down costs a row, not a
/// login (T-15-04).
async fn audit_prompt_none<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    tenant_id: Uuid,
    client_id: &str,
    refusal: Option<&OAuth2Error>,
) {
    let (action, result) = match refusal {
        None => ("oauth2.prompt_none.code", AuditOutcome::Success),
        Some(e) => (
            match e.error_code() {
                "login_required" => "oauth2.prompt_none.login_required",
                _ => "oauth2.prompt_none.refused",
            },
            AuditOutcome::Failure,
        ),
    };
    if let Err(e) = state
        .audit_repo
        .append(CreateAuditLogEntry {
            tenant_id,
            actor_id: Uuid::nil(),
            actor_type: ActorType::System,
            action: action.into(),
            resource_id: None,
            outcome: result,
            ip_address: peer_ip(http_req),
            metadata: Some(serde_json::json!({
                // The `client_id` is the point of the row: the oracle is
                // per-client, so counting it per client is what makes a
                // relying party polling every few seconds visible.
                "client_id": truncate_bytes_on_char_boundary(client_id),
                "error": refusal.map(OAuth2Error::error_code),
            })),
            organization_id: None,
        })
        .await
    {
        tracing::error!(
            error = %e,
            %tenant_id,
            "could not record a prompt=none outcome; the authorization request is unaffected"
        );
    }
}

/// Decode an `id_token_hint` presented at the authorization endpoint (W4,
/// plan §4.2).
///
/// One decoder, shared with `/oauth2/end_session`
/// ([`axiam_oauth2::logout::decode_id_token_hint`]): the signature is checked,
/// the expiry deliberately is not — an `id_token_hint` has routinely expired,
/// which is exactly why an RP is sending one rather than a live token — and
/// `aud` is read out rather than validated against, because who the token was
/// for is part of what the caller wants to learn. A second decoder here would
/// be a second opinion about what a hint proves.
///
/// Returns `None` when no hint arrived and when one arrived and did not
/// verify. The caller distinguishes them by
/// [`AuthnRequestParams::id_token_hint`], and treats the second as a hint that
/// names somebody else rather than as an absent one — dropping an unverifiable
/// hint would let any string turn a `prompt=none` refusal into a code.
///
/// Run for every request carrying the parameter, not only for the honour lane.
/// It costs one Ed25519 verification of a value the request already carried,
/// it cannot change any response on the `ignore` lane (nothing reads the
/// result there), and making it conditional would put the lane decision in a
/// second place.
fn decode_authorize_id_token_hint<C: Connection + Clone>(
    state: &AppState<C>,
    params: &AuthnRequestParams,
) -> Option<axiam_oauth2::logout::IdTokenHint> {
    let raw = params.id_token_hint.as_deref()?;
    axiam_oauth2::logout::decode_id_token_hint(raw, &state.auth_config)
}

/// Classify a request object on an authorization request (X7 G12, plan §4.10).
///
/// AXIAM accepts neither form. `request` is RFC 9101's request object by
/// value; a `request_uri` that is not a `urn:ietf:params:oauth:request_uri:`
/// handle is a request object by reference, which would have the authorization
/// server fetch an attacker-chosen URL — an SSRF primitive that PAR (RFC 9126
/// §1) made unnecessary and that FAPI 2.0 does not ask for.
///
/// `request` is checked first: when both arrive, the by-value object is the
/// one the server would have had to *read*, so it is the one the refusal
/// should name.
///
/// Returns `None` for a request carrying no request object at all, including
/// one whose `request_uri` is a genuine PAR handle — that path is untouched.
fn classify_request_object(
    request: Option<&str>,
    request_uri: Option<&str>,
) -> Option<RequestObject> {
    // A blank value is a client library filling in a template, not an object.
    // Refusing it would break a request that works today and carries nothing.
    fn present(v: Option<&str>) -> Option<&str> {
        v.map(str::trim).filter(|s| !s.is_empty())
    }

    if present(request).is_some() {
        return Some(RequestObject::ByValue);
    }
    match present(request_uri) {
        Some(uri) if !uri.starts_with(axiam_oauth2::par::REQUEST_URI_PREFIX) => {
            Some(RequestObject::ByReference)
        }
        _ => None,
    }
}

/// What [`resolve_authorize_principal`] answers with when there is no principal
/// to return: a finished response, boxed.
///
/// Boxed because `HttpResponse` is a large value (well over
/// `clippy::result_large_err`'s 128-byte threshold), and a `Result` whose error
/// variant is large makes *every* caller pay that size on the success path too.
/// Do not unbox it back for tidiness — CI's clippy is the thing that notices.
type AuthorizeRefusal = Box<HttpResponse>;

/// The principal an authorization request is acting for (W3, plan §4.0).
///
/// Three fields rather than an [`AuthenticatedUser`] because the two ways of
/// arriving here produce different amounts of context and only these three are
/// used past this point: an access token carries an organization scope and an
/// active-tenant header, an `axiam_op_session` cookie carries a session row.
/// Modelling the union would invite a later reader to ask a question of the
/// cookie path that only the token path can answer.
struct AuthorizePrincipal {
    tenant_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
}

/// Is this `return_to` a path on an origin this deployment owns?
///
/// The second of the two server-side checks the plan asks for. The first is
/// [`axiam_oauth2::login_hop::validate_return_to`], which is syntactic and
/// demands the exact authorize path; this one *resolves* the candidate against
/// the issuer and hands the result to
/// [`require_deployment_spa_origin`](crate::handlers::federation_login::require_deployment_spa_origin)
/// — the rule that already decides where a federation SSO handoff code may be
/// sent, rather than a second rule that could come to disagree with it.
///
/// While the syntactic check demands `/oauth2/authorize?…` this is redundant,
/// and it is kept for the case that stops being true: `Url::join` is what turns
/// `//evil.example` into a different host and `/a/../../b` into `/b`, so it is
/// an independent opinion on the two attacks that are about *resolution*
/// rather than about spelling.
/// The authorization endpoint path **this** request arrived at (T21.6).
///
/// `/oauth2/authorize` for every request on the deployment-wide endpoint, which
/// is every request on a deployment with `AXIAM__AUTH__TENANT_ISSUER_PATHS`
/// unset — so a login or consent hop builds and validates exactly the value it
/// built and validated before tenant paths existed.
///
/// `/t/{tenant_id}/oauth2/authorize` on a per-tenant path, built from the
/// *parsed* tenant id the scope middleware recorded rather than from the path
/// string the request carried, so the result cannot be anything the UUID parse
/// did not already accept.
fn authorize_path_of(req: &HttpRequest) -> String {
    match crate::middleware::tenant_path::binding_of(req) {
        None => axiam_oauth2::login_hop::AUTHORIZE_PATH.to_owned(),
        Some(binding) => axiam_oauth2::login_hop::tenant_authorize_path(binding.tenant_id),
    }
}

/// The authorization request's query string as the client sent it — what a
/// `return_to` must carry back (T23.1.8).
///
/// On the deployment-wide path that is `req.query_string()`. On a per-tenant
/// path it is the query **before** `TenantPathScope` appended `tenant_id`:
/// the browser presents the `return_to` to the tenant scope again, and that
/// scope refuses a `tenant_id` parameter outright, so a `return_to` built from
/// the rewritten query made every return leg on a tenant path an
/// `invalid_request`. The path already names the tenant, which is the whole
/// point of the path form.
fn client_query_of(req: &HttpRequest) -> String {
    match crate::middleware::tenant_path::binding_of(req) {
        None => req.query_string().to_owned(),
        Some(binding) => binding.client_query,
    }
}

pub(crate) fn return_to_is_on_this_deployment<C: Connection + Clone>(
    state: &AppState<C>,
    return_to: &str,
    authorize_path: &str,
) -> bool {
    // The deployment ROOT, never the tenant issuer: this resolves a path
    // against an origin, and a tenant issuer carries a path of its own that
    // `Url::join` would then treat as a base directory. `authorize_path` is
    // where the tenant, if any, is expressed — and it is supplied by the caller
    // from the request it is answering (T21.6), never read out of the candidate.
    let Ok(base) = url::Url::parse(state.auth_config.root_issuer()) else {
        return false;
    };
    let Ok(resolved) = base.join(return_to) else {
        return false;
    };
    if resolved.path() != authorize_path {
        return false;
    }
    crate::handlers::federation_login::require_deployment_spa_origin(state, resolved.as_str())
        .is_ok()
}

/// Resolve who this authorization request is acting for (W3, plan §4.0).
///
/// Two ways in, in this order:
///
/// 1. **An access token** — the `axiam_access` cookie or a `Bearer`/`DPoP`
///    header, via [`AuthenticatedUser`]. Unchanged, and it wins whenever it
///    succeeds. Every request that works today takes this path and cannot tell
///    that the other exists.
/// 2. **The `axiam_op_session` cookie**, and only for a client registered
///    `browser_sso`. This is the path that makes AXIAM usable as an OP for a
///    third-party relying party at all: `axiam_access` is `SameSite=Strict`, so
///    the cross-site top-level navigation an RP redirect *is* never carries it,
///    and until this wave a signed-in user arrived here anonymous.
///
/// # Order of operations, and why the client is loaded first
///
/// The client must be read before the cookie is, because the client's
/// registration is what decides whether the cookie is consulted. That is the
/// reordering plan §4.0 describes, and it is not a new trust decision — the
/// authorize service already loads this row before any redirectable error, so
/// the lookup moves one step earlier rather than appearing.
///
/// # Every anonymous refusal is today's refusal
///
/// No tenant, no such client, a client that did not opt in, a repository that
/// failed: all four return the **same** 401 the extractor would have produced,
/// byte for byte, by returning the extractor's own error object. That is
/// invariant 4 and it is also what keeps the endpoint from becoming an oracle:
/// an anonymous caller cannot learn from the response whether a `client_id`
/// exists in a tenant, only whether it opted into the hop.
///
/// # Errors
///
/// Returns a complete [`HttpResponse`] — the 401, the 302 into the login page,
/// or the loop guard's terminal `login_required` — because each of the three
/// is finished at the point it is decided and none is expressible as an
/// [`OAuth2Error`] the caller could usefully re-render. Boxed: see
/// [`AuthorizeRefusal`].
async fn resolve_authorize_principal<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    q: &AuthorizeQuery,
    maybe_user: MaybeAuthenticatedUser,
) -> Result<AuthorizePrincipal, AuthorizeRefusal> {
    use actix_web::ResponseError;

    let auth_error = match maybe_user.into_result() {
        // **SA-04 / N6.** A token AXIAM minted for an OAuth2 client (code,
        // refresh, CIBA grants carry `client_id` and the authorizing `sid`) is
        // not the person's own authorization: a relying party holding one of
        // its user's tokens must not mint a code for another client in the
        // user's name. The same rule the approval surfaces apply (T-447,
        // `minted_for_client`). The request is treated as anonymous — not
        // answered 403 — so a browser that happens to send a stale header
        // still reaches the login page, and the error handed to Path 2 is the
        // one a request carrying no credential produces
        // (`missing_credentials`, shared with the extractor): a client that
        // did not opt into `browser_sso` answers invariant 4's 401 byte for
        // byte.
        Ok(user) if user.minted_for_client() => crate::extractors::auth::missing_credentials(),
        Ok(user) => {
            // Path 1. `tenant_id` on the query is ignored here, deliberately:
            // the tenant a token was minted for is the tenant it acts in, and
            // letting a query parameter move that would be a tenant-crossing
            // primitive handed to whoever holds the browser.
            //
            // H-010: the tenant the principal LIVES in, not the one
            // `X-Axiam-Tenant` acts on. The account, the session and the code's
            // redemption are all there; a code stored elsewhere cannot be
            // redeemed.
            return Ok(AuthorizePrincipal {
                tenant_id: user.principal_tenant_id,
                user_id: user.user_id,
                session_id: user.session_id,
            });
        }
        Err(e) => e,
    };

    // ---- Path 2: anonymous ------------------------------------------------
    let Some(tenant_id) = q.tenant_id else {
        return Err(Box::new(auth_error.error_response()));
    };
    let Ok(client) = state
        .oauth2_client_repo
        .get_by_client_id(tenant_id, &q.client_id)
        .await
    else {
        return Err(Box::new(auth_error.error_response()));
    };
    if !client.browser_sso {
        // **T0.1 / T0.5 / M7's I4 twin.** Every client registered today lands
        // here, including one whose browser happens to be carrying an
        // `axiam_op_session` cookie: the cookie is not read, because reading it
        // is what `browser_sso` opts into.
        return Err(Box::new(auth_error.error_response()));
    }

    // The person said no.
    //
    // Answered here, before the session cookie is consulted, because the answer
    // does not depend on it: somebody who cancels the sign-in page has by
    // definition not signed in, and asking whether they might have a session
    // from some earlier request would let a stale cookie turn a refusal into a
    // grant. The two conditions above still apply first — an unknown client and
    // a client that never opted into the hop are answered exactly as they are
    // today, because this endpoint must not become an oracle for either.
    //
    // Delivered by redirect on the same terms as every other authorization
    // error (RFC 6749 §4.1.2.1): only to a `redirect_uri` this client
    // registered — as `any_redirect_uri_matches` reads "registered", so a
    // desktop client's ephemeral loopback port is one — with the request's own
    // `state`. An unregistered or absent one is answered directly, because a
    // refusal is still not a licence to send a browser somewhere the client
    // never named.
    if axiam_oauth2::login_hop::user_declined(q.user_declined.as_deref()) {
        let refusal = OAuth2Error::AccessDenied(
            "the end user declined the authorization request at the sign-in page".into(),
        );

        // Where to answer, and with whose `state` — and for a pushed request
        // neither comes from the query string.
        //
        // RFC 9126 §1: the pushed copy is the request. A FAPI client sends
        // `client_id` and `request_uri` to the authorization endpoint and may
        // send nothing else, so reading `state` off the query answered a
        // refusal with no `state` at all — which the suite reports as
        // `CheckStateInAuthorizationResponse: State was passed in request, but
        // is missing from response`, and which a relying party would be right
        // to discard as an unsolicited response (RFC 6749 §10.12).
        //
        // Consuming the `request_uri` here is correct rather than merely
        // convenient: it is single-use, and this request has just been answered
        // terminally. Leaving it spendable would let the same pushed request be
        // presented again after its user said no.
        let pushed = match q.request_uri.as_deref() {
            Some(uri) => state
                .oauth2
                .par_service
                .consume(tenant_id, &q.client_id, uri, &browser_bindings(http_req))
                .await
                .ok()
                .map(|pushed| pushed.params),
            None => None,
        };
        let (redirect_uri, echo_state) = match pushed.as_ref() {
            Some(p) => (Some(p.redirect_uri.as_str()), p.state.as_deref()),
            None => (q.redirect_uri.as_deref(), q.state.as_deref()),
        };

        return Err(Box::new(match redirect_uri {
            Some(uri) if any_redirect_uri_matches(&client.redirect_uris, uri) => {
                build_error_redirect(uri, &refusal, echo_state, &issuer_config(http_req, state))
            }
            _ => authorize_error_response(http_req, &refusal),
        }));
    }

    // The cookie, and whether it still names a live session in this tenant.
    let presented = http_req.cookie_0_18(crate::middleware::csrf::COOKIE_OP_SESSION);
    let resolved = match presented.as_ref() {
        Some(cookie) => {
            let digest = axiam_auth::token::hash_browser_session_token(cookie.value());
            match state
                .session_repo
                .get_by_browser_token_hash(tenant_id, &digest)
                .await
            {
                Ok(found) => found,
                Err(e) => {
                    // A read failure is not a principal. Logged without the
                    // cookie value or its digest — the first is a credential and
                    // the second is enough to recognise one.
                    tracing::warn!(
                        error = %e,
                        %tenant_id,
                        "could not resolve the OP browser session; treating the \
                         request as anonymous"
                    );
                    None
                }
            }
        }
        None => None,
    };

    // T23.1.3 — the account, re-read. A session row says who authenticated and
    // when; it says nothing about whether that account may still act, and the
    // cookie naming it lives as long as the session does. An administrator who
    // locks or deactivates a user does not revoke their sessions — the refresh
    // path re-reads the account instead (`check_user_status`) — so this is
    // another place a session becomes a principal, and it applies the
    // existing-credential rule (`axiam_auth::service::account_may_act`, shared
    // with the OAuth2 grants and federated sign-in since F4 P23W1-01/-04):
    // suspended statuses are refused, `PendingVerification` is not (P23W1-03 —
    // every federated account holds it for life, so refusing it past the grace
    // period ended browser sign-on for all of them a day after provisioning).
    // A session whose account fails it is treated exactly as a session that no
    // longer exists: the cookie is stale, the browser is asked to sign in, and
    // the sign-in page is where the account's state is explained.
    let resolved = match resolved {
        Some(session) => match state.user_repo.get_by_id(tenant_id, session.user_id).await {
            Ok(user) => match state.auth_service.check_session_holder(&user) {
                Ok(()) => Some(session),
                Err(reason) => {
                    tracing::info!(
                        %tenant_id,
                        session_id = %session.id,
                        reason = %reason,
                        "an OP browser session names an account that may no longer \
                         sign in; not resolving a principal from it"
                    );
                    None
                }
            },
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    %tenant_id,
                    session_id = %session.id,
                    "could not read the account behind an OP browser session; \
                     treating the request as anonymous"
                );
                None
            }
        },
        None => None,
    };

    if let Some(session) = resolved {
        return Ok(AuthorizePrincipal {
            tenant_id,
            user_id: session.user_id,
            session_id: session.id,
        });
    }

    // ---- No principal: refuse silently, hop, or stop ---------------------

    // #524 (P23W2-03) — do not send a user to sign in for a request that
    // `AuthorizeService::authorize` will refuse whoever signs in.
    //
    // A client registered `require_par` (every `fapi2` client is) may not send
    // its parameters through the browser, and whether it did is decidable from
    // the registration and the query alone: no principal and no pushed
    // request. Until #524 an anonymous browser was sent through the login hop
    // first and the return leg was refused, so a person typed a password for
    // nothing and a FAPI reviewer saw a sign-in page before the error page
    // (`REVIEW-JUDGEMENTS.md`, open point 6).
    //
    // First among the no-principal arms rather than beside the `response_type`
    // pre-check, because the `prompt=none` arm before that one would redirect
    // on the query's `redirect_uri` — the channel this setting forbids — and the
    // service checks PAR before `response_type` too. Not before the session
    // lookup: a browser that holds a session still reaches the service, whose
    // step 1b is the gate the return-leg tests pin. Same wording and same
    // destination as the handler's `ParRequired` arm: the client, when the
    // `redirect_uri` is one it registered, and the page otherwise.
    if client.require_par && q.request_uri.is_none() {
        return Err(Box::new(
            refuse_to_registered_client(
                state,
                http_req,
                tenant_id,
                &q.client_id,
                q.redirect_uri.as_deref(),
                q.state.as_deref(),
                &OAuth2Error::ParRequired(axiam_oauth2::authorize::PAR_REQUIRED_DESCRIPTION.into()),
            )
            .await,
        ));
    }

    // W4 (plan §4.2, T1.1/T1.7). `prompt=none` says: answer without showing
    // the end user anything. There is nothing to answer with — no session
    // resolved — so the answer is `login_required`, **redirected to the
    // relying party** rather than to a sign-in page it forbade.
    //
    // Read from the query string only. A pushed request's `prompt` cannot be
    // seen here at all (the handle is consumed later, inside the handler), so
    // a PAR client's `prompt=none` takes the hop first and is refused on the
    // return leg instead, by the marker rule in `axiam_oauth2::honour` — the
    // interaction is never converted into a code either way.
    //
    // Honour lane only, and that is what keeps T0.1 exact: a `browser_sso`
    // client registered `ignore` — which is every client that exists — sending
    // `prompt=none` gets today's answer, byte for byte.
    //
    // W5 (plan §4.5/§4.6) reads the same bundle for the cosmetic four, which is
    // why it is parsed once here with every field rather than only `prompt`.
    // Query string only, as before: a pushed request's parameters cannot be
    // seen at this point (the handle is consumed inside the handler, after a
    // principal exists), so a PAR client's presentation reaches the page on the
    // *interaction* arm below instead. Both arms build their URL through the
    // one builder, so the two carriers cannot come to disagree about what a
    // `/login` URL looks like.
    let honour = client.authn_request_params.is_honour();
    let authn_params = honour.then(|| {
        AuthnRequestParams::parse(&RawAuthnParams {
            prompt: q.prompt.as_deref(),
            // #835 (D-N28) — read for the hop's re-authentication marker only
            // (`demands_fresh_authentication`); nothing on this arm decides on
            // it, and a malformed one is the return leg's to refuse.
            max_age: q.max_age.as_deref(),
            login_hint: q.login_hint.as_deref(),
            display: q.display.as_deref(),
            ui_locales: q.ui_locales.as_deref(),
            // `claims_locales` is deliberately not read: it selects the
            // language of *claim values*, which AXIAM does not localise, and
            // it must not reach the page's language. See
            // `axiam_oauth2::login_hop::Cosmetic::from_params`.
            ..Default::default()
        })
    });
    if let Some(params) = authn_params.as_ref()
        && params
            .prompt
            .contains(&axiam_oauth2::authn_params::Prompt::None)
    {
        let refusal = OAuth2Error::LoginRequired(
            "no end user is authenticated at this authorization server, and prompt=none \
                 forbids asking them to sign in"
                .into(),
        );
        audit_prompt_none(state, http_req, tenant_id, &q.client_id, Some(&refusal)).await;
        // RFC 6749 §4.1.2.1: an error is redirected only to a
        // `redirect_uri` this client registered, and "registered" means what
        // `any_redirect_uri_matches` means by it — string equality, plus RFC
        // 8252 §7.3's port allowance for a registered `http` loopback URI.
        // The same comparison `AuthorizeService::authorize` makes, which is
        // the point: until T21.8 this arm compared exactly while authorize
        // used the matcher, so a desktop client that registered
        // `http://127.0.0.1/callback` and listened on an ephemeral port got
        // its successes redirected and its refusals rendered as a page it
        // could not read. An unregistered or absent URI is still answered
        // directly.
        return Err(Box::new(match q.redirect_uri.as_deref() {
            Some(uri) if any_redirect_uri_matches(&client.redirect_uris, uri) => {
                build_error_redirect(
                    uri,
                    &refusal,
                    q.state.as_deref(),
                    &issuer_config(http_req, state),
                )
            }
            _ => authorize_error_response(http_req, &refusal),
        }));
    }

    // The loop guard. A request that already carries the marker is one this
    // server sent to the login page and got back; sending it there a second
    // time is the non-terminating case, so it is answered instead. See
    // `axiam_oauth2::login_hop` for the full argument.
    if axiam_oauth2::login_hop::is_return_leg(q.login_hop.as_deref()) {
        tracing::warn!(
            %tenant_id,
            client_id = %q.client_id,
            "an authorization request returned from the login hop still \
             carrying no OP session; refusing to redirect again"
        );
        return Err(Box::new(authorize_error_response(
            http_req,
            &OAuth2Error::LoginRequired(
                "the sign-in did not establish a session for this tenant at this \
                 origin; sign in again from the relying party, and check that the \
                 browser accepts the axiam_op_session cookie"
                    .into(),
            ),
        )));
    }

    // Two refusals stand here, and they are mutually exclusive by
    // construction: the `response_type` check below runs only when there is NO
    // `request_uri`, and the `peek` after it only when there is one. They can
    // never both fire, so their order carries no meaning — the cheaper,
    // datastore-free one is simply first.

    // Do not send a user to sign in for a request that cannot succeed.
    //
    // `response_type` is the one parameter whose validity is decidable here,
    // with no principal and without touching the pushed request: RFC 6749
    // §3.1.1 makes it REQUIRED, AXIAM supports exactly `code`, and neither
    // fact depends on who is signing in. Everything else the authorization
    // endpoint refuses needs either the client's registration read against a
    // resolved tenant or the pushed parameters, and the `request_uri` those
    // live behind is single-use — consumed once, in the handler, after a
    // principal exists. That constraint is why this check is narrow rather
    // than a second copy of `AuthorizeService::authorize`'s validation.
    //
    // Skipped entirely when a `request_uri` is present: with PAR the real
    // `response_type` is the pushed one, `ParService::push` already refused
    // anything but `code` at push time, and the query string's copy is not
    // authoritative — RFC 9126 §4 says the pushed parameters are used and the
    // query's are ignored, so rejecting on the query's absence here would
    // refuse a perfectly good pushed request.
    //
    // The refusal follows RFC 6749 §4.1.2.1 exactly as the `prompt=none` arm
    // above does, and for the same reason: an error goes back to a
    // `redirect_uri` only when the client registered it, as
    // `any_redirect_uri_matches` decides "registered", because an unvalidated
    // one is an open redirect. Anything else is answered in place, which is
    // also the error page a certification reviewer is asked to see for
    // `oidcc-response-type-missing` — unchanged, because that module registers
    // an `https` URI and the matcher is string equality for those.
    if q.request_uri.is_none() && q.response_type.as_deref() != Some("code") {
        let refusal = match q.response_type.as_deref() {
            None | Some("") => {
                OAuth2Error::InvalidRequest("response_type is required (RFC 6749 §3.1.1)".into())
            }
            Some(_) => OAuth2Error::UnsupportedResponseType,
        };
        return Err(Box::new(match q.redirect_uri.as_deref() {
            Some(uri) if any_redirect_uri_matches(&client.redirect_uris, uri) => {
                build_error_redirect(
                    uri,
                    &refusal,
                    q.state.as_deref(),
                    &issuer_config(http_req, state),
                )
            }
            _ => authorize_error_response(http_req, &refusal),
        }));
    }

    // The handle, before a person is asked to sign in for it.
    //
    // `/oauth2/authorize` cannot consume a `request_uri` here: it is single-use
    // and is spent inside the handler, after a principal exists — which is what
    // the `prompt=none` comment above means by "a pushed request's parameters
    // cannot be seen at this point". The consequence was that a browser
    // presenting an already-used, expired or wrong-client handle was sent to
    // `/login` without the handle being looked at at all, the user typed a
    // password, and the request was refused on the return leg. The OIDF module
    // `fapi2-security-profile-final-par-attempt-reuse-request_uri` reports that
    // as a screenshot of a sign-in page against a condition asking for an error
    // page about an invalid `request_uri`.
    //
    // `peek` is a READ. It does not consume, does not authorize, and carries
    // nothing forward: the authoritative single-use decision stays in
    // `ParService::consume`, in the handler, in one statement (see
    // `par.rs`'s §2 rule 1). A handle that passes here may still lose the race
    // to a concurrent authorize request, and must.
    //
    // It therefore refuses exactly what was already dead and nothing that is
    // merely unfinished — which is the property
    // `par-ensure-reused-request-uri-prior-to-auth-completion-succeeds`
    // depends on: a `request_uri` re-presented BEFORE the first authorization
    // completed is still unconsumed and unexpired, so the login page is shown,
    // as that module requires.
    //
    // Only a genuine PAR handle is asked about. A `request` object by value, or
    // a `request_uri` that is not a PAR handle, is a different refusal with its
    // own OIDC Core §3.1.2.6 code, owned by `classify_request_object` in the
    // handler; turning either into `invalid_request` here would lose the code a
    // conformance suite matches on.
    let mut pushed_idp_hint = None;
    let mut pushed_fresh_authentication = false;
    let mut pushed_interaction = false;
    if classify_request_object(q.request.as_deref(), q.request_uri.as_deref()).is_none()
        && let Some(request_uri) = q.request_uri.as_deref()
        && let Err(refusal) = state
            .oauth2
            .par_service
            .peek(
                tenant_id,
                &q.client_id,
                request_uri,
                &browser_bindings(http_req),
            )
            .await
            // G-B — what `peek` hands back: the pushed provider hint, and
            // (#835) whether the pushed request demands a fresh
            // authentication, for the sign-in page this browser is about to
            // be sent to.
            .map(|peeked| {
                pushed_idp_hint = peeked.axiam_idp_hint;
                pushed_fresh_authentication = peeked.fresh_authentication;
                pushed_interaction = peeked.interaction;
            })
    {
        // RFC 6749 §4.1.2.1, answered exactly as the `prompt=none` arm above
        // does: redirected only to a `redirect_uri` this client registered,
        // compared by `any_redirect_uri_matches`, and answered directly
        // otherwise. The pushed copy's `redirect_uri` is not available and
        // must not be — resolving it is the thing that just failed.
        let reported = request_uri_error_for_client(&refusal);
        let reported = reported.as_ref().unwrap_or(&refusal);
        return Err(Box::new(match q.redirect_uri.as_deref() {
            Some(uri) if any_redirect_uri_matches(&client.redirect_uris, uri) => {
                build_error_redirect(
                    uri,
                    reported,
                    q.state.as_deref(),
                    &issuer_config(http_req, state),
                )
            }
            // Rendered for the person, with the wording `ParService` produced.
            // The OIDC code above is what a *relying party* can act on; a page
            // saying `invalid_request_uri` to somebody who did not send the
            // parameter tells them nothing they can use.
            _ => authorize_error_response(http_req, &refusal),
        }));
    }

    // T21.6 — the browser comes back to the endpoint it left. On the
    // deployment-wide path that is `/oauth2/authorize`, exactly as before; on a
    // per-tenant path it is `/t/{tenant_id}/oauth2/authorize`, which is what
    // makes the authorization response the return leg produces carry the tenant
    // issuer in its RFC 9207 `iss` — the issuer the client discovered.
    let authorize_path = authorize_path_of(http_req);
    // H-009 — a request that asks for an interaction is recorded before the
    // browser leaves, and its return leg names the record. Honour lane only,
    // as the parameters themselves are; everything else keeps the plain marker.
    let asks_for_interaction = honour
        && if q.request_uri.is_some() {
            pushed_interaction
        } else {
            authn_params
                .as_ref()
                .is_some_and(AuthnRequestParams::asks_for_interaction)
        };
    let hop = asks_for_interaction.then(NewHop::mint);
    let client_query = client_query_of(http_req);
    let Some(return_to) = axiam_oauth2::login_hop::build_bound_return_to_at(
        &authorize_path,
        &client_query,
        hop.as_ref().map_or("1", NewHop::handle),
    ) else {
        // Nothing safe to come back to. Answer as if the request had been
        // anonymous with no `browser_sso` at all rather than send a browser
        // somewhere on a value that did not validate.
        return Err(Box::new(auth_error.error_response()));
    };
    if !return_to_is_on_this_deployment(state, &return_to, &authorize_path) {
        return Err(Box::new(auth_error.error_response()));
    }

    // A cookie that was presented and did not resolve is stale: this browser
    // believes it is signed in and is not. `reauth` tells the SPA to say so and
    // to authenticate afresh instead of trusting what it already holds, and the
    // dead cookie is removed on the way out so the next attempt starts clean.
    let stale = presented.is_some();
    // W5. The presentation the relying party asked for, on the honour lane and
    // nowhere else: `authn_params` is `None` for every client registered
    // `ignore`, so `Cosmetic::NONE` is what they get and their `/login` URL is
    // byte-identical to the one W3 built. Invariant 4, as a type rather than as
    // a branch somebody has to remember to write.
    //
    // W7 — the tenant default, which W5 deferred for want of a place to
    // configure it. Read only when a bundle arrived at all: a client on the
    // `ignore` lane gets `Cosmetic::NONE` and no settings read, so its
    // `/login` URL is byte-identical to W3's and costs the same.
    let tenant_default = match authn_params.as_ref() {
        Some(_) => tenant_default_locale(state, tenant_id).await,
        None => None,
    };
    let mut cosmetic = authn_params
        .as_ref()
        .map_or(axiam_oauth2::login_hop::Cosmetic::NONE, |params| {
            axiam_oauth2::login_hop::Cosmetic::from_params(params, tenant_default)
        });
    // G-B (#817) — the provider to start with, on **every** lane: the hint is
    // AXIAM's own parameter, not one of the nine `authn_request_params`
    // governs, and it changes nothing that is issued. A client that sends no
    // hint and registered no default does no lookup and gets the URL it got
    // before. Beside a `request_uri` the pushed copy is the hint (RFC 9126
    // §4), and the query string's copy is ignored.
    let raw_hint = if q.request_uri.is_some() {
        pushed_idp_hint.as_deref()
    } else {
        q.axiam_idp_hint.as_deref()
    };
    cosmetic.idp = resolve_login_idp(
        state,
        tenant_id,
        bounded_idp_hint(raw_hint),
        client.default_idp,
    )
    .await;
    // #835 (D-N28, F4-W3-12) — the hop says when the request in force demands
    // a fresh authentication (`prompt` naming `login`, or `max_age=0`), so the
    // sign-in page never starts a provider by itself for it: neither value is
    // forwarded upstream, and a provider that still holds a session would
    // answer with nobody present. The page cannot read this itself — under
    // PAR the values are in the pushed request — so the server, which sees
    // both carriers, marks it. The pushed copy beside a `request_uri`, the
    // query otherwise (RFC 9126 §4), each through the honour lane's parse.
    //
    // Honour lane only, mirroring the server's own decision: off it,
    // `prompt=login` and `max_age` are dropped (`ignore`) or refused on the
    // return leg (`fapi2`), nothing is asserted about the authentication's
    // freshness, and the `/login` URL stays the one W3 built (invariant 4).
    cosmetic.fresh_authentication = honour
        && if q.request_uri.is_some() {
            pushed_fresh_authentication
        } else {
            authn_params
                .as_ref()
                .is_some_and(AuthnRequestParams::demands_fresh_authentication)
        };
    let location =
        axiam_oauth2::login_hop::build_login_redirect_for(&return_to, stale, None, &cosmetic);

    let binding = match hop {
        None => Vec::new(),
        Some(hop) => match hop
            .store(
                state,
                http_req,
                SentAway {
                    tenant_id,
                    client_id: &q.client_id,
                    authorize_path: &authorize_path,
                    query: &client_query,
                    reauthenticate: stale || cosmetic.fresh_authentication,
                },
            )
            .await
        {
            Ok(cookies) => cookies,
            // Without the record the return leg would be refused after the
            // person typed a password. Say so now.
            Err(e) => {
                tracing::error!(error = %e, %tenant_id, "could not record a login hop");
                return Err(Box::new(authorize_error_response(
                    http_req,
                    &OAuth2Error::ServerError("could not record the authorization request".into()),
                )));
            }
        },
    };

    let mut builder = HttpResponse::Found();
    builder
        .append_header((actix_web::http::header::LOCATION, location))
        // The URL carries the whole authorization request; it must not be
        // cached, and it must not travel onward as a referrer.
        .append_header((actix_web::http::header::CACHE_CONTROL, "no-store"))
        .append_header(("Referrer-Policy", "no-referrer"));
    for cookie in binding {
        builder.cookie_0_18(cookie);
    }
    if stale {
        // T23.1.8: the copy this request could have carried — the tenant one on
        // a tenant path, the bare one otherwise — and only that copy. The
        // others may hold a later sign-in into another tenant that is still
        // good where it is scoped.
        builder.cookie_0_18(crate::middleware::csrf::clear_presented_op_session_cookie(
            crate::middleware::tenant_path::binding_of(http_req).map(|b| b.tenant_id),
        ));
    }
    Err(Box::new(builder.finish()))
}

/// G-B (#817) — an `axiam_idp_hint` as `authn_params` bounds it: blank, longer
/// than `MAX_HINT_LEN` or repaired from non-UTF-8 input is no hint at all.
///
/// One parse for both carriers and both arms, so the bound cannot differ
/// between the first leg and an interaction hop.
fn bounded_idp_hint(raw: Option<&str>) -> Option<String> {
    AuthnRequestParams::parse(&RawAuthnParams {
        axiam_idp_hint: raw,
        ..Default::default()
    })
    .idp_hint
}

/// G-B (#817) — which provider the sign-in page starts with, if any.
///
/// The hint, when it names exactly one provider; otherwise the client's
/// `default_idp`, when that still names one; otherwise none. "Names" is
/// decided against **one** list: the request tenant's effective, enabled
/// providers — its own plus the organization's inheritable, unshadowed ones —
/// from the resolver `list_providers_public` uses, so the answer can only ever
/// be a provider that endpoint already shows this tenant's sign-in page.
///
/// # Why a lookup is permissible here when `login_hint` forbids one (T-493)
///
/// `login_hint`'s rule is that nothing looks it up, because a lookup on an
/// account identifier is an enumeration oracle. A provider is not an account,
/// and the list consulted is public for the tenant: whatever a hint could
/// distinguish — exists, enabled, inherited, another tenant's — can already be
/// read from that listing, or is invisible because the hint matches only
/// within it. So the response does not need to stay equal *by construction*;
/// it is equal by the one rule below, which the authorize tests pin byte for
/// byte:
///
/// * a hint that matches nothing (unknown, disabled, not inheritable,
///   shadowed, another tenant's, or a URL) is treated as **no hint**, so the
///   client default then applies exactly as it would have without the hint;
/// * a hint that matches more than one provider (a slug shared by two kinds,
///   or a kind name two providers share) is ambiguous and treated the same
///   way;
/// * a default that no longer matches (its provider was disabled or deleted
///   after registration) is ignored, never an error — the registration was
///   valid when written, and the user still gets a sign-in page;
/// * a datastore failure is ignored too: a sign-in page without a preselected
///   provider is always a correct answer.
///
/// What a hint may be — a UUID, a slug or a branded kind name, in that order —
/// is [`match_idp_hint`]'s rule. Only the matched config's own `id` is
/// returned — a type, never the hint.
///
/// No hint and no default: no read at all, so a request that uses neither
/// costs what it cost before G-B.
async fn resolve_login_idp<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    hint: Option<String>,
    default_idp: Option<Uuid>,
) -> Option<Uuid> {
    if hint.is_none() && default_idp.is_none() {
        return None;
    }
    let organization_id = match state.tenant_repo.get_by_id(tenant_id).await {
        Ok(tenant) => tenant.organization_id,
        Err(e) => {
            tracing::warn!(error = %e, %tenant_id, "could not read the tenant to resolve a sign-in provider; showing the chooser");
            return None;
        }
    };
    let effective = match crate::handlers::federation_login::effective_providers(
        state,
        crate::handlers::federation_login::Workspace {
            organization_id,
            tenant_id,
        },
    )
    .await
    {
        Ok(list) => list,
        Err(e) => {
            tracing::warn!(error = ?e, %tenant_id, "could not list the tenant's providers to resolve a sign-in provider; showing the chooser");
            return None;
        }
    };
    if let Some(hint) = hint.as_deref() {
        let candidates: Vec<IdpHintCandidate<'_>> = effective
            .iter()
            .map(|p| IdpHintCandidate {
                id: p.config.id,
                slug: p.config.provider_slug.as_deref(),
                kind: p.config.provider_kind,
            })
            .collect();
        if let Some(id) = match_idp_hint(&candidates, hint) {
            return Some(id);
        }
    }
    default_idp.filter(|id| effective.iter().any(|p| p.config.id == *id))
}

/// G-B (#817) — what [`match_idp_hint`] needs of one effective provider: the
/// three things a hint may name it by, all of which the public providers
/// listing already shows (`id`, `provider_kind`) or the operator chose to make
/// addressable (`provider_slug`).
#[derive(Debug, Clone, Copy)]
struct IdpHintCandidate<'a> {
    id: Uuid,
    slug: Option<&'a str>,
    kind: axiam_core::models::federation::ProviderKind,
}

/// G-B (#817, D-N24) — the one provider `hint` names among `candidates` (the
/// request tenant's effective, enabled providers), or `None`.
///
/// Three forms, tried in order, and the first form that matches **anything**
/// decides — a later form is never consulted to break an earlier form's tie:
///
/// 1. **An explicit identifier: the UUID, or the `provider_slug`.** A UUID is
///    compared as a UUID, so any spelling `Uuid::parse_str` accepts names the
///    same provider; a slug is compared exactly (slugs are lower-case
///    `[a-z0-9-]` by validation). The two are one tier, unchanged from W3.1:
///    a lower-case hyphenated UUID is also a well-formed slug, so a hint that
///    is one provider's id *and* another's slug is ambiguous and ignored
///    rather than settled by a precedence nobody chose on purpose.
/// 2. **A branded kind name** — `google`, `github`, `facebook`, `apple`,
///    `microsoft`: the `provider_kind` value the public listing carries for
///    each button, compared ASCII case-insensitively. Those names are
///    lower-case canonical on the wire (`ProviderKind::as_str`), so `Google`
///    has exactly one meaning and refusing it would only punish a
///    capitalisation; nothing else is folded (no `-`/`_` swap, no inner
///    whitespace — surrounding whitespace was already trimmed, for every
///    form, by the parameter parse).
///
/// **The slug wins over the kind, including case-folded.** A slug is the
/// operator's explicit choice of a word for one provider; a kind name is a
/// category. If an operator slugged a generic provider `google`, the hint
/// `google` names that provider (tier 1), and so must every spelling of it:
/// a hint that equals any candidate's slug ignoring ASCII case is never read
/// as a kind name. Otherwise `Google` would silently reach the branded Google
/// while `google` reaches the operator's provider — two providers for one
/// word. Such a hint (`Google` beside a slug `google`) matches nothing and is
/// ignored. Only effective providers' slugs count: consulting a disabled
/// provider's slug would let the hint's outcome reveal a provider the public
/// listing does not show (T-493).
///
/// **Ambiguity is no answer**, in either tier: a kind two effective providers
/// share (two tenant Google configs — nothing stops a tenant holding two) is
/// ignored, exactly as a shared slug is. An organization's Google and the
/// tenant's own Google never both count: the tenant's shadows the
/// organization's in `effective_providers`, so the list holds one of them.
///
/// **The generic kinds are not accepted** (`generic_oidc`, `generic_oauth2`,
/// `generic_saml`). They name a protocol family, not a provider: a client's
/// `generic_oidc` would mean whichever OIDC provider a tenant happens to hold
/// alone today, and the day the tenant swaps Okta for Auth0 the same hint
/// would start a sign-in at a provider the client never named. A branded name
/// means the same provider in every tenant. A generic provider is named by
/// its slug or its id.
fn match_idp_hint(candidates: &[IdpHintCandidate<'_>], hint: &str) -> Option<Uuid> {
    fn only(mut ids: impl Iterator<Item = Uuid>) -> Option<Uuid> {
        match (ids.next(), ids.next()) {
            (Some(one), None) => Some(one),
            _ => None,
        }
    }

    let as_id = Uuid::parse_str(hint).ok();
    let explicit = |c: &&IdpHintCandidate<'_>| Some(c.id) == as_id || c.slug == Some(hint);
    if candidates.iter().any(|c| explicit(&c)) {
        return only(candidates.iter().filter(explicit).map(|c| c.id));
    }

    if candidates
        .iter()
        .any(|c| c.slug.is_some_and(|slug| slug.eq_ignore_ascii_case(hint)))
    {
        return None;
    }
    let kind = axiam_core::models::federation::ProviderKind::ALL
        .iter()
        .copied()
        .find(|k| !k.uses_slug() && k.as_str().eq_ignore_ascii_case(hint))?;
    only(candidates.iter().filter(|c| c.kind == kind).map(|c| c.id))
}

/// W7 — the tenant's fallback UI language, for the last step of W5's
/// `ui_locales` chain (plan §4.6's deferral, now picked up).
///
/// W5 shipped `select_ui_locale(requested, tenant_default)` and unit-tested it
/// through all three steps, then passed `None` at both call sites because there
/// was nowhere for an operator to set the value. There is now:
/// `TenantSettingsOverride::default_locale`, on the settings surface every
/// other per-tenant control lives on. This is the one argument those two call
/// sites were waiting for.
///
/// Three ways to get `None`, and all three land on the deployment default
/// (`en`), which is what every deployment did before this wave:
///
/// * the tenant has no preference;
/// * the settings could not be read (a login page is not worth failing over a
///   language);
/// * the stored tag is one this build does not ship. `Locale::from_tag` is an
///   **exact** match rather than an RFC 4647 lookup, deliberately: a stored
///   `fr-CA` means "somebody wrote something this binary does not ship", and
///   answering it with French would be a guess presented as a setting.
async fn tenant_default_locale<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
) -> Option<axiam_oauth2::locale::Locale> {
    let tenant = state.tenant_repo.get_by_id(tenant_id).await.ok()?;
    let settings = axiam_core::repository::SettingsRepository::get_effective_settings(
        &state.settings_repo,
        tenant.organization_id,
        tenant_id,
    )
    .await
    .ok()?;
    let tag = settings.oidc.default_locale?;
    let locale = axiam_oauth2::locale::Locale::from_tag(&tag);
    if locale.is_none() {
        tracing::warn!(
            %tenant_id,
            configured = %tag,
            "this tenant's default_locale is not a locale this build ships; the sign-in page \
             falls back to the deployment default"
        );
    }
    locale
}

/// Whether the tenant's effective settings have the GDPR-sensitive scopes
/// (`address`, `phone`) on. A settings read that fails is "off", logged.
async fn sensitive_scopes_enabled<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
) -> bool {
    // The organization the settings baseline belongs to. Resolved from the
    // tenant rather than taken from the caller's principal, the same way
    // `axiam_auth::lockout` resolves it: the authorization endpoint's
    // principal type carries no `org_id`, and adding one to it would put a
    // field on the hot path for a branch almost no request takes.
    match state.tenant_repo.get_by_id(tenant_id).await {
        Ok(tenant) => match axiam_core::repository::SettingsRepository::get_effective_settings(
            &state.settings_repo,
            tenant.organization_id,
            tenant_id,
        )
        .await
        {
            Ok(settings) => settings.oidc.sensitive_scopes_enabled,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    %tenant_id,
                    "could not read the tenant's effective settings while deciding whether the \
                     address/phone scopes are enabled; treating them as disabled"
                );
                false
            }
        },
        Err(e) => {
            tracing::error!(
                error = %e,
                %tenant_id,
                "could not resolve the organization behind this tenant; treating the \
                 address/phone scopes as disabled"
            );
            false
        }
    }
}

/// W7 / X7 G8 — resolve what this authorization request's GDPR-sensitive
/// scopes have earned, so `AuthorizeService` can decide without a repository.
///
/// Returns `(state, switch_is_off)`. Two values rather than one because they
/// come from two reads and `axiam_oauth2::sensitive::decide` checks them
/// against each other; collapsing them here would be collapsing the check.
///
/// # Costs nothing for a request that asks for nothing
///
/// The first line answers "did this request name `address` or `phone`", which
/// is a scan of a short vector, and returns before either database read. Every
/// client registered today asks for neither — they could not, the scopes were
/// unregistrable — so this function adds one string comparison per scope to
/// every authorization request in every existing deployment and nothing else.
/// That is invariant 4 measured rather than asserted.
///
/// # A read that fails is not a release
///
/// Both reads fail closed and in different directions, which is deliberate:
/// a settings read that fails reports the switch as **off** (refuse), and a
/// consent read that fails reports the consent as **missing** (ask again).
/// Neither answer can release data, and the second is recoverable by the end
/// user rather than terminal.
async fn resolve_sensitive_scopes<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    user_id: Uuid,
    client_id: &str,
    scope: Option<&str>,
) -> (axiam_oauth2::sensitive::Requested, bool) {
    let scopes: Vec<String> = scope
        .unwrap_or("")
        .split_whitespace()
        .map(String::from)
        .collect();
    let wanted = axiam_oauth2::sensitive::requested(&scopes);
    if wanted.is_empty() {
        return (axiam_oauth2::sensitive::Requested::None, false);
    }

    let enabled = sensitive_scopes_enabled(state, tenant_id).await;
    if !enabled {
        return (axiam_oauth2::sensitive::Requested::Disabled, true);
    }

    let consent_type = axiam_oauth2::sensitive::consent_type(client_id);
    let version = axiam_oauth2::sensitive::consent_version(&wanted);
    let consented = match axiam_core::repository::ConsentRepository::list_by_user(
        &state.gdpr.consent_repo,
        tenant_id,
        user_id,
    )
    .await
    {
        Ok(records) => records
            .iter()
            .any(|c| c.consent_type == consent_type && c.version == version),
        Err(e) => {
            tracing::error!(
                error = %e,
                %tenant_id,
                "could not read the end user's consent records; treating the release as \
                 unconsented, which asks again rather than releasing"
            );
            false
        }
    };

    (
        if consented {
            axiam_oauth2::sensitive::Requested::Consented
        } else {
            axiam_oauth2::sensitive::Requested::ConsentMissing
        },
        false,
    )
}

/// T21.4 / D4 — resolve whether this authorization needs the external-client
/// consent hop.
///
/// Returns `NotApplicable` for a client an administrator created, which is
/// every client in most deployments and is the whole of I1 for this gate: the
/// function learns the client's `managed_by` and returns before touching the
/// consent repository.
///
/// # The cost, measured rather than assumed
///
/// Learning `managed_by` is an indexed read by `client_id` — a read
/// `AuthorizeService` repeats for its own validation. It is not avoidable at
/// this boundary: the service owns the client lookup and this handler owns
/// the consent repository, and the decision needs both. Passing a consent
/// repository into the service would put a repository into a crate whose
/// whole design is that it decides and does not fetch (see
/// `crate::sensitive`'s module docs), and returning early from the service so
/// the handler could resolve and re-call would run every validation twice.
///
/// The read was first shipped uncached, on the argument that a
/// browser-interactive endpoint would not feel one more round trip. The
/// 2026-09-18 benchmark A/B refuted that: `oauth2_authorize` lost ~19% of its
/// throughput to it. So the answer now comes from
/// [`crate::client_managed_by_cache`] after the first read — safe because
/// `managed_by` can never change for a `(tenant_id, client_id)`; the module
/// docs give the argument. Only the one field is cached; the service's own
/// read of the client, which validates everything that *can* change, is
/// untouched.
///
/// The **consent** read, which is the more expensive of the two, still
/// happens only for a client that is actually external.
///
/// # Both reads fail closed, in the recoverable direction
///
/// A client that **does not exist** reports `NotApplicable`: the authorization
/// is about to fail anyway inside the service, with the error that names the
/// real problem rather than a consent question about nobody. Any other failure
/// of either read says nothing about the client or the user's answer, and
/// reports the consent as **missing**, which asks rather than proceeding: the
/// same direction `resolve_sensitive_scopes` takes, for the same reason. The
/// service's own read may succeed a moment later, so `NotApplicable` there
/// would have skipped the question for a client that needs it. An
/// administrator's client can thus be sent to the consent page while the
/// database fails; its next request is answered as usual.
async fn resolve_external_consent<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    user_id: Uuid,
    client_id: &str,
    scope: Option<&str>,
) -> axiam_oauth2::external_consent::Requested {
    use axiam_oauth2::external_consent::Requested;

    let managed_by = match state.client_managed_by_cache.get(tenant_id, client_id) {
        Some(managed_by) => managed_by,
        None => {
            let client = match axiam_core::repository::OAuth2ClientRepository::get_by_client_id(
                &state.oauth2_client_repo,
                tenant_id,
                client_id,
            )
            .await
            {
                Ok(client) => client,
                // Not cached: a missing client is never remembered.
                Err(AxiamError::NotFound { .. }) => return Requested::NotApplicable,
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        %tenant_id,
                        "could not read the OAuth2 client; treating the authorization as \
                         unconsented, which asks rather than proceeding"
                    );
                    return Requested::ConsentMissing;
                }
            };
            state
                .client_managed_by_cache
                .insert(tenant_id, client_id, client.managed_by);
            client.managed_by
        }
    };
    if !axiam_oauth2::external_consent::applies_to(managed_by) {
        return Requested::NotApplicable;
    }

    let scopes: Vec<String> = scope
        .unwrap_or("")
        .split_whitespace()
        .map(String::from)
        .collect();
    let consent_type = axiam_oauth2::external_consent::consent_type(client_id);
    let version = axiam_oauth2::external_consent::version(&scopes);

    match axiam_core::repository::ConsentRepository::list_by_user(
        &state.gdpr.consent_repo,
        tenant_id,
        user_id,
    )
    .await
    {
        Ok(records)
            if records
                .iter()
                .any(|c| c.consent_type == consent_type && c.version == version) =>
        {
            Requested::Consented
        }
        Ok(_) => Requested::ConsentMissing,
        Err(e) => {
            tracing::error!(
                error = %e,
                %tenant_id,
                "could not read the end user's consent records for an externally registered \
                 client; treating the client as unconsented, which asks again rather than \
                 letting it act as the user"
            );
            Requested::ConsentMissing
        }
    }
}

/// `GET /oauth2/authorize` -- OAuth2 authorization endpoint.
///
/// A request carrying an access token authorizes as its subject. A request
/// carrying none is answered with a 401 JSON body — unless the client it names
/// is registered `browser_sso`, in which case it is either recognised by its
/// `axiam_op_session` cookie or redirected to the sign-in page and brought back
/// (W3, plan §4.0). See [`resolve_authorize_principal`].
///
/// On success, redirects to `redirect_uri?code=...&state=...`.
/// On error, redirects with `?error=...&error_description=...&state=...`.
#[utoipa::path(
    get,
    path = "/oauth2/authorize",
    tag = "oauth2",
    params(AuthorizeQuery),
    responses(
        (status = 302, description = "Redirect with authorization code, or to \
                                      the sign-in page for a browser_sso client"),
        (status = 400, description = "OAuth2 error", body = OAuth2ErrorResponse),
        (status = 401, description = "No authenticated principal, and the \
                                      client did not opt into the login hop"),
        (status = 429, description = "Rate limit exceeded \
                                      (`AXIAM__RATE_LIMIT__END_SESSION_PER_MIN`, bucket \
                                      `oauth2_authorize`, one allowance shared by this \
                                      route and its `/t/{tenant_id}` mount)"),
    ),
    security(("bearer" = []))
)]
pub async fn authorize<C: Connection + Clone>(
    http_req: HttpRequest,
    maybe_user: MaybeAuthenticatedUser,
    // W3: a `Result` rather than a plain extractor so that the **order** of
    // today's refusals is preserved. `AuthenticatedUser` used to be the first
    // extractor on this handler, so an unauthenticated request with an
    // unparseable query was answered 401 and never reached the body.
    // `MaybeAuthenticatedUser` cannot fail, which would have promoted the query
    // error to first place and turned that 401 into a 400 — a behaviour change
    // for nobody's benefit. Resolving both here keeps the precedence explicit.
    query: Result<web::Query<AuthorizeQuery>, actix_web::Error>,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    use actix_web::ResponseError;

    let q = match query {
        Ok(q) => q.into_inner(),
        Err(query_error) => {
            return match maybe_user.into_result() {
                Err(auth_error) => auth_error.error_response(),
                Ok(_) => query_error.error_response(),
            };
        }
    };

    let user = match resolve_authorize_principal(&state, &http_req, &q, maybe_user).await {
        Ok(principal) => principal,
        Err(response) => return *response,
    };

    // T21.5 — a `client_id` that is a URL may be a client this tenant has
    // never seen. Here, before anything looks the client up, so that everything
    // below acts on an ordinary row: two `starts_with` calls for every
    // authorization request AXIAM has ever served, and a fetch only for a
    // tenant that has enabled the mechanism. It returns nothing and cannot
    // refuse the request — see `crate::cimd`.
    crate::cimd::materialise_if_cimd(&state, &http_req, user.tenant_id, &q.client_id).await;
    // S1 gate B F13. The answer an unknown client gets.
    if crate::cimd::plain_http_not_permitted(&state, user.tenant_id, &q.client_id).await {
        return authorize_error_response(
            &http_req,
            &OAuth2Error::InvalidClient("client not found".into()),
        );
    }

    // X7 G12 (plan §4.10). Classify request objects FIRST, before the PAR
    // branch below: a `request_uri` that is not a PAR handle would otherwise
    // fall into `par_service.consume` and come back as a generic
    // `invalid_request`, losing the code OIDC Core §3.1.2.6 defines and a
    // conformance suite matches on.
    //
    // The marker travels on the `AuthorizeRequest` rather than being answered
    // here so that the client and its `redirect_uri` are validated first: a
    // refusal is redirected only to a URI the client actually registered, and
    // otherwise answered directly.
    let request_object = classify_request_object(q.request.as_deref(), q.request_uri.as_deref());

    // X7.2 — resolved once, for both carriers: the evidence describes the
    // session this request arrives in, which is the same session whether the
    // parameters came inline or through PAR.
    let session_evidence = resolve_session_evidence(&state, user.tenant_id, user.session_id).await;

    // G-5 (D-53 (1)) — what this request's OP session achieved, captured before
    // the evidence moves into the request. `None` without a readable session:
    // nothing is then known about how the user authenticated, so nothing is
    // remembered or told. The return leg that arrives with a new session of the
    // user a step-up was recorded for tells SSF receivers the level changed.
    let session_acr = session_evidence
        .auth_time
        .map(|_| axiam_oauth2::acr::acr_for(&session_evidence.amr));
    // Whether this is a login hop's return leg. The step-up record is consumed
    // only once the authorization service has accepted the request — client,
    // `redirect_uri` and the rest (F4 W4 P23W4-02, T-404) — never on the marker
    // alone, which any page can put on a link.
    let return_leg = axiam_oauth2::login_hop::is_return_leg(q.login_hop.as_deref());
    // H-009 — the first leg this server recorded, if the marker names it. Read
    // here and spent below, once a code exists.
    let hop = crate::login_hop_record::find(
        &state,
        &http_req,
        user.tenant_id,
        &q.client_id,
        &client_query_of(&http_req),
        q.login_hop.as_deref(),
    )
    .await;
    let first_leg = hop.as_ref().map(|hop| hop.first_leg);

    // B5. The pushed copy wins; the query string's copies are IGNORED, not
    // merged and not refused.
    //
    // The distinction is the whole of RFC 9101 §6.3, which RFC 9126 §4 adopts
    // by reference ("build an authorization request as defined in [RFC9101]"):
    //
    //   The authorization server MUST extract the set of authorization request
    //   parameters from the Request Object value. The authorization server MUST
    //   only use the parameters in the Request Object, even if the same
    //   parameter is provided in the query parameter.
    //
    // and §5 says in terms that a client MAY send them duplicated. So a
    // duplicated `response_type`/`redirect_uri`/`scope`/`code_challenge` is a
    // conformant request, and an earlier revision of this handler refused it —
    // which failed every FAPI 2.0 authorization module, since the OIDF suite
    // sends exactly that shape.
    //
    // The security argument the refusal was built on is sound and is satisfied
    // by ignoring rather than refusing: parameter confusion needs the inline
    // value to be *read* by something, and nothing below reads it. Every field
    // of the request comes from `params`, the pushed copy — as `state` and
    // `nonce` already did, for exactly this reason. `client_id` is the one
    // parameter that is still compared rather than ignored, because §6.3
    // requires the two to be identical; `par_service.consume` does that by
    // scoping the handle to the client that pushed it.
    //
    // A refused request object takes the inline branch whatever it carried:
    // there is nothing to consume, and the branch exists only to reach the
    // validation that decides how the refusal is reported.
    let request_uri = match request_object {
        Some(_) => None,
        None => q.request_uri,
    };
    // S2-R3 — the pushed request this one spent, to be stored again if the
    // browser has to be sent to the sign-in or consent page.
    let mut spent_push = None;
    let req = match request_uri {
        Some(request_uri) => {
            let params = match state
                .oauth2
                .par_service
                .consume(
                    user.tenant_id,
                    &q.client_id,
                    &request_uri,
                    &browser_bindings(&http_req),
                )
                .await
            {
                Ok(consumed) => spent_push.insert(consumed).params.clone(),
                // W3 (plan §4.0, F10). A pushed request lives 60 seconds, and
                // one stored again for the way back ten minutes. A user who
                // took longer than that to type a password comes back here to a
                // handle that no longer exists — and telling them
                // `invalid_request: request_uri is unknown, expired, or used`
                // describes a client bug that did not happen. On a return leg,
                // and only there, the recoverable code is used instead: the
                // relying party pushes again and restarts, which is RFC 9126
                // §2.2's own design rather than a workaround for it.
                //
                // Narrow on purpose. Only the "gone" refusal is remapped, only
                // when a marker says this request came back from the login or
                // consent page, so an ordinary authorization request with a dead handle
                // gets exactly the answer it got before this wave.
                Err(e)
                    if (axiam_oauth2::login_hop::is_return_leg(q.login_hop.as_deref())
                        || q.consent_hop.is_some())
                        && axiam_oauth2::par::is_request_uri_gone(&e) =>
                {
                    return authorize_error_response(
                        &http_req,
                        &OAuth2Error::InvalidRequestUri(
                            "the pushed authorization request expired while signing in \
                         or giving consent (a request_uri lives 60 seconds, and ten minutes \
                         for a user who was signed in already); push it again and restart \
                         the authorization request"
                                .into(),
                        ),
                    );
                }
                // Every other `request_uri` refusal — unknown, expired,
                // already used, or issued to a different client — on a request
                // that is NOT a return leg.
                //
                // Reported to the relying party when the request names a
                // `redirect_uri` this client registered, and only then. RFC
                // 6749 §4.1.2.1 permits exactly that and nothing wider: the
                // target is compared against the registration before anything
                // is sent to it, so a browser cannot nominate where a refusal
                // goes. It is the same test the `prompt=none` and
                // `user_declined` arms of `resolve_authorize_principal` make,
                // and the same one the peek makes before the login hop.
                //
                // The pushed copy's own `redirect_uri` is not available and is
                // not what is used: resolving the handle is the thing that just
                // failed. This target comes from the query string and survives
                // only because the registration vouched for it.
                //
                // Why redirect at all, when this endpoint deliberately renders
                // a page for a refusal it cannot attribute: a relying party
                // that is told `invalid_request` can push again and restart,
                // while a person looking at a page can only be asked to go back
                // to the application and try — which is the worse of the two
                // outcomes whenever the better one is available. The page is
                // still what an unregistered or absent `redirect_uri` gets,
                // which is the case `authorize_error_response` was written for.
                //
                // A request with no registered target is answered exactly as
                // before this change, so the three PAR refusal modules that
                // already render a readable page keep doing so.
                Err(e) => {
                    return refuse_to_registered_client(
                        &state,
                        &http_req,
                        user.tenant_id,
                        &q.client_id,
                        q.redirect_uri.as_deref(),
                        q.state.as_deref(),
                        &e,
                    )
                    .await;
                }
            };

            // X7.1 — parsed from the *pushed* copy, never from the query
            // string. `state` and `nonce` already work this way and for the
            // same reason: a parameter the client chose at push time must not
            // be substitutable by the browser that carries the handle.
            let authn_params = AuthnRequestParams::parse(&RawAuthnParams::from(&params));

            // W4 (T1.3) — and this is the other half of that sentence: the
            // query string's copies are not merely ignored, they are grounds
            // to refuse the request on the honour lane. Parsed rather than
            // tested field by field so "an authentication-request parameter
            // arrived" means the same thing here as everywhere else, blank
            // template values included.
            let inline_authn_params_beside_request_uri =
                !AuthnRequestParams::parse(&RawAuthnParams {
                    prompt: q.prompt.as_deref(),
                    max_age: q.max_age.as_deref(),
                    acr_values: q.acr_values.as_deref(),
                    claims: q.claims.as_deref(),
                    id_token_hint: q.id_token_hint.as_deref(),
                    login_hint: q.login_hint.as_deref(),
                    display: q.display.as_deref(),
                    ui_locales: q.ui_locales.as_deref(),
                    claims_locales: q.claims_locales.as_deref(),
                    // Not one of the nine, and not counted by `is_empty`
                    // either way: a query-string copy beside a `request_uri`
                    // is ignored (the pushed copy wins), never refused.
                    axiam_idp_hint: None,
                })
                .is_empty();

            AuthorizeRequest {
                tenant_id: user.tenant_id,
                user_id: user.user_id,
                response_type: params.response_type,
                client_id: q.client_id,
                redirect_uri: params.redirect_uri,
                scope: params.scope,
                // `state` and `nonce` come from the pushed request too: they
                // were the client's to choose at push time, and honouring a
                // query-string copy would let the browser substitute its own.
                state: params.state,
                code_challenge: params.code_challenge,
                code_challenge_method: params.code_challenge_method,
                nonce: params.nonce,
                // B5: the browser session this authorization happens within.
                // It reaches the ID token as `sid`, which is what lets a
                // back-channel logout token name one session rather than the
                // subject's every session.
                session_id: Some(user.session_id),
                via_par: true,
                id_token_hint: decode_authorize_id_token_hint(&state, &authn_params),
                inline_authn_params_beside_request_uri,
                login_hop_return_leg: return_leg,
                first_leg,
                authn_params,
                request_object,
                session_evidence,
                consent_hop_return_leg: q.consent_hop.is_some(),
                // RFC 9449 §10 — from the PUSHED copy, never the query string,
                // for exactly the reason `state` and `nonce` are just above.
                // The PAR endpoint already resolved §10.1's two carriers into
                // one value under client authentication; a query-string
                // `dpop_jkt` here is a browser proposing a key, which is the
                // substitution the binding exists to prevent.
                dpop_jkt: params.dpop_jkt,
                // OIDC Core §5.5 — from the PUSHED copy, like every other
                // parameter beside a `request_uri`.
                requested_userinfo_claims: params
                    .claims
                    .as_deref()
                    .map(axiam_oauth2::claims_request::userinfo_claims)
                    .unwrap_or_default(),
                // RFC 8707 — from the PUSHED copy, like every other parameter
                // beside a `request_uri`. The PAR endpoint already validated
                // it against this client's allow-list under client
                // authentication; a query-string `resource` here is a browser
                // proposing an audience, which is the substitution PAR exists
                // to prevent.
                resource: params.resource,
                // Resolved below, once, for both carriers.
                sensitive_scopes: axiam_oauth2::sensitive::Requested::None,
                sensitive_scopes_switch_is_off: false,
                // T21.4 / D4 — a placeholder, resolved below for the same
                // reason the two above are: both arms produce the same inputs
                // and a copy of the resolution in each is a copy that can
                // drift.
                external_consent: axiam_oauth2::external_consent::Requested::NotApplicable,
            }
        }
        None => {
            let authn_params = AuthnRequestParams::parse(&RawAuthnParams {
                prompt: q.prompt.as_deref(),
                max_age: q.max_age.as_deref(),
                acr_values: q.acr_values.as_deref(),
                claims: q.claims.as_deref(),
                id_token_hint: q.id_token_hint.as_deref(),
                login_hint: q.login_hint.as_deref(),
                display: q.display.as_deref(),
                ui_locales: q.ui_locales.as_deref(),
                claims_locales: q.claims_locales.as_deref(),
                axiam_idp_hint: q.axiam_idp_hint.as_deref(),
            });
            // Cloned into the scrutinee so the else-arm can still read
            // `q.redirect_uri`: a `let`-else MOVES what it destructures, and
            // the arm's whole job is to decide whether that URI is one this
            // server may redirect an error to. Two small `Option<String>`
            // clones on a request that is about to be refused.
            let (Some(response_type), Some(redirect_uri)) =
                (q.response_type.clone(), q.redirect_uri.clone())
            else {
                // Which of the two is missing decides how the error travels,
                // and until this wave it did not: both were answered with a
                // JSON body in the browser's window.
                //
                // RFC 6749 §4.1.2.1 draws the line at whether the server can
                // trust where it would be sending the browser. It MUST NOT
                // redirect when the `redirect_uri` is missing or does not match
                // a registered one — that is the open-redirect case, and a JSON
                // body is the right answer. But when `client_id` names a real
                // client and the `redirect_uri` is one it registered, the error
                // MUST be delivered by redirecting, with `state` echoed, so the
                // relying party learns what happened instead of the end user
                // reading a machine-readable body they cannot act on.
                //
                // Found by the OpenID Foundation suite:
                // `oidcc-response-type-missing` sends a valid client and a
                // registered `redirect_uri` with no `response_type`, waited for
                // a redirect that never came, and stalled the whole plan.
                // `user.tenant_id`, NOT `q.tenant_id`. The query parameter is
                // ignored on this arm for the reason stated where the principal
                // was resolved: the tenant a token was minted for is the tenant
                // it acts in, and letting a query parameter move it would be a
                // tenant-crossing primitive handed to whoever holds the
                // browser. Reintroducing it here — on a lookup that decides
                // where a browser gets redirected — would be the worst place to
                // reintroduce it.
                let redirect_target = match &q.redirect_uri {
                    Some(candidate) => state
                        .oauth2_client_repo
                        .get_by_client_id(user.tenant_id, &q.client_id)
                        .await
                        .ok()
                        .filter(|client| any_redirect_uri_matches(&client.redirect_uris, candidate))
                        .map(|_| candidate.clone()),
                    None => None,
                };

                // A refused request object with no inline redirect_uri cannot
                // be reported by redirecting — there is no validated URI to
                // redirect to — so it is answered directly, with its own code
                // rather than the generic complaint about missing parameters.
                let error = match request_object {
                    Some(object) => object.into_error(),
                    None => OAuth2Error::InvalidRequest(
                        "response_type is required unless request_uri is used".into(),
                    ),
                };

                return match redirect_target {
                    Some(uri) => build_error_redirect(
                        &uri,
                        &error,
                        q.state.as_deref(),
                        &issuer_config(&http_req, &state),
                    ),
                    None => authorize_error_response(&http_req, &error),
                };
            };
            AuthorizeRequest {
                tenant_id: user.tenant_id,
                user_id: user.user_id,
                response_type,
                client_id: q.client_id,
                redirect_uri,
                scope: q.scope,
                state: q.state,
                code_challenge: q.code_challenge,
                code_challenge_method: q.code_challenge_method,
                nonce: q.nonce,
                session_id: Some(user.session_id),
                via_par: false,
                id_token_hint: decode_authorize_id_token_hint(&state, &authn_params),
                // Not a pushed request: there is no second copy to conflict
                // with.
                inline_authn_params_beside_request_uri: false,
                login_hop_return_leg: return_leg,
                first_leg,
                authn_params,
                request_object,
                session_evidence,
                consent_hop_return_leg: q.consent_hop.is_some(),
                // RFC 9449 §10, Figure 25 — the parameter on a plain
                // authorization request. Taken at face value: it is only a
                // *commitment*, and the client makes the commitment harder to
                // meet, never easier. A caller who pins a key they do not hold
                // has locked themselves out of their own code and nobody else.
                dpop_jkt: q.dpop_jkt,
                // OIDC Core §5.5, from the query string. Parsed rather than
                // trusted: `userinfo_claims` filters to the claims AXIAM will
                // release on a request alone, so a client naming
                // `phone_number` here gets what it would have got before —
                // nothing, unless the consent ceremony ran.
                requested_userinfo_claims: q
                    .claims
                    .as_deref()
                    .map(axiam_oauth2::claims_request::userinfo_claims)
                    .unwrap_or_default(),
                // RFC 8707 §2, from the query string. Validated by the
                // authorization service against this client's
                // `allowed_resources`, after the `redirect_uri` is known good,
                // so an `invalid_target` redirects to a URI the client
                // registered rather than rendering at AXIAM's own origin.
                resource: q.resource.clone(),
                // Resolved below, once, for both carriers.
                sensitive_scopes: axiam_oauth2::sensitive::Requested::None,
                sensitive_scopes_switch_is_off: false,
                // T21.4 / D4 — a placeholder, resolved below for the same
                // reason the two above are: both arms produce the same inputs
                // and a copy of the resolution in each is a copy that can
                // drift.
                external_consent: axiam_oauth2::external_consent::Requested::NotApplicable,
            }
        }
    };

    // W7 — resolved here rather than inside either arm above because both
    // arms produce the same three inputs (client, scope, subject) and a copy
    // of this in each is a copy that can drift. It is also the first point at
    // which the *resolved* scope is known: a pushed request's scope comes from
    // the pushed copy, never from the query string.
    let mut req = req;
    (req.sensitive_scopes, req.sensitive_scopes_switch_is_off) = resolve_sensitive_scopes(
        &state,
        user.tenant_id,
        user.user_id,
        &req.client_id,
        req.scope.as_deref(),
    )
    .await;
    // T21.4 / D4 — resolved beside W7's, from the same three inputs, and for
    // the same reason it is resolved here rather than in either arm above.
    req.external_consent = resolve_external_consent(
        &state,
        user.tenant_id,
        user.user_id,
        &req.client_id,
        req.scope.as_deref(),
    )
    .await;
    let req = req;

    // Captured before `req` moves: the error path needs the *resolved*
    // redirect_uri and state, which for a PAR request came from the pushed
    // parameters rather than the query string.
    let resolved_redirect_uri = req.redirect_uri.clone();
    let resolved_state = req.state.clone();
    let authorized_client_id = req.client_id.clone();

    // W4 — was this a `prompt=none` request? Captured before `req` moves so
    // the audit rows below can name the outcome of a silent authorization
    // (plan §4.2, "Threats and what remains"): the one-bit login-status oracle
    // `prompt=none` inherently gives a registered relying party is accepted,
    // and made visible.
    let silent = req
        .authn_params
        .prompt
        .contains(&axiam_oauth2::authn_params::Prompt::None);

    // W5 — the presentation the sign-in page will be asked for, if it is
    // shown. Captured before `req` moves, from the bundle whichever carrier
    // delivered it, and used **only** inside the interaction arm below.
    //
    // There is no honour-lane condition here, and W7 is why it now needs
    // saying rather than assuming. W4 produced `AuthorizeOutcome::Interact` at
    // exactly one place — step 6b, inside `if fapi::honours_authn_params` — so
    // a client on the `ignore` lane could not reach the arm that reads this.
    // W7 added a second producer, step 6c's consent gate, which is *not*
    // lane-conditional: the tenant switch and the consent record decide it,
    // not the client's `authn_request_params`.
    //
    // That is still invariant 4, and for a reason stronger than a lane check:
    // reaching step 6c at all requires the request to carry `address` or
    // `phone`, and requires the client to have them registered. No client in
    // any existing deployment does — the scopes were unregistrable before this
    // wave, which is the whole of I4 for G8. A client that has them was
    // registered after W7 shipped, by an operator who turned the tenant switch
    // on to do it.
    //
    // `build_interaction_redirect` then decides which page and which of these
    // values it may carry; `login_hint` reaches the consent page from neither
    // lane.
    //
    // Assembled here rather than inside `honour::evaluate` because the cosmetic
    // four decide no `Outcome` — see that module's "W5's cosmetic four are not
    // here".
    //
    // W7 supplies the tenant default W5 left as `None`, and reads it only when
    // the request carried a bundle: an empty bundle selects nothing whatever
    // the tenant prefers, so the read would be a database round trip on every
    // authorization request in the deployment to reach the same answer.
    let cosmetic_owned = {
        let tenant_default = if req.authn_params.is_empty() {
            None
        } else {
            tenant_default_locale(&state, user.tenant_id).await
        };
        let c = axiam_oauth2::login_hop::Cosmetic::from_params(&req.authn_params, tenant_default);
        (c.login_hint.map(str::to_owned), c.display, c.ui_locale)
    };
    // G-B (#817) — the provider hint, from whichever carrier delivered the
    // request (the pushed copy for PAR), for a sign-in hop below. Resolved
    // only if one is built: with a live session and no interaction there is
    // no sign-in page, and the hint is moot.
    let idp_hint = req.authn_params.idp_hint.clone();
    // H-009 — captured before `req` moves: whether a sign-in hop below needs a
    // record, and whether the one this request came back with is to be spent.
    let asks_for_interaction = req.authn_params.asks_for_interaction();

    // T21.6 — see `resolve_authorize_principal`'s use of the same value: an
    // interaction hop comes back to the endpoint the request arrived at.
    let authorize_path = authorize_path_of(&http_req);

    let mut authorized = state.oauth2.authorize_service.authorize(req).await;
    // H-009 — one record, one code. Spent when a code exists and before it is
    // disclosed: of two return legs with one record the loser's code never
    // leaves the server. A consent hop in between issues no code, so the record
    // is still there for the leg that follows it.
    let spent_hop = hop.as_ref().filter(|_| {
        asks_for_interaction
            && matches!(
                authorized,
                Ok(axiam_oauth2::authorize::AuthorizeOutcome::Code(_))
            )
    });
    if let Some(hop) = spent_hop {
        match hop.consume(&state, user.tenant_id).await {
            Ok(true) => {}
            Ok(false) => {
                authorized = Err(OAuth2Error::LoginRequired(
                    "the sign-in this authorization request came back from has already been used"
                        .into(),
                ));
            }
            Err(e) => {
                tracing::error!(error = %e, "could not spend a login hop's record");
                authorized = Err(OAuth2Error::ServerError(
                    "could not complete the authorization request".into(),
                ));
            }
        }
    }
    // G-5 (D-53 (1)), after the request is known to be a valid one: the return
    // leg of a step-up tells SSF receivers the level changed. A request the
    // service refused consumes nothing (F4 W4 P23W4-02).
    if return_leg && authorized.is_ok() {
        ssf_step_up_return_leg(
            &state,
            user.tenant_id,
            user.user_id,
            user.session_id,
            session_acr,
        )
        .await;
    }
    let outcome = match authorized {
        Ok(axiam_oauth2::authorize::AuthorizeOutcome::Interact(interaction)) => {
            // W4 — the honour lane asked for an interaction. It rides W3's
            // login hop: same `return_to`, same validation on both sides, same
            // marker, so the chain is still bounded at one redirect.
            //
            // `reauth` is set for every reason the *honour lane* interacts —
            // `prompt=login`, a `max_age` this session cannot satisfy, a
            // step-up, an `id_token_hint` naming somebody else — because each
            // is a reason not to trust what the browser already holds; a
            // sign-in page that silently reused the current session would
            // return the same unsatisfying session and the loop guard would
            // have to catch it.
            //
            // W7 adds the one reason that is not: a consent question. The end
            // user is signed in, and what is missing is their answer, not
            // their password. `Reason::requires_reauthentication` is where
            // that distinction lives, so the two callers of this redirect
            // cannot come to disagree about it.
            tracing::debug!(
                client_id = %authorized_client_id,
                reason = ?interaction.reason,
                required_acr = ?interaction.required_acr,
                "an authorization request on the honour lane needs an interaction"
            );
            // G-5 (D-53 (1)): a step-up sends the user to raise the level of a
            // session they hold. Remember which session and level, server-side,
            // so the return leg can tell receivers the level changed.
            if interaction.reason == axiam_oauth2::honour::Reason::AcrUnsatisfied
                && let Some(acr) = session_acr
            {
                ssf_step_up_begin(&state, user.tenant_id, user.user_id, user.session_id, acr).await;
            }
            // W7 — a consent hop marks its own return leg. Same `return_to`
            // machinery, same validation on both sides, one more marker; see
            // `login_hop::CONSENT_HOP_MARKER` for why sharing the login one
            // would answer the consent question with the login hop's evidence.
            // T23.1.8: the query as the client sent it — see `client_query_of`.
            let client_query = client_query_of(&http_req);
            // H-009 — recorded exactly as on the anonymous first leg.
            let new_hop = (asks_for_interaction && interaction.reason.requires_reauthentication())
                .then(NewHop::mint);
            // S2-R3 — a pushed request is spent by now. The browser leaves with
            // a new `request_uri` for the same request, which only it can use.
            let (client_query, binding) = match spent_push {
                None => (client_query, Vec::new()),
                Some(spent) => {
                    let scope = (!interaction.reason.requires_reauthentication())
                        .then(|| spent.params.scope.clone())
                        .flatten();
                    match resume_pushed(
                        &state,
                        &http_req,
                        &SentAway {
                            tenant_id: user.tenant_id,
                            client_id: &authorized_client_id,
                            authorize_path: &authorize_path,
                            query: &client_query,
                            reauthenticate: true,
                        },
                        spent,
                        scope.as_deref(),
                        new_hop.as_ref(),
                        hop.as_ref(),
                    )
                    .await
                    {
                        Ok(resumed) => (resumed.query, resumed.cookies),
                        Err(e) => {
                            return build_error_redirect(
                                &resolved_redirect_uri,
                                &e,
                                resolved_state.as_deref(),
                                &issuer_config(&http_req, &state),
                            );
                        }
                    }
                }
            };
            let built = if interaction.reason.requires_reauthentication() {
                axiam_oauth2::login_hop::build_bound_return_to_at(
                    &authorize_path,
                    &client_query,
                    new_hop.as_ref().map_or("1", NewHop::handle),
                )
            } else {
                axiam_oauth2::login_hop::build_consent_return_to_at(&authorize_path, &client_query)
            };
            let Some(return_to) = built else {
                // Nothing safe to come back to, so there is nothing to send
                // the browser away for. The relying party is told what is
                // missing instead.
                return build_error_redirect(
                    &resolved_redirect_uri,
                    &OAuth2Error::LoginRequired(
                        "this authorization request needs the end user to authenticate, and \
                         could not be resumed after a sign-in"
                            .into(),
                    ),
                    resolved_state.as_deref(),
                    &issuer_config(&http_req, &state),
                );
            };
            if !return_to_is_on_this_deployment(&state, &return_to, &authorize_path) {
                return build_error_redirect(
                    &resolved_redirect_uri,
                    &OAuth2Error::LoginRequired(
                        "this authorization request needs the end user to authenticate, and \
                         could not be resumed after a sign-in"
                            .into(),
                    ),
                    resolved_state.as_deref(),
                    &issuer_config(&http_req, &state),
                );
            }
            let (login_hint, display, ui_locale) = &cosmetic_owned;
            // G-B (#817) — a re-authentication hop is a sign-in page too, so
            // the hint (or the client's default) applies there exactly as on
            // the first leg. The consent page starts no sign-in and is not
            // asked: `build_interaction_redirect` drops `idp` for it anyway,
            // and skipping the lookup keeps that arm's cost unchanged.
            let idp = if interaction.reason.requires_reauthentication() {
                let default_idp = state
                    .oauth2_client_repo
                    .get_by_client_id(user.tenant_id, &authorized_client_id)
                    .await
                    .ok()
                    .and_then(|c| c.default_idp);
                resolve_login_idp(&state, user.tenant_id, idp_hint, default_idp).await
            } else {
                None
            };
            let cosmetic = axiam_oauth2::login_hop::Cosmetic {
                login_hint: login_hint.as_deref(),
                display: *display,
                ui_locale: *ui_locale,
                idp,
                // #835 — first leg only: this hop already says `reauth=1` for
                // every reason it sends a browser to sign in.
                fresh_authentication: false,
            };
            let location = axiam_oauth2::login_hop::build_interaction_redirect(
                &return_to,
                interaction.reason,
                interaction.required_acr,
                &cosmetic,
            );
            let mut builder = HttpResponse::Found();
            builder
                .append_header((actix_web::http::header::LOCATION, location))
                .append_header((actix_web::http::header::CACHE_CONTROL, "no-store"))
                .append_header(("Referrer-Policy", "no-referrer"));
            for cookie in binding {
                builder.cookie_0_18(cookie);
            }
            if let Some(hop) = new_hop {
                // This session is not trusted for the request, so only a later
                // authentication will do.
                match hop
                    .store(
                        &state,
                        &http_req,
                        SentAway {
                            tenant_id: user.tenant_id,
                            client_id: &authorized_client_id,
                            authorize_path: &authorize_path,
                            query: &client_query,
                            reauthenticate: true,
                        },
                    )
                    .await
                {
                    Ok(cookies) => {
                        for cookie in cookies {
                            builder.cookie_0_18(cookie);
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "could not record a login hop");
                        return build_error_redirect(
                            &resolved_redirect_uri,
                            &OAuth2Error::ServerError(
                                "could not record the authorization request".into(),
                            ),
                            resolved_state.as_deref(),
                            &issuer_config(&http_req, &state),
                        );
                    }
                }
            }
            return builder.finish();
        }
        other => other.map(|o| match o {
            axiam_oauth2::authorize::AuthorizeOutcome::Code(resp) => resp,
            axiam_oauth2::authorize::AuthorizeOutcome::Interact(_) => {
                unreachable!("the interaction arm returned above")
            }
        }),
    };

    if silent {
        audit_prompt_none(
            &state,
            &http_req,
            user.tenant_id,
            &authorized_client_id,
            outcome.as_ref().err(),
        )
        .await;
    }

    match outcome {
        Ok(resp) => {
            // B5: the client has just joined this session. Recorded here —
            // the moment a code is issued — because that is when
            // participation becomes true, and back-channel logout iterates
            // exactly these rows. A failure is logged and swallowed: losing a
            // logout notification is bad, but failing the login that would
            // have created the session is worse.
            if let Err(e) = state
                .oauth2
                .session_client_repo
                .record(axiam_core::models::oauth2_client::CreateSessionClient {
                    tenant_id: user.tenant_id,
                    session_id: user.session_id,
                    client_id: authorized_client_id.clone(),
                    user_id: user.user_id,
                })
                .await
            {
                tracing::warn!(
                    error = %e,
                    "could not record session participation; back-channel \
                     logout will not reach this client"
                );
            }

            match url::Url::parse(&resp.redirect_uri) {
                Ok(mut url) => {
                    url.query_pairs_mut().append_pair("code", &resp.code);
                    if let Some(ref state) = resp.state {
                        url.query_pairs_mut().append_pair("state", state);
                    }
                    append_issuer(&mut url, &issuer_config(&http_req, &state));
                    let mut builder = HttpResponse::Found();
                    builder.append_header(("Location", url.to_string()));
                    if let Some(bound) = spent_push
                        .as_ref()
                        .and_then(|pushed| pushed.browser_binding_hash.as_deref())
                    {
                        for cookie in clear_binding(&http_req, bound, &authorize_path) {
                            builder.cookie_0_18(cookie);
                        }
                    }
                    if let Some(hop) = spent_hop {
                        builder.cookie_0_18(hop.clear_cookie(&authorize_path));
                    }
                    builder.finish()
                }
                Err(_) => {
                    // Never leak the authorization code to an
                    // unknown host.
                    HttpResponse::InternalServerError().json(OAuth2ErrorResponse {
                        error: "server_error".into(),
                        error_description: "invalid redirect_uri in \
                                 authorization response"
                            .into(),
                    })
                }
            }
        }
        Err(e) => {
            // Per RFC 6749: only redirect when the redirect_uri has
            // been validated. For InvalidClient / redirect_uri
            // errors, return a direct HTTP error instead.
            match &e {
                // B5: `ParRequired` is raised BEFORE redirect_uri validation,
                // and the URI arrived by the very channel the setting forbids.
                // It is therefore matched against the registration here, and
                // only a registered one is redirected to.
                OAuth2Error::ParRequired(_) => {
                    refuse_to_registered_client(
                        &state,
                        &http_req,
                        user.tenant_id,
                        &authorized_client_id,
                        Some(&resolved_redirect_uri),
                        resolved_state.as_deref(),
                        &e,
                    )
                    .await
                }
                OAuth2Error::InvalidClient(_)
                | OAuth2Error::InvalidRedirectUri(_)
                | OAuth2Error::UnvalidatedServerError(_) => authorize_error_response(&http_req, &e),
                _ => {
                    // These errors occur after client+redirect_uri
                    // were validated — safe to redirect.
                    build_error_redirect(
                        &resolved_redirect_uri,
                        &e,
                        resolved_state.as_deref(),
                        &issuer_config(&http_req, &state),
                    )
                }
            }
        }
    }
}

/// The body of `POST /oauth2/token`: the declared parameters, and
/// `axiam_client_ip` apart from them (H-149).
///
/// Apart, because a repeated declared parameter refuses the body before the
/// grant is known. Here the token-exchange grant alone reads it, after client
/// authentication, and every other grant ignores it however often it is sent.
#[derive(Debug, Deserialize)]
pub struct TokenForm {
    #[serde(flatten)]
    request: TokenRequest,
    #[serde(flatten)]
    client_ip: StatedClientIp,
}

/// The values of `axiam_client_ip` in a token request, oldest first.
#[derive(Debug, Default)]
struct StatedClientIp(Vec<String>);

impl StatedClientIp {
    fn read(
        &self,
    ) -> Result<Option<axiam_oauth2::token_exchange::UnverifiedClientIp>, OAuth2Error> {
        use axiam_oauth2::token_exchange::UnverifiedClientIp;
        match self.0.as_slice() {
            [] => Ok(None),
            [stated] => UnverifiedClientIp::parse(stated).map(Some),
            _ => Err(UnverifiedClientIp::invalid()),
        }
    }
}

impl<'de> Deserialize<'de> for StatedClientIp {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Parameters;
        impl<'de> serde::de::Visitor<'de> for Parameters {
            type Value = StatedClientIp;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("form parameters")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut stated = StatedClientIp::default();
                while let Some(name) = map.next_key::<String>()? {
                    if name == axiam_oauth2::token_exchange::CLIENT_IP_PARAMETER {
                        stated.0.push(map.next_value()?);
                    } else {
                        map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(stated)
            }
        }
        deserializer.deserialize_map(Parameters)
    }
}

/// `POST /oauth2/token` -- OAuth2 token endpoint.
///
/// Accepts form-encoded body per RFC 6749. Supports authorization_code,
/// client_credentials, and refresh_token grant types. The `tenant_id` is
/// passed as a query parameter since the token endpoint is unauthenticated
/// (the client is authenticating itself here).
///
/// Also serves the native sign-in grant
/// `urn:axiam:params:oauth:grant-type:provider-id-token`, which signs a user
/// in with an ID token a mobile or desktop app obtained from a federated OIDC
/// provider's native SDK. Parameters: `provider` (federation config UUID or
/// provider slug), `id_token`, `nonce` (the raw nonce; the provider's SDK was
/// given its SHA-256 hex, in either case, which the ID token's `nonce` claim
/// must equal), and optional `scope` and `resource`. Every refusal of the provider token is
/// `invalid_grant` ("the provider ID token is not acceptable"); the grant is
/// rate limited per tenant and client address (`rate_limit_exceeded`). This
/// is not token exchange (RFC 8693).
///
/// The token-exchange grant (RFC 8693) also takes `axiam_client_ip`: the end
/// user's IPv4 or IPv6 address as the calling backend saw it. It is recorded as
/// `client_ip_unverified` in audit and reactor events, and no decision uses it.
/// A malformed or repeated value is `invalid_request`; other grants ignore the
/// parameter.
#[utoipa::path(
    post,
    path = "/oauth2/token",
    tag = "oauth2",
    params(TenantQuery),
    request_body(
        content_type = "application/x-www-form-urlencoded",
        content = TokenRequest,
    ),
    responses(
        (status = 200, description = "Token response",
         body = TokenResponse),
        (status = 400, description = "OAuth2 error",
         body = OAuth2ErrorResponse),
        (status = 401, description = "`invalid_client`: client authentication failed; carries a `WWW-Authenticate` challenge",
         body = OAuth2ErrorResponse),
        (status = 429, description = "`rate_limit_exceeded` from the route limiters and from the provider-id-token grant (with `Retry-After`), or `slow_down` on the uma-ticket and token-exchange grants",
         body = OAuth2ErrorResponse),
        (status = 500, description = "`server_error`: an internal failure; the body always carries `error_description`",
         body = OAuth2ErrorResponse),
    ),
)]
pub async fn token<C: Connection + Clone>(
    req: HttpRequest,
    tenant_query: web::Query<TenantQuery>,
    form: web::Form<TokenForm>,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    // W8 / RFC 6749 §5.2 — the challenge is decided from the request,
    // before the handler runs, and applied to whatever 401 it produces.
    let challenge = client_auth_challenge(&req);
    with_client_auth_challenge(token_inner(req, tenant_query, form, state).await, challenge)
}

/// The token endpoint proper. Split from [`token`] only so that the RFC 6749
/// §5.2 challenge is applied to every one of its exits.
async fn token_inner<C: Connection + Clone>(
    req: HttpRequest,
    tenant_query: web::Query<TenantQuery>,
    form: web::Form<TokenForm>,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    let tenant_id = tenant_query.into_inner().tenant_id;

    let TokenForm {
        request: form,
        client_ip: stated_client_ip,
    } = form.into_inner();
    // I5: keep the grant type for the stage-timing event below. The token
    // service moves `form`, so copy the (short) discriminator first.
    let grant_type = form.grant_type.clone();
    // §17.2 residual 3: same reason, for the failed-client-auth audit event
    // below. Never the secret — only the client id, which is the caller's own
    // input and is what an operator needs to correlate an attack.
    let attempted_client_id = form.client_id.clone();
    let started = std::time::Instant::now();

    // T21.5 — before client authentication, for the reason the authorize
    // endpoint calls it before the client lookup: what follows must act on an
    // ordinary row. Every grant, the device-code grant included since #635.
    if let Some(client_id) = form.client_id.as_deref() {
        crate::cimd::materialise_if_cimd(&state, &req, tenant_id, client_id).await;
    }

    // SEC-096: ONE context construction and ONE DPoP verification, ahead of
    // every grant that authenticates a client. Before this, the
    // token-exchange and uma-ticket grants each `return`ed above this point,
    // so a DPoP proof on those requests was never verified, never recorded as
    // single-use, and never available to the binding decision — which meant a
    // client holding a `cnf`-bound token could exchange it for a plain bearer
    // one, and a `fapi2` client could obtain an unconstrained token from a
    // grant `fapi::enforce_token_request` never saw.
    //
    // #635 (R101W3-01): the device-code grant used to be dispatched above this
    // line, on the reading that RFC 8628 authenticates no client. That holds
    // for a public client only, and it left a confidential, sender-constrained
    // or `fapi2` client's device grant redeemable by anyone holding the device
    // code, as an unbound bearer token. It is now dispatched below, with the
    // CIBA grant, and authenticates its client like every other grant.
    let ctx = match token_request_context(&req) {
        Ok(ctx) => ctx.with_assertion_from(&form),
        Err(response) => return *response,
    };
    // S1 gate B F13. Before every grant, refresh included, so a refusal spends
    // nothing; on the id the request resolves to, which the body need not name.
    if let Ok(client_id) = axiam_oauth2::token::resolve_client_id(form.client_id.as_deref(), &ctx)
        && crate::cimd::plain_http_not_permitted(&state, tenant_id, client_id).await
    {
        return build_oauth2_error_response(&OAuth2Error::InvalidClient(
            axiam_oauth2::token::CLIENT_AUTH_FAILED.into(),
        ));
    }
    let ctx = match dpop_from_request(&req, &state, tenant_id, ctx).await {
        Ok(ctx) => ctx,
        Err(response) => return *response,
    };

    // There is deliberately no second, per-`(client_id, address)` bucket for a
    // request that carries no client credential (#685, D-3). T21.2 added one
    // and R110W3-01 re-keyed it; with the route's limiters selecting the same
    // address from the same `token_per_min`, it could only refuse a request
    // the route had already admitted, never before it — a backstop that added
    // no refusal of its own and a second `429` (`slow_down`) a public client
    // had to tell apart from the device grant's own. A credential-less flood
    // from one address meets the route's `rate_limit_exceeded` first; the
    // device poll's `slow_down` is the poll-interval answer alone
    // (`poll_device_grant`).

    // B3 / RFC 8693. Like the device grant, its own service behind one match
    // arm. The exchanging client must be confidential — it is a service, not
    // a television, and an exchange is precisely the operation that should be
    // attributable.
    if grant_type == TOKEN_EXCHANGE_GRANT_TYPE {
        // SEC-093: the transport context travels with the grant, so a client
        // registered for `tls_client_auth` / `private_key_jwt` is
        // authenticated by the credential its registration names rather than
        // by the secret it was also, unavoidably, issued.
        return handle_token_exchange(&req, tenant_id, form, &stated_client_ip, &state, &ctx).await;
    }

    // G-A (W2.3) — native sign-in with a provider ID token. Its own arm for
    // the reason the token exchange has one: the grant's collaborators (the
    // OIDC federation service, the replay store, the consent records) are the
    // REST layer's, and the audit record is written here.
    if grant_type == PROVIDER_ID_TOKEN_GRANT_TYPE {
        return handle_provider_id_token(&req, tenant_id, form, &state, &ctx).await;
    }

    // X2 / UMA 2.0 §3.3.1. Third grant dispatched here for the same structural
    // reason as the other two: the body is deserialized once, so the grant is
    // only knowable after `grant_type` has been read out of it.
    if grant_type == UMA_TICKET_GRANT_TYPE {
        // The authz checker is pulled from the request here rather than taken
        // as a handler parameter on purpose. `/oauth2/token` serves five
        // grants, and only this one evaluates anything against the RBAC
        // engine; making it an extractor would make the checker a hard
        // requirement of the whole endpoint, so a deployment (or a test
        // harness) that never uses UMA would start answering 500 to ordinary
        // token requests because of a dependency none of them use.
        let Some(authz) = req.app_data::<crate::authz::AuthzData>().cloned() else {
            return build_oauth2_error_response(&OAuth2Error::ServerError(
                "the uma-ticket grant requires an authorization checker".into(),
            ));
        };
        // SEC-093, as for the token-exchange grant above.
        return handle_uma_ticket(&req, tenant_id, form, &state, &authz, &ctx).await;
    }

    // G-7 / CIBA Core §10.1. Dispatched here, after the shared context and the
    // DPoP verification, so the CIBA grant is
    // counted by every limiter this endpoint has (the route's governor and
    // shared counter included) and its client-authentication failures reach
    // the same `oauth2.client_auth_failed` audit below — the Keycloak 26.7.x
    // lesson is a limiter or a lockout that forgets one grant. It shares the
    // rest of this arm with the three grants `exchange` serves.
    let result = if grant_type == CIBA_GRANT_TYPE {
        state
            .oauth2
            .token_service
            .exchange_ciba(tenant_id, form, &ctx, state.oauth2.ciba_service.requests())
            .await
    } else if grant_type == DEVICE_CODE_GRANT_TYPE {
        // B2 / RFC 8628 §3.4, behind the same limiters and the same
        // client-authentication audit as the CIBA grant (#635). The normal
        // answers of a device's poll — `authorization_pending`, `slow_down` —
        // are errors on the wire and reach `build_oauth2_error_response`
        // below without being logged or audited as failures.
        poll_device_grant(&state, tenant_id, form, &ctx).await
    } else {
        state
            .oauth2
            .token_service
            .exchange(tenant_id, form, &ctx)
            .await
    };
    match result {
        Ok(resp) => {
            let exchange_us = started.elapsed().as_micros() as u64;

            // I5: serialize explicitly rather than via `.json()` so the
            // serialization cost and the exact response body size are
            // observable. Body size is the load-bearing number for the
            // Nagle/delayed-ACK hypothesis behind the TLS client-credentials
            // plateau: the pathology only fires when a response reaches the
            // socket as a full segment plus a small trailing fragment, so run 5
            // needs to know where this body sits relative to the path MSS
            // (1448 bytes on a standard 1500-byte-MTU docker veth) once TLS
            // record and HTTP/2 frame overhead are added.
            let t_serialize = std::time::Instant::now();
            let body = match serde_json::to_vec(&resp) {
                Ok(body) => body,
                Err(e) => {
                    tracing::error!(error = %e, "failed to serialize token response");
                    return HttpResponse::InternalServerError().finish();
                }
            };
            let serialize_us = t_serialize.elapsed().as_micros() as u64;

            tracing::debug!(
                target: "axiam::perf",
                stage = "oauth2.token_endpoint",
                %grant_type,
                exchange_us,
                serialize_us,
                response_body_bytes = body.len(),
                handler_total_us = started.elapsed().as_micros() as u64,
                "token endpoint stage timings (I5)"
            );

            HttpResponse::Ok()
                .append_header(("Cache-Control", "no-store"))
                .append_header(("Pragma", "no-cache"))
                .content_type("application/json")
                .body(body)
        }
        Err(e) => {
            if matches!(e, OAuth2Error::InvalidClient(_)) {
                // §22.3 residual 1: this used to be awaited, which put a tenant
                // read (and, when it succeeded, an insert) on the response path
                // — so a failed client auth returned measurably faster for a
                // NONEXISTENT tenant than a real one, on an unauthenticated
                // endpoint. Detaching it removes the differential at its source
                // rather than trying to balance the two branches, and makes the
                // "fire-and-forget" this function has always claimed actually
                // true. The response below no longer waits on the audit sink at
                // all.
                let tenant_repo = state.tenant_repo.clone();
                let audit_repo = state.audit_repo.clone();
                let attempted = attempted_client_id.clone();
                let grant = grant_type.clone();
                let peer = peer_ip(&req);
                let forwarded = client_ip(&req);
                actix_web::rt::spawn(async move {
                    append_client_auth_failure_audit(
                        &tenant_repo,
                        &audit_repo,
                        tenant_id,
                        attempted.as_deref(),
                        &grant,
                        peer,
                        forwarded,
                    )
                    .await;
                });
            }
            build_oauth2_error_response(&e)
        }
    }
}

/// The device-code grant at the token endpoint (B2, RFC 8628 §3.4; #635).
///
/// Three steps, in an order that keeps the grant out of reach of anybody but
/// its client: the `device_code` must be present (decidable from the request
/// alone); the client authenticates — by its registered method, with the
/// profile's request-time rules and the token binding decided
/// (`TokenService::authenticate_device_poll`) — **before the grant is read**;
/// and only then is the grant polled, which refuses one issued to another
/// client as an unknown code. A caller holding only a leaked device code
/// therefore neither spends it nor learns its state.
async fn poll_device_grant<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    form: TokenRequest,
    ctx: &TokenRequestContext,
) -> Result<TokenResponse, OAuth2Error> {
    let device_code = form
        .device_code
        .as_deref()
        .filter(|code| !code.is_empty())
        .ok_or_else(|| {
            OAuth2Error::InvalidRequest("device_code is required for the device_code grant".into())
        })?;
    let client = state
        .oauth2
        .token_service
        .authenticate_device_poll(tenant_id, &form, ctx)
        .await?;
    state
        .oauth2
        .device_authorization_service
        .poll_at(
            tenant_id,
            &client,
            device_code,
            form.resource.as_deref(),
            // T21.6 — the issuer the request arrived under, from the path.
            ctx.issuer.as_deref(),
        )
        .await
}

/// Build the token endpoint's transport context from the connection (X5.1).
///
/// The certificate comes from [`VerifiedClientCert`], which `axiam-server`'s
/// `on_connect` hook populates from the peer chain **rustls verified during
/// the TLS 1.3 handshake**. Nothing else is consulted: in particular the
/// `X-Client-Certificate` header that `CertificateAuthenticated` accepts as a
/// proxy fallback is deliberately not read here, because an OAuth2 client
/// credential must not be assertable by anything that can set a header. See
/// `axiam_oauth2::mtls`'s module docs for the full argument.
///
/// Cost on the ordinary path — a connection with no client certificate, which
/// is every non-mTLS deployment — is one `conn_data` lookup that misses and no
/// allocation at all. On an mTLS connection it is one copy of the DER plus one
/// SHA-256 over it. The X.509 *parse* is deliberately not done here: it is
/// deferred to `PresentedCertificate::identity`, which only the
/// `tls_client_auth` branch calls, so a deployment running mTLS with ordinary
/// secret-authenticating clients does not pay for a DN nobody reads.
pub(crate) fn token_request_context(
    req: &HttpRequest,
) -> Result<TokenRequestContext, Box<HttpResponse>> {
    // W8 — RFC 6749 §2.3.1. The header is read here and decoded by
    // `axiam_oauth2::client_secret_basic`, so this crate owns "where the bytes
    // came from" and that crate owns "what they mean". A malformed header is
    // an error rather than an absence, for the same reason a bad DPoP proof is:
    // treating it as "no credentials presented" would make a corrupt Basic
    // header silently equivalent to sending none.
    let basic = basic_credentials_from_request(req)?;

    // The trust level travels with the certificate rather than being inferred
    // here: `authenticate_mtls_client` refuses a self-asserted certificate for
    // `tls_client_auth` (§2.1) and accepts one for `self_signed_tls_client_auth`
    // (§2.2), and this is the seam that lets it tell them apart.
    let certificate = req.conn_data::<VerifiedClientCert>().map(|verified| {
        PresentedCertificate::from_der(&verified.der, verified.trust)
            .with_issuer_path(verified.issuer_path.clone())
    });

    Ok(TokenRequestContext {
        client_certificate: certificate,
        // T21.6 — the issuer this request arrived under, read from the scope
        // middleware's binding and therefore from the PATH, never from the
        // form. `None` on `/oauth2/token`, which is every request on a
        // deployment with `AXIAM__AUTH__TENANT_ISSUER_PATHS` unset.
        issuer: crate::middleware::tenant_path::binding_of(req)
            .map(|binding| binding.issuer().to_owned()),
        ..TokenRequestContext::default()
    }
    .with_basic_credentials(basic))
}

/// Decode an `Authorization: Basic` header, if one is present (W8, RFC 6749
/// §2.3.1).
///
/// `Ok(None)` — no `Authorization` header, or one naming a different scheme.
/// Not an error: four of AXIAM's five client-authentication methods put
/// nothing in this header.
///
/// `Err(_)` — the client *did* attempt Basic authentication and got the
/// encoding wrong. Answered with `invalid_client`, uniform with every other
/// client-authentication failure (SEC-086): the four distinguishable causes in
/// [`BasicAuthError`] are a `debug!` for the operator and nothing at all for
/// the caller. RFC 6749 §5.2's `WWW-Authenticate: Basic` challenge is attached
/// by [`with_client_auth_challenge`] on the way out, so it is impossible for
/// one of these endpoints to answer a Basic attempt with a `Bearer` challenge.
///
/// A second `Authorization` header is refused rather than resolved. Taking the
/// first would let an intermediary that appends a header decide which
/// credential authenticates — the request-smuggling shape `dpop_from_request`
/// refuses for the same reason.
fn basic_credentials_from_request(
    req: &HttpRequest,
) -> Result<Option<BasicCredentials>, Box<HttpResponse>> {
    use actix_web::http::header::AUTHORIZATION;

    let Some(raw) = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Ok(None);
    };

    match axiam_oauth2::client_secret_basic::parse_authorization_header(raw) {
        // Not a Basic attempt. Nothing is refused here, including a request
        // carrying several `Authorization` headers of some other scheme: the
        // duplicate-header rule below exists to stop an intermediary choosing
        // between two *credentials*, and this endpoint reads no credential
        // from any other scheme. Refusing more widely would change the
        // behaviour of requests no client sends today, which is I4's whole
        // point.
        None => Ok(None),
        Some(Ok(credentials)) => {
            // RFC 9110 §5.2 lets a recipient combine repeated field lines, and
            // `Authorization` is not a list-valued field — so two of them is a
            // malformed request, not a choice of credentials. Taking the first
            // would let an intermediary that appends a header decide which
            // credential authenticates, the request-smuggling shape
            // `dpop_from_request` refuses for the same reason.
            if req.headers().get_all(AUTHORIZATION).count() > 1 {
                tracing::debug!(
                    "more than one Authorization header on a request attempting Basic client \
                     authentication; refusing rather than choosing which credential counts"
                );
                return Err(Box::new(build_oauth2_error_response(
                    &OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()),
                )));
            }
            Ok(Some(credentials))
        }
        Some(Err(cause)) => {
            // The cause, never the header. `BasicAuthError` is four unit
            // variants and carries no part of the credential, which is why it
            // is safe to log at all.
            tracing::debug!(
                ?cause,
                "an Authorization header using the Basic scheme could not be decoded (RFC 6749 \
                 §2.3.1)"
            );
            Err(Box::new(build_oauth2_error_response(
                &OAuth2Error::InvalidClient(CLIENT_AUTH_FAILED.into()),
            )))
        }
    }
}

/// The `WWW-Authenticate` challenge this request must be answered with if it
/// ends in a 401 (RFC 6749 §5.2).
///
/// The RFC's rule is that the challenge names *the scheme the client used*, so
/// it is a property of the request and is computed before the handler runs —
/// which is also why it survives every early return inside one.
/// `None` means "the client did not authenticate through the `Authorization`
/// header", and the endpoint's existing `Bearer realm="axiam"` stands.
pub(crate) fn client_auth_challenge(req: &HttpRequest) -> Option<&'static str> {
    use actix_web::http::header::AUTHORIZATION;
    let raw = req.headers().get(AUTHORIZATION)?.to_str().ok()?;
    // Deliberately keyed on the *scheme*, not on whether the credentials
    // decoded: a client that sent a corrupt Basic header still used Basic, and
    // RFC 6749 §5.2 says the challenge must tell it so.
    axiam_oauth2::client_secret_basic::names_basic_scheme(raw)
        .then_some(axiam_oauth2::client_secret_basic::BASIC_CHALLENGE)
}

/// Replace the `WWW-Authenticate` challenge on a 401 with the scheme the
/// client actually used (RFC 6749 §5.2).
///
/// Applied at the four client-authenticating endpoints' single exit rather
/// than at each of the thirty-odd `build_oauth2_error_response` call sites
/// inside them. That placement is the point: a 401 raised by a path nobody
/// thought about while writing this still gets the right challenge.
///
/// Nothing else about the response is touched, and a non-401 is returned
/// unchanged — a challenge on a 200 or a 400 would be a protocol error of its
/// own.
pub(crate) fn with_client_auth_challenge(
    mut resp: HttpResponse,
    challenge: Option<&'static str>,
) -> HttpResponse {
    let Some(challenge) = challenge else {
        return resp;
    };
    if resp.status() != actix_web::http::StatusCode::UNAUTHORIZED {
        return resp;
    }
    resp.headers_mut().insert(
        actix_web::http::header::WWW_AUTHENTICATE,
        actix_web::http::header::HeaderValue::from_static(challenge),
    );
    resp
}

/// The `htu` a DPoP proof must name for this request (SEC-102, RFC 9449 §4.3
/// step 9).
///
/// Built from the **configured** issuer plus the request's path. RFC 9449 says
/// `htu` is compared against "the HTTP URI used for the request, without query
/// and fragment parts" — meaning the server's own view of its own endpoint.
/// `HttpRequest::full_url()` does not give that: it takes the authority from
/// `ConnectionInfo`, which prefers `Forwarded`, then `X-Forwarded-Host`, then
/// `Host`, and this deployment has no trusted-proxy layer that normalises any
/// of the three. With the authority sourced from the request, a caller chooses
/// *both* sides of the comparison and the check degrades to "the proof names
/// some authority consistently" — so a client phished into signing a proof for
/// `https://attacker.example/oauth2/token` could have it accepted here by
/// sending a matching `Host`.
///
/// The path still comes from the request, and must: it is what keeps a
/// `/oauth2/par` proof from being replayed at `/oauth2/token`. `req.path()` is
/// actix's already-normalised path and carries neither query nor fragment,
/// which is exactly the string the RFC compares.
///
/// `effective_issuer()` is trimmed of any trailing slash by `AuthConfig`, and
/// `req.path()` always begins with one, so the join never doubles it.
fn dpop_htu<C: Connection + Clone>(state: &AppState<C>, req: &HttpRequest) -> String {
    format!("{}{}", state.auth_config.effective_issuer(), req.path())
}

/// The header a DPoP proof arrives in (RFC 9449 §4).
const DPOP_HEADER: &str = "DPoP";

/// The response header carrying a nonce challenge (RFC 9449 §8).
const DPOP_NONCE_HEADER: &str = "DPoP-Nonce";

/// Fold a verified `DPoP` proof into the token-endpoint context (X5.1).
///
/// All of the verification is [`verify_dpop_header`]; this is the one line of
/// token-endpoint-specific work, kept separate so that the PAR endpoint —
/// which needs the proof's thumbprint but has no `TokenRequestContext` to put
/// it in — reaches the same verification rather than a second copy of it.
async fn dpop_from_request<C: Connection + Clone>(
    req: &HttpRequest,
    state: &AppState<C>,
    tenant_id: Uuid,
    mut ctx: TokenRequestContext,
) -> Result<TokenRequestContext, Box<HttpResponse>> {
    let Some(verified) = verify_dpop_header(req, state, tenant_id).await? else {
        return Ok(ctx);
    };
    ctx.dpop_proof = Some(verified);
    Ok(ctx)
}

/// Verify the `DPoP` header, if one is present (X5.1, RFC 9449 §4.3).
///
/// `Ok(None)` means no header arrived. `Err` means one arrived and did not
/// verify, and carries the response to send.
///
/// Two properties this function exists to hold, both of which are easy to lose
/// by writing the obvious thing instead:
///
/// 1. **A proof that fails verification is an error, not an absence.** Returning
///    `Ok(None)` for a *bad* proof would be silently equivalent to not sending
///    one — so a client that sent a forged proof would get whatever an unbound
///    client gets. The `Err` arm is what stops that.
/// 2. **An absent header is not an error here.** Whether this particular client
///    needed a proof is `fapi::enforce_token_request`'s question and
///    `certificate_binding_for`'s, both of which read the *registration*. Making
///    the decision here would require loading the client twice, and would put
///    the "does this client need a proof" rule in two places.
///
/// The `jti` is recorded on success, through the same `UNIQUE`-index guard the
/// client-assertion path uses. A proof whose `jti` cannot be recorded is
/// refused rather than accepted: failing open would turn a database blip into
/// an unlimited replay window.
///
/// Shared with `/oauth2/par` since RFC 9449 §10.1, which requires the PAR
/// endpoint to check a proof "as defined in Section 4.3" — the same check,
/// with `htu` naming the PAR path because [`dpop_htu`] reads it from the
/// request.
async fn verify_dpop_header<C: Connection + Clone>(
    req: &HttpRequest,
    state: &AppState<C>,
    tenant_id: Uuid,
) -> Result<Option<axiam_oauth2::dpop::VerifiedDpopProof>, Box<HttpResponse>> {
    use axiam_core::repository::{ProofKind, ProofReplayRepository};
    use axiam_oauth2::dpop::{self, DpopExpectation};

    let Some(raw) = req
        .headers()
        .get(DPOP_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
    else {
        return Ok(None);
    };

    // RFC 9449 §4.3 step 2: more than one DPoP header is a malformed request,
    // not a choice of proofs. Refusing rather than taking the first is what
    // stops a request-smuggling intermediary from deciding which proof counts.
    if req.headers().get_all(DPOP_HEADER).count() > 1 {
        return Err(dpop_error_response(
            "invalid_dpop_proof",
            "a request may carry at most one DPoP header",
            None,
        ));
    }

    // SEC-102: the authority comes from the CONFIGURED issuer, never from the
    // request. `HttpRequest::full_url()` builds it from `ConnectionInfo`,
    // which prefers `Forwarded`, then `X-Forwarded-Host`, then `Host` — all
    // three request-controlled. Sourcing it there let the caller choose both
    // sides of RFC 9449 §4.3 step 9's comparison, reducing the `htu` check to
    // "the proof names *some* authority consistently". Only the path is taken
    // from the request, and only `req.path()`, which actix has already
    // normalised and which carries no query or fragment — exactly what the
    // RFC compares against.
    let htu = dpop_htu(state, req);
    let expect = DpopExpectation {
        htm: req.method().as_str(),
        htu: &htu,
        // SEC-097: `expected_nonce` stays `None` because this deployment
        // stores no per-client nonce to compare against — see
        // `dpop_nonce_required_for`, which is what decides whether a nonce is
        // demanded at all, and `docs/security-profiles.md` for what v1's
        // nonce challenge does and does not prove.
        expected_nonce: None,
        require_nonce: false,
        access_token: None,
        now: chrono::Utc::now().timestamp(),
        max_age_secs: dpop::DEFAULT_PROOF_MAX_AGE_SECS,
    };

    let verified = match dpop::verify_dpop_proof(raw, &expect) {
        Ok(v) => v,
        Err(e) if e.is_nonce_challenge() => {
            return Err(dpop_error_response(
                e.error_code(),
                "a DPoP nonce is required",
                Some(dpop::new_nonce()),
            ));
        }
        Err(e) => {
            tracing::debug!(error = %e, "DPoP proof verification failed at the token endpoint");
            return Err(dpop_error_response(
                e.error_code(),
                "the DPoP proof could not be verified",
                None,
            ));
        }
    };

    match state
        .oauth2
        .proof_replay_repo
        .insert_proof_jti(
            tenant_id,
            ProofKind::DpopProof,
            &verified.jkt,
            &verified.jti,
            verified.replay_expiry(dpop::DEFAULT_PROOF_MAX_AGE_SECS),
        )
        .await
    {
        Ok(()) => {}
        Err(axiam_core::error::AxiamError::ReplayDetected) => {
            tracing::warn!(jkt = %verified.jkt, "a DPoP proof was replayed; refusing");
            return Err(dpop_error_response(
                "invalid_dpop_proof",
                "this DPoP proof has already been used",
                None,
            ));
        }
        Err(e) => {
            tracing::error!(
                error = %e,
                "could not record a DPoP proof's jti; refusing rather than accepting a proof \
                 that cannot be made single-use"
            );
            return Err(dpop_error_response(
                "invalid_dpop_proof",
                "the DPoP proof could not be verified",
                None,
            ));
        }
    }

    Ok(Some(verified))
}

/// RFC 9449 §7.1 error response, optionally carrying a nonce challenge.
///
/// Boxed because it is only ever the `Err` of `dpop_from_request`, whose `Ok`
/// is a handful of words: an inline `HttpResponse` there makes every caller
/// carry the error's width on the success path (`clippy::result_large_err`).
fn dpop_error_response(error: &str, description: &str, nonce: Option<String>) -> Box<HttpResponse> {
    let mut builder = HttpResponse::BadRequest();
    builder
        .append_header(("Cache-Control", "no-store"))
        .append_header(("Pragma", "no-cache"));
    if let Some(nonce) = nonce {
        builder.append_header((DPOP_NONCE_HEADER, nonce));
    }
    Box::new(builder.json(serde_json::json!({
        "error": error,
        // Through the same renderer `OAuth2Error::error_description` uses.
        // This path builds its body directly rather than from an
        // `OAuth2Error`, and RFC 6749 §5.2's character set binds the *field*,
        // not the type that happened to produce it — a §-carrying description
        // written here would be exactly the defect fixed there.
        "error_description": axiam_oauth2::error::nqschar(description),
    })))
}

/// Append an `oauth2.client_auth_failed` audit entry, fire-and-forget.
///
/// §17.2 residual 3: a failed client authentication at the token endpoint used
/// to accrue **nothing** — no counter, no lockout, no audit row, no metric —
/// and `/oauth2` is not covered by the audit middleware, so nothing else
/// filled the gap either. Contrast the interactive login path, which records
/// every failure and applies exponential backoff.
///
/// This closes the **detection** half only, which is the half that was
/// genuinely missing. Lockout is deliberately *not* added here: client
/// credentials are 256-bit CSPRNG values, so online guessing is not the threat
/// — and a lockout keyed on a caller-supplied `client_id` would hand any
/// unauthenticated party a denial-of-service against a known client. The
/// endpoint's existing rate limit remains the volumetric control.
///
/// Recorded with `actor_id = Uuid::nil()` and [`ActorType::System`] because
/// the caller is by definition unauthenticated: the presented `client_id`
/// either does not exist or did not prove possession of its secret, so it must
/// not be promoted into the actor field as though it had. It goes in the
/// metadata instead, where it is evidence rather than identity.
///
/// The secret is never recorded, in any form.
///
/// # SEC-087 — this endpoint is unauthenticated, so nothing here may be trusted
///
/// `/oauth2/token` takes its `tenant_id` from a **query parameter** and requires
/// no credential to reach. The first version of this function wrote the row
/// unconditionally, which let any anonymous caller append rows into an arbitrary
/// tenant's append-only log — or into a tenant id that never existed — at
/// request rate. Three separate controls apply here as a result:
///
/// 1. **The tenant is resolved before the write**, and a row that cannot be
///    attributed to a real tenant goes to the **system partition**
///    (`tenant_id = nil`, the one [`AuditLogRepository::list_system`] serves)
///    rather than to a caller-chosen id. This bounds what an anonymous caller
///    can steer: they may cause a row, but never choose which real tenant's
///    append-only log it lands in. It does *not* stop a caller from generating
///    failures against a real tenant they do not belong to — and deliberately
///    doesn't try to, because that event is **true**: a failed client
///    authentication did occur against that tenant, and suppressing it would
///    blind the operator to a real attack. The volumetric control is the
///    endpoint's rate limit, not the audit layer.
///
///    §22.3 residual 2: an earlier version *dropped* the row whenever the
///    tenant read failed for any reason other than `NotFound`. The reasoning
///    (a DB outage must not turn a 401 into a 500) was right, but the effect
///    was that a database fault cost exactly the telemetry this row exists to
///    provide — and a database fault is plausibly correlated with an incident.
///    Routing to the system partition keeps the signal in precisely the case
///    where losing it hurts most, while still refusing to guess a tenant.
/// 2. **The client id is truncated on a character boundary, by bytes.**
///    §22.3 residual 3: the cap was applied with `chars().take(N)`, so a
///    multibyte id still stored up to 4N bytes. It is caller-supplied and
///    otherwise unbounded, unlike the `client_ip`/`user_agent` helpers which
///    have always capped their inputs (and which share the same char-vs-byte
///    looseness, bounded there by much smaller limits).
/// 3. **The IP is recorded at two trust levels.** `ip_address` carries the
///    transport peer address, which a caller cannot forge. The
///    `X-Forwarded-For`-derived value goes to metadata under a name that says
///    it is untrusted: on an authenticated path behind a trusted proxy the
///    forwarded value is the useful one, but here anyone can assert it (when
///    `TRUSTED_PROXIES` is empty, every peer's `X-Forwarded-For` is read; with
///    it set, only a listed proxy's line is honoured), and an operator who
///    blocks a forged IP has been made to act against the wrong host.
pub(crate) async fn append_client_auth_failure_audit<C: Connection + Clone>(
    tenant_repo: &SurrealTenantRepository<C>,
    audit_repo: &SurrealAuditLogRepository<C>,
    tenant_id: Uuid,
    attempted_client_id: Option<&str>,
    grant_type: &str,
    peer_ip: Option<String>,
    forwarded_ip_untrusted: Option<String>,
) {
    // Control 1 — attribute the row to the request's tenant only when that
    // tenant demonstrably exists; otherwise fall back to the system partition.
    // `attributed_tenant` is nil in both the unknown and the indeterminate
    // case, so a caller can never place a row in a real tenant's log by naming
    // one.
    let (attributed_tenant, tenant_note) = match tenant_repo.get_by_id(tenant_id).await {
        Ok(_) => (tenant_id, None),
        Err(AxiamError::NotFound { .. }) => {
            tracing::warn!(
                claimed_tenant_id = %tenant_id,
                %grant_type,
                "oauth2: client-auth-failure audit routed to the system partition — unknown tenant (SEC-087)"
            );
            (Uuid::nil(), Some("unknown_tenant"))
        }
        Err(e) => {
            // A DB fault must not turn a 401 into a 500 (T-15-04), and must not
            // cost the telemetry either (§22.3 residual 2). Record it as
            // unattributed rather than dropping it.
            tracing::error!(
                error = %e,
                claimed_tenant_id = %tenant_id,
                "oauth2: tenant lookup failed for client-auth-failure audit; \
                 routing to the system partition"
            );
            (Uuid::nil(), Some("tenant_lookup_failed"))
        }
    };

    // Control 2 — bound the one remaining caller-controlled string, by BYTES,
    // truncating on a character boundary so the stored value stays valid UTF-8.
    let attempted_client_id: Option<String> =
        attempted_client_id.map(truncate_bytes_on_char_boundary);

    if let Err(e) = audit_repo
        .append(CreateAuditLogEntry {
            tenant_id: attributed_tenant,
            actor_id: Uuid::nil(),
            actor_type: ActorType::System,
            action: "oauth2.client_auth_failed".into(),
            resource_id: None,
            outcome: AuditOutcome::Failure,
            // Control 3 — the unforgeable half.
            ip_address: peer_ip,
            metadata: Some(serde_json::json!({
                "client_id": attempted_client_id,
                "grant_type": grant_type,
                // Named so nobody downstream mistakes it for verified input.
                "forwarded_for_untrusted": forwarded_ip_untrusted,
                // Present only on a system-partition row: the tenant the caller
                // named, and why it could not be attributed. Also caller-supplied.
                "claimed_tenant_id_untrusted": tenant_note.map(|_| tenant_id.to_string()),
                "unattributed_reason": tenant_note,
            })),
            organization_id: None,
        })
        .await
    {
        // Never propagated: a token-endpoint 401 must not become a 500 because
        // the audit sink is unavailable (T-15-04).
        tracing::error!(
            error = %e,
            tenant_id = %attributed_tenant,
            %grant_type,
            "oauth2: failed to write oauth2.client_auth_failed audit log"
        );
    }
}

/// `POST /oauth2/revoke` -- Token revocation endpoint (RFC 7009).
///
/// Accepts form-encoded body. Always returns 200 per the spec — invalid
/// tokens are silently ignored.
#[utoipa::path(
    post,
    path = "/oauth2/revoke",
    tag = "oauth2",
    params(TenantQuery),
    request_body(
        content_type = "application/x-www-form-urlencoded",
        content = RevokeRequest,
    ),
    responses(
        (status = 200, description = "Token revoked (or was already invalid)"),
        (status = 400, description = "Malformed request, no client_id in the body, the \
                                      Authorization header or the assertion, or a body \
                                      client_id that disagrees with the header",
         body = OAuth2ErrorResponse),
        (status = 401, description = "Client authentication failed",
         body = OAuth2ErrorResponse),
    ),
)]
pub async fn revoke<C: Connection + Clone>(
    http_req: HttpRequest,
    tenant_query: web::Query<TenantQuery>,
    form: web::Form<RevokeRequest>,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    // W8 / RFC 6749 §5.2 — the challenge is decided from the request,
    // before the handler runs, and applied to whatever 401 it produces.
    let challenge = client_auth_challenge(&http_req);
    with_client_auth_challenge(
        revoke_inner(http_req, tenant_query, form, state).await,
        challenge,
    )
}

/// See [`token_inner`] for why this split exists.
async fn revoke_inner<C: Connection + Clone>(
    http_req: HttpRequest,
    tenant_query: web::Query<TenantQuery>,
    form: web::Form<RevokeRequest>,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    let tenant_id = tenant_query.into_inner().tenant_id;

    // SEC-093: carry the connection's client certificate through, so a client
    // registered for `tls_client_auth` can actually revoke. The assertion
    // parameters are folded in by `revoke_token` from the form.
    let ctx = match token_request_context(&http_req) {
        Ok(ctx) => ctx,
        Err(response) => return *response,
    };

    match state
        .oauth2
        .token_service
        .revoke_token(tenant_id, form.into_inner(), &ctx)
        .await
    {
        Ok(()) => HttpResponse::Ok().finish(),
        Err(e) => build_oauth2_error_response(&e),
    }
}

/// `POST /oauth2/introspect` -- Token introspection endpoint (RFC 7662).
///
/// Accepts form-encoded body. Returns an `IntrospectionResponse` with
/// `active: true/false` and optional metadata.
#[utoipa::path(
    post,
    path = "/oauth2/introspect",
    tag = "oauth2",
    params(TenantQuery),
    request_body(
        content_type = "application/x-www-form-urlencoded",
        content = IntrospectRequest,
    ),
    responses(
        (status = 200, description = "Token introspection result",
         body = IntrospectionResponse),
        (status = 400, description = "Malformed request, no client_id in the body, the \
                                      Authorization header or the assertion, or a body \
                                      client_id that disagrees with the header",
         body = OAuth2ErrorResponse),
        (status = 401, description = "Client authentication failed",
         body = OAuth2ErrorResponse),
    ),
)]
pub async fn introspect<C: Connection + Clone>(
    http_req: HttpRequest,
    tenant_query: web::Query<TenantQuery>,
    form: web::Form<IntrospectRequest>,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    // W8 / RFC 6749 §5.2 — the challenge is decided from the request,
    // before the handler runs, and applied to whatever 401 it produces.
    let challenge = client_auth_challenge(&http_req);
    with_client_auth_challenge(
        introspect_inner(http_req, tenant_query, form, state).await,
        challenge,
    )
}

/// See [`token_inner`] for why this split exists.
async fn introspect_inner<C: Connection + Clone>(
    http_req: HttpRequest,
    tenant_query: web::Query<TenantQuery>,
    form: web::Form<IntrospectRequest>,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    let tenant_id = tenant_query.into_inner().tenant_id;

    // SEC-093 — as for `revoke`.
    let ctx = match token_request_context(&http_req) {
        Ok(ctx) => ctx,
        Err(response) => return *response,
    };

    match state
        .oauth2
        .token_service
        .introspect_token(tenant_id, form.into_inner(), &ctx)
        .await
    {
        Ok(resp) => HttpResponse::Ok()
            .append_header(("Cache-Control", "no-store"))
            .append_header(("Pragma", "no-cache"))
            .json(resp),
        Err(e) => build_oauth2_error_response(&e),
    }
}

// ---------------------------------------------------------------------------
// OIDC endpoints
// ---------------------------------------------------------------------------

/// `GET /.well-known/openid-configuration` -- OIDC Discovery document.
///
/// Also served, byte-for-byte, at `/.well-known/oauth-authorization-server`
/// (RFC 8414 §3) — `server.rs` routes both paths to this same function (T21.1).
/// MCP clients probe the RFC 8414 path first, and several client libraries
/// never implement the OIDC path as a fallback. The OpenAPI document lists the
/// alias as its own entry (`openapi.rs::add_oauth_authorization_server_alias`)
/// so the two stay documented without a second hand-written annotation that
/// could drift from this one.
///
/// Returns the OpenID Provider metadata per OpenID Connect Discovery 1.0.
/// The issuer URL is taken from `AuthConfig::oauth2_issuer_url` when set,
/// falling back to `AuthConfig::jwt_issuer` otherwise.
///
/// RFC 8705 §5 `mtls_endpoint_aliases` is included when — and only when —
/// `AuthConfig::oauth2_mtls_base_url` names a separate mutual-TLS host.
/// Query string for [`discovery`] (W7).
#[derive(Debug, Deserialize)]
pub struct DiscoveryQuery {
    /// Which tenant the document should describe (X7 G8, plan §6).
    ///
    /// Optional, and ignored by everything except the two sensitive-scope
    /// rows: every other field in the document is a property of the
    /// deployment. A caller that omits it — which is every caller written
    /// before W7, and the conformance suite — receives exactly the document
    /// W6 served.
    ///
    /// Named the same way `/oauth2/authorize`, `/oauth2/end_session` and
    /// `/oauth2/token` name a tenant, rather than by a path prefix or a
    /// header, because a `.well-known` path is fixed by specification and a
    /// query parameter is the only place left to put it.
    pub tenant_id: Option<Uuid>,
}

#[utoipa::path(
    get,
    path = "/.well-known/openid-configuration",
    params(("tenant_id" = Option<Uuid>, Query,
            description = "Tenant whose OIDC capabilities the document should describe. \
                           Omit for the deployment-wide document.")),
    tag = "oidc",
    responses(
        (status = 200, description = "OpenID Connect Discovery document",
         body = OidcDiscoveryDocument),
    ),
)]
pub async fn discovery<C: Connection + Clone>(
    query: web::Query<DiscoveryQuery>,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    discovery_document(query.tenant_id, None, &state).await
}

/// Authorization-server metadata for one tenant, at the RFC 8414 §3.1
/// path-insertion form of the issuer `{root}/t/{tenant_id}`.
//
// The rest of the rationale is deliberately NOT a doc comment: utoipa lifts a
// doc block verbatim into the OpenAPI `description`, and eleven SDK repos
// vendor `sdks/openapi.json` byte-for-byte. Same reasoning as the F3 note on
// `jwks` and the one on `MtlsEndpointAliases`.
//
// T21.6. Mounted only where `AXIAM__AUTH__TENANT_ISSUER_PATHS` is set. The
// document names `{root}/t/{tenant_id}` as its `issuer` and every endpoint
// under that same prefix, with no `tenant_id` query anywhere — which is what
// makes the issuer one RFC 8414 §2 permits, and therefore one an MCP server
// can put in the `authorization_servers` of its RFC 9728 metadata.
#[utoipa::path(
    get,
    path = "/.well-known/oauth-authorization-server/t/{tenant_id}",
    params(("tenant_id" = Uuid, Path, description = "The tenant this issuer names.")),
    tag = "oidc",
    responses(
        (status = 200, description = "Authorization-server metadata for one tenant",
         body = OidcDiscoveryDocument),
        (status = 400, description = "The tenant segment is not a UUID",
         body = OAuth2ErrorResponse),
    ),
)]
pub async fn discovery_rfc8414_tenant_path<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    tenant_path_discovery(&req, &state).await
}

/// The same tenant discovery document, at the OIDC Discovery path with the
/// RFC 8414 §3.1 insertion applied.
//
// T21.6. See `discovery_rfc8414_tenant_path`; both delegate to
// `tenant_path_discovery`, so the two documents cannot differ.
#[utoipa::path(
    get,
    path = "/.well-known/openid-configuration/t/{tenant_id}",
    params(("tenant_id" = Uuid, Path, description = "The tenant this issuer names.")),
    tag = "oidc",
    responses(
        (status = 200, description = "OpenID Connect Discovery document for one tenant",
         body = OidcDiscoveryDocument),
        (status = 400, description = "The tenant segment is not a UUID",
         body = OAuth2ErrorResponse),
    ),
)]
pub async fn discovery_oidc_tenant_path<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    tenant_path_discovery(&req, &state).await
}

/// The same tenant discovery document, at the path OpenID Connect Discovery
/// 1.0 §4 constructs by appending `/.well-known/openid-configuration` to the
/// issuer.
//
// T21.6. All three forms exist because clients disagree about which to derive:
// RFC 8414 §3.1 inserts the well-known segment after the host, OIDC Discovery
// §4 appends it to the issuer. A client that picked either must find AXIAM,
// and the three are produced by one function so they cannot differ.
#[utoipa::path(
    get,
    path = "/t/{tenant_id}/.well-known/openid-configuration",
    params(("tenant_id" = Uuid, Path, description = "The tenant this issuer names.")),
    tag = "oidc",
    responses(
        (status = 200, description = "OpenID Connect Discovery document for one tenant",
         body = OidcDiscoveryDocument),
        (status = 400, description = "The tenant segment is not a UUID",
         body = OAuth2ErrorResponse),
    ),
)]
pub async fn discovery_oidc_tenant_appended<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    tenant_path_discovery(&req, &state).await
}

/// The body all three T21.6 discovery routes share.
///
/// Reads the tenant from the path — never from a query, which the tenant form
/// does not have — and refuses a segment that is not a UUID with
/// `invalid_request`, from the path alone and with no repository read. An
/// unknown-but-well-formed tenant is served the document, exactly as
/// `?tenant_id=<unknown>` is today: discovery is unauthenticated, and a `404`
/// here would be a tenant-enumeration oracle.
async fn tenant_path_discovery<C: Connection + Clone>(
    req: &HttpRequest,
    state: &web::Data<AppState<C>>,
) -> HttpResponse {
    let Some(tenant_id) = req
        .match_info()
        .get("tenant_id")
        .and_then(|raw| Uuid::parse_str(raw).ok())
    else {
        return HttpResponse::BadRequest().json(OAuth2ErrorResponse {
            error: "invalid_request".into(),
            error_description: "the tenant segment of the path is not a UUID".into(),
        });
    };
    // `None` means this deployment does not serve tenant paths. Unreachable —
    // these routes are mounted only where it does — and answered rather than
    // unwrapped.
    let Some(issuer) = state.auth_config.tenant_issuer(tenant_id) else {
        return HttpResponse::NotFound().finish();
    };
    discovery_document(Some(tenant_id), Some(issuer), state).await
}

/// Build and serve a discovery document.
///
/// `tenant_issuer` is `Some` only for the three T21.6 tenant-path routes. It
/// changes exactly two things and nothing else:
///
/// * the document's `issuer`, and with it every endpoint URL, which is derived
///   from it;
/// * whether the endpoints carry `?tenant_id=` — they do not under a tenant
///   issuer, because the tenant is already in the path, and an issuer with a
///   query is not an issuer RFC 8414 §2 allows.
///
/// Everything else — the capability members, the sensitive-scope rows, the
/// mTLS aliases, the error posture — is the same code answering the same way,
/// which is what the "the three forms agree" test asserts.
async fn discovery_document<C: Connection + Clone>(
    described_tenant: Option<Uuid>,
    tenant_issuer: Option<String>,
    state: &web::Data<AppState<C>>,
) -> HttpResponse {
    let auth_config = &state.auth_config;
    let issuer = tenant_issuer
        .as_deref()
        .unwrap_or_else(|| auth_config.effective_issuer());
    // Guard: effective_issuer must be a valid URL for a compliant
    // discovery document.  Startup validation should catch this, but
    // defend in depth at the endpoint level.
    if url::Url::parse(issuer).is_err() {
        return HttpResponse::InternalServerError().json(OAuth2ErrorResponse {
            error: "server_error".into(),
            error_description: "OIDC issuer is not configured as a \
                valid URL"
                .into(),
        });
    }
    // A misconfigured mTLS base URL fails the request rather than dropping the
    // aliases. Serving the document without them would tell an mTLS client the
    // conventional endpoints are the ones to use — a silent downgrade to
    // exactly the topology RFC 8705 §5 exists to steer it away from — and it
    // would look, from the client's side, indistinguishable from a deployment
    // that has no mTLS host at all.
    // W7 / X7 G8 — whether this tenant may use the sensitive scopes at all.
    // `false` when no tenant was named, which is every call made before this
    // wave: the document such a caller receives is byte-identical to the one
    // W6 served. See `build_discovery_document_for` for why omitting is the
    // truthful answer rather than the cautious one.
    // The tenant this document describes: the one the caller named, else the
    // deployment's configured default (`AXIAM__AUTH__OAUTH2_DEFAULT_TENANT_ID`,
    // unset on a multi-tenant deployment). `None` reproduces the pre-existing
    // document exactly, endpoint for endpoint.
    //
    // ONE value for both halves of the document, deliberately: the endpoints it
    // publishes and the scopes it advertises must describe the same tenant. A
    // document offering `address` for tenant X while pointing its token
    // endpoint at tenant Y would be internally inconsistent in a way no client
    // could detect and every client would trust.
    let described_tenant = described_tenant.or_else(|| auth_config.default_tenant_id());

    // T21.4 — the two per-tenant capability rows are resolved from **one**
    // settings read, for the reason `described_tenant` is one value: a
    // document that advertised `address` for tenant X and a registration
    // endpoint for tenant Y would be internally inconsistent in a way no
    // client could detect. Both default to `false` when no tenant was named,
    // which is every caller written before W7 and every conformance run — such
    // a caller receives a document byte-identical to the one served before
    // this task (I1).
    let capabilities = match described_tenant {
        None => axiam_oauth2::oidc::TenantCapabilities::default(),
        Some(tenant_id) => match state.tenant_repo.get_by_id(tenant_id).await {
            Ok(tenant) => axiam_core::repository::SettingsRepository::get_effective_settings(
                &state.settings_repo,
                tenant.organization_id,
                tenant_id,
            )
            .await
            .map(|s| axiam_oauth2::oidc::TenantCapabilities {
                sensitive_scopes_enabled: s.oidc.sensitive_scopes_enabled,
                dynamic_registration_enabled: s.oidc.dynamic_registration.is_enabled(),
                // T21.5 — the third row the `TenantCapabilities` struct was
                // built to hold, resolved from the same one settings read for
                // the same reason: one document, one tenant.
                cimd_enabled: s.oidc.cimd.enabled,
            })
            // A settings read that fails advertises less rather than more.
            // A relying party told a scope exists and then refused it has a
            // worse day than one that was never told. The same reasoning
            // covers the registration endpoint: an MCP client told it may
            // register and then refused `403` is worse off than one that was
            // never told.
            .unwrap_or_default(),
            // An unknown tenant is not an error here: discovery is public and
            // unauthenticated, and answering `404` for a tenant id would make
            // this endpoint a tenant-enumeration oracle. The deployment-wide
            // document is served instead, which is what a caller that named no
            // tenant gets.
            Err(_) => axiam_oauth2::oidc::TenantCapabilities::default(),
        },
    };

    // RFC 8705 §5 — the alias host is re-based on the tenant path too, so an
    // mTLS client following an alias reaches the same tenant it discovered. It
    // must be: §5 tells such a client it MUST prefer the alias, so an alias
    // pointing at the deployment-wide endpoint would silently move it to
    // another tenant.
    let tenant_path_suffix = tenant_issuer
        .as_ref()
        .and(described_tenant)
        .map(|tenant| format!("{}{}", axiam_auth::config::TENANT_PATH_PREFIX, tenant));
    let mtls_base = match tenant_path_suffix {
        None => auth_config.mtls_base_url().map(str::to_owned),
        Some(ref suffix) => auth_config
            .mtls_base_url()
            .map(|base| format!("{base}{suffix}")),
    };
    let doc = match build_discovery_document_for(
        issuer,
        mtls_base.as_deref(),
        capabilities,
        // `None` under a tenant issuer: the endpoints are already tenant-scoped
        // by their path, and `?tenant_id=` on top would be a second selector
        // saying the same thing — which `middleware::tenant_path` refuses on
        // arrival anyway. `capabilities` above is still resolved from the real
        // `described_tenant`, so the document says what THAT tenant can do.
        if tenant_issuer.is_some() {
            None
        } else {
            described_tenant
        },
    ) {
        Ok(doc) => doc,
        Err(e) => {
            tracing::error!(
                error = %e,
                "AXIAM__AUTH__OAUTH2_MTLS_BASE_URL is set but unusable; refusing to serve a \
                 discovery document without its RFC 8705 §5 mtls_endpoint_aliases"
            );
            return HttpResponse::InternalServerError().json(OAuth2ErrorResponse {
                error: "server_error".into(),
                error_description: "mTLS endpoint alias base URL is not configured as a \
                    valid URL"
                    .into(),
            });
        }
    };
    HttpResponse::Ok().json(doc)
}

/// The session-revocation feed document (T-39, T-143).
#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct RevocationFeedDocument {
    /// The digest algorithm the entries are computed with. Always `SHA-256`.
    /// A client that does not recognise the value MUST treat the document as
    /// unusable and behave exactly as it does when the feed is unreachable —
    /// never as though the list were empty, which is a guard that silently
    /// honours no revocations at all.
    pub alg: String,
    /// When this document was produced, as a Unix timestamp.
    pub issued_at: i64,
    /// How long an entry is published for, in seconds: one access-token
    /// lifetime. After that every token naming the session has expired on its
    /// own `exp`, so the entry proves nothing and is dropped.
    pub ttl: u64,
    /// Base64url-unpadded SHA-256 of each revoked session id, in no
    /// security-significant order. Never a session id, a subject or a tenant.
    pub revoked: Vec<String>,
}

/// `GET /oauth2/revocations` -- sessions revoked within the last access-token
/// lifetime, as unlinkable hashes (T-39, T-143).
///
/// Mounted only where `AXIAM__AUTH__REVOCATION_FEED_ENABLED` is set; a
/// deployment that has not opted in does not serve this path at all.
///
/// An SDK route guard that polls this rejects a revoked session within one
/// poll interval rather than within one access-token lifetime. It is a
/// narrowing of a residual window and **not** a control: a guard that cannot
/// fetch the document, or that cannot interpret it, must behave exactly as it
/// does today. See `sdks/CONTRACT.md` §10.4.
//
// F3 note, deliberately not a doc comment: the reasoning for the entry format,
// the bound and the five properties lives in `axiam_core::revocation_feed`,
// where whoever changes this will read it. utoipa lifts a doc block verbatim
// into the OpenAPI `description` and eleven SDK repositories vendor that file
// byte-for-byte, so a design argument here becomes a re-vendor round.
#[utoipa::path(
    get,
    path = "/oauth2/revocations",
    tag = "oidc",
    responses(
        (status = 200, description = "Revocation feed", body = RevocationFeedDocument),
        (status = 304, description = "Not Modified -- ETag matches If-None-Match"),
    ),
)]
pub async fn revocations<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    let ttl = state.auth_config.access_token_lifetime_secs;
    let repo = axiam_db::SurrealRevokedSessionRepository::new(state.db.clone());
    let revoked = match repo.list_live(chrono::Utc::now()).await {
        Ok(hashes) => hashes,
        Err(e) => {
            // A guard treats an unreachable feed exactly as it treats one it
            // never fetched, so failing loudly here costs nothing a client can
            // act on. Answering `200` with an empty list would be worse than
            // failing: it asserts that nothing has been revoked.
            tracing::warn!(error = %e, "revocation feed could not be read");
            return HttpResponse::ServiceUnavailable().finish();
        }
    };

    let document = RevocationFeedDocument {
        alg: axiam_core::revocation_feed::REVOCATION_HASH_ALG.to_owned(),
        issued_at: chrono::Utc::now().timestamp(),
        ttl,
        revoked,
    };

    // The ETag covers the entry list and nothing else. `issued_at` changes on
    // every call by construction, so including it would make every poll a
    // full transfer — which is the one thing a feed meant to be polled must
    // not do.
    let etag = {
        use sha2::Digest as _;
        let mut hasher = sha2::Sha256::new();
        for entry in &document.revoked {
            hasher.update(entry.as_bytes());
            hasher.update(b"\n");
        }
        format!(
            "\"{}\"",
            base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                hasher.finalize()
            )
        )
    };

    // Half a poll interval's worth of caching at the shortest interval the
    // contract permits: long enough that a misbehaving poller cannot turn the
    // feed into a load source, short enough that it cannot widen the window
    // the feed exists to narrow.
    let cache_control = "public, max-age=15";

    if req
        .headers()
        .get(actix_web::http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == etag)
    {
        return HttpResponse::NotModified()
            .insert_header(("Cache-Control", cache_control))
            .insert_header(("ETag", etag))
            .finish();
    }

    HttpResponse::Ok()
        .content_type("application/json")
        .insert_header(("Cache-Control", cache_control))
        .insert_header(("ETag", etag))
        .json(document)
}

/// `GET /oauth2/jwks` -- JSON Web Key Set.
///
/// Returns the public signing keys used by the authorization server
/// so that relying parties can verify JWTs without sharing a secret.
///
/// Usually one key. While the operator changes the signing key there are more:
/// the next or the previous one beside the key that signs, which comes first.
/// Choose the key by the token's `kid`, never by its position.
///
/// B3: served from an in-process cache (`state.oauth2_jwks_cache`) keyed by
/// the published keys, with a `Cache-Control: public, max-age=<n>`
/// header (configurable, default 300s) and a strong `ETag`. Clients that
/// send a matching `If-None-Match` get `304 Not Modified` with no body;
/// clients that ignore caching headers entirely still get the identical
/// `200 OK` + JWKS body they always did -- this is a pure additive change.
/// `max-age` is lower while a previous key is about to end.
/// See `axiam_oauth2::jwks_cache` module docs for the cache design and the
/// documented limitation (the endpoint serves one global, not per-tenant,
/// key set).
//
// F3 note, deliberately NOT a doc comment: the field is `state.oauth2.
// oauth2_jwks_cache` since the sub-state split. The line above still says
// `state.oauth2_jwks_cache` because utoipa lifts this doc block verbatim into
// the OpenAPI `description`, which eleven SDK repos vendor byte-for-byte. An
// internal field rename is not a reason to churn a published API artifact and
// re-vendor it eleven times; that the description names an internal field at
// all is a separate (real) smell, and fixing it deserves its own change with a
// spec regeneration and a re-vendor round.
#[utoipa::path(
    get,
    path = "/oauth2/jwks",
    tag = "oidc",
    responses(
        (status = 200, description = "JWKS document", body = JwksDocument),
        (status = 304, description = "Not Modified -- ETag matches If-None-Match"),
        (status = 500, description = "Key parsing error"),
    ),
)]
pub async fn jwks<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    let if_none_match = req
        .headers()
        .get(actix_web::http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok());

    let ring = match state.auth_config.keyring() {
        Ok(ring) => ring,
        Err(e) => return build_oauth2_error_response(&OAuth2Error::ServerError(e.to_string())),
    };
    let now = chrono::Utc::now();
    let cache_control = state
        .oauth2
        .oauth2_jwks_cache_config
        .cache_control_header_at(&ring, now);

    match state
        .oauth2
        .oauth2_jwks_cache
        .get(&ring, if_none_match, now)
    {
        Ok(JwksCacheResponse::Fresh { body, etag }) => HttpResponse::Ok()
            .content_type("application/json")
            .insert_header(("Cache-Control", cache_control))
            .insert_header(("ETag", etag))
            .body(body),
        Ok(JwksCacheResponse::NotModified { etag }) => HttpResponse::NotModified()
            .insert_header(("Cache-Control", cache_control))
            .insert_header(("ETag", etag))
            .finish(),
        Err(e) => build_oauth2_error_response(&OAuth2Error::ServerError(e)),
    }
}

/// `GET /oauth2/userinfo` -- OIDC UserInfo endpoint.
///
/// Returns claims about the authenticated user. Requires a valid
/// Bearer access token whose account may still sign in (#520). Email and
/// username are included based on the scopes present in the access token.
#[utoipa::path(
    get,
    path = "/oauth2/userinfo",
    tag = "oidc",
    responses(
        (status = 200, description = "UserInfo response",
         body = UserInfoResponse),
        (status = 401, description = "Invalid, expired, revoked or missing access token, \
                                      or one whose account may no longer sign in"),
    ),
    security(("bearer" = []))
)]
pub async fn userinfo<C: Connection + Clone>(
    req: HttpRequest,
    user: AuthenticatedUser,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    userinfo_claims_for(&user, &state, Some(&req)).await
}

/// The UserInfo response itself, for a principal already authenticated.
///
/// Shared verbatim by [`userinfo`] (GET) and [`userinfo_post`] (POST), which is
/// the whole reason W6 could add a method without touching what the endpoint
/// answers. Nothing here reads the request: the response is a function of the
/// token's subject and its scopes, so the two methods cannot diverge except in
/// how the token was carried.
/// W7 threads the `HttpRequest` in so the X7 G8 audit row can carry a peer
/// address. It is used for **nothing else**: the response stays a function of
/// the token's subject and its scopes, which is what keeps `GET` and `POST`
/// byte-identical (evidence row 91). `None` writes the audit row without an
/// address rather than not writing it.
async fn userinfo_claims_for<C: Connection + Clone>(
    user: &AuthenticatedUser,
    state: &AppState<C>,
    http_req: Option<&HttpRequest>,
) -> HttpResponse {
    let scopes: Vec<String> = user
        .claims
        .0
        .scope
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .map(String::from)
        .collect();

    let has_scope = |s: &str| scopes.iter().any(|sc| sc == s);

    // OIDC Core §5.5 — claims this grant asked for by name, resolved at the
    // authorization endpoint and carried in the token. Already filtered to
    // what AXIAM will release on a request alone
    // (`axiam_oauth2::claims_request::RELEASABLE`), so nothing here has to
    // re-decide whether a claim is consent-gated: `phone_number`,
    // `phone_number_verified` and `address` can never appear in this list, and
    // `release_sensitive_claims` below is untouched by it.
    let requested: &[String] = user
        .claims
        .0
        .axiam_requested_claims
        .as_deref()
        .unwrap_or(&[]);
    let asked_for = |c: &str| requested.iter().any(|r| r == c);
    // A claim is released when the scope that bundles it was granted, **or**
    // when it was asked for by name. §5.5 is an alternative to the scope, not
    // a filter on it — a client may use either.
    let release = |claim: &str, scope: &str| has_scope(scope) || asked_for(claim);

    // The account is read on every call (#520, P23W1-12), not only when a
    // scope needs a claim from it. UserInfo used to answer a suspended user's
    // access token until `exp`; it now applies the rule every grant and
    // `/oauth2/authorize` apply (`account_may_act`) and answers a locked,
    // inactive, anonymized, deleted or removed account with the same `401` an
    // expired or revoked token gets — one shape, so the answer says nothing
    // about which it was. One indexed read per call: UserInfo is a relying
    // party's occasional question, not the authorization hot path.
    //
    // UserInfo describes the SUBJECT of the token, and that account lives in
    // the tenant the subject inhabits — never one it happens to be acting on.
    // The two differ only for an organization-level principal whose request
    // carried `X-Axiam-Tenant`; reading the acting tenant there found no
    // account and answered with `sub` alone.
    //
    // On this route the session check reads the account in its own round trip
    // (`PrefetchAccount`, set on the `/userinfo` resource) and leaves it on the
    // request; it is the same read, one round trip earlier. Without it — a
    // validator that cannot, a cached session check — the account is read here.
    let prefetched = http_req.and_then(|req| {
        crate::extractors::auth::take_prefetched_account(
            req,
            user.principal_tenant_id,
            user.user_id,
        )
    });
    let read = match prefetched {
        Some(read) => read,
        None => {
            state
                .user_repo
                .get_by_id_cached(user.principal_tenant_id, user.user_id)
                .await
        }
    };
    let account = match read {
        Ok(u) => u,
        Err(AxiamError::NotFound { .. }) => return userinfo_account_may_not_act(),
        Err(e) => {
            tracing::error!(
                user_id = %user.user_id,
                tenant_id = %user.principal_tenant_id,
                error = %e,
                "userinfo: failed to fetch user for scoped claims"
            );
            return HttpResponse::InternalServerError().json(OAuth2ErrorResponse {
                error: "server_error".into(),
                error_description: "failed to retrieve user claims".into(),
            });
        }
    };
    if let Err(reason) = axiam_auth::service::account_may_act(&account) {
        tracing::info!(
            user_id = %user.user_id,
            tenant_id = %user.principal_tenant_id,
            reason = %reason,
            "userinfo: refusing a token whose account may no longer sign in"
        );
        return userinfo_account_may_not_act();
    }

    // The row is needed by every releasable claim, so its claims are taken
    // when any of them might be released rather than when a particular scope
    // is present.
    let (email, profile) = if has_scope("email") || has_scope("profile") || !requested.is_empty() {
        let u = account;
        (
            if release("email", "email") || asked_for("email_verified") {
                // Both members or neither: `email_verified` describes
                // `email`, so they are produced by one branch rather than
                // by two that could drift apart.
                Some((u.email, u.email_verified_at.is_some()))
            } else {
                None
            },
            // Read whenever *any* profile claim might be released. Which
            // ones actually appear is decided per claim below, because
            // §5.5 lets a client ask for `nickname` without asking for
            // `name`.
            Some((
                u.username,
                axiam_core::models::user::ProfileClaims::from_metadata(&u.metadata),
                u.updated_at,
            )),
        )
    } else {
        (None, None)
    };

    // W7 / X7 G8 — the sensitive claims, decided here and nowhere else.
    let released = release_sensitive_claims(user, state, &scopes, http_req).await;

    HttpResponse::Ok().json(UserInfoResponse {
        sub: user.user_id.to_string(),
        email: email
            .as_ref()
            .filter(|_| release("email", "email"))
            .map(|(address, _)| address.clone()),
        email_verified: email
            .as_ref()
            .filter(|_| release("email_verified", "email"))
            .map(|&(_, verified)| verified),
        preferred_username: profile
            .as_ref()
            .filter(|_| release("preferred_username", "profile"))
            .map(|(username, _, _)| username.clone()),
        // Absent, not null, when SCIM never provisioned them — OIDC Core
        // §5.3.2: a claim the OP cannot assert is omitted.
        name: profile
            .as_ref()
            .filter(|_| release("name", "profile"))
            .and_then(|(_, c, _)| c.name.clone()),
        given_name: profile
            .as_ref()
            .filter(|_| release("given_name", "profile"))
            .and_then(|(_, c, _)| c.given_name.clone()),
        family_name: profile
            .as_ref()
            .filter(|_| release("family_name", "profile"))
            .and_then(|(_, c, _)| c.family_name.clone()),
        middle_name: profile
            .as_ref()
            .filter(|_| release("middle_name", "profile"))
            .and_then(|(_, c, _)| c.middle_name.clone()),
        nickname: profile
            .as_ref()
            .filter(|_| release("nickname", "profile"))
            .and_then(|(_, c, _)| c.nickname.clone()),
        profile: profile
            .as_ref()
            .filter(|_| release("profile", "profile"))
            .and_then(|(_, c, _)| c.profile.clone()),
        picture: profile
            .as_ref()
            .filter(|_| release("picture", "profile"))
            .and_then(|(_, c, _)| c.picture.clone()),
        website: profile
            .as_ref()
            .filter(|_| release("website", "profile"))
            .and_then(|(_, c, _)| c.website.clone()),
        gender: profile
            .as_ref()
            .filter(|_| release("gender", "profile"))
            .and_then(|(_, c, _)| c.gender.clone()),
        birthdate: profile
            .as_ref()
            .filter(|_| release("birthdate", "profile"))
            .and_then(|(_, c, _)| c.birthdate.clone()),
        zoneinfo: profile
            .as_ref()
            .filter(|_| release("zoneinfo", "profile"))
            .and_then(|(_, c, _)| c.zoneinfo.clone()),
        locale: profile
            .as_ref()
            .filter(|_| release("locale", "profile"))
            .and_then(|(_, c, _)| c.locale.clone()),
        // OIDC Core §5.1 wants a NumericDate, not an RFC 3339 string.
        //
        // Scope-only: `updated_at` describes when the profile last changed, so
        // releasing it to a client that was granted no profile claim would
        // answer a question it did not ask and could not interpret.
        updated_at: profile
            .as_ref()
            .filter(|_| has_scope("profile"))
            .map(|&(_, _, at)| at.timestamp()),
        phone_number: released.phone_number,
        phone_number_verified: released.phone_number_verified,
        address: released.address,
        tenant_id: user.tenant_id.to_string(),
        org_id: user.org_id.to_string(),
    })
}

/// UserInfo's answer for a token whose account may no longer act (#520,
/// P23W1-12): the `401` the authentication extractor gives an expired or
/// revoked token, built from the same error, so a relying party cannot tell a
/// suspended account from a dead token.
fn userinfo_account_may_not_act() -> HttpResponse {
    use actix_web::ResponseError as _;
    crate::error::AxiamApiError::from(AxiamError::AuthenticationFailed {
        reason: "session revoked or expired".into(),
    })
    .error_response()
}

/// What the sensitive-scope gates allowed this UserInfo call to say.
///
/// A struct rather than a tuple so the two telephone members cannot be
/// separated: `phone_number_verified` is a statement *about* `phone_number`
/// and emitting it alone would assert something about a value the relying
/// party was not given.
#[derive(Default)]
struct ReleasedSensitiveClaims {
    phone_number: Option<String>,
    phone_number_verified: Option<bool>,
    address: Option<axiam_core::models::user::Address>,
}

impl ReleasedSensitiveClaims {
    /// The claim **names** released, for the audit row. Never the values.
    fn names(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.phone_number.is_some() {
            names.push("phone_number");
        }
        if self.phone_number_verified.is_some() {
            names.push("phone_number_verified");
        }
        if self.address.is_some() {
            names.push("address");
        }
        names
    }
}

/// Decide, and record, what `address` and `phone` release for this call
/// (X7 G8, plan §4.8).
///
/// # Every gate is re-asked here, at the moment of release
///
/// The authorization endpoint asked all of them too, and none of its answers
/// is reused. That is the whole design: an access token lives fifteen minutes
/// and a refresh of it lives thirty days, so a decision taken when the token
/// was minted is a decision that outlives the facts it rested on. Asking again
/// is what makes withdrawal immediate (T8.4) rather than effective on the next
/// token.
///
/// In order, cheapest and most decisive first:
///
/// 1. **The token's scopes.** No `phone`, no telephone number. A scope the
///    relying party never asked for cannot be released by any later gate
///    saying yes.
/// 2. **The relying party.** Taken from the token's `client_id`
///    (RFC 9068 §2.2). A token that names none — every token issued before W7,
///    and every token minted by a login, a device flow or an exchange — cannot
///    have a consent record looked up for it, and releases nothing. Fail
///    closed, and the direction matters: the alternative is "any consent this
///    subject ever gave", which would hand a postal address to a client the
///    subject consented to a *different* client receiving.
/// 3. **The profile (M10).** A `fapi2` client is refused here regardless of
///    scope, switch or record — the third of the three places the FAPI gate
///    runs, and the only one where no authorization request is in hand.
/// 4. **The tenant switch.** The operator's decision outranks the subject's.
/// 5. **The consent record**, matched on client *and* on the exact scope set.
///
/// # A read that fails releases nothing
///
/// Every fallible step below resolves to "release nothing" and logs. A
/// UserInfo response missing an optional claim is what OIDC Core §5.3.2 calls
/// an omitted claim and what the conformance suite treats as a WARNING; a
/// UserInfo response carrying a postal address the subject withdrew is a
/// personal-data breach. Those are not comparable failures and the code does
/// not treat them as if they were.
async fn release_sensitive_claims<C: Connection + Clone>(
    user: &AuthenticatedUser,
    state: &AppState<C>,
    scopes: &[String],
    http_req: Option<&HttpRequest>,
) -> ReleasedSensitiveClaims {
    let none = ReleasedSensitiveClaims::default();

    // 1. Scope.
    let wanted = axiam_oauth2::sensitive::requested(scopes);
    if wanted.is_empty() {
        return none;
    }

    // 2. The relying party.
    let Some(client_id) = user.claims.0.client_id.as_deref() else {
        tracing::debug!(
            user_id = %user.user_id,
            "an access token carrying a sensitive scope names no client_id, so no consent \
             record can be found for it; releasing nothing"
        );
        return none;
    };

    // 3. The profile — M10.
    match state
        .oauth2_client_repo
        .get_by_client_id(user.principal_tenant_id, client_id)
        .await
    {
        Ok(client) if client.profile.is_fapi2() => {
            tracing::warn!(
                %client_id,
                "a fapi2-issued access token carries a GDPR-sensitive scope; the fapi2 lane \
                 collects no consent record and nothing is released"
            );
            return none;
        }
        Ok(_) => {}
        Err(e) => {
            tracing::error!(
                error = %e,
                %client_id,
                "could not read the client behind this access token; releasing no sensitive \
                 claims rather than releasing them unprofiled"
            );
            return none;
        }
    }

    // 4. The tenant switch.
    let enabled = match state.tenant_repo.get_by_id(user.principal_tenant_id).await {
        Ok(tenant) => axiam_core::repository::SettingsRepository::get_effective_settings(
            &state.settings_repo,
            tenant.organization_id,
            user.principal_tenant_id,
        )
        .await
        .map(|s| s.oidc.sensitive_scopes_enabled)
        .unwrap_or(false),
        Err(_) => false,
    };
    if !enabled {
        return none;
    }

    // 5. The consent record, on this client and this exact scope set.
    let consent_type = axiam_oauth2::sensitive::consent_type(client_id);
    let version = axiam_oauth2::sensitive::consent_version(&wanted);
    let consented = axiam_core::repository::ConsentRepository::list_by_user(
        &state.gdpr.consent_repo,
        user.principal_tenant_id,
        user.user_id,
    )
    .await
    .map(|records| {
        records
            .iter()
            .any(|c| c.consent_type == consent_type && c.version == version)
    })
    .unwrap_or(false);
    if !consented {
        return none;
    }

    // Only now is the row read. Reaching for the data before the gates had
    // finished would mean a telephone number in memory on a path that was
    // never going to release it.
    let Ok(subject) = state
        .user_repo
        .get_by_id(user.principal_tenant_id, user.user_id)
        .await
    else {
        tracing::error!(
            user_id = %user.user_id,
            "could not read the subject for its consented claims; releasing nothing"
        );
        return none;
    };

    let mut released = ReleasedSensitiveClaims::default();
    if wanted.contains(&"phone") {
        // The verified flag rides with the number and never travels alone.
        if let Some(number) = subject.phone_number {
            released.phone_number_verified = Some(subject.phone_number_verified_at.is_some());
            released.phone_number = Some(number);
        }
    }
    if wanted.contains(&"address") {
        released.address = subject.address;
    }

    let names = released.names();
    if !names.is_empty() {
        audit_sensitive_claims_released(state, http_req, user, client_id, &names).await;
    }
    released
}

/// Record that sensitive claims were released — **names, never values**
/// (X7 G8, T8.6).
///
/// The audit log is queryable by operators and exported to subjects under
/// Art. 15, so a row carrying the telephone number would be a second copy of
/// the personal data in a store whose whole point is that it is append-only
/// and cannot be erased. What the row has to answer is *who was given what
/// kind of thing, when*, and claim names answer that exactly.
///
/// A failure to write is logged and swallowed. Losing an audit row is bad;
/// failing a UserInfo call the four gates already allowed is worse, and would
/// turn the audit store's availability into the relying party's.
async fn audit_sensitive_claims_released<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: Option<&HttpRequest>,
    user: &AuthenticatedUser,
    client_id: &str,
    claim_names: &[&str],
) {
    if let Err(e) = state
        .audit_repo
        .append(CreateAuditLogEntry {
            tenant_id: user.principal_tenant_id,
            actor_id: user.user_id,
            actor_type: ActorType::User,
            action: "userinfo.sensitive_claims_released".into(),
            resource_id: None,
            outcome: AuditOutcome::Success,
            ip_address: http_req.and_then(peer_ip),
            metadata: Some(serde_json::json!({
                "client_id": truncate_bytes_on_char_boundary(client_id),
                "claims": claim_names,
            })),
            organization_id: None,
        })
        .await
    {
        tracing::error!(
            error = %e,
            user_id = %user.user_id,
            %client_id,
            "could not record a sensitive-claims release; the UserInfo response is unaffected"
        );
    }
}

/// The form body `POST /oauth2/userinfo` accepts (RFC 6750 §2.2).
///
/// Unknown fields are ignored, as serde does by default: RFC 6750 §2.2 defines
/// one parameter and says nothing about others, and a UserInfo request that
/// also carried, say, a `client_id` is not malformed.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct UserInfoPostForm {
    /// The access token, per RFC 6750 §2.2.
    access_token: Option<String>,
}

/// Hand-written so that the token cannot be logged by anyone who reaches for
/// `?form` — hazard 1 of plan §4.9's G10, and the same line the repository drew
/// in `e33977d` for a `Set-Cookie` header carrying a credential.
///
/// A derived `Debug` would print the bearer token verbatim into whichever
/// `tracing` field, panic message or `dbg!` picked it up. Deriving nothing at
/// all would make that a compile error, which is stronger — but it is also
/// undone by anyone who adds `#[derive(Debug)]` to make a borrow checker
/// message readable. This states the intent where it will be read.
impl std::fmt::Debug for UserInfoPostForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserInfoPostForm")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// `POST /oauth2/userinfo` — the same endpoint, the other method (W6, plan
/// §4.9 G10; OIDC Core §5.3, which says an OP MUST support both).
///
/// # Why a second handler rather than a second extractor
///
/// The access token may arrive in the `Authorization` header (RFC 6750 §2.1) or
/// — on POST only — in an `access_token` form field (§2.2). The second carrier
/// lives in the body, which [`AuthenticatedUser`]'s `FromRequest` impl does not
/// read and must not start reading: that impl is on the path `GET` takes, and
/// on the path every other authenticated route in the tree takes. Resolving the
/// token here instead leaves all of them untouched, which is what makes "GET
/// behaviour is unchanged" a property of the routing table rather than a claim
/// about a shared code path. Both arms then hand the same
/// [`AuthenticatedUser`] to the same [`userinfo_claims`].
///
/// # The refusals, and where each is decided
///
/// * **Two carriers, one request.** RFC 6750 §2: *"Clients MUST NOT use more
///   than one method to transmit the token in each request."* A form field
///   presented together with an `Authorization` header is refused here with
///   `400 invalid_request`, and the refusal names neither token — it does not
///   read them at all, so there is nothing to leak into the body or the log.
///   The `axiam_access` cookie is refused alongside the form field for the same
///   reason even though it is not one of RFC 6750's methods: it is a second
///   credential naming a possibly different subject, and the alternative to
///   refusing is choosing silently between two identities.
/// * **The cookie alone still authenticates, exactly as on GET.** That is
///   today's behaviour and invariant 4 keeps it. It is a CSRF surface in
///   principle — `/oauth2` is not wrapped in `CsrfMiddleware`, only `/api/v1`
///   is — and it fails closed in practice because `axiam_access` is
///   `SameSite=Strict` (`middleware::csrf::access_cookie`), so a cross-site
///   form POST carries no cookie and lands here unauthenticated. That is a
///   property of the cookie, not of this handler, so it is pinned by a test
///   rather than asserted by this comment
///   (`oauth2_userinfo_post_test.rs::the_access_cookie_is_strict_so_a_cross_site_post_cannot_be_authenticated_by_it`).
/// * **`access_token` in the query string is never read** — on either method.
///   RFC 6750 §2.3 deprecates that form because it puts a credential in a URL,
///   a `Referer` and every access log in the path. Refusing it would mean
///   reading it first, and the parameter's problem is that it exists at all,
///   not that a server honours it. So there is no code here that looks at the
///   query string, and a `GET /oauth2/userinfo?access_token=…` is simply an
///   unauthenticated request with an odd URL.
///
/// # An empty field is not a carrier
///
/// `access_token=` transmits no token, so it is treated as absent rather than
/// as a second method or as an invalid credential. A request carrying an empty
/// field and a real `Authorization` header is answered, not refused.
#[utoipa::path(
    post,
    path = "/oauth2/userinfo",
    tag = "oidc",
    request_body(
        content = UserInfoPostForm,
        content_type = "application/x-www-form-urlencoded",
        description = "RFC 6750 §2.2 form-encoded access token. Omit the body \
                       entirely to present the token in the Authorization header \
                       instead; presenting it both ways is refused."
    ),
    responses(
        (status = 200, description = "UserInfo response — byte-identical to what \
                                      GET answers for the same token",
         body = UserInfoResponse),
        (status = 400, description = "The access token was presented by more than \
                                      one method (RFC 6750 §2)"),
        (status = 401, description = "Invalid, expired, revoked or missing access token, \
                                      or one whose account may no longer sign in"),
    ),
    security(("bearer" = []))
)]
pub async fn userinfo_post<C: Connection + Clone>(
    req: HttpRequest,
    form: Option<web::Form<UserInfoPostForm>>,
    maybe_user: MaybeAuthenticatedUser,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    use actix_web::ResponseError as _;

    let body_token = form
        .as_ref()
        .and_then(|f| f.access_token.as_deref())
        .map(str::trim)
        .filter(|t| !t.is_empty());

    let Some(body_token) = body_token else {
        // No §2.2 carrier: this is a header- or cookie-authenticated request,
        // and `MaybeAuthenticatedUser` holds precisely what actix would have
        // handed a `AuthenticatedUser` handler — the same principal, or the
        // same 401.
        return match maybe_user.into_result() {
            Ok(user) => userinfo_claims_for(&user, &state, Some(&req)).await,
            Err(e) => e.error_response(),
        };
    };

    let header_present = req
        .headers()
        .contains_key(actix_web::http::header::AUTHORIZATION);
    let cookie_present = req.cookie_0_18("axiam_access").is_some();
    if header_present || cookie_present {
        return HttpResponse::BadRequest().json(OAuth2ErrorResponse {
            error: "invalid_request".into(),
            error_description: "the access token was presented by more than one method; \
                 RFC 6750 section 2 permits exactly one per request"
                .into(),
        });
    }

    match crate::extractors::auth::authenticate_presented_token(&req, body_token).await {
        Ok(user) => userinfo_claims_for(&user, &state, Some(&req)).await,
        Err(e) => e.error_response(),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Build a redirect response with error parameters per RFC 6749
/// section 4.1.2.1.
/// Append the RFC 9207 `iss` authorization-response parameter (X5.1).
///
/// # Why this matters, and why it is unconditional
///
/// RFC 9207 exists because of the **mix-up attack**: a client that talks to
/// more than one authorization server, and receives an authorization response
/// on a shared redirect URI, cannot otherwise tell which server sent it. An
/// attacker who controls one of those servers can therefore have a code minted
/// by an honest server delivered to the attacker's own token endpoint — or the
/// reverse. `iss` names the sender, so the client can check that the response
/// came from the server it started the flow with.
///
/// Emitted for **every** client, not just FAPI ones. RFC 9207 §2.4 says an AS
/// that supports the parameter SHOULD include it in every authorization
/// response; a client that does not understand it ignores an unknown query
/// parameter, which is the behaviour RFC 6749 §4.1.2 already requires of it.
/// Making it conditional would mean a client only gets mix-up protection when
/// somebody remembered to switch it on — and mix-up is precisely the attack a
/// client does not know it is under.
///
/// It goes on the **error** redirect too. RFC 9207 §2.4 is explicit about
/// this, and it is not a formality: one variant of the mix-up attack works by
/// injecting an error response, so a client that validates `iss` on success
/// and skips it on failure has left the door it just closed ajar.
/// The config this request stamps an `iss` with (T21.6).
///
/// The deployment's own, borrowed and free, for every request that did not
/// arrive on a `/t/{tenant_id}` path — which is every request on a deployment
/// with `AXIAM__AUTH__TENANT_ISSUER_PATHS` unset. A clone carrying the tenant
/// issuer for one that did, so that the RFC 9207 `iss` parameter, the access
/// token, the ID token and the logout token all say what the discovery document
/// the client read says.
fn issuer_config<'a, C: Connection + Clone>(
    req: &HttpRequest,
    state: &'a AppState<C>,
) -> std::borrow::Cow<'a, AuthConfig> {
    crate::middleware::tenant_path::minting_config(req, &state.auth_config)
}

/// [`issuer_config`] for a token-endpoint grant, which carries the issuer on
/// its [`TokenRequestContext`] rather than reading the request again (T21.6).
fn uma_issuer_config<'a, C: Connection + Clone>(
    ctx: &TokenRequestContext,
    state: &'a AppState<C>,
) -> std::borrow::Cow<'a, AuthConfig> {
    match ctx.issuer.as_deref() {
        None => std::borrow::Cow::Borrowed(&state.auth_config),
        Some(issuer) => std::borrow::Cow::Owned(AuthConfig {
            request_issuer: Some(issuer.to_owned()),
            ..state.auth_config.clone()
        }),
    }
}

fn append_issuer(url: &mut url::Url, auth_config: &AuthConfig) {
    let issuer = auth_config.effective_issuer();
    if issuer.is_empty() {
        // Nothing sensible to assert. Emitting an empty `iss` would be worse
        // than omitting it: a client comparing it against its configured
        // issuer would fail every flow, and one comparing loosely might pass
        // anything.
        tracing::warn!(
            "no issuer is configured, so the RFC 9207 `iss` authorization-response              parameter cannot be emitted; clients cannot detect a mix-up attack"
        );
        return;
    }
    url.query_pairs_mut().append_pair("iss", issuer);
}

fn build_error_redirect(
    redirect_uri: &str,
    error: &OAuth2Error,
    state: Option<&str>,
    auth_config: &AuthConfig,
) -> HttpResponse {
    log_server_error(error);
    let mut url = match url::Url::parse(redirect_uri) {
        Ok(u) => u,
        Err(_) => {
            // Unparseable redirect_uri — return direct error
            return HttpResponse::BadRequest().json(OAuth2ErrorResponse {
                error: error.error_code().to_string(),
                error_description: error.error_description(),
            });
        }
    };
    url.query_pairs_mut()
        .append_pair("error", error.error_code())
        .append_pair("error_description", &error.error_description());
    if let Some(state) = state {
        url.query_pairs_mut().append_pair("state", state);
    }
    // RFC 9207 §2.4 — see `append_issuer`. Error responses carry `iss` too,
    // because one form of the mix-up attack is an injected error response.
    append_issuer(&mut url, auth_config);
    HttpResponse::Found()
        .append_header(("Location", url.to_string()))
        .finish()
}

/// `POST /oauth2/device_authorization` — RFC 8628 §3.1–3.2 (B2).
///
/// Issues a `device_code` (the secret the device polls with), a short
/// `user_code` (the string a human reads off a screen and types elsewhere),
/// and the `verification_uri` to send them to.
///
/// **The client authenticates by its registered method (#635).** RFC 8628
/// exists for input-constrained clients — a television, a CLI, an IoT sensor —
/// which are usually public: a client registered with
/// `token_endpoint_auth_method: none` presents nothing, as before, and is
/// refused if it presents a credential. A confidential client presents its
/// credential here as at the token endpoint (RFC 8628 §3.1 → RFC 6749
/// §3.2.1): its secret, a client assertion, or its certificate. Either way
/// `client_id` must name a client of a live tenant that holds this grant;
/// without that any string could mint pending grants and exhaust the
/// user-code space, which is a denial of service against every legitimate
/// device at once. A failed client authentication is `401 invalid_client`
/// with the RFC 6749 §5.2 challenge, and is audited as at the token endpoint.
///
/// The endpoint carries its own rate-limit bucket (see `server.rs`) rather
/// than sharing the generic token bucket: it is reachable without a
/// credential and it allocates state, which is a different abuse profile from
/// the token endpoint's.
#[utoipa::path(
    post,
    path = "/oauth2/device_authorization",
    tag = "oauth2",
    params(TenantQuery),
    request_body(
        content_type = "application/x-www-form-urlencoded",
        content = DeviceAuthorizationRequest,
    ),
    responses(
        (status = 200, description = "Device and user codes",
         body = DeviceAuthorizationResponse),
        (status = 400, description = "OAuth2 error", body = OAuth2ErrorResponse),
        (status = 401, description = "Client authentication failed",
         body = OAuth2ErrorResponse),
    ),
)]
pub async fn device_authorization<C: Connection + Clone>(
    http_req: HttpRequest,
    tenant_query: web::Query<TenantQuery>,
    form: web::Form<DeviceAuthorizationRequest>,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    // W8 / RFC 6749 §5.2 — the challenge is decided from the request, before
    // the handler runs, and applied to whatever 401 it produces.
    let challenge = client_auth_challenge(&http_req);
    with_client_auth_challenge(
        device_authorization_inner(http_req, tenant_query, form, state).await,
        challenge,
    )
}

/// See [`token_inner`] for why this split exists.
async fn device_authorization_inner<C: Connection + Clone>(
    http_req: HttpRequest,
    tenant_query: web::Query<TenantQuery>,
    form: web::Form<DeviceAuthorizationRequest>,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    let tenant_id = tenant_query.into_inner().tenant_id;
    let req = form.into_inner();

    // No CIMD materialisation here, unlike PAR and the token endpoint: a
    // `managed_by: cimd` client can never hold this grant (`cimd.rs` admits
    // the two code grants only), so a URL-shaped `client_id` would buy an
    // outbound fetch for a refusal.
    //
    // #635 — the token endpoint's client-authentication path: the same
    // request context (the Basic header, the verified client certificate, the
    // assertion), the registration deciding the method.
    let ctx = match token_request_context(&http_req) {
        Ok(ctx) => ctx.with_assertion(
            req.client_assertion.as_deref(),
            req.client_assertion_type.as_deref(),
        ),
        Err(response) => return *response,
    };
    let client_id = match axiam_oauth2::token::resolve_client_id(req.client_id.as_deref(), &ctx) {
        Ok(id) => id.to_owned(),
        Err(e) => return build_oauth2_error_response(&e),
    };
    let client = match state
        .oauth2
        .token_service
        .authenticate_device_authorization(
            tenant_id,
            &client_id,
            req.client_secret.as_deref(),
            &ctx,
        )
        .await
    {
        Ok(client) => client,
        Err(e) => {
            if matches!(e, OAuth2Error::InvalidClient(_)) {
                // The token endpoint's detection, for the same event at a
                // second endpoint: detached, so the response time says nothing
                // about the tenant (§22.3 residual 1), and attributed by the
                // same SEC-087 rules.
                let tenant_repo = state.tenant_repo.clone();
                let audit_repo = state.audit_repo.clone();
                let peer = peer_ip(&http_req);
                let forwarded = client_ip(&http_req);
                actix_web::rt::spawn(async move {
                    append_client_auth_failure_audit(
                        &tenant_repo,
                        &audit_repo,
                        tenant_id,
                        Some(client_id.as_str()),
                        DEVICE_CODE_GRANT_TYPE,
                        peer,
                        forwarded,
                    )
                    .await;
                });
            }
            return build_oauth2_error_response(&e);
        }
    };

    match state
        .oauth2
        .device_authorization_service
        .authorize(tenant_id, client, req)
        .await
    {
        Ok(resp) => HttpResponse::Ok()
            .append_header(("Cache-Control", "no-store"))
            .append_header(("Pragma", "no-cache"))
            .json(resp),
        Err(e) => build_oauth2_error_response(&e),
    }
}

/// The one `error_description` every `claim_token` refusal answers (wave-5
/// review F5): not a user token, an RPT, no live session, or an account that may
/// not act are indistinguishable to the client; the audit record has the reason.
const UMA_CLAIM_TOKEN_REFUSED: &str = "the claim_token is not a live user access token";

/// The `urn:ietf:params:oauth:grant-type:token-exchange` arm of the token
/// endpoint (B3).
///
/// The form is re-read rather than typed at the route because RFC 8693's
/// parameters are disjoint from RFC 6749's and actix deserializes one body
/// once — so `TokenRequest` carries the shared fields and the
/// exchange-specific ones are pulled from the raw form here.
/// X2 — `grant_type=urn:ietf:params:oauth:grant-type:uma-ticket`.
///
/// Redeems a permission ticket for an RPT. Four things are worth naming.
///
/// **The client authenticates, and the ticket is bound to it.** A ticket is
/// minted by a resource server through the Protection API and redeemed by that
/// same resource server; `consume` matches on `client_id`, so a ticket leaked
/// to another client is not a usable credential — and a wrong-client attempt
/// changes nothing rather than burning the rightful holder's ticket.
///
/// **`claim_token` is required, though UMA 2.0 calls it optional.** The spec's
/// other two ways to name a requesting party — an RPT presented for
/// incremental authorization, and interactive claims-gathering — are both
/// deferred to v2, so this is the only channel that exists. Requiring it and
/// saying so beats resolving to some default subject, which would mint an RPT
/// for a party nobody named.
///
/// **The subject token is validated, not trusted.** It is a signed AXIAM access
/// token; its remaining life bounds the RPT's, which is what stops an RPT from
/// outliving the authorization it rests on.
///
/// **Refusals are uniform.** Every ticket rejection — unknown, consumed,
/// expired, wrong client — answers `invalid_grant` with one message, because a
/// caller that could tell them apart could probe for live ticket handles.
async fn handle_uma_ticket<C: Connection + Clone>(
    req: &HttpRequest,
    tenant_id: Uuid,
    form: TokenRequest,
    state: &web::Data<AppState<C>>,
    authz: &crate::authz::AuthzData,
    ctx: &TokenRequestContext,
) -> HttpResponse {
    // SEC-093: only `client_id` is required up front. Whether the credential
    // that must accompany it is a secret, a certificate or a signed assertion
    // is a property of the REGISTRATION, so it cannot be decided before the
    // lookup — `authenticate_client` decides it, and answers the same
    // `invalid_client` for "no credential" as for "wrong credential".
    //
    // T21.2 — a public client may not obtain an RPT. The uma-ticket grant
    // mints a token naming a requesting party on the strength of the calling
    // client's identity, and a public client's identity is a `client_id`
    // anybody who has seen one of its authorization requests knows. The admin
    // API cannot refuse this combination at registration — `uma-ticket` is not
    // a registrable grant type — so the refusal has to be here.
    let client = match authenticate_attributable_client(
        tenant_id,
        &form,
        state,
        ctx,
        "uma-ticket",
        "an RPT",
    )
    .await
    {
        Ok(client) => client,
        Err(response) => return *response,
    };

    // Counted after authentication, keyed by the authenticated client — the
    // same reasoning as the token-exchange bucket: an unauthenticated caller
    // must not be able to consume a real client's allowance, and per-IP would
    // collapse a whole mesh behind one NAT into a single bucket.
    if !state.shared_rate_limit.check_at(
        &format!("oauth2_uma_ticket:{}:{}", tenant_id, client.client_id),
        chrono::Utc::now(),
        state.rate_limit_cfg.uma_ticket_per_min,
    ) {
        return slow_down("uma-ticket rate limit exceeded for this client");
    }

    // SEC-096: the same two gates the token-exchange grant now runs, for the
    // same reason — an RPT is an access token, and a `fapi2` client must not
    // be able to obtain an unconstrained one through the grant nobody wired
    // the profile gate into.
    let cnf = match profile_and_binding(&client, state, ctx) {
        Ok(cnf) => cnf,
        Err(e) => return build_oauth2_error_response(&e),
    };

    let Some(ticket) = form.ticket.as_deref().filter(|t| !t.is_empty()) else {
        return build_oauth2_error_response(&OAuth2Error::InvalidRequest(
            "ticket is required for the uma-ticket grant".into(),
        ));
    };

    let Some(claim_token) = form.claim_token.as_deref().filter(|t| !t.is_empty()) else {
        return build_oauth2_error_response(&OAuth2Error::InvalidRequest(
            "claim_token is required for the uma-ticket grant: it names the \
             requesting party, and v1 implements neither incremental \
             authorization nor claims-gathering"
                .into(),
        ));
    };

    // An unrecognised format is refused rather than assumed. Guessing would
    // mean validating a foreign token with the wrong verifier.
    if let Some(format) = form.claim_token_format.as_deref().filter(|f| !f.is_empty())
        && format != UMA_CLAIM_TOKEN_FORMAT
    {
        return build_oauth2_error_response(&OAuth2Error::InvalidRequest(format!(
            "unsupported claim_token_format '{format}'; v1 accepts only \
             '{UMA_CLAIM_TOKEN_FORMAT}'"
        )));
    }

    let claims = match axiam_auth::token::validate_access_token(claim_token, &state.auth_config) {
        Ok(validated) => validated.0,
        Err(_) => {
            return build_oauth2_error_response(&OAuth2Error::InvalidGrant(
                "claim_token is not a valid access token".into(),
            ));
        }
    };

    let Ok(subject_id) = claims.sub.parse::<Uuid>() else {
        return build_oauth2_error_response(&OAuth2Error::InvalidGrant(
            "claim_token does not name a user as its subject".into(),
        ));
    };

    // The requesting party must belong to the tenant the ticket was minted in.
    // Without this a token from tenant A could redeem a ticket in tenant B and
    // be evaluated against B's grants under A's subject id.
    if claims.tenant_id != tenant_id.to_string() {
        return build_oauth2_error_response(&OAuth2Error::InvalidGrant(
            "claim_token belongs to a different tenant".into(),
        ));
    }

    // N3 — the claim_token is a bearer credential presented for a decision,
    // so it must still be a live principal by the same rules REST admission,
    // introspection and the refresh/code/CIBA grants apply: a user token (a
    // machine token whose `sub` happens to parse as a user id is not a
    // requesting party), whose session has not been revoked or expired, and
    // whose account may still act. The signature and `exp` alone left a
    // logged-out user's token good for an RPT until its `exp`.
    //
    // Wave-5 review F5: every refusal answers ONE description — telling a
    // client "locked" from "revoked" from "not a user token" is an account
    // oracle — and every refusal is audited with its reason.
    let refuse = |reason: &str| {
        tracing::info!(
            target: "axiam::audit",
            event = "uma.rpt_refused",
            tenant_id = %tenant_id,
            client_id = %client.client_id,
            subject = %claims.sub,
            reason = %reason,
            "uma-ticket grant refused: the claim_token is not a live user's"
        );
        build_oauth2_error_response(&OAuth2Error::InvalidGrant(UMA_CLAIM_TOKEN_REFUSED.into()))
    };
    // An RPT names a user and a live session, but it is the outcome of this
    // grant, not a sign-in: accepting it would let a client that holds one RPT
    // obtain further permissions of that user.
    if claims.is_rpt() {
        return refuse("an RPT is not a user access token");
    }
    if claims.sub_kind != axiam_auth::token::SubjectKind::User {
        return refuse("not a user access token");
    }
    // The session the token names (`sid`, else `jti` for a first-party
    // sign-in token). A user token that names none (a device-grant token, an
    // exchanged token minted before exchanged tokens carried `sid`), or one
    // that is not a session id, cannot be live.
    let session_id = match claims.session_reference().map(Uuid::parse_str) {
        Some(Ok(session_id)) => session_id,
        _ => return refuse("names no session"),
    };
    if !state
        .session_validator
        .is_session_active(tenant_id, session_id, subject_id)
        .await
    {
        return refuse("session revoked or expired");
    }
    // #1112: nor one issued through a client that is deleted since.
    let machines = crate::extractors::auth::machine_admission_of(req);
    match crate::extractors::auth::admit_machine_principal(machines.as_ref(), tenant_id, &claims)
        .await
    {
        Ok(()) => {}
        Err(crate::error::AxiamApiError(AxiamError::AuthenticationFailed { .. })) => {
            return refuse("the client it was issued through is deleted");
        }
        Err(e) => {
            tracing::error!(
                tenant_id = %tenant_id,
                error = %e,
                "uma-ticket grant: the claim_token's client could not be read"
            );
            return build_oauth2_error_response(&OAuth2Error::ServerError("server error".into()));
        }
    }
    match state
        .user_repo
        .get_by_id_cached(tenant_id, subject_id)
        .await
    {
        Ok(account) => {
            if let Err(reason) = axiam_auth::service::account_may_act(&account) {
                return refuse(&format!("account may not act: {reason}"));
            }
        }
        Err(AxiamError::NotFound { .. }) => return refuse("account not found"),
        Err(e) => {
            // The detail is for the log, never for the client.
            tracing::error!(
                tenant_id = %tenant_id,
                error = %e,
                "uma-ticket grant: the claim_token's account could not be read"
            );
            return build_oauth2_error_response(&OAuth2Error::ServerError("server error".into()));
        }
    }

    let subject_remaining_secs = claims.exp - chrono::Utc::now().timestamp();

    let granted = match state
        .uma_service(authz.get_ref().clone())
        .exchange_ticket(
            tenant_id,
            &client.client_id,
            ticket,
            subject_id,
            subject_remaining_secs,
        )
        .await
    {
        Ok(granted) => granted,
        Err(e) => {
            tracing::info!(
                target: "axiam::audit",
                event = "uma.rpt_refused",
                tenant_id = %tenant_id,
                client_id = %client.client_id,
                subject = %subject_id,
                error = e.wire_error(),
                "uma-ticket grant refused"
            );
            return uma_refusal_response(e);
        }
    };

    let org_id = match claims.org_id.parse::<Uuid>() {
        Ok(id) => id,
        Err(_) => {
            return build_oauth2_error_response(&OAuth2Error::ServerError(
                "claim_token carries an unparseable org_id".into(),
            ));
        }
    };

    // X1 / SB-18 (N17, D-3) — an RPT is an access token, so the grant that
    // mints one runs the `token.pre_issue` veto like every other. The payload's
    // `scopes` are the distinct resource scopes the ticket was granted (an RPT
    // carries no OAuth2 `scope`; these are what it authorises). The ticket is
    // already spent, as the authorization code is on every other grant when a
    // reactor vetoes: the resource server obtains a fresh one.
    let mut granted_scopes: Vec<String> = granted
        .permissions
        .iter()
        .flat_map(|p| p.resource_scopes.iter().cloned())
        .collect();
    granted_scopes.sort();
    granted_scopes.dedup();
    let ext = match axiam_oauth2::token::run_pre_issue_gate(
        &state.events.reactor_gate,
        tenant_id,
        &subject_id.to_string(),
        "user",
        &client.client_id,
        &granted_scopes,
        None,
    )
    .await
    {
        Ok(ext) => ext,
        Err(e) => {
            tracing::info!(
                target: "axiam::audit",
                event = "uma.rpt_refused",
                tenant_id = %tenant_id,
                client_id = %client.client_id,
                subject = %subject_id,
                error = e.error_code(),
                "uma-ticket grant refused by a token.pre_issue reactor"
            );
            return build_oauth2_error_response(&e);
        }
    };

    let rpt = match axiam_auth::token::rpt_spec(
        subject_id,
        tenant_id,
        org_id,
        granted.permissions.clone(),
        granted.lifetime_secs,
        // N3 — the RPT names the session it rests on, so introspection's
        // session gate ends it with that session instead of at `exp`.
        Some(session_id),
        cnf.clone(),
    )
    // #1112 — the client that redeemed the ticket, so the RPT ends with it.
    .client_id(Some(&client.client_id))
    // X1 / SB-18 — what a `token.pre_issue` reactor contributed.
    .ext(ext)
    // T21.6 — the RPT is a token this request minted, so it names the
    // issuer the request arrived under like every other one.
    .issue(&uma_issuer_config(ctx, state))
    {
        Ok(token) => token,
        Err(e) => return build_oauth2_error_response(&OAuth2Error::ServerError(e.to_string())),
    };

    // Audited before the token is returned: the ticket is already consumed at
    // this point, so a crash between issuing and logging would leave a spent
    // ticket with no record of what it bought.
    tracing::info!(
        target: "axiam::audit",
        event = "uma.rpt_issued",
        tenant_id = %tenant_id,
        client_id = %client.client_id,
        subject = %subject_id,
        pairs = granted.permissions.len(),
        lifetime_secs = granted.lifetime_secs,
        "RPT issued"
    );

    HttpResponse::Ok()
        .append_header(("Cache-Control", "no-store"))
        .append_header(("Pragma", "no-cache"))
        .json(TokenResponse {
            access_token: rpt,
            // SEC-096 / RFC 9449 §5: `DPoP` when the RPT is DPoP-bound,
            // `Bearer` for everything else — which is every client that did
            // not register DPoP binding.
            token_type: axiam_oauth2::dpop::token_type_for(cnf.as_ref()),
            expires_in: granted.lifetime_secs as u64,
            refresh_token: None,
            scope: None,
            id_token: None,
        })
}

/// Render a [`UmaError`] as the token endpoint's error response.
///
/// # Why `access_denied` does not go through `build_oauth2_error_response`
///
/// That helper maps everything except `invalid_client` and `server_error` to
/// **400**, which is right for RFC 6749 and right for RFC 8628 — the device
/// grant's `access_denied` (the user said no) is a 400 and must stay one.
///
/// UMA 2.0 §3.3.6 specifies **403** for a request the authorization server
/// refuses on the merits, and a UMA-conforming resource server distinguishes
/// "you may not have this" from "your request was malformed" by exactly that
/// status. Routing the UMA refusal through the shared helper would answer 400
/// and quietly fail conformance, so this one status is built here. Every other
/// UMA error keeps the shared mapping.
fn uma_refusal_response(e: UmaError) -> HttpResponse {
    if matches!(e, UmaError::AccessDenied) {
        return HttpResponse::Forbidden()
            .append_header(("Cache-Control", "no-store"))
            .append_header(("Pragma", "no-cache"))
            .json(OAuth2ErrorResponse {
                // v1 sends no `need_info` alongside it: that field exists to
                // steer a client into claims-gathering, which is deferred, so
                // sending it would point at a flow that does not run.
                error: "access_denied".into(),
                error_description:
                    "the requesting party is not authorized for every requested permission".into(),
            });
    }
    build_oauth2_error_response(&uma_error_to_oauth2(e))
}

/// The client of a grant whose token must be attributable — the uma-ticket
/// and token-exchange grants: `client_id` is required up front and the client
/// authenticated (SEC-093), then a public client is refused (T21.2), since it
/// presents no credential.
///
/// `grant` names the grant in the refusals; `attributable` is what must be
/// attributable (`an RPT`). `Err` carries the response to answer with, boxed
/// for the reason [`AuthorizeRefusal`] is: an inline `HttpResponse` is past
/// `clippy::result_large_err`'s threshold.
async fn authenticate_attributable_client<C: Connection + Clone>(
    tenant_id: Uuid,
    form: &TokenRequest,
    state: &web::Data<AppState<C>>,
    ctx: &TokenRequestContext,
    grant: &str,
    attributable: &str,
) -> Result<axiam_core::models::oauth2_client::OAuth2Client, Box<HttpResponse>> {
    let Some(client_id) = form.client_id.as_deref() else {
        return Err(Box::new(build_oauth2_error_response(
            &OAuth2Error::InvalidClient(format!(
                "the {grant} grant requires client authentication"
            )),
        )));
    };

    let client = state
        .oauth2
        .token_service
        .authenticate_client(tenant_id, client_id, form.client_secret.as_deref(), ctx)
        .await
        .map_err(|e| Box::new(build_oauth2_error_response(&e)))?;

    if client.token_endpoint_auth_method.is_public() {
        return Err(Box::new(build_oauth2_error_response(
            &OAuth2Error::UnauthorizedClient(format!(
                "a public client (token_endpoint_auth_method: none) cannot use the {grant} \
                 grant: it presents no credential, and {attributable} must be attributable"
            )),
        )));
    }
    Ok(client)
}

/// The `429 slow_down` of a grant's own rate-limit bucket.
fn slow_down(description: &str) -> HttpResponse {
    HttpResponse::TooManyRequests()
        .append_header(("Cache-Control", "no-store"))
        .json(OAuth2ErrorResponse {
            error: "slow_down".into(),
            error_description: description.into(),
        })
}

/// SEC-096's two gates for a grant that mints an access token outside the
/// three ordinary grants: the registration's FAPI profile, re-checked, then
/// the confirmation claim (`cnf`) the client earned on this request.
fn profile_and_binding<C: Connection + Clone>(
    client: &axiam_core::models::oauth2_client::OAuth2Client,
    state: &web::Data<AppState<C>>,
    ctx: &TokenRequestContext,
) -> Result<Option<axiam_auth::token::CnfClaim>, OAuth2Error> {
    axiam_oauth2::fapi::enforce_token_request(client, ctx.evidence())?;
    state
        .oauth2
        .token_service
        .certificate_binding_for(client, ctx)
}

/// Map a [`UmaError`] onto the OAuth2 error shape the token endpoint answers.
fn uma_error_to_oauth2(e: UmaError) -> OAuth2Error {
    match e {
        UmaError::InvalidRequest(m) => OAuth2Error::InvalidRequest(m),
        UmaError::InvalidGrant(m) => OAuth2Error::InvalidGrant(m),
        UmaError::AccessDenied => OAuth2Error::AccessDenied(
            "the requesting party is not authorized for every requested permission".into(),
        ),
        UmaError::ExpiredSubjectToken => {
            OAuth2Error::InvalidGrant("the presented claim_token has expired".into())
        }
        UmaError::Server(m) => OAuth2Error::ServerError(m),
    }
}

async fn handle_token_exchange<C: Connection + Clone>(
    req: &HttpRequest,
    tenant_id: Uuid,
    form: TokenRequest,
    stated_client_ip: &StatedClientIp,
    state: &web::Data<AppState<C>>,
    ctx: &TokenRequestContext,
) -> HttpResponse {
    // SEC-093 — see `handle_uma_ticket` for why only `client_id` is required
    // before the lookup.
    //
    // T21.2 — and a public client may not exchange. The admin API refuses the
    // grant at registration; this is the request-time half, so a row that
    // acquired the combination another way is refused here too rather than
    // minting a token for an audience on the strength of a `client_id`.
    let client = match authenticate_attributable_client(
        tenant_id,
        &form,
        state,
        ctx,
        "token-exchange",
        "an exchange",
    )
    .await
    {
        Ok(client) => client,
        Err(response) => return *response,
    };

    // B3: the exchange's own bucket, applied here rather than as route
    // middleware because `/oauth2/token` serves every grant and actix
    // deserializes the body once — the grant is not knowable until the form
    // has been read, which is after the middleware chain has run.
    //
    // Keyed by the authenticated client, deliberately: an exchange always
    // carries client credentials, so unlike the device endpoints there is a
    // real identity to key on, and per-IP would collapse a whole mesh behind
    // one NAT into a single bucket. Counted AFTER authentication so an
    // unauthenticated caller cannot consume a real client's allowance.
    //
    // `check_at` rather than `check`: it derives the window itself so it can
    // also see the OFFSET into it, which is the sliding-window bound the J1
    // fix added after run 5 measured boundary over-admission. Re-deriving a
    // truncated window here would quietly opt this endpoint out of that fix.
    if !state.shared_rate_limit.check_at(
        &format!("oauth2_token_exchange:{}:{}", tenant_id, client.client_id),
        chrono::Utc::now(),
        state.rate_limit_cfg.token_exchange_per_min,
    ) {
        return slow_down("token-exchange rate limit exceeded for this client");
    }

    // SEC-096, gate 1: the profile the REGISTRATION declares, re-checked at
    // the moment it matters — the same call the authorization_code,
    // client_credentials and refresh_token grants make. Without it a `fapi2`
    // client could obtain an unconstrained token through this grant while
    // being refused one through the other three, which is a conformance
    // failure and an authentication downgrade in the same request.
    //
    // SEC-096, gate 2: the confirmation claim the EXCHANGING client earned on
    // this request. `None` for every client that registered no binding, so
    // this is byte-identical to the pre-SEC-096 response for them; for a
    // client that registered binding and presented nothing it refuses rather
    // than laundering a bound token into an unbound one.
    let cnf = match profile_and_binding(&client, state, ctx) {
        Ok(cnf) => cnf,
        Err(e) => return build_oauth2_error_response(&e),
    };

    // H-149: what the backend says about its caller. For the record only.
    let client_ip_unverified = match stated_client_ip.read() {
        Ok(stated) => stated,
        Err(e) => return build_oauth2_error_response(&e),
    };
    let client_ip_logged = state
        .oauth2
        .token_exchange_service
        .client_ip_logged(client_ip_unverified.as_ref());

    let Some(exchange_req) = form.exchange_request() else {
        return build_oauth2_error_response(&OAuth2Error::InvalidRequest(
            "subject_token and subject_token_type are required for the \
             token-exchange grant"
                .into(),
        ));
    };

    // #613 (T-289): the exchange narrows to `client.scopes`, and for an
    // externally registered client those are bounded by the tenant's current
    // `dcr_allowed_scopes`. No read for an administrator's client.
    let mut client = client;
    if let Err(e) = state
        .oauth2
        .token_service
        .apply_scope_ceiling(&mut client)
        .await
    {
        return build_oauth2_error_response(&e);
    }
    let client = client;

    match state
        .oauth2
        .token_exchange_service
        .exchange_from(
            tenant_id,
            &client,
            exchange_req,
            cnf,
            ctx.issuer.as_deref(),
            // SB-18 (N17): what the external exchange's `login.post_auth`
            // reactor is told about the caller, as every other sign-in door
            // tells it.
            &axiam_oauth2::token_exchange::ExchangeOrigin {
                ip_address: client_ip(req),
                user_agent: crate::extractors::client_info::user_agent(req),
                client_ip_unverified,
            },
        )
        .await
    {
        Ok(outcome) => {
            // Audited BEFORE the token is returned, not after. For an
            // impersonation this record is the only surviving evidence that
            // the acting party was not the subject — the token deliberately
            // carries no `act` claim — so it must not be lost to a crash
            // between issuing and logging.
            // X4: an external exchange's provenance is recorded in the same
            // entry, not a second one. A reader correlating two lines by
            // timestamp is a reader who can be made to correlate the wrong
            // two, and for a JIT provision this is the only record that a
            // partner's IdP created an AXIAM user.
            let ext = outcome.external.as_ref();
            tracing::info!(
                target: "axiam::audit",
                event = "oauth2.token_exchange",
                tenant_id = %tenant_id,
                client_id = %client.client_id,
                kind = outcome.kind.as_str(),
                subject = %outcome.subject,
                actor = outcome.actor.as_deref().unwrap_or("-"),
                granted_scopes = %outcome.granted_scopes.join(" "),
                audience = %outcome.audience,
                external_issuer = ext.map(|e| e.issuer.as_str()).unwrap_or("-"),
                external_subject = ext.map(|e| e.external_subject.as_str()).unwrap_or("-"),
                federation_provider = ext.map(|e| e.provider_name.as_str()).unwrap_or("-"),
                federation_config_id = ext
                    .map(|e| e.provider_id.to_string())
                    .unwrap_or_else(|| "-".into()),
                jit_provisioned = ext.is_some_and(|e| e.newly_provisioned),
                client_ip_unverified = client_ip_logged,
                "token exchange"
            );
            HttpResponse::Ok()
                .append_header(("Cache-Control", "no-store"))
                .append_header(("Pragma", "no-cache"))
                .json(outcome.response)
        }
        Err(e) => {
            tracing::info!(
                target: "axiam::audit",
                event = "oauth2.token_exchange",
                tenant_id = %tenant_id,
                client_id = %client.client_id,
                outcome = "refused",
                error = e.error_code(),
                client_ip_unverified = client_ip_logged,
                "token exchange refused"
            );
            build_oauth2_error_response(&e)
        }
    }
}

/// G-A (W2.3) — `grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`:
/// a native app signs in with an ID token a federation provider issued to it
/// (plan §3.1).
///
/// The order is the design (see `axiam_oauth2::provider_id_token`):
///
/// 1. the client authenticates (a public client with `client_id` alone), its
///    profile's rules run, it must hold the grant, and its token binding is
///    decided — then the `oauth2_provider_id_token` bucket is charged;
/// 2. the request's parameters, scopes and target are checked — before the
///    provider token is touched, so a malformed request does not spend it;
/// 3. `axiam-federation` verifies the token and resolves the user (§3.1
///    steps 2–7), every refusal one generic `invalid_grant`; then the
///    `login.post_auth` reactor gate runs for that user (CONTRACT §22,
///    F4-W2-01), a refusal the same `invalid_grant`;
/// 4. consent is resolved for that user and decided (`consent_required` for
///    anything needing a ceremony, D-N6);
/// 5. the token set is issued, and `federation.native_login` recorded.
///
/// Every attempt that passes step 1 is audited, accepted or refused, with a
/// reason code — never the token, never the nonce.
async fn handle_provider_id_token<C: Connection + Clone>(
    req: &HttpRequest,
    tenant_id: Uuid,
    form: TokenRequest,
    state: &web::Data<AppState<C>>,
    ctx: &TokenRequestContext,
) -> HttpResponse {
    // --- 1. the client ---------------------------------------------------
    let client = match state
        .oauth2
        .token_service
        .authenticate_provider_id_token_client(tenant_id, &form, ctx)
        .await
    {
        Ok(client) => client,
        Err(e) => {
            if matches!(e, OAuth2Error::InvalidClient(_)) {
                // Detached, as at every other grant (§22.3 residual 1).
                let tenant_repo = state.tenant_repo.clone();
                let audit_repo = state.audit_repo.clone();
                let attempted = form.client_id.clone();
                let peer = peer_ip(req);
                let forwarded = client_ip(req);
                actix_web::rt::spawn(async move {
                    append_client_auth_failure_audit(
                        &tenant_repo,
                        &audit_repo,
                        tenant_id,
                        attempted.as_deref(),
                        PROVIDER_ID_TOKEN_GRANT_TYPE,
                        peer,
                        forwarded,
                    )
                    .await;
                });
            }
            return build_oauth2_error_response(&e);
        }
    };

    // The grant's own bucket, `login_per_min` per tenant and address — the
    // preset of the password login it stands in for. Applied here rather than
    // as route middleware because `/oauth2/token` serves every grant and the
    // grant is known only once the body is read. Keyed on the caller's
    // address, not on the client: a mobile app's one public `client_id` is
    // shared by every person signing in with it, and a per-client bucket
    // would let one caller lock all of them out. And on the tenant (F4-W2-07):
    // carrier-grade NAT puts many users of many tenants behind one address,
    // and one tenant's traffic must not spend another's allowance. Charged
    // after step 1, so an unauthenticated caller cannot spend it for a
    // confidential client.
    //
    // `client_ip` already falls back to the transport peer; a request with
    // neither (no forwarded address the rule trusts and no peer) is refused
    // rather than pooled into one shared `unknown` bucket, where every such
    // caller would spend everyone else's allowance.
    let Some(address) = client_ip(req) else {
        return build_oauth2_error_response(&OAuth2Error::InvalidRequest(
            "the caller's network address could not be determined".into(),
        ));
    };
    if !state.shared_rate_limit.check_at(
        &format!("oauth2_provider_id_token:{tenant_id}:{address}"),
        chrono::Utc::now(),
        state.rate_limit_cfg.login_per_min,
    ) {
        return HttpResponse::TooManyRequests()
            .append_header(("Cache-Control", "no-store"))
            .append_header(("Retry-After", "60"))
            .json(OAuth2ErrorResponse {
                error: "rate_limit_exceeded".into(),
                error_description: "too many native sign-in attempts from this address".into(),
            });
    }

    // From here on this is a sign-in attempt for a tenant the authenticated
    // client proved: its failure raises `login_failure` (F-14). Every other
    // grant shares the route, so the pattern cannot say it.
    crate::handlers::auth::attribute_sign_in_tenant(state, req, tenant_id).await;
    req.extensions_mut().insert(axiam_audit::AuditSignInAttempt);

    let client_id = client.client().client_id.clone();
    let requested_provider = form.provider.clone();
    let audit = NativeLoginAudit {
        tenant_id,
        client_id: &client_id,
        requested_provider: requested_provider.as_deref(),
        ip_address: peer_ip(req),
    };

    // --- 2. the request --------------------------------------------------
    let grant = match state
        .oauth2
        .token_service
        .prepare_provider_id_token_grant(client, &form)
        .await
    {
        Ok(grant) => grant,
        Err(e) => {
            audit.refused(state, None, e.error_code()).await;
            return build_oauth2_error_response(&e);
        }
    };
    let native = match axiam_oauth2::provider_id_token::native_request(&form) {
        Ok(native) => native,
        Err(e) => {
            // F4-R12-06: a missing `provider`, `id_token` or `nonce`, or an
            // over-long nonce, is past step 1 like every other refusal here,
            // so it is audited like them — by reason code (`invalid_request`),
            // never with the token or the nonce. After the client check and
            // the bucket, so an unauthenticated caller cannot write rows.
            audit.refused(state, None, e.error_code()).await;
            return build_oauth2_error_response(&e);
        }
    };
    // F4-W2-05 (D-N14): the tenant's sensitive-scope switch does not depend on
    // the user, so it is decided here with the other request checks, before
    // the provider token is verified and spent.
    let switched_off = !axiam_oauth2::sensitive::requested(grant.scopes()).is_empty()
        && !sensitive_scopes_enabled(state, tenant_id).await;
    if let Err(e) =
        axiam_oauth2::provider_id_token::refuse_switched_off_sensitive_scopes(switched_off)
    {
        audit.refused(state, None, e.error_code()).await;
        return build_oauth2_error_response(&e);
    }

    // --- 3. §3.1 steps 2–7 -----------------------------------------------
    // No federation service means no encryption key, so no provider's
    // configuration can be read and none can be trusted: the same generic
    // refusal as an unknown provider.
    let Some(federation) = state.federation.oidc_federation_service.as_ref() else {
        audit.refused(state, None, "federation_unavailable").await;
        return build_oauth2_error_response(&OAuth2Error::InvalidGrant(
            PUBLIC_REFUSAL_DESCRIPTION.into(),
        ));
    };
    let subject = match federation
        .verify_native_id_token(
            &state.tenant_repo,
            &state.federation.provider_id_token_replay_repo,
            tenant_id,
            &native,
            chrono::Utc::now().timestamp(),
            &state.auth_service.new_account_gate(
                grant.organization_id(),
                client_ip(req),
                crate::extractors::client_info::user_agent(req),
            ),
        )
        .await
    {
        Ok(subject) => subject,
        Err(e) => {
            audit.refused(state, None, e.reason_code()).await;
            return build_oauth2_error_response(&axiam_oauth2::provider_id_token::refusal_for(&e));
        }
    };

    // --- 3b. the `login.post_auth` gate (F4-W2-01, #828) -----------------
    // CONTRACT §22: the event covers every interactive sign-in, after the
    // credentials verify and before any session or token exists. This is one,
    // so it fires here — through the adapter the SAML, OIDC and usernameless
    // passkey paths share (SEC-095), which refuses a `require_mfa` because a
    // one-round-trip grant has no step-up to route it into. The provider
    // token is already spent at this point; that is the D-N14 rule for every
    // user-dependent refusal, and the app obtains a fresh one. An account this
    // sign-in created was judged before it existed (PC-1).
    if !subject.newly_provisioned
        && let Err(reason_code) =
            native_login_post_auth(state, req, tenant_id, grant.organization_id(), &subject).await
    {
        audit.refused(state, Some(&subject), reason_code).await;
        let refusal = if reason_code == NATIVE_POST_AUTH_DENIED {
            OAuth2Error::InvalidGrant(PUBLIC_REFUSAL_DESCRIPTION.into())
        } else {
            OAuth2Error::ServerError(
                axiam_oauth2::provider_id_token::SERVER_REFUSAL_DESCRIPTION.into(),
            )
        };
        return build_oauth2_error_response(&refusal);
    }

    // --- 4. consent, for the user the token signed in --------------------
    let scope = grant.scopes().join(" ");
    let (sensitive, sensitive_switch_off) =
        resolve_sensitive_scopes(state, tenant_id, subject.user_id, &client_id, Some(&scope)).await;
    let external =
        resolve_external_consent(state, tenant_id, subject.user_id, &client_id, Some(&scope)).await;
    let consent = axiam_oauth2::provider_id_token::ConsentState {
        sensitive,
        sensitive_switch_off,
        external,
    };

    // --- 5. the token set --------------------------------------------------
    match state
        .oauth2
        .token_service
        .issue_provider_id_token_grant(
            tenant_id,
            &grant,
            &subject,
            native.nonce,
            consent,
            axiam_oauth2::provider_id_token::SignInOrigin {
                ip_address: client_ip(req),
                user_agent: crate::extractors::client_info::user_agent(req),
            },
            ctx,
        )
        .await
    {
        Ok(issued) => {
            // D-N39 (#839): the client has just joined the session the grant
            // created — recorded as `/oauth2/authorize` records a code's
            // client (B5), because back-channel logout iterates exactly these
            // rows. A failure is logged and swallowed, as there: losing a
            // logout notification is bad, failing the sign-in is worse.
            if let Err(e) = state
                .oauth2
                .session_client_repo
                .record(axiam_core::models::oauth2_client::CreateSessionClient {
                    tenant_id,
                    session_id: issued.session_id,
                    client_id: client_id.clone(),
                    user_id: subject.user_id,
                })
                .await
            {
                tracing::warn!(
                    error = %e,
                    "could not record the native client's session participation; \
                     back-channel logout will not reach it"
                );
            }
            // Audited before the tokens are returned: for a first sign-in
            // this record is the evidence that a provider's token created an
            // AXIAM user.
            audit.accepted(state, &subject, grant.scopes()).await;
            HttpResponse::Ok()
                .append_header(("Cache-Control", "no-store"))
                .append_header(("Pragma", "no-cache"))
                .json(issued.response)
        }
        Err(e) => {
            audit.refused(state, Some(&subject), e.error_code()).await;
            build_oauth2_error_response(&e)
        }
    }
}

/// The audit reason code of a native sign-in a `login.post_auth` reactor
/// refused — a veto, a `fail_closed` transport failure, or a `require_mfa` the
/// grant cannot honour (F4-W2-01).
const NATIVE_POST_AUTH_DENIED: &str = "reactor_denied";

/// F4-W2-01 (#828): fire `login.post_auth` for a verified native sign-in.
///
/// The user is re-read from the tenant the subject was resolved in, so the
/// reactor sees the same payload the password, SAML, OIDC and usernameless
/// passkey paths send (`AuthService::intercept_login_post_auth` builds it
/// once for all of them).
///
/// Returns the audit reason code of a refusal: [`NATIVE_POST_AUTH_DENIED`]
/// when the gate refused — answered as the generic `invalid_grant`, which is
/// how the token endpoint already answers a `token.pre_issue` veto — or
/// `server_error` when the user could not be read.
async fn native_login_post_auth<C: Connection + Clone>(
    state: &web::Data<AppState<C>>,
    req: &HttpRequest,
    tenant_id: Uuid,
    organization_id: Uuid,
    subject: &axiam_federation::native_login::NativeSubject,
) -> Result<(), &'static str> {
    let user = state
        .user_repo
        .get_by_id(tenant_id, subject.user_id)
        .await
        .map_err(|e| {
            tracing::error!(
                error = %e,
                tenant_id = %tenant_id,
                "native sign-in could not read the user for login.post_auth"
            );
            "server_error"
        })?;
    match state
        .auth_service
        .intercept_federated_login_post_auth(
            tenant_id,
            organization_id,
            &user,
            client_ip(req).as_deref(),
            crate::extractors::client_info::user_agent(req).as_deref(),
        )
        .await
    {
        Ok(()) => Ok(()),
        // The only error the gate produces is its refusal; anything else is
        // refused the same way rather than read as an allow.
        Err(_) => Err(NATIVE_POST_AUTH_DENIED),
    }
}

/// The `federation.native_login` audit record of one request (step 9).
///
/// What it records: the client, the provider (the resolved one once known;
/// until then the request's name for it, bounded), the outcome, a reason
/// code, and whether the sign-in provisioned the user. What it never records:
/// the ID token, the nonce, or anything derived from either.
struct NativeLoginAudit<'a> {
    tenant_id: Uuid,
    client_id: &'a str,
    requested_provider: Option<&'a str>,
    ip_address: Option<String>,
}

impl NativeLoginAudit<'_> {
    async fn refused<C: Connection + Clone>(
        &self,
        state: &AppState<C>,
        subject: Option<&axiam_federation::native_login::NativeSubject>,
        reason_code: &str,
    ) {
        tracing::info!(
            target: "axiam::audit",
            event = NATIVE_LOGIN_AUDIT_ACTION,
            tenant_id = %self.tenant_id,
            client_id = %self.client_id,
            outcome = "refused",
            reason = reason_code,
            "native sign-in refused"
        );
        self.append(state, subject, AuditOutcome::Failure, reason_code, None)
            .await;
    }

    async fn accepted<C: Connection + Clone>(
        &self,
        state: &AppState<C>,
        subject: &axiam_federation::native_login::NativeSubject,
        scopes: &[String],
    ) {
        tracing::info!(
            target: "axiam::audit",
            event = NATIVE_LOGIN_AUDIT_ACTION,
            tenant_id = %self.tenant_id,
            client_id = %self.client_id,
            outcome = "accepted",
            user_id = %subject.user_id,
            federation_config_id = %subject.provider_id,
            jit_provisioned = subject.newly_provisioned,
            "native sign-in"
        );
        self.append(
            state,
            Some(subject),
            AuditOutcome::Success,
            "accepted",
            Some(scopes),
        )
        .await;
    }

    async fn append<C: Connection + Clone>(
        &self,
        state: &AppState<C>,
        subject: Option<&axiam_federation::native_login::NativeSubject>,
        outcome: AuditOutcome,
        reason_code: &str,
        scopes: Option<&[String]>,
    ) {
        let accepted = outcome == AuditOutcome::Success;
        let (actor_id, actor_type) = match subject {
            Some(s) if accepted => (s.user_id, ActorType::User),
            _ => (Uuid::nil(), ActorType::System),
        };
        let metadata = serde_json::json!({
            "client_id": self.client_id,
            "outcome": if accepted { "accepted" } else { "refused" },
            "reason_code": reason_code,
            // Caller-supplied until resolved, so bounded like a client id.
            "provider": subject
                .map(|s| s.provider_id.to_string())
                .or_else(|| self.requested_provider.map(truncate_bytes_on_char_boundary)),
            "provider_name": subject.map(|s| s.provider_name.as_str()),
            "provider_kind": subject.map(|s| s.provider_kind),
            "provider_inherited": subject.map(|s| s.inherited),
            "user_id": subject.map(|s| s.user_id),
            "external_subject": subject.map(|s| s.external_subject.as_str()),
            "newly_provisioned": subject.is_some_and(|s| s.newly_provisioned),
            "granted_scopes": scopes.map(|s| s.join(" ")),
        });
        if let Err(e) = state
            .audit_repo
            .append(CreateAuditLogEntry {
                tenant_id: self.tenant_id,
                actor_id,
                actor_type,
                action: NATIVE_LOGIN_AUDIT_ACTION.into(),
                resource_id: subject.map(|s| s.provider_id),
                outcome,
                ip_address: self.ip_address.clone(),
                metadata: Some(metadata),
                organization_id: None,
            })
            .await
        {
            // Never propagated: a sign-in must not fail because the audit sink
            // is unavailable (T-15-04).
            tracing::error!(
                error = %e,
                tenant_id = %self.tenant_id,
                "failed to write the {NATIVE_LOGIN_AUDIT_ACTION} audit row"
            );
        }
    }
}

/// `invalid_client` returns 401 with a `WWW-Authenticate` header per
/// RFC 6749 §5.2.  Although the token endpoint uses `client_secret_post`,
/// RFC 6749 §5.2 still requires the 401 response to include
/// `WWW-Authenticate` indicating the authentication scheme.
/// Whether this request came from something that will *render* the answer.
///
/// Only an explicit `text/html` in `Accept` counts. A missing header, `*/*`
/// (curl's default) or an API client's `application/json` all keep the JSON
/// body byte-for-byte, so nothing that integrates against AXIAM today can
/// observe this.
fn prefers_html(req: &HttpRequest) -> bool {
    req.headers()
        .get(actix_web::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| {
            accept
                .split(',')
                .any(|part| part.trim().starts_with("text/html"))
        })
}

/// The five characters that turn text into markup.
///
/// Written out rather than pulled from a crate because the set is closed and
/// the reason it exists should be visible at the point of use: an
/// `error_description` is not always AXIAM's own prose — `par_form_error`
/// forwards actix's message, which quotes a field name the caller chose.
fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// An authorization-endpoint refusal, rendered for whoever asked.
///
/// # Why the authorization endpoint gets its own
///
/// `/oauth2/authorize` is the one OAuth2 endpoint a **person** arrives at.
/// When a refusal cannot be redirected to the client — RFC 6749 §4.1.2.1 for a
/// bad `redirect_uri` or `client_id`, and every `request_uri` failure, where
/// the redirect target is precisely what could not be resolved — the
/// specification says the server "SHOULD inform the resource owner of the
/// error". A `Content-Type: application/json` body informs a developer reading
/// a browser window; it does not inform a resource owner.
///
/// It is also what a certification reviewer is looking at. Five OIDF modules
/// end in REVIEW with instructions of the form "it must show an error page
/// saying the request_uri is invalid - upload a screenshot of the error page",
/// and the screenshot they were being handed was a raw JSON object.
///
/// # What it does not do
///
/// It does not change a single byte for a non-browser caller, and it does not
/// invent content: the page renders the same `error` and `error_description`
/// the JSON carries, escaped, and nothing else. In particular it echoes no
/// `state`, no `redirect_uri` and no `request_uri` — the rule
/// [`logged_out_page`] states and for the same reason, since those are
/// attacker-supplied strings and this page is served from AXIAM's own origin.
/// The code a `request_uri` refusal carries **when it is reported to the relying
/// party**, as opposed to rendered for the person in front of the browser.
///
/// OIDC Core §3.1.2.6 defines `invalid_request_uri` for exactly this state, and
/// the OIDF suite asserts it by name: `EnsureInvalidRequestUriError` accepts
/// that code and no other, so `invalid_request` — which is what RFC 6749 leaves
/// you with and what [`ParService::consume`](axiam_oauth2::par) produces —
/// fails two FAPI 2.0 modules the moment the refusal starts reaching the client
/// at all. It is also the more useful of the two: a relying party told
/// `invalid_request` has been handed a description of a client bug that did not
/// happen, while `invalid_request_uri` says the recoverable thing — push again
/// and restart.
///
/// **Narrow on purpose**, and narrow in the same place `is_request_uri_gone` is
/// narrow: `request_uri was not issued to this client` is a different failure
/// and keeps its own answer, exactly as it does on the login-hop return leg.
///
/// Returns `None` when the refusal is not about a spent handle, meaning "report
/// it as it is". Nothing here changes what a request with no registered
/// `redirect_uri` is answered — that is still
/// [`authorize_error_response`] rendering the original error.
fn request_uri_error_for_client(e: &OAuth2Error) -> Option<OAuth2Error> {
    axiam_oauth2::par::is_request_uri_gone(e).then(|| {
        OAuth2Error::InvalidRequestUri(
            "the pushed authorization request is unknown, expired, or has already been \
             used (a request_uri lives 60 seconds and may be spent once); push it again \
             and restart the authorization request"
                .into(),
        )
    })
}

/// Report a refusal raised before `redirect_uri` validation to the relying
/// party when the request named a `redirect_uri` that client registered, and to
/// the person otherwise.
///
/// Two refusals come here: a `request_uri` that cannot be used, and an unpushed
/// request of a `require_par` client. In both the `redirect_uri` arrived through
/// the browser, so it is a claim until it is matched against the registration;
/// once matched, RFC 6749 §4.1.2.1 has the client told. What is sent is an error
/// code, `state` and `iss` — never anything the request asked for.
///
/// The client is looked up *here* rather than passed in because the caller is
/// past [`resolve_authorize_principal`] and holds no registration: this path is
/// reached with a principal already resolved, and the pushed request that would
/// have carried the client's parameters is precisely what could not be read.
/// One repository read, on a refusal path only.
///
/// A lookup that fails is not a licence to redirect. Anything other than a
/// client whose registration lists the exact `redirect_uri` asked for falls
/// through to [`authorize_error_response`], which is the answer this endpoint
/// gave before the redirect existed.
async fn refuse_to_registered_client<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    tenant_id: Uuid,
    client_id: &str,
    redirect_uri: Option<&str>,
    state_param: Option<&str>,
    e: &OAuth2Error,
) -> HttpResponse {
    let Some(uri) = redirect_uri else {
        return authorize_error_response(http_req, e);
    };
    let Ok(client) = state
        .oauth2_client_repo
        .get_by_client_id(tenant_id, client_id)
        .await
    else {
        return authorize_error_response(http_req, e);
    };
    if any_redirect_uri_matches(&client.redirect_uris, uri) {
        let mapped = request_uri_error_for_client(e);
        build_error_redirect(
            uri,
            mapped.as_ref().unwrap_or(e),
            state_param,
            &issuer_config(http_req, state),
        )
    } else {
        authorize_error_response(http_req, e)
    }
}

fn authorize_error_response(req: &HttpRequest, e: &OAuth2Error) -> HttpResponse {
    if !prefers_html(req) {
        return build_oauth2_error_response(e);
    }
    log_server_error(e);
    let status = match e {
        OAuth2Error::InvalidClient(_) => actix_web::http::StatusCode::UNAUTHORIZED,
        OAuth2Error::ServerError(_) | OAuth2Error::UnvalidatedServerError(_) => {
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR
        }
        _ => actix_web::http::StatusCode::BAD_REQUEST,
    };
    let code = escape_html(e.error_code());
    let description = escape_html(&e.error_description());
    HttpResponse::build(status)
        .append_header(("Cache-Control", "no-store"))
        .append_header(("Pragma", "no-cache"))
        .content_type("text/html; charset=utf-8")
        .body(format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
             <title>This authorization request cannot be completed</title></head>\
             <body><h1>This authorization request cannot be completed</h1>\
             <p>{description}</p><p><small>Error code: <code>{code}</code></small></p>\
             <p>Nothing has been shared with the application that sent you here. \
             Return to it and start again.</p></body></html>"
        ))
}

/// H-008 — the detail of a `server_error` goes to the log, since the response
/// carries only the generic description.
fn log_server_error(e: &OAuth2Error) {
    if matches!(
        e,
        OAuth2Error::ServerError(_) | OAuth2Error::UnvalidatedServerError(_)
    ) {
        tracing::error!(error = %e, "OAuth2 request failed with a server error");
    }
}

pub(crate) fn build_oauth2_error_response(e: &OAuth2Error) -> HttpResponse {
    log_server_error(e);
    let status = match e {
        OAuth2Error::InvalidClient(_) => actix_web::http::StatusCode::UNAUTHORIZED,
        OAuth2Error::ServerError(_) | OAuth2Error::UnvalidatedServerError(_) => {
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR
        }
        _ => actix_web::http::StatusCode::BAD_REQUEST,
    };
    let mut builder = HttpResponse::build(status);
    builder
        .append_header(("Cache-Control", "no-store"))
        .append_header(("Pragma", "no-cache"));
    // RFC 6749 §5.2: 401 responses MUST include WWW-Authenticate
    if status == actix_web::http::StatusCode::UNAUTHORIZED {
        builder.append_header(("WWW-Authenticate", "Bearer realm=\"axiam\""));
    }
    builder.json(OAuth2ErrorResponse {
        error: e.error_code().to_string(),
        error_description: e.error_description(),
    })
}

// ---------------------------------------------------------------------------
// Tests (B3: JWKS caching headers wired through the actix handler)
// ---------------------------------------------------------------------------
//
// The full RFC-conformance/e2e coverage for `/oauth2/jwks` lives in
// `tests/oauth2_*.rs`. These handler-level tests are deliberately narrow:
// they call `jwks::<C>` directly against `AppState::for_test` (no DB
// migrations, no running `App`/router) since the handler does not touch the
// database at all -- just enough actix machinery (`HttpRequest`,
// `web::Data`) to prove the `If-None-Match` -> 304 wiring and the
// `Cache-Control`/`ETag` headers actually reach the HTTP response. The
// cache/ETag/304 *logic itself* (RFC 7232 comparison, rotation, malformed
// keys, etc.) is exhaustively covered by `axiam_oauth2::jwks_cache`'s own
// unit tests -- this module does not re-test that logic, only the plumbing.
#[cfg(test)]
mod jwks_handler_tests {
    use actix_web::http::header::{CACHE_CONTROL, ETAG, IF_NONE_MATCH};
    use actix_web::test::TestRequest;
    use surrealdb::Surreal;
    use surrealdb::engine::local::Mem;

    use super::*;

    // Test-only Ed25519 keypair with no real-world value. nosemgrep
    const TEST_PUBLIC_KEY_PEM: &str = concat!(
        "-----BEGIN PUBLIC KEY-----\n",
        "MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n",
        "-----END PUBLIC KEY-----"
    );

    async fn test_state() -> AppState<surrealdb::engine::local::Db> {
        let db = Surreal::new::<Mem>(()).await.expect("in-memory db");
        let auth_config = AuthConfig {
            jwt_public_key_pem: TEST_PUBLIC_KEY_PEM.into(),
            ..AuthConfig::default()
        };
        AppState::for_test(db, auth_config)
    }

    /// **T0.3, server side.** The `return_to` check that resolves rather than
    /// parses.
    ///
    /// `login_hop::validate_return_to` refuses these on spelling; this one
    /// refuses them on where they *resolve to*, which is the property that
    /// survives an edit to the first. `Url::join` is what turns
    /// `//evil.example` into another host and normalises `..` away, so the two
    /// checks fail for genuinely independent reasons.
    #[actix_web::test]
    async fn t0_3_return_to_must_resolve_onto_an_origin_this_deployment_owns() {
        let db = Surreal::new::<Mem>(()).await.expect("in-memory db");
        let state = AppState::for_test(
            db,
            AuthConfig {
                oauth2_issuer_url: "https://iam.example.com".into(),
                ..AuthConfig::default()
            },
        );

        assert!(return_to_is_on_this_deployment(
            &state,
            "/oauth2/authorize?client_id=oa_1&axiam_login_hop=1",
            axiam_oauth2::login_hop::AUTHORIZE_PATH,
        ));

        for hostile in [
            "https://evil.example/oauth2/authorize?x=1",
            "//evil.example/oauth2/authorize?x=1",
            "/oauth2/authorize/../../admin/users?x=1",
            "/api/v1/users?x=1",
            "/login?return_to=%2F",
            // Resolves to the right path on the wrong host — the case only a
            // resolving check can see.
            "https://iam.example.com.evil.test/oauth2/authorize?x=1",
        ] {
            assert!(
                !return_to_is_on_this_deployment(
                    &state,
                    hostile,
                    axiam_oauth2::login_hop::AUTHORIZE_PATH
                ),
                "must refuse {hostile}"
            );
        }
    }

    /// The two checks are applied in series and the builder is bound by both:
    /// what `build_return_to` emits is what this accepts.
    #[actix_web::test]
    async fn the_return_to_the_server_builds_passes_the_origin_check() {
        let db = Surreal::new::<Mem>(()).await.expect("in-memory db");
        let state = AppState::for_test(
            db,
            AuthConfig {
                oauth2_issuer_url: "https://iam.example.com".into(),
                ..AuthConfig::default()
            },
        );
        let built = axiam_oauth2::login_hop::build_return_to(
            "response_type=code&client_id=oa_1&tenant_id=00000000-0000-0000-0000-000000000001",
        )
        .expect("a return_to");
        assert!(return_to_is_on_this_deployment(
            &state,
            &built,
            axiam_oauth2::login_hop::AUTHORIZE_PATH
        ));
    }

    #[actix_web::test]
    async fn jwks_returns_200_with_cache_control_and_etag_when_no_if_none_match() {
        let state = web::Data::new(test_state().await);
        let req = TestRequest::default().to_http_request();

        let resp = jwks(req, state).await;

        assert_eq!(resp.status(), actix_web::http::StatusCode::OK);
        assert_eq!(
            resp.headers().get(CACHE_CONTROL).unwrap(),
            "public, max-age=300"
        );
        assert!(resp.headers().get(ETAG).is_some());
    }

    #[actix_web::test]
    async fn jwks_returns_304_when_if_none_match_echoes_current_etag() {
        let state = web::Data::new(test_state().await);

        // First request: discover the current ETag.
        let first_req = TestRequest::default().to_http_request();
        let first_resp = jwks(first_req, state.clone()).await;
        let etag = first_resp
            .headers()
            .get(ETAG)
            .expect("etag present")
            .to_str()
            .expect("etag is ascii")
            .to_string();

        // Second request: echo it back via If-None-Match.
        let second_req = TestRequest::default()
            .insert_header((IF_NONE_MATCH, etag.as_str()))
            .to_http_request();
        let second_resp = jwks(second_req, state).await;

        assert_eq!(
            second_resp.status(),
            actix_web::http::StatusCode::NOT_MODIFIED
        );
        assert_eq!(second_resp.headers().get(ETAG).unwrap(), etag.as_str());
        assert_eq!(
            second_resp.headers().get(CACHE_CONTROL).unwrap(),
            "public, max-age=300"
        );
    }

    #[actix_web::test]
    async fn jwks_returns_200_when_if_none_match_does_not_match() {
        let state = web::Data::new(test_state().await);
        let req = TestRequest::default()
            .insert_header((IF_NONE_MATCH, "\"stale-etag-from-before-rotation\""))
            .to_http_request();

        let resp = jwks(req, state).await;

        assert_eq!(resp.status(), actix_web::http::StatusCode::OK);
    }
}

// ---------------------------------------------------------------------------
// B5 — Pushed Authorization Requests (RFC 9126)
// ---------------------------------------------------------------------------

/// Form body accepted by `POST /oauth2/par`.
///
/// These are the ordinary authorization-request parameters, plus the client
/// credentials that make the push attributable. `request_uri` and `request`
/// are modelled only so that they can be refused: RFC 9126 §2.1 forbids
/// pushing a `request_uri`, because a chained push would let the second
/// request inherit the first's authentication, and AXIAM accepts no request
/// object on any carrier (`request_not_supported`).
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct PushedAuthorizationRequest {
    pub client_id: String,
    /// Optional since SEC-093: a client registered for `tls_client_auth` or
    /// `private_key_jwt` has no secret to present here, and presenting one no
    /// longer authenticates it.
    pub client_secret: Option<String>,
    /// RFC 7521 §4.2 — `private_key_jwt` client authentication at PAR.
    pub client_assertion: Option<String>,
    pub client_assertion_type: Option<String>,
    pub response_type: String,
    pub redirect_uri: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    // X7.1 — pushed alongside the original seven, because PAR is the only
    // carrier a `require_par` client has.
    pub prompt: Option<String>,
    pub max_age: Option<String>,
    pub acr_values: Option<String>,
    pub claims: Option<String>,
    pub id_token_hint: Option<String>,
    pub login_hint: Option<String>,
    pub display: Option<String>,
    pub ui_locales: Option<String>,
    pub claims_locales: Option<String>,
    /// RFC 9126 §2.1 — the one authorization parameter a client may NOT push.
    ///
    /// Modelled so that it can be refused. Leaving it off the struct made
    /// `serde` drop it silently and the endpoint answer `201` to a request the
    /// specification says must be rejected:
    ///
    /// > The `request_uri` authorization request parameter is one exception,
    /// > and it MUST NOT be provided.
    ///
    /// Refusing matters beyond conformance. A `request_uri` accepted here would
    /// be a pushed request that names another pushed request, and the second
    /// would inherit the client authentication of the first — a chain whose
    /// authenticated origin is a different request from the one finally
    /// presented at the authorization endpoint.
    pub request_uri: Option<String>,
    /// RFC 9101 `request` — a request object by value. AXIAM does not accept
    /// one on either carrier (X7 G12), and this field exists so that it can be
    /// **refused** here with the code the authorization endpoint already gives
    /// it, `request_not_supported`.
    ///
    /// Leaving it off the struct had serde drop it and the endpoint answer
    /// `201`, which made the two carriers disagree about the same parameter —
    /// and the disagreement was not cosmetic (T23.1.1). RFC 9126 §3 lets a
    /// client push a request object, and RFC 9101 §6.3 tells it the server
    /// will use only the object's parameters; a client that put `max_age=0`
    /// or `prompt=login` inside one, beside the bare required fields, had
    /// those security-bearing parameters silently discarded, so they never
    /// reached the `fapi2` gate that refuses them or the honour lane that
    /// acts on them. Refusing the object is the only answer that does not
    /// tell the client a guarantee was applied when it was not.
    pub request: Option<String>,
    /// RFC 9449 §10 — the JWK thumbprint of the key the client will prove
    /// possession of at the token endpoint.
    ///
    /// One of the two carriers §10.1 requires an AS supporting both PAR and
    /// DPoP to accept; the other is a `DPoP` header on this same request. When
    /// both arrive they must agree, and the handler refuses the request when
    /// they do not.
    pub dpop_jkt: Option<String>,
    /// T21.3 / RFC 8707 §2 — the target service this request is for.
    ///
    /// Pushed alongside the parameters above it, for the reason they are: PAR
    /// and the query string are two carriers of one request, and for a
    /// `require_par` client PAR is the only carrier there is. Validated here,
    /// where the client is authenticated, so an `invalid_target` reaches the
    /// client as a protocol error rather than surfacing in a browser after a
    /// sign-in the user should never have been asked for.
    pub resource: Option<String>,
    /// G-B (#817) — AXIAM's provider hint, pushed like `login_hint`; see the
    /// authorization endpoint's `axiam_idp_hint`. Never refused: a hint that
    /// names nothing is answered as no hint.
    pub axiam_idp_hint: Option<String>,
}

/// `POST /oauth2/par` success body (RFC 9126 §2.2).
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PushedAuthorizationResponse {
    /// Opaque, single-use, `urn:ietf:params:oauth:request_uri:`-prefixed.
    pub request_uri: String,
    /// Seconds until the `request_uri` expires.
    pub expires_in: i64,
}

/// Render a malformed PAR body as an OAuth2 error object (RFC 9126 §2.3).
///
/// # Why this exists
///
/// `web::Form` rejects a body it cannot deserialize *before* the handler runs,
/// and actix's default rendering is `400` with a `text/plain` body — for a
/// missing `redirect_uri`, literally:
///
/// ```text
/// Parse error: missing field `redirect_uri`.
/// ```
///
/// RFC 9126 §2.3 says the PAR endpoint's error response is the token
/// endpoint's: a JSON object carrying `error` and optionally
/// `error_description`. A client cannot act on prose, and a conformance suite
/// reports it as "Pushed Authorization did not return a JSON object" — which
/// is what two FAPI 2.0 modules did.
///
/// The description is deliberately actix's own message: the caller already
/// controls every byte of the body being described, so naming the field it got
/// wrong tells an attacker nothing and saves an integrator an afternoon.
///
/// Wired at the route rather than inside the handler because the handler is
/// never reached — see `crate::server`'s `/par` resource.
/// The message `serde` produces for a repeated field, for the one field this
/// server has to answer for specially (T21.3 / D1).
///
/// Pinned by [`the_duplicate_field_message_is_what_serde_still_says`] so that
/// a `serde` upgrade which reworded it fails a test rather than silently
/// reverting the error code below to `invalid_request`.
const DUPLICATE_RESOURCE_MESSAGE: &str = "duplicate field `resource`";

/// Answer a repeated `resource` parameter with `invalid_target` (D1), or
/// `None` when the failure is anything else.
///
/// # Why a string comparison, and why that is not load-bearing
///
/// RFC 8707 §2 lets `resource` repeat; D1 of the MCP plan accepts one value
/// and refuses a second, because AXIAM's access token carries a single `aud`
/// (`AccessTokenClaims::aud`) and there is no honest way to serve two targets
/// with one string.
///
/// The refusal itself is **not** implemented here. `serde_urlencoded`
/// deserializes a repeated key into a non-sequence field by failing, so a
/// second `resource` never reaches a handler at all: the request is refused
/// before any of this runs, and it is refused whatever this function returns.
/// That is the fail-closed property, and it holds by construction — there is
/// no path on which two values are silently narrowed to one.
///
/// What this function buys is the *code*: a client that repeats the parameter
/// is told `invalid_target`, which is what RFC 8707 defines and what a client
/// can act on, instead of a `400` describing a deserializer. If the string
/// ever stops matching, the answer degrades to that `400` — still a refusal,
/// merely a less useful one.
fn duplicate_resource_response(message: &str) -> Option<HttpResponse> {
    message.contains(DUPLICATE_RESOURCE_MESSAGE).then(|| {
        build_oauth2_error_response(&OAuth2Error::InvalidTarget(
            "resource may be given at most once: AXIAM issues a token for one target service              (RFC 8707 section 2). Start a separate authorization for each resource"
                .into(),
        ))
    })
}

/// `QueryConfig` error handler for `/oauth2/authorize` (T21.3 / D1).
///
/// Answers a repeated `resource` with `invalid_target`, and **delegates every
/// other failure to actix unchanged** — `err.into()` is precisely what actix
/// does when no handler is registered, so a malformed query that fails for any
/// other reason gets byte-for-byte the response it got before this existed
/// (I1).
///
/// The refusal is not redirected, and cannot be: this runs before the handler,
/// so no client has been looked up and no `redirect_uri` has been validated.
/// RFC 6749 §4.1.2.1 is explicit that an error may only be redirected once the
/// redirect URI is known good, so a direct response is the only correct answer
/// here.
pub fn authorize_query_error(
    err: actix_web::error::QueryPayloadError,
    _req: &HttpRequest,
) -> actix_web::Error {
    match duplicate_resource_response(&err.to_string()) {
        Some(body) => actix_web::error::InternalError::from_response(err, body).into(),
        None => err.into(),
    }
}

/// `FormConfig` error handler for `/oauth2/token` (T21.3 / D1).
///
/// The token endpoint's twin of [`authorize_query_error`], and it keeps the
/// same discipline: only a repeated `resource` is answered differently, and
/// every other body actix could not deserialize produces exactly today's
/// response (I1). The token endpoint has never had a form error handler, so
/// this is the first one, and it is deliberately not an opportunity to make
/// every malformed body render as JSON — that would be a behaviour change for
/// clients that have been getting the `text/plain` answer for years.
pub fn token_form_error(
    err: actix_web::error::UrlencodedError,
    _req: &HttpRequest,
) -> actix_web::Error {
    match duplicate_resource_response(&err.to_string()) {
        Some(body) => actix_web::error::InternalError::from_response(err, body).into(),
        None => err.into(),
    }
}

pub fn par_form_error(
    err: actix_web::error::UrlencodedError,
    _req: &HttpRequest,
) -> actix_web::Error {
    // T21.3 / D1 — a repeated `resource` gets RFC 8707's own code. Everything
    // else keeps the `invalid_request` this endpoint has answered since B5;
    // the body was already JSON here, so this arm changes one member of a
    // response shape that is otherwise untouched.
    let body = duplicate_resource_response(&err.to_string()).unwrap_or_else(|| {
        build_oauth2_error_response(&OAuth2Error::InvalidRequest(err.to_string()))
    });
    actix_web::error::InternalError::from_response(err, body).into()
}

/// `POST /oauth2/par` — RFC 9126 (B5).
///
/// Accepts an authorization request over a direct, client-authenticated POST
/// and returns an opaque `request_uri` to put in the browser redirect instead
/// of the parameters. What travels through the user agent is then a random
/// string that cannot be edited into meaning something else.
///
/// **Authenticated, unlike `/oauth2/device_authorization`.** That is the whole
/// point: the parameters stop travelling through the browser, and the ones
/// that arrive are attributable to a client that proved it holds the secret.
///
/// Answers `201`, not `200` — RFC 9126 §2.2 specifies Created, and the
/// response names a resource that did not exist before the call.
#[utoipa::path(
    post,
    path = "/oauth2/par",
    tag = "oauth2",
    params(TenantQuery),
    request_body(
        content_type = "application/x-www-form-urlencoded",
        content = PushedAuthorizationRequest,
    ),
    responses(
        (status = 201, description = "Pushed authorization request stored",
         body = PushedAuthorizationResponse),
        (status = 400, description = "OAuth2 error", body = OAuth2ErrorResponse),
        (status = 401, description = "Client authentication failed",
         body = OAuth2ErrorResponse),
    ),
)]
pub async fn pushed_authorization_request<C: Connection + Clone>(
    http_req: HttpRequest,
    tenant_query: web::Query<TenantQuery>,
    form: web::Form<PushedAuthorizationRequest>,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    // W8 / RFC 6749 §5.2 — the challenge is decided from the request,
    // before the handler runs, and applied to whatever 401 it produces.
    let challenge = client_auth_challenge(&http_req);
    with_client_auth_challenge(
        pushed_authorization_request_inner(http_req, tenant_query, form, state).await,
        challenge,
    )
}

/// See [`token_inner`] for why this split exists.
async fn pushed_authorization_request_inner<C: Connection + Clone>(
    http_req: HttpRequest,
    tenant_query: web::Query<TenantQuery>,
    form: web::Form<PushedAuthorizationRequest>,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    let tenant_id = tenant_query.into_inner().tenant_id;
    let req = form.into_inner();

    // RFC 9126 §2.1-2, answered before anything else is looked at.
    //
    // Ahead of client authentication deliberately, and it costs nothing: the
    // refusal names a parameter the caller sent rather than anything about the
    // client, so it is not an oracle, and a request that cannot be honoured
    // whoever sent it should not first consume an authentication.
    if req.request_uri.is_some() {
        return build_oauth2_error_response(&OAuth2Error::InvalidRequest(
            "request_uri must not be provided to the pushed authorization request endpoint \
             (RFC 9126 §2.1)"
                .into(),
        ));
    }

    // X7 G12 on the second carrier (T23.1.1). A request object by value gets
    // the answer `/oauth2/authorize` gives it, and for the same reason: AXIAM
    // reads no request object, so accepting one would mean serving the
    // request without the parameters it carried. Decided by the same
    // classifier the authorization endpoint uses, so a blank template value
    // is "no object" on both carriers rather than on one. Before client
    // authentication for the reason the `request_uri` refusal above is: it
    // names a parameter the caller sent and nothing about the client.
    if let Some(object) = classify_request_object(req.request.as_deref(), None) {
        return build_oauth2_error_response(&object.into_error());
    }

    // T21.5 — before client authentication, as at the token endpoint.
    crate::cimd::materialise_if_cimd(&state, &http_req, tenant_id, &req.client_id).await;
    if crate::cimd::plain_http_not_permitted(&state, tenant_id, &req.client_id).await {
        return build_oauth2_error_response(&OAuth2Error::InvalidClient(
            axiam_oauth2::token::CLIENT_AUTH_FAILED.into(),
        ));
    }

    // One client-authentication path in the codebase, shared with the token
    // endpoint, rather than a second one to keep correct — and since SEC-093
    // that path honours the registered `token_endpoint_auth_method`. PAR is
    // the sharpest instance of the old bug: FAPI 2.0 §5.3.1.1 requires strong
    // client authentication AND requires PAR, so a FAPI deployment whose PAR
    // endpoint accepted a shared secret was both an authentication downgrade
    // and a conformance failure.
    let ctx = match token_request_context(&http_req) {
        Ok(ctx) => ctx.with_assertion(
            req.client_assertion.as_deref(),
            req.client_assertion_type.as_deref(),
        ),
        Err(response) => return *response,
    };
    let client = match state
        .oauth2
        .token_service
        .authenticate_client(
            tenant_id,
            &req.client_id,
            req.client_secret.as_deref(),
            &ctx,
        )
        .await
    {
        Ok(client) => client,
        Err(e) => return build_oauth2_error_response(&e),
    };
    // D-17 (T23.1.5) — the profile's client-authentication rule at request
    // time, after authentication and before anything is pushed: a `fapi2` row
    // edited to a shared-secret method is refused here as at the token
    // endpoint. Only this rule, not `enforce_token_request` whole: the DPoP
    // proof that would ask for is verified further down, after this point.
    if let Err(e) = axiam_oauth2::fapi::enforce_client_authentication(&client) {
        return build_oauth2_error_response(&e);
    }
    // Cloned because `client.client_id` is moved into the pushed request
    // below, and the §10.1 refusal between here and there wants to name the
    // client it is refusing.
    let client_id_for_log = client.client_id.clone();

    // Keyed by the authenticated client and counted AFTER authentication, for
    // the same reasons as the token exchange: PAR always carries credentials
    // so there is a real identity to key on, per-IP would collapse a whole
    // deployment behind one NAT into a single bucket, and counting before
    // authentication would let an unauthenticated caller burn a real client's
    // allowance.
    if !state.shared_rate_limit.check_at(
        &format!("oauth2_par:{}:{}", tenant_id, client.client_id),
        chrono::Utc::now(),
        state.rate_limit_cfg.par_per_min,
    ) {
        return HttpResponse::TooManyRequests()
            .append_header(("Cache-Control", "no-store"))
            .json(OAuth2ErrorResponse {
                error: "slow_down".into(),
                error_description: "PAR rate limit exceeded for this client".into(),
            });
    }

    // RFC 9449 §10.1 — resolve the DPoP key this authorization binds to.
    //
    //   Both mechanisms MUST be supported by an authorization server that
    //   supports PAR and DPoP.  If both mechanisms are used at the same time,
    //   the authorization server MUST reject the request if the JWK Thumbprint
    //   in dpop_jkt does not match the public key in the DPoP header.
    //
    // Deliberately after client authentication and after the rate limit.
    // Verifying a proof *records its `jti`*, so doing it earlier would let an
    // unauthenticated caller write to the replay table at will — and the
    // refusals below describe a key, which is a fact about the caller and not
    // about the client registration, so nothing is leaked by the wait.
    //
    // The header alone binds just as firmly as the parameter alone: §10.1 says
    // the server "MUST further behave as if the contained public key's
    // thumbprint was provided using dpop_jkt". That is the whole reason this
    // resolves to a single value rather than carrying both onward — by the
    // time the token endpoint asks, there is only one right answer and no
    // benefit in it having to reconstruct which carrier produced it.
    let proof_jkt = match verify_dpop_header(&http_req, &state, tenant_id).await {
        Ok(verified) => verified.map(|v| v.jkt),
        Err(response) => return *response,
    };
    let dpop_jkt = match (req.dpop_jkt.as_deref(), proof_jkt.as_deref()) {
        (Some(param), Some(proof)) if param != proof => {
            tracing::debug!(
                client_id = %client_id_for_log,
                "PAR carried a dpop_jkt naming a different key from the DPoP proof; refusing"
            );
            return *dpop_error_response(
                "invalid_dpop_proof",
                "dpop_jkt does not match the key of the DPoP proof on this request \
                 (RFC 9449 §10.1)",
                None,
            );
        }
        // Either they agree, or exactly one arrived, or neither did. In all
        // three the parameter wins where it exists and the proof supplies the
        // binding where it does not — which is the same value in the agreeing
        // case, so the arms need not be distinguished.
        (Some(param), _) => Some(param.to_owned()),
        (None, proof) => proof.map(str::to_owned),
    };

    match state
        .oauth2
        .par_service
        .push(axiam_oauth2::par::PushedRequest {
            tenant_id,
            client_id: client.client_id,
            response_type: req.response_type,
            redirect_uri: req.redirect_uri,
            scope: req.scope,
            state: req.state,
            code_challenge: req.code_challenge,
            code_challenge_method: req.code_challenge_method,
            nonce: req.nonce,
            prompt: req.prompt,
            max_age: req.max_age,
            acr_values: req.acr_values,
            claims: req.claims,
            id_token_hint: req.id_token_hint,
            login_hint: req.login_hint,
            display: req.display,
            ui_locales: req.ui_locales,
            claims_locales: req.claims_locales,
            dpop_jkt,
            resource: req.resource,
            axiam_idp_hint: req.axiam_idp_hint,
        })
        .await
    {
        Ok(resp) => HttpResponse::Created()
            .append_header(("Cache-Control", "no-store"))
            .append_header(("Pragma", "no-cache"))
            .json(PushedAuthorizationResponse {
                request_uri: resp.request_uri,
                expires_in: resp.expires_in,
            }),
        Err(e) => build_oauth2_error_response(&e),
    }
}

// ---------------------------------------------------------------------------
// B5 — RP-Initiated Logout 1.0
// ---------------------------------------------------------------------------

/// Query parameters accepted by `/oauth2/end_session`.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct EndSessionQuery {
    pub tenant_id: Uuid,
    /// A previously-issued ID token identifying the session to end. The only
    /// *authenticated* statement of which session and client this is about.
    pub id_token_hint: Option<String>,
    /// Where to send the browser afterwards. Honoured only on the identified
    /// client's allow-list, by exact match.
    pub post_logout_redirect_uri: Option<String>,
    /// Echoed verbatim on a redirect that actually happens. Never interpreted.
    pub state: Option<String>,
    /// Fallback identification when no `id_token_hint` is supplied.
    pub client_id: Option<String>,
}

/// `GET`/`POST /oauth2/end_session` — OIDC RP-Initiated Logout 1.0 (B5).
///
/// Ends the session named by `id_token_hint` and notifies every client that
/// participated in it (Back-Channel Logout 1.0), then either redirects to an
/// allow-listed `post_logout_redirect_uri` or renders AXIAM's own logged-out
/// page.
///
/// # The redirect is the whole security surface
///
/// This endpoint is reachable without authentication by design — a user whose
/// session has already expired must still be able to complete a logout — so an
/// unvalidated `post_logout_redirect_uri` would be an open redirect on an
/// unauthenticated endpoint. It is honoured **only** on exact match against
/// the identified client's `post_logout_redirect_uris`.
///
/// A non-matching URI does not fail the request: the session is still ended
/// and AXIAM renders its own page. Refusing to log a user out because their RP
/// sent a bad parameter would be the wrong failure — they asked to log out.
///
/// # Why an unverifiable hint cannot end a session
///
/// Without a verifiable `id_token_hint` there is nothing to identify but the
/// browser's own OP-session cookie. It deliberately does **not** fall back to
/// "end every session for the subject named in an unverified parameter": that
/// is a denial-of-service primitive handed to anyone who knows a user id.
///
/// # Every logout finishes one hop away, where the cookie can be read
///
/// The browser's OP cookie is `Path=/oauth2/authorize` (and
/// `/t/{tenant_id}/oauth2/authorize`), so it never reaches this endpoint. The
/// answer is therefore always a `302` to the `/logout` sub-path of the
/// authorization endpoint the request came through, which RFC 6265 §5.1.4
/// path-match *does* send the cookie to ([`end_session_at_cookie_path`]). By
/// then a verifiable hint has ended the session it names; the hop decides what
/// is left to do about the session **this browser** holds.
///
/// The continuation carries only `post_logout_redirect_uri`, `state`, the
/// effective `client_id` and (on the deployment-wide path) the tenant, and the
/// hop validates it, so it is no open redirect. The bounce sets no cookie: a
/// removal on this response would be applied before the browser follows it, and
/// the hop would find nothing.
///
/// # When the person is asked
///
/// RP-Initiated Logout 1.0 §2: the OP MUST ask whether to log out when no
/// `id_token_hint` was supplied, or when the one supplied does not belong to
/// the current session. Both are the same fact at the hop — the browser's
/// cookie still names a live session — and that is the only case that asks. A
/// hint for the current session never does: it is signed, and it ended the
/// session before the hop looked.
#[utoipa::path(
    get,
    path = "/oauth2/end_session",
    tag = "oauth2",
    params(EndSessionQuery),
    responses(
        (status = 302, description = "The session a verifiable id_token_hint names is \
                                      ended; continue at /oauth2/authorize/logout, which \
                                      can read the OP browser-session cookie and finishes \
                                      the logout"),
        (status = 400, description = "OAuth2 error", body = OAuth2ErrorResponse),
        (status = 500, description = "The session could not be fully ended; cookies \
                                      cleared, no redirect"),
    ),
)]
pub async fn end_session<C: Connection + Clone>(
    req: HttpRequest,
    query: web::Query<EndSessionQuery>,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    let q = query.into_inner();
    let tenant_id = q.tenant_id;
    // T21.6 — `None` on the deployment-wide endpoint. Only the logout token's
    // `iss` reads it; which session is ended and where the browser may be sent
    // afterwards are decided exactly as before.
    let tenant_issuer =
        crate::middleware::tenant_path::binding_of(&req).map(|binding| binding.issuer().to_owned());

    // 1. Identify the session and client. The hint is a *signed* statement of
    //    both; `client_id` is an unauthenticated parameter and is only a
    //    fallback for choosing the redirect allow-list.
    let hinted = q
        .id_token_hint
        .as_deref()
        .and_then(|t| axiam_oauth2::logout::decode_id_token_hint(t, &state.auth_config));

    let (session_id, hint_client_id, subject_id) = match hinted {
        Some(h) => (h.session_id, Some(h.client_id), h.subject_id),
        None => (None, None, None),
    };

    // 2. When both are present and disagree, refuse rather than resolve in
    //    favour of either. Picking the signed one would silently ignore what
    //    the caller asked; picking the unsigned one would let a parameter
    //    override a signature.
    if let (Some(hint_client), Some(param_client)) =
        (hint_client_id.as_deref(), q.client_id.as_deref())
        && hint_client != param_client
    {
        return build_oauth2_error_response(&OAuth2Error::InvalidRequest(
            "id_token_hint and client_id identify different clients".into(),
        ));
    }

    let effective_client_id = hint_client_id.or_else(|| q.client_id.clone());

    // 3. End the session a signed hint names, and notify the clients that were
    //    in it.
    if let (Some(session_id), Some(subject_id)) = (session_id, subject_id) {
        dispatch_backchannel_logout(
            &state,
            tenant_id,
            session_id,
            subject_id,
            tenant_issuer.as_deref(),
        )
        .await;
        // A session that has already expired is not an error — `invalidate`
        // and the refresh-token revocation are both idempotent, so the user
        // asked to be logged out and they are. A *failed* write is different
        // (D-N39, #839): the session or the refresh tokens issued under it may
        // still be live, and continuing as if the logout had worked would
        // leave it half-ended without anyone being told.
        if state
            .auth_service
            .logout(tenant_id, session_id)
            .await
            .is_err()
        {
            // The repeat names the session through the same hint, so the
            // OP-session cookie is not needed for it.
            return logout_incomplete_page(&state.auth_config, tenant_id, false);
        }
    }

    // 4. Finish where the browser's own session can be read.
    let location = cookie_logout_location(
        &req,
        tenant_id,
        &EndSessionContinuation {
            tenant_id: Some(tenant_id),
            post_logout_redirect_uri: q.post_logout_redirect_uri,
            state: q.state,
            client_id: effective_client_id,
        },
    );
    HttpResponse::Found()
        .append_header((actix_web::http::header::LOCATION, location))
        // The URL carries the relying party's `state` and its post-logout
        // target; it must not be cached or travel on as a referrer.
        .append_header((actix_web::http::header::CACHE_CONTROL, "no-store"))
        .append_header(("Referrer-Policy", "no-referrer"))
        .finish()
}

/// What [`end_session`] hands to its cookie-reading `/logout` hop (T23.1.8).
///
/// What is needed to finish the logout, and nothing else. In particular no
/// `id_token_hint`: the hop is the cookie's arm, never a second place a signed
/// hint is interpreted. Every field is as untrusted here as it was there, and
/// is validated the same way.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct EndSessionContinuation {
    /// The tenant. Required on the deployment-wide path; on a per-tenant path
    /// it is the path segment, and `TenantPathScope` supplies it (a client
    /// that sends it there is refused, as on every tenant path).
    pub tenant_id: Option<Uuid>,
    /// Honoured only on the identified client's allow-list, by exact match —
    /// the `end_session` rule.
    pub post_logout_redirect_uri: Option<String>,
    /// Echoed verbatim on a redirect that actually happens. Never interpreted.
    pub state: Option<String>,
    /// Chooses the redirect allow-list; never identifies a session.
    pub client_id: Option<String>,
}

/// The cookie-reading `/logout` hop's URL, continuation included (T23.1.8).
///
/// Same-origin and by path, built from the typed tenant on a tenant path and
/// from the constant otherwise — never from anything the request carried. On a
/// tenant path the continuation carries no `tenant_id` (the scope would refuse
/// it); on the deployment-wide path it must.
fn cookie_logout_location(
    req: &HttpRequest,
    tenant_id: Uuid,
    continuation: &EndSessionContinuation,
) -> String {
    let on_tenant_path = crate::middleware::tenant_path::binding_of(req).is_some();
    let path = format!("{}/logout", authorize_path_of(req));
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if !on_tenant_path {
        query.append_pair("tenant_id", &tenant_id.to_string());
    }
    if let Some(uri) = continuation.post_logout_redirect_uri.as_deref() {
        query.append_pair("post_logout_redirect_uri", uri);
    }
    if let Some(st) = continuation.state.as_deref() {
        query.append_pair("state", st);
    }
    if let Some(client_id) = continuation.client_id.as_deref() {
        query.append_pair("client_id", client_id);
    }
    let query = query.finish();
    if query.is_empty() {
        path
    } else {
        format!("{path}?{query}")
    }
}

/// The live session this browser's OP cookie names in `tenant_id`, with the
/// cookie's value.
///
/// The same tenant-keyed read `/oauth2/authorize` makes, so a copy minted in
/// tenant A names nothing when the request names B. `Err` is a failed read, and
/// is logged without the cookie value or its digest.
async fn op_session_of<C: Connection + Clone>(
    req: &HttpRequest,
    state: &AppState<C>,
    tenant_id: Uuid,
) -> Result<Option<(axiam_core::models::session::Session, String)>, ()> {
    let Some(cookie) = req.cookie_0_18(crate::middleware::csrf::COOKIE_OP_SESSION) else {
        return Ok(None);
    };
    let digest = axiam_auth::token::hash_browser_session_token(cookie.value());
    match state
        .session_repo
        .get_by_browser_token_hash(tenant_id, &digest)
        .await
    {
        Ok(session) => Ok(session.map(|s| (s, cookie.value().to_owned()))),
        Err(e) => {
            tracing::warn!(
                error = %e,
                %tenant_id,
                "could not resolve the OP browser session at logout"
            );
            Err(())
        }
    }
}

/// The value the sign-out question's form carries, proving the answer came from
/// a page AXIAM served to the browser holding this cookie.
///
/// Derived rather than stored: only that browser and AXIAM know the cookie, so
/// a forged form cannot produce it. The label keeps it from being the digest
/// the session row is looked up by.
fn logout_confirmation_token(op_session: &str) -> String {
    axiam_auth::token::hash_browser_session_token(&format!("logout-confirmation:{op_session}"))
}

/// `GET /oauth2/authorize/logout` (and `/t/{tenant_id}/oauth2/authorize/logout`)
/// — where every RP-initiated logout finishes (T23.1.8, P23W1-10).
///
/// Asks whether to sign out when no valid hint ended the browser's session, and
/// finishes the logout otherwise.
///
/// It sits *under* the authorization endpoint's path for one reason: RFC 6265
/// §5.1.4 path-match sends the `axiam_op_session` copy scoped to that path
/// here, and to nowhere else a logout could be handled.
///
/// - **The cookie names a live session**: no valid hint ended it, so the person
///   is asked (RP-Initiated Logout 1.0 §2) and nothing changes until they
///   answer. See [`confirm_end_session_at_cookie_path`].
/// - **It names none**: the logout is done. Every OP-cookie copy for the tenant
///   and the API cookies are cleared, and the browser continues to an
///   allow-listed `post_logout_redirect_uri` or AXIAM's own page.
///
/// Public (a logout must work for a session that is already gone) and
/// rate-limited with the `end_session` preset under its own bucket.
#[utoipa::path(
    get,
    path = "/oauth2/authorize/logout",
    tag = "oauth2",
    params(EndSessionContinuation),
    responses(
        (status = 302, description = "This browser holds no live OP session; redirected to \
                                      an allow-listed post_logout_redirect_uri"),
        (status = 200, description = "AXIAM's logged-out page, or — when this browser still \
                                      holds a live OP session no valid id_token_hint \
                                      ended — a page asking whether to sign out"),
        (status = 400, description = "No tenant could be determined"),
        (status = 500, description = "The browser's session could not be read; nothing was \
                                      ended and no redirect"),
    ),
)]
pub async fn end_session_at_cookie_path<C: Connection + Clone>(
    req: HttpRequest,
    query: web::Query<EndSessionContinuation>,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    let q = query.into_inner();
    let Some(tenant_id) = q.tenant_id else {
        return build_oauth2_error_response(&OAuth2Error::InvalidRequest(
            "tenant_id is required".into(),
        ));
    };
    match op_session_of(&req, &state, tenant_id).await {
        Ok(Some((_, op_session))) => confirm_logout_page(&op_session),
        Ok(None) => finish_logout(&state, tenant_id, &q).await,
        Err(()) => logout_incomplete_page(&state.auth_config, tenant_id, true),
    }
}

/// The answer to the sign-out question.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct LogoutConfirmation {
    /// The value from the page AXIAM served to this browser.
    #[serde(default)]
    pub confirmation: String,
}

/// `POST /oauth2/authorize/logout` — the person said yes.
///
/// Ends the one session the cookie names, and nothing else: back-channel logout
/// stays reserved for a request that proves which session it means with a signed
/// hint. A missing or wrong `confirmation` ends nothing and asks again.
///
/// Answered with the logged-out page rather than a redirect to the relying
/// party: the page's CSP is `form-action 'self'`, which browsers apply to the
/// redirects of a form submission too. When there is somewhere to continue to,
/// a `Refresh` back to the `GET` hop — which now finds no session — makes the
/// ordinary, validated redirect.
#[utoipa::path(
    post,
    path = "/oauth2/authorize/logout",
    tag = "oauth2",
    params(EndSessionContinuation),
    request_body(
        content_type = "application/x-www-form-urlencoded",
        content = LogoutConfirmation,
    ),
    responses(
        (status = 200, description = "The OP browser session is ended; AXIAM's logged-out \
                                      page — or the question again, when the confirmation \
                                      did not come from it"),
        (status = 302, description = "This browser holds no live OP session; redirected to \
                                      an allow-listed post_logout_redirect_uri"),
        (status = 400, description = "No tenant could be determined"),
        (status = 500, description = "The session could not be fully ended and is still \
                                      live; no redirect. The API cookies are cleared and the \
                                      OP browser-session cookie is kept, so repeating the \
                                      request completes the logout"),
    ),
)]
pub async fn confirm_end_session_at_cookie_path<C: Connection + Clone>(
    req: HttpRequest,
    query: web::Query<EndSessionContinuation>,
    form: web::Form<LogoutConfirmation>,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    use subtle::ConstantTimeEq;

    let q = query.into_inner();
    let Some(tenant_id) = q.tenant_id else {
        return build_oauth2_error_response(&OAuth2Error::InvalidRequest(
            "tenant_id is required".into(),
        ));
    };
    let (session, op_session) = match op_session_of(&req, &state, tenant_id).await {
        Ok(Some(found)) => found,
        Ok(None) => return finish_logout(&state, tenant_id, &q).await,
        Err(()) => return logout_incomplete_page(&state.auth_config, tenant_id, true),
    };
    let expected = logout_confirmation_token(&op_session);
    if !bool::from(expected.as_bytes().ct_eq(form.confirmation.as_bytes())) {
        return confirm_logout_page(&op_session);
    }
    // As in `end_session`, a failed write (D-N39) is not a logout. The session
    // is still live after one (F4-R12-07) and this cookie is what names it, so
    // it is kept for the retry.
    if state
        .auth_service
        .logout(tenant_id, session.id)
        .await
        .is_err()
    {
        return logout_incomplete_page(&state.auth_config, tenant_id, true);
    }
    tracing::info!(
        %tenant_id,
        session_id = %session.id,
        "RP-initiated logout ended the session the browser's OP cookie named, on the \
         person's confirmation"
    );
    let onward = post_logout_location(&state, tenant_id, &q)
        .await
        .map(|_| cookie_logout_location(&req, tenant_id, &q));
    let mut response = logged_out_page(
        &state.auth_config,
        tenant_id,
        unregistered_target(&q, &onward),
    );
    if let Some(url) = onward
        && let Ok(value) = actix_web::http::header::HeaderValue::from_str(&format!("0;url={url}"))
    {
        response.headers_mut().insert(
            actix_web::http::header::HeaderName::from_static("refresh"),
            value,
        );
    }
    response
}

/// The sign-out question (RP-Initiated Logout 1.0 §2).
///
/// Carries no RP-supplied content, as [`logged_out_page`] does not: the form
/// has no `action`, so it posts to the page's own URL and the continuation
/// stays there. Sets and clears nothing.
fn confirm_logout_page(op_session: &str) -> HttpResponse {
    HttpResponse::Ok()
        .append_header(("Cache-Control", "no-store"))
        .append_header(("Referrer-Policy", "no-referrer"))
        .content_type("text/html; charset=utf-8")
        .body(format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
             <title>Sign out?</title></head><body><h1>Do you want to sign out?</h1>\
             <p>An application asked to sign you out, but its request does not prove that \
             it is about your current sign-in: the <code>id_token_hint</code> is missing, \
             not valid, or for another session.</p>\
             <form method=\"post\">\
             <input type=\"hidden\" name=\"confirmation\" value=\"{}\">\
             <button type=\"submit\">Sign out</button></form>\
             <p>To stay signed in, close this page.</p></body></html>",
            logout_confirmation_token(op_session)
        ))
}

/// Where a finished logout may send the browser: the requested target with the
/// relying party's `state`, when the identified client registered it.
async fn post_logout_location<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    q: &EndSessionContinuation,
) -> Option<String> {
    let allow_list = state
        .oauth2_client_repo
        .get_by_client_id(tenant_id, q.client_id.as_deref()?)
        .await
        .map(|c| c.post_logout_redirect_uris)
        .unwrap_or_default();
    match axiam_oauth2::logout::resolve_post_logout_redirect(
        q.post_logout_redirect_uri.as_deref(),
        &allow_list,
        q.state.as_deref(),
    ) {
        axiam_oauth2::logout::LogoutOutcome::Redirect { uri, state } => {
            // An allow-listed entry that will not parse is an operator error,
            // not a user-facing one; render rather than emit a `Location` that
            // could not be constructed.
            let mut url = url::Url::parse(&uri).ok()?;
            if let Some(state) = state {
                url.query_pairs_mut().append_pair("state", &state);
            }
            Some(url.to_string())
        }
        axiam_oauth2::logout::LogoutOutcome::Rendered => None,
    }
}

/// Whether the request named a target the browser will not be sent to.
fn unregistered_target(q: &EndSessionContinuation, onward: &Option<String>) -> bool {
    q.post_logout_redirect_uri.is_some() && onward.is_none()
}

/// The common tail of every RP-initiated logout: continue to the identified
/// client's registered target or render, and clear every cookie either way.
async fn finish_logout<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    q: &EndSessionContinuation,
) -> HttpResponse {
    let onward = post_logout_location(state, tenant_id, q).await;
    let unregistered = unregistered_target(q, &onward);
    let Some(location) = onward else {
        return logged_out_page(&state.auth_config, tenant_id, unregistered);
    };
    let mut response = HttpResponse::Found();
    response
        .append_header(("Location", location))
        .append_header(("Cache-Control", "no-store"));
    clear_logout_cookies(&mut response, &state.auth_config, tenant_id);
    response.finish()
}

/// Every cookie an RP-initiated logout clears: the three API cookies and every
/// OP-session copy a sign-in into `tenant_id` mints (T23.1.8, D-11).
///
/// W3: RP-initiated logout clears the OP browser session too — leaving it
/// would mean a user who logged out through one relying party is still
/// recognised, silently, by the next. D-11: every copy, through the one list
/// that minted them, so the per-tenant copy does not outlive the bare one.
///
/// The tenant is the one the logout request names. A copy minted for another
/// tenant is left alone: it is scoped to that tenant's path, names a session
/// there, and is that tenant's to end. That is the stated limit of a
/// browser-side guarantee; the server-side one is that a revoked row resolves
/// to nothing wherever its value is presented.
fn clear_logout_cookies(
    response: &mut actix_web::HttpResponseBuilder,
    config: &axiam_auth::config::AuthConfig,
    tenant_id: Uuid,
) {
    for cookie in logout_cookies(config, tenant_id) {
        response.cookie_0_18(cookie);
    }
}

/// The removals [`clear_logout_cookies`] sets, as a list: the three API cookies
/// and every OP-session copy a sign-in into `tenant_id` mints. One list for
/// every logout that ends a browser's session, so the SAML single-logout
/// endpoint (T23.2.4, D-39) clears exactly what `end_session` does.
pub(crate) fn logout_cookies(
    config: &axiam_auth::config::AuthConfig,
    tenant_id: Uuid,
) -> Vec<actix_web::cookie_0_18::Cookie<'static>> {
    let mut cookies = api_logout_cookies(config);
    cookies.extend(crate::middleware::csrf::clear_op_session_cookies(
        tenant_id, config,
    ));
    cookies
}

/// The three API-cookie removals of [`logout_cookies`], without the OP-session
/// copies: what a failed logout clears when the OP-session cookie is the
/// credential its retry needs (F4-R12-07).
pub(crate) fn api_logout_cookies(
    config: &axiam_auth::config::AuthConfig,
) -> Vec<actix_web::cookie_0_18::Cookie<'static>> {
    let cookie_secure = config.cookie_secure;
    vec![
        crate::middleware::csrf::clear_access_cookie(cookie_secure),
        crate::middleware::csrf::clear_refresh_cookie(cookie_secure),
        crate::middleware::csrf::clear_csrf_cookie(cookie_secure),
    ]
}

/// AXIAM's own logged-out page.
///
/// Deliberately carries no RP-supplied content — not the `state`, not the
/// rejected URI. Echoing either would put an attacker-controlled string into
/// a page served from AXIAM's own origin. With `unregistered_target` the page
/// says why the browser was not sent back to the application.
///
/// The removal cookies carry the same attributes as the ones they clear
/// (`AuthConfig::cookie_secure`, D-18, for the API cookies; every OP copy for
/// `tenant_id`, D-11).
pub(crate) fn logged_out_page(
    config: &axiam_auth::config::AuthConfig,
    tenant_id: Uuid,
    unregistered_target: bool,
) -> HttpResponse {
    let note = if unregistered_target {
        "<p>The application's request was invalid: its \
         <code>post_logout_redirect_uri</code> is not registered for it, so you were not \
         sent back.</p>"
    } else {
        ""
    };
    let mut response = HttpResponse::Ok();
    response
        .append_header(("Cache-Control", "no-store"))
        .content_type("text/html; charset=utf-8");
    clear_logout_cookies(&mut response, config, tenant_id);
    response.body(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>Signed out</title></head><body><h1>You are signed out.</h1>\
         {note}</body></html>",
    ))
}

/// The answer of an RP-initiated logout whose session could not be fully
/// ended (D-N39, #839): `AuthService::logout` failed to revoke the refresh
/// tokens issued under the session or, after revoking them, to delete it, and
/// has logged which.
///
/// A `500`, never the relying party's redirect: following the allow-listed
/// `post_logout_redirect_uri` would tell the RP the user is signed out while
/// the session is still live. `logout` revokes before it deletes
/// (F4-R12-07), so every failure leaves the session in place and the request
/// that started the logout can be repeated to complete it ("Please try
/// again").
///
/// Which cookies are cleared follows from that. The API cookies always are —
/// this browser asked to be signed out. The OP-session cookies are cleared
/// only when they are not the retry's credential (`keep_op_session = false`,
/// `end_session` with an `id_token_hint`, whose repeat names the session
/// through the hint): on the cookie hop the cookie *is* what names the
/// session, and clearing it would turn the retry into "signed out" over a
/// session that is still live. Carries no RP-supplied content, as
/// [`logged_out_page`] does not.
fn logout_incomplete_page(
    config: &axiam_auth::config::AuthConfig,
    tenant_id: Uuid,
    keep_op_session: bool,
) -> HttpResponse {
    let mut response = HttpResponse::InternalServerError();
    response
        .append_header(("Cache-Control", "no-store"))
        .content_type("text/html; charset=utf-8");
    if keep_op_session {
        for cookie in api_logout_cookies(config) {
            response.cookie_0_18(cookie);
        }
    } else {
        clear_logout_cookies(&mut response, config, tenant_id);
    }
    response.body(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>Sign-out incomplete</title></head><body><h1>We could not finish \
         signing you out.</h1><p>Please try again.</p></body></html>",
    )
}

/// Build and dispatch logout tokens for a session's participants.
///
/// Spawned rather than awaited: the user's session is gone the moment this
/// request returns, and making logout wait on N external HTTP calls would make
/// it a hostage to the least reliable RP.
pub(crate) async fn dispatch_backchannel_logout<C: Connection + Clone>(
    state: &web::Data<AppState<C>>,
    tenant_id: Uuid,
    session_id: Uuid,
    subject_id: Uuid,
    // T21.6 — the issuer the end-session request arrived under. `None` on the
    // deployment-wide endpoint, which is every request on a deployment with
    // `AXIAM__AUTH__TENANT_ISSUER_PATHS` unset.
    //
    // Back-Channel Logout 1.0 §2.4 requires the logout token's `iss` to be the
    // OP's issuer, and the relying party validates it against the `issuer` of
    // the discovery document it registered with — so a logout token minted
    // under the root issuer for a session established under a tenant issuer
    // would be dropped by every conforming RP.
    request_issuer: Option<&str>,
) {
    // #844 (D-N43) — the participants of the session's **lineage**, not of the
    // one row: a relying party that joined before a console refresh recorded
    // the id the refresh replaced, and was told nothing when the replacement
    // was logged out. An id nothing ever recorded keeps the pre-#844 scope.
    let lineage_id = match state.session_repo.lineage_of(tenant_id, session_id).await {
        Ok(lineage) => lineage.map_or(session_id, |l| l.lineage_id),
        Err(e) => {
            tracing::warn!(
                error = %e,
                "could not resolve the session lineage for logout; notifying the \
                 participants of the named session only"
            );
            session_id
        }
    };
    let participants = match state
        .oauth2
        .session_client_repo
        .list_for_lineage(tenant_id, lineage_id)
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "could not list session participants for logout");
            return;
        }
    };
    if participants.is_empty() {
        return;
    }

    let mut clients = Vec::new();
    for client_id in participants
        .iter()
        .map(|p| p.client_id.clone())
        .collect::<std::collections::BTreeSet<_>>()
    {
        match state
            .oauth2_client_repo
            .get_by_client_id(tenant_id, &client_id)
            .await
        {
            Ok(c) => clients.push(c),
            // A participant whose registration cannot be loaded is dropped
            // from the fan-out — correct (a deleted client keeps its
            // participation rows), but silent until now. The RP that does not
            // get told sees nothing, and neither did anyone reading the logs.
            Err(e) => tracing::debug!(
                %client_id,
                error = %e,
                "back-channel logout: session participant is not a loadable client, skipping"
            ),
        }
    }

    let issuer = request_issuer
        .unwrap_or_else(|| state.auth_config.effective_issuer())
        .to_string();
    let auth_config = state.auth_config.clone();
    let participant_count = participants.len();

    // #844 — one fan-out per `sid` the lineage's clients were issued under,
    // because the logout token must carry the `sid` the relying party holds
    // (Back-Channel Logout 1.0 §2.4): for a client that joined before a
    // console refresh, that is the id the refresh replaced. Within one `sid`
    // each client is told once, as before. A client that joined under two
    // ids of the lineage holds two sessions in its own terms and is told
    // about both.
    let mut by_sid: std::collections::BTreeMap<Uuid, Vec<String>> =
        std::collections::BTreeMap::new();
    for p in participants {
        by_sid.entry(p.session_id).or_default().push(p.client_id);
    }

    let mut deliveries = Vec::new();
    for (sid, participant_ids) in &by_sid {
        deliveries.extend(crate::backchannel_logout::select_targets(
        participant_ids,
        &clients,
        |client_id| {
            match axiam_oauth2::logout::issue_logout_token(
                &issuer,
                client_id,
                *sid,
                subject_id,
                &auth_config,
            ) {
                Ok(token) => Some(token),
                // This used to be `.ok()`. A token that cannot be minted (a
                // misconfigured issuer, an unusable signing key) silently
                // removed the client from the fan-out, so a whole deployment
                // could stop notifying anyone with no signal anywhere — on a
                // session-termination path, where "nothing happened" is
                // exactly the outcome an attacker wants. WARN, not DEBUG: this
                // one is never routine.
                Err(e) => {
                    tracing::warn!(
                        %client_id,
                        error = %e,
                        "back-channel logout: could not issue a logout token, client will NOT be notified"
                    );
                    None
                }
            }
        },
    ));
    }

    // One line naming every stage of the funnel, so a delivery that never
    // happens can be localised without a code read: how many clients joined
    // the session, how many of those are still loadable registrations, and how
    // many of those actually got a token and a URI to send it to. Each drop
    // between those numbers has its own line above (or is the deliberate
    // "client registered no backchannel_logout_uri" skip in `select_targets`).
    tracing::debug!(
        participants = participant_count,
        clients = clients.len(),
        deliveries = deliveries.len(),
        "back-channel logout fan-out computed"
    );

    // Participation records are dropped after the fan-out list is built, not
    // before — the list is what the fan-out iterates.
    let _ = state
        .oauth2
        .session_client_repo
        .delete_for_lineage(tenant_id, lineage_id)
        .await;

    if !deliveries.is_empty() {
        actix_web::rt::spawn(crate::backchannel_logout::deliver_all(deliveries));
    }
}

#[cfg(test)]
mod dpop_htu_tests {
    use actix_web::test::TestRequest;
    use axiam_auth::config::AuthConfig;
    use surrealdb::Surreal;
    use surrealdb::engine::local::Mem;

    use super::*;

    async fn state_with_issuer(issuer: &str) -> AppState<surrealdb::engine::local::Db> {
        let db = Surreal::new::<Mem>(()).await.expect("in-memory db");
        let auth_config = AuthConfig {
            oauth2_issuer_url: issuer.to_string(),
            sso_spa_origins: Vec::new(),
            ..AuthConfig::default()
        };
        AppState::for_test(db, auth_config)
    }

    /// SEC-102. `htu` must be the server's own view of its endpoint, never the
    /// caller's.
    ///
    /// `HttpRequest::full_url()` — what this used to call — takes the
    /// authority from `ConnectionInfo`, which prefers `Forwarded`, then
    /// `X-Forwarded-Host`, then `Host`, and no trusted-proxy layer normalises
    /// any of the three here. With the authority sourced from the request, the
    /// caller chooses **both** sides of RFC 9449 §4.3 step 9's comparison, so
    /// a client phished into signing a proof for
    /// `https://attacker.example/oauth2/token` could have it accepted by
    /// sending a matching `Host`.
    #[actix_web::test]
    async fn htu_ignores_every_request_supplied_authority_header() {
        let state = state_with_issuer("https://id.example.test").await;

        for header in ["Host", "X-Forwarded-Host"] {
            let req = TestRequest::post()
                .uri("/oauth2/token?tenant_id=x")
                .insert_header((header, "attacker.example"))
                .to_http_request();
            assert_eq!(
                dpop_htu(&state, &req),
                "https://id.example.test/oauth2/token",
                "the {header} header must not reach htu"
            );
        }

        let req = TestRequest::post()
            .uri("/oauth2/token")
            .insert_header(("Forwarded", "host=attacker.example;proto=https"))
            .to_http_request();
        assert_eq!(
            dpop_htu(&state, &req),
            "https://id.example.test/oauth2/token"
        );
    }

    /// The path still comes from the request — that is what keeps a
    /// `/oauth2/par` proof from being replayed at `/oauth2/token` — and the
    /// query string is excluded, which is exactly what RFC 9449 compares.
    #[actix_web::test]
    async fn htu_keeps_the_path_and_drops_the_query() {
        let state = state_with_issuer("https://id.example.test/").await;

        let par = TestRequest::post()
            .uri("/oauth2/par?tenant_id=00000000-0000-0000-0000-000000000000")
            .to_http_request();
        assert_eq!(dpop_htu(&state, &par), "https://id.example.test/oauth2/par");

        let token = TestRequest::post().uri("/oauth2/token").to_http_request();
        assert_ne!(
            dpop_htu(&state, &par),
            dpop_htu(&state, &token),
            "cross-endpoint replay must still be refused by the htu comparison"
        );
    }
}

// ---------------------------------------------------------------------------
// X7 G12 — request-object classification (plan §4.10)
// ---------------------------------------------------------------------------
//
// T12.1-T12.3. Pure-function tests of the classifier, deliberately narrow:
// what a refusal *does* to the response (redirect vs 400) is the authorize
// service's business and is covered by `authorize`'s own tests and by the
// oauth2_conformance integration suite. What is pinned here is the
// classification itself, because the two error codes are what a conformance
// suite matches on and swapping them is invisible until a run fails.
#[cfg(test)]
mod request_object_tests {
    use super::*;
    use axiam_oauth2::par::REQUEST_URI_PREFIX;

    /// T12.1 — `request` present ⇒ `request_not_supported`.
    #[test]
    fn t12_1_a_request_object_by_value_is_classified() {
        assert_eq!(
            classify_request_object(Some("eyJhbGciOiJub25lIn0.e30."), None),
            Some(RequestObject::ByValue)
        );
        assert_eq!(
            RequestObject::ByValue.into_error().error_code(),
            "request_not_supported"
        );
    }

    /// T12.2 — a `request_uri` that is not a PAR handle ⇒
    /// `request_uri_not_supported`. This is the SSRF-shaped form: it would
    /// have the authorization server fetch a URL the request chose.
    #[test]
    fn t12_2_a_request_object_by_reference_is_classified() {
        for uri in [
            "https://attacker.example/request.jwt",
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
            "urn:ietf:params:oauth:not-a-request-uri:abc",
            "not a uri at all",
        ] {
            assert_eq!(
                classify_request_object(None, Some(uri)),
                Some(RequestObject::ByReference),
                "{uri:?} is not a PAR handle and must be refused as one"
            );
        }
        assert_eq!(
            RequestObject::ByReference.into_error().error_code(),
            "request_uri_not_supported"
        );
    }

    /// T12.3 — a genuine PAR handle is **not** a request object. This is the
    /// regression that matters: classifying before the consume path must not
    /// break PAR, which FAPI 2.0 requires of every client.
    #[test]
    fn t12_3_a_par_handle_is_not_a_request_object() {
        let handle = format!("{REQUEST_URI_PREFIX}p6nS1_A2b3C4d5E6f7G8h9");
        assert_eq!(classify_request_object(None, Some(&handle)), None);
        assert_eq!(classify_request_object(None, None), None);
    }

    /// When both arrive, the by-value object is the one named: it is the one
    /// the server would have had to read.
    #[test]
    fn a_by_value_object_is_named_before_a_by_reference_one() {
        assert_eq!(
            classify_request_object(Some("ey.jwt"), Some("https://attacker.example/r.jwt")),
            Some(RequestObject::ByValue)
        );
        // ...including alongside a PAR handle, which is otherwise untouched.
        let handle = format!("{REQUEST_URI_PREFIX}abc");
        assert_eq!(
            classify_request_object(Some("ey.jwt"), Some(&handle)),
            Some(RequestObject::ByValue)
        );
    }

    /// A blank value is a client library filling in a template, not a request
    /// object. Refusing it would break a request that works today and carries
    /// nothing — the same emptiness rule the rest of this server applies.
    #[test]
    fn a_blank_parameter_is_not_a_request_object() {
        assert_eq!(classify_request_object(Some(""), None), None);
        assert_eq!(classify_request_object(Some("   "), None), None);
        assert_eq!(classify_request_object(None, Some("")), None);
        assert_eq!(classify_request_object(None, Some("  ")), None);
    }

    /// The two codes are distinct and are the ones OIDC Core §3.1.2.6 spells.
    /// A test rather than a comment because the whole value of the change is
    /// that a relying party can tell the two apart.
    #[test]
    fn the_two_refusals_do_not_share_an_error_code() {
        let by_value = RequestObject::ByValue.into_error();
        let by_reference = RequestObject::ByReference.into_error();
        assert_ne!(by_value.error_code(), by_reference.error_code());
        assert_eq!(by_value.error_code(), "request_not_supported");
        assert_eq!(by_reference.error_code(), "request_uri_not_supported");
        // Neither is reported as a generic invalid_request, which is what the
        // pre-X7 code path produced and what the suite does not match on.
        for e in [by_value, by_reference] {
            assert_ne!(e.error_code(), "invalid_request");
        }
    }
}

#[cfg(test)]
mod external_consent_tests {
    use axiam_oauth2::external_consent::Requested;
    use surrealdb::Surreal;
    use surrealdb::engine::local::Mem;

    use super::*;

    /// S2 review N6: only the answer "there is no such client" ends the
    /// question. A read that failed says nothing about the client, so it must
    /// not let one that registered itself past the consent it needs.
    #[actix_web::test]
    async fn a_client_read_that_fails_asks_for_consent() {
        let ask = async |db: Surreal<surrealdb::engine::local::Db>| {
            let state = AppState::for_test(db, AuthConfig::default());
            resolve_external_consent(
                &state,
                Uuid::new_v4(),
                Uuid::new_v4(),
                "oa_client",
                Some("openid"),
            )
            .await
        };

        // No namespace is selected: every query fails.
        let broken = Surreal::new::<Mem>(()).await.unwrap();
        assert_eq!(ask(broken).await, Requested::ConsentMissing);

        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        assert_eq!(ask(db).await, Requested::NotApplicable);
    }
}

// G-B (#817, D-N24) — `match_idp_hint`, the pure part of the provider-hint
// resolver: which of the three forms a hint takes, in which order, and what
// counts as ambiguous. The authorization endpoint's use of it (the effective
// list, the byte-identical fallback, PAR) is pinned by
// `tests/oauth2_idp_hint_test.rs`.
#[cfg(test)]
mod idp_hint_tests {
    use axiam_core::models::federation::ProviderKind;

    use super::*;

    fn cand(slug: Option<&'static str>, kind: ProviderKind) -> IdpHintCandidate<'static> {
        IdpHintCandidate {
            id: Uuid::new_v4(),
            slug,
            kind,
        }
    }

    #[test]
    fn uuid_and_slug_resolve_as_before() {
        let okta = cand(Some("corp-okta"), ProviderKind::GenericOidc);
        let google = cand(None, ProviderKind::Google);
        let list = [okta, google];
        assert_eq!(match_idp_hint(&list, "corp-okta"), Some(okta.id));
        assert_eq!(
            match_idp_hint(&list, &google.id.to_string()),
            Some(google.id)
        );
        assert_eq!(
            match_idp_hint(&list, &google.id.simple().to_string().to_uppercase()),
            Some(google.id)
        );
        assert_eq!(match_idp_hint(&list, "CORP-OKTA"), None, "slugs are exact");
        assert_eq!(match_idp_hint(&list, "no-such"), None);
    }

    #[test]
    fn a_branded_kind_name_resolves_to_the_only_provider_of_that_kind() {
        let okta = cand(Some("corp-okta"), ProviderKind::GenericOidc);
        let google = cand(None, ProviderKind::Google);
        let apple = cand(None, ProviderKind::Apple);
        let list = [okta, google, apple];
        assert_eq!(match_idp_hint(&list, "google"), Some(google.id));
        assert_eq!(match_idp_hint(&list, "apple"), Some(apple.id));
        assert_eq!(match_idp_hint(&list, "github"), None, "none offered");
        assert_eq!(match_idp_hint(&list, "facebook"), None);
    }

    #[test]
    fn kind_names_are_ascii_case_insensitive_and_nothing_else_is_folded() {
        let google = cand(None, ProviderKind::Google);
        let list = [google];
        for hint in ["Google", "GOOGLE", "gOoGlE"] {
            assert_eq!(match_idp_hint(&list, hint), Some(google.id), "{hint}");
        }
        for hint in [
            " google",
            "google ",
            "goo gle",
            "google-",
            "googl",
            "\u{ff47}oogle",
        ] {
            assert_eq!(match_idp_hint(&list, hint), None, "{hint:?}");
        }
    }

    #[test]
    fn a_kind_two_providers_share_is_ambiguous_and_ignored() {
        let a = cand(None, ProviderKind::Google);
        let b = cand(None, ProviderKind::Google);
        let apple = cand(None, ProviderKind::Apple);
        let list = [a, b, apple];
        assert_eq!(match_idp_hint(&list, "google"), None);
        assert_eq!(match_idp_hint(&list, "Google"), None);
        assert_eq!(match_idp_hint(&list, "apple"), Some(apple.id));
        assert_eq!(
            match_idp_hint(&list, &a.id.to_string()),
            Some(a.id),
            "the id still works"
        );
    }

    #[test]
    fn a_slug_wins_over_a_kind_name_in_every_spelling() {
        let slugged = cand(Some("google"), ProviderKind::GenericOidc);
        let google = cand(None, ProviderKind::Google);
        let list = [slugged, google];
        assert_eq!(
            match_idp_hint(&list, "google"),
            Some(slugged.id),
            "the operator's word for a provider is that provider"
        );
        for hint in ["Google", "GOOGLE"] {
            assert_eq!(
                match_idp_hint(&list, hint),
                None,
                "{hint}: never the other provider the same word names"
            );
        }
        assert_eq!(
            match_idp_hint(&list, &google.id.to_string()),
            Some(google.id)
        );
    }

    #[test]
    fn the_generic_kinds_are_not_hint_names() {
        let okta = cand(Some("corp-okta"), ProviderKind::GenericOidc);
        let slugless = cand(None, ProviderKind::GenericOauth2);
        let saml = cand(Some("adfs"), ProviderKind::GenericSaml);
        let list = [okta, slugless, saml];
        for kind in ProviderKind::ALL.iter().filter(|k| k.uses_slug()) {
            assert_eq!(match_idp_hint(&list, kind.as_str()), None, "{kind:?}");
        }
    }

    #[test]
    fn every_branded_kind_is_accepted_by_its_wire_name() {
        for kind in ProviderKind::ALL.iter().filter(|k| !k.uses_slug()) {
            let only = cand(None, *kind);
            assert_eq!(
                match_idp_hint(&[only], kind.as_str()),
                Some(only.id),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn an_id_that_is_also_another_providers_slug_is_ambiguous() {
        let a = cand(None, ProviderKind::Google);
        let a_id = a.id.to_string();
        let b = IdpHintCandidate {
            id: Uuid::new_v4(),
            slug: Some(&a_id),
            kind: ProviderKind::GenericOidc,
        };
        assert_eq!(match_idp_hint(&[a, b], &a_id), None);
    }
}

#[cfg(test)]
mod logout_incomplete_tests {
    use super::*;
    use crate::middleware::csrf::COOKIE_OP_SESSION;
    use axiam_auth::config::AuthConfig;

    fn cleared_cookie_names(response: &HttpResponse) -> Vec<String> {
        response
            .cookies_0_18()
            .map(|c| c.name().to_owned())
            .collect()
    }

    /// F4-R12-07: a failed logout leaves the session live, so on the cookie
    /// hop the OP-session cookie (its credential) survives the `500` page and
    /// the retry reaches the session; the API cookies are cleared either way.
    #[test]
    fn the_failure_page_keeps_the_op_session_cookie_only_when_asked() {
        let config = AuthConfig::default();
        let tenant = Uuid::new_v4();

        let kept = logout_incomplete_page(&config, tenant, true);
        assert_eq!(
            kept.status(),
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        let kept = cleared_cookie_names(&kept);
        assert!(!kept.is_empty(), "the API cookies are cleared");
        assert!(!kept.iter().any(|n| n == COOKIE_OP_SESSION));

        let cleared = logout_incomplete_page(&config, tenant, false);
        assert_eq!(
            cleared.status(),
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        let cleared = cleared_cookie_names(&cleared);
        assert!(cleared.iter().any(|n| n == COOKIE_OP_SESSION));
        assert!(kept.iter().all(|n| cleared.contains(n)));
    }
}
