//! Pushed Authorization Requests (RFC 9126) — B5.
//!
//! The client POSTs its authorization parameters to `/oauth2/par`, where it
//! **authenticates**, and gets back an opaque `request_uri` to put in the
//! browser redirect instead of the parameters themselves.
//!
//! # What this actually buys
//!
//! In a plain authorization-code redirect, every parameter travels through the
//! user agent: it lands in browser history, in `Referer` headers, in any proxy
//! access log along the way, and — the part that matters — it is trivially
//! modifiable by whoever controls the browser. PKCE closes the code-injection
//! half of that, but nothing stops a tampered `scope` or `redirect_uri` from
//! reaching the authorization endpoint attributable to nobody.
//!
//! With PAR the parameters arrive over a direct, client-authenticated,
//! server-to-server POST. What travels through the browser is a random string
//! that means nothing to anyone who intercepts it and cannot be edited into
//! meaning something else. This is why FAPI 2.0 requires it, and why X5 needs
//! it before a conformance run is possible.
//!
//! # The two rules that carry the security
//!
//! 1. **Single-use.** Enforced in the repository's `consume`, in one
//!    statement. A replayable `request_uri` is a replayable authorization
//!    request.
//! 2. **Parameters do not mix.** An authorize request carrying both a
//!    `request_uri` and inline parameters is refused rather than merged.
//!    Merging is exactly where parameter confusion lives: the attacker
//!    supplies the inline value they want and lets the pushed one satisfy
//!    whatever check reads the other copy.

use axiam_core::error::AxiamError;
use axiam_core::models::oauth2_client::{
    ClientProfile, CreatePushedAuthRequest, PushedAuthParams, ResumedPush,
};
use axiam_core::repository::{OAuth2ClientRepository, PushedAuthRequestRepository};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use rand::RngExt;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::OAuth2Error;

/// The `request_uri` scheme RFC 9126 §2.2 mandates.
pub const REQUEST_URI_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";

/// How long a pushed request stays usable.
///
/// RFC 9126 §2.2 suggests "in the order of seconds to a few minutes", and the
/// window only has to cover one browser redirect. There is deliberately no
/// configuration knob in v1: every value an operator might pick is either this
/// or worse, and a tunable that only trends longer is a tunable that only
/// widens a replay window.
pub const REQUEST_URI_LIFETIME_SECS: i64 = 60;

/// How long after the client's push a request that AXIAM stored again
/// ([`ParService::resume`]) stays usable, however often that happened: the time
/// to type a password or read a consent page, and less than the 600 seconds
/// FAPI 2.0 §5.3.2.2 sets as the limit for a `request_uri`.
pub const RESUMED_REQUEST_LIFETIME_SECS: i64 = 599;

/// The longest `state` or `nonce` a **fapi2** client may push.
///
/// 256 characters, which is six times what a 32-byte random value needs once
/// base64url-encoded (43) and comfortably above anything that carries entropy
/// rather than payload. It is not a guess at what clients send: the OpenID
/// Foundation's FAPI 2.0 suite probes this boundary directly with a
/// 1000-character `state` and a 384-character `nonce`, and requires both to be
/// refused, so any cap that admits either is not conformant.
///
/// Characters, not bytes — [`str::len`] would make the limit depend on how
/// many non-ASCII code points the value happens to contain, and the value is
/// opaque, so the count the client can reason about is the one to bound.
pub const MAX_FAPI_OPAQUE_PARAM_CHARS: usize = 256;

/// Generate a `request_uri`: 256 bits of CSPRNG behind the RFC's URN prefix.
pub fn generate_request_uri() -> String {
    let mut rng = rand::rng();
    let bytes: [u8; 32] = rng.random();
    format!("{REQUEST_URI_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// SHA-256 of a `request_uri`'s random component, hex-encoded — what is stored.
///
/// Hashed at rest for the same reason device codes are: for the 60 s it lives,
/// the `request_uri` is a bearer credential, and a database read should not
/// hand an attacker a usable one. SHA-256 rather than a KDF because the value
/// is a 256-bit CSPRNG string with no offline-guessing threat to defend
/// against.
pub fn hash_request_uri(raw: &str) -> String {
    let component = raw.strip_prefix(REQUEST_URI_PREFIX).unwrap_or(raw);
    let mut hasher = Sha256::new();
    hasher.update(component.as_bytes());
    hex::encode(hasher.finalize())
}

/// What a client pushes.
///
/// X7.1 — the nine OIDC authentication-request parameters are pushed
/// alongside the original seven. PAR and the inline query string are two
/// carriers of one request, and for a `require_par` client PAR is the only
/// carrier there is: a parameter added to only one of them is silently lost by
/// exactly the clients the FAPI profile insists on.
#[derive(Clone, Default)]
pub struct PushedRequest {
    pub tenant_id: Uuid,
    pub client_id: String,
    pub response_type: String,
    pub redirect_uri: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    pub prompt: Option<String>,
    pub max_age: Option<String>,
    pub acr_values: Option<String>,
    pub claims: Option<String>,
    pub id_token_hint: Option<String>,
    pub login_hint: Option<String>,
    pub display: Option<String>,
    pub ui_locales: Option<String>,
    pub claims_locales: Option<String>,
    /// RFC 9449 §10 — the DPoP key this request binds its authorization to.
    ///
    /// Already *resolved* by the caller: the handler is where both inputs
    /// exist (the `dpop_jkt` form parameter and the `DPoP` header's verified
    /// thumbprint), and §10.1's rule that the two must agree is a refusal the
    /// endpoint owes the client before anything is stored. What arrives here
    /// is the single key the authorization is bound to, or `None`.
    pub dpop_jkt: Option<String>,
    /// T21.3 / RFC 8707 §2 — the target service this request is for.
    ///
    /// Validated here rather than deferred to `/oauth2/authorize`, for the
    /// same reason the `redirect_uri` is: the client is authenticated *now*,
    /// so an `invalid_target` is attributable and reaches the client as a
    /// protocol error — instead of surfacing in a browser after a sign-in the
    /// user should never have been asked for.
    pub resource: Option<String>,
    /// G-B (#817) — `axiam_idp_hint`, resolved (or ignored) at the
    /// authorization endpoint. Bounded at push time by
    /// [`crate::authn_params::bound_idp_hint`] (F4-W3-09): an over-long,
    /// blank or garbled value is stored as no hint. Never validated against a
    /// provider here and never refused: a hint that names nothing is answered
    /// as no hint on either carrier.
    pub axiam_idp_hint: Option<String>,
}
axiam_core::redacted_debug!(PushedRequest);

/// What `/oauth2/par` answers with (RFC 9126 §2.2).
#[derive(Debug, Clone)]
pub struct PushedAuthResponse {
    pub request_uri: String,
    pub expires_in: i64,
}

/// The PAR endpoint's logic.
#[derive(Clone)]
pub struct ParService<OC, PR> {
    client_repo: OC,
    par_repo: PR,
}

impl<OC, PR> ParService<OC, PR>
where
    OC: OAuth2ClientRepository,
    PR: PushedAuthRequestRepository,
{
    pub fn new(client_repo: OC, par_repo: PR) -> Self {
        Self {
            client_repo,
            par_repo,
        }
    }

    /// Store a pushed authorization request and mint its `request_uri`.
    ///
    /// The caller must already have authenticated the client — that is the
    /// point of the endpoint, and doing it here as well would duplicate the
    /// one secret-verification path the token endpoint shares.
    pub async fn push(&self, req: PushedRequest) -> Result<PushedAuthResponse, OAuth2Error> {
        let client = self
            .client_repo
            .get_by_client_id(req.tenant_id, &req.client_id)
            .await
            .map_err(|e| match e {
                // Same QUAL-03/D-11 discipline as the authorize endpoint: only
                // a genuinely-unknown client is `invalid_client`. A DB outage
                // must not masquerade as bad client credentials.
                AxiamError::NotFound { .. } => {
                    OAuth2Error::InvalidClient("client not found".into())
                }
                other => OAuth2Error::ServerError(other.to_string()),
            })?;

        // The redirect_uri is validated here, not deferred to the authorize
        // step. Validating at push time is the whole benefit: the client is
        // authenticated *now*, so a rejection is attributable, and the browser
        // never gets a request_uri standing for a request that was going to
        // fail anyway.
        // T21.2: the same matcher the authorization endpoint uses, so the two
        // cannot come to disagree about what this client registered — a PAR
        // request accepted here and refused at `/oauth2/authorize` would hand
        // the user agent a `request_uri` standing for a request that cannot
        // complete, which is the failure this check exists to prevent.
        if !crate::redirect_uri::any_redirect_uri_matches(&client.redirect_uris, &req.redirect_uri)
        {
            return Err(OAuth2Error::InvalidRedirectUri(
                "redirect_uri is not registered for this client".into(),
            ));
        }

        if req.response_type != "code" {
            return Err(OAuth2Error::UnsupportedResponseType);
        }

        // `state` and `nonce` are bounded, on the FAPI 2.0 profile only.
        //
        // Both are opaque values the client chooses and the server only ever
        // echoes, so a client has no legitimate need for a long one: 32 bytes
        // of entropy is 43 characters base64url, and the cap below is six
        // times that. What an unbounded value buys instead is a way to push
        // kilobytes of attacker-chosen text through the authorization request
        // and back out of the `redirect_uri` — stored in the datastore in the
        // meantime, and reflected into whatever the client does with `state`.
        //
        // Gated on [`ClientProfile::Fapi2`] deliberately, and not applied to
        // `Standard`. A cap is a breaking change for any client that packs
        // data into `state` — a bad practice, but a widespread one, and one a
        // deployment upgrading AXIAM has not agreed to. The FAPI profile is
        // the place where a client HAS agreed to the stricter bundle, and the
        // OpenID Foundation's own conformance suite requires the refusal
        // (`ensure-authorization-request-with-long-state` pushes 1000
        // characters, `-with-long-nonce` pushes 384, and both expect
        // `invalid_request`).
        //
        // Checked here rather than at `/oauth2/authorize` for the same reason
        // the `redirect_uri` above is: the client is authenticated *now*, so
        // the refusal is attributable and reaches the client as a protocol
        // error — instead of surfacing in a browser after a sign-in the user
        // should never have been asked for.
        if client.profile == ClientProfile::Fapi2 {
            for (name, value) in [
                ("state", req.state.as_deref()),
                ("nonce", req.nonce.as_deref()),
            ] {
                if let Some(v) = value
                    && v.chars().count() > MAX_FAPI_OPAQUE_PARAM_CHARS
                {
                    return Err(OAuth2Error::InvalidRequest(format!(
                        "{name} exceeds the {MAX_FAPI_OPAQUE_PARAM_CHARS}-character limit this \
                         client's fapi2 profile imposes"
                    )));
                }
            }
        }

        // T21.3 / RFC 8707 §2 — the resource indicator, validated against the
        // client's allow-list and stored in its normalised form so the
        // authorization endpoint compares the same string this endpoint
        // accepted. Absent is `Ok(None)` and changes nothing (I2).
        let resource =
            crate::resource::resolve_requested(&client.allowed_resources, req.resource.as_deref())?;

        // RFC 9126 §2.1: `request_uri` is not a parameter a client may push.
        // Accepting one would let a client chain pushed requests, and the
        // second would inherit the first's authentication.
        let request_uri = generate_request_uri();
        let expires_at = Utc::now() + Duration::seconds(REQUEST_URI_LIFETIME_SECS);

        self.par_repo
            .create(CreatePushedAuthRequest {
                tenant_id: req.tenant_id,
                client_id: req.client_id,
                request_uri_hash: hash_request_uri(&request_uri),
                params: PushedAuthParams {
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
                    dpop_jkt: req.dpop_jkt,
                    resource,
                    // F4-W3-09 — the query string's bound, applied before
                    // storage rather than only at use, so the stored row never
                    // holds more than a hint can be. Silent, as on the query:
                    // an unusable hint is no hint, never an error at push.
                    axiam_idp_hint: crate::authn_params::bound_idp_hint(
                        req.axiam_idp_hint.as_deref(),
                    )
                    .map(str::to_owned),
                },
                expires_at,
                resumed: None,
            })
            .await
            .map_err(|e| OAuth2Error::ServerError(e.to_string()))?;

        Ok(PushedAuthResponse {
            request_uri,
            expires_in: REQUEST_URI_LIFETIME_SECS,
        })
    }

    /// Resolve and consume a `request_uri` on the authorize path.
    ///
    /// The returned parameters are the ones the client pushed; the caller must
    /// use them *instead of* anything on the authorize query string, never
    /// merged with it.
    ///
    /// `browser` holds the SHA-256 (hex) of each binding cookie the browser
    /// presented. A request stored again for one browser ([`Self::resume`]) is
    /// gone for every other, and is not spent by it.
    pub async fn consume(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        request_uri: &str,
        browser: &[String],
    ) -> Result<ConsumedRequest, OAuth2Error> {
        if !request_uri.starts_with(REQUEST_URI_PREFIX) {
            return Err(OAuth2Error::InvalidRequest(
                "request_uri is not a pushed authorization request URI".into(),
            ));
        }

        let request_uri_hash = hash_request_uri(request_uri);

        // SA-41 — the presenting client is checked BEFORE the handle is spent.
        // `consume` is destructive, so checking afterwards let a party holding
        // another client's handle burn it (DoS). A read that shows the wrong
        // client refuses without touching the row; `consume` below stays the
        // authoritative, atomic single-use decision.
        if let Some(candidate) = self
            .par_repo
            .find_unconsumed(tenant_id, &request_uri_hash)
            .await
            .map_err(|e| OAuth2Error::ServerError(e.to_string()))?
        {
            if candidate.client_id != client_id {
                return Err(OAuth2Error::InvalidRequest(
                    "request_uri was not issued to this client".into(),
                ));
            }
            check_browser(candidate.browser_binding_hash.as_deref(), browser)?;
        }

        let stored = self
            .par_repo
            .consume(tenant_id, &request_uri_hash)
            .await
            .map_err(|e| OAuth2Error::ServerError(e.to_string()))?
            .ok_or_else(|| {
                // Unknown, expired and already-consumed all answer identically,
                // deliberately: distinguishing them tells an attacker holding a
                // stolen request_uri whether it is worth racing for, and none of
                // the three is recoverable by the client anyway.
                OAuth2Error::InvalidRequest(REQUEST_URI_GONE.into())
            })?;

        // The pushed request belongs to the client that pushed it. Without
        // this, a second client could spend another client's request_uri and
        // receive a code minted against the first client's registration.
        if stored.client_id != client_id {
            return Err(OAuth2Error::InvalidRequest(
                "request_uri was not issued to this client".into(),
            ));
        }

        check_browser(stored.browser_binding_hash.as_deref(), browser)?;

        Ok(ConsumedRequest {
            params: stored.params,
            pushed_at: stored.created_at,
            browser_binding_hash: stored.browser_binding_hash,
        })
    }

    /// Store a consumed request again under a new `request_uri`, for a browser
    /// that is sent to the sign-in or consent page and back.
    ///
    /// The one the client pushed stays spent, so what a relying party or an
    /// onlooker saw is never usable twice. The new one goes only into the
    /// `return_to` of that browser, works once, needs the binding cookie whose
    /// hash is `browser_binding_hash`, and expires
    /// [`RESUMED_REQUEST_LIFETIME_SECS`] after the client's push. The parameters
    /// are the ones validated at the push; the authorization endpoint checks
    /// them against the client's registration again when they come back.
    pub async fn resume(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        request: ConsumedRequest,
        browser_binding_hash: String,
    ) -> Result<String, OAuth2Error> {
        let request_uri = generate_request_uri();
        self.par_repo
            .create(CreatePushedAuthRequest {
                tenant_id,
                client_id: client_id.to_owned(),
                request_uri_hash: hash_request_uri(&request_uri),
                params: request.params,
                expires_at: request.pushed_at + Duration::seconds(RESUMED_REQUEST_LIFETIME_SECS),
                resumed: Some(ResumedPush {
                    pushed_at: request.pushed_at,
                    browser_binding_hash,
                }),
            })
            .await
            .map_err(|e| OAuth2Error::ServerError(e.to_string()))?;
        Ok(request_uri)
    }

    /// Ask whether a `request_uri` is still spendable, **without** spending it.
    ///
    /// Answers the three questions [`consume`](Self::consume) answers — is this
    /// a pushed-request handle at all, does an unexpired and unconsumed row
    /// exist for it, and does that row belong to this client — with the same
    /// refusals, in the same order, and nothing else.
    ///
    /// # Why this exists, and why it returns nothing
    ///
    /// `/oauth2/authorize` sends an anonymous browser to a sign-in page before
    /// it can consume anything: the handle is single-use and is spent in the
    /// handler, after a principal exists. So a request presenting a
    /// `request_uri` that was already used, expired, or issued to a different
    /// client took a person through a full sign-in for a request that was dead
    /// before they started, and refused it afterwards. This lets the endpoint
    /// refuse first.
    ///
    /// It returns `()` rather than the pushed parameters **deliberately**. A
    /// caller holding them could authorize from a handle it never consumed, and
    /// the single-use guarantee is exactly the property that would lose. The
    /// authoritative decision stays in `consume`, inside the handler: a
    /// `request_uri` that passes here has not been authorized, has not been
    /// spent, and may still lose the race to a concurrent authorize request —
    /// which is the correct outcome, and the reason nothing here is cached,
    /// marked or carried forward.
    ///
    /// **This is an early refusal, never an authorization.**
    ///
    /// # The one value it does hand back (G-B, #817)
    ///
    /// [`PeekedRequest`] carries the pushed `axiam_idp_hint`, two bools (below)
    /// and nothing else.
    /// The anonymous browser this runs for is about to be sent to the sign-in
    /// page, and that page is the only place the hint means anything; without
    /// it, a `require_par` client's hint could never reach the page, and the
    /// client's `default_idp` would override the hint it pushed. A provider
    /// hint authorizes nothing and is resolved against the tenant's public
    /// provider list before any of it is used, so handing it out keeps the
    /// property above: nothing returned here can stand in for `consume`.
    ///
    /// What becomes observable is only the *resolved* provider id, on the
    /// `/login` redirect the holder of the `request_uri` is sent to — a
    /// tenant-public id the browser would show anyway (F4-W3-09). The pushed
    /// string itself is never echoed: a PAR authorization request's
    /// `return_to` carries `client_id` and `request_uri`, not the hint.
    ///
    /// # And whether the pushed request demands a fresh authentication (#835)
    ///
    /// [`PeekedRequest::fresh_authentication`] — a bool, not the pushed
    /// `prompt` or `max_age`. The sign-in page must not start a provider by
    /// itself for a request that says `prompt=login` or `max_age=0`, and under
    /// PAR only this server can see that it does. A bool authorizes nothing
    /// and selects nothing, so the property above holds.
    /// [`PeekedRequest::interaction`] (H-009) is its superset, for the record
    /// of the first leg.
    pub async fn peek(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        request_uri: &str,
        browser: &[String],
    ) -> Result<PeekedRequest, OAuth2Error> {
        if !request_uri.starts_with(REQUEST_URI_PREFIX) {
            return Err(OAuth2Error::InvalidRequest(
                "request_uri is not a pushed authorization request URI".into(),
            ));
        }

        let stored = self
            .par_repo
            .find_unconsumed(tenant_id, &hash_request_uri(request_uri))
            .await
            .map_err(|e| OAuth2Error::ServerError(e.to_string()))?
            // Unknown, expired and already-consumed answer identically here for
            // the same reason they do in `consume`, and the wording is the same
            // constant so the two cannot come to describe the same state
            // differently depending on how far the request got.
            .ok_or_else(|| OAuth2Error::InvalidRequest(REQUEST_URI_GONE.into()))?;

        if stored.client_id != client_id {
            return Err(OAuth2Error::InvalidRequest(
                "request_uri was not issued to this client".into(),
            ));
        }

        check_browser(stored.browser_binding_hash.as_deref(), browser)?;

        // #835 (D-N28) — two bools, through the honour lane's own parse, so
        // the marker reads `prompt`/`max_age` exactly as `crate::honour` will
        // when the request is consumed. The values themselves stay here.
        let asked =
            crate::authn_params::AuthnRequestParams::parse(&crate::authn_params::RawAuthnParams {
                prompt: stored.params.prompt.as_deref(),
                max_age: stored.params.max_age.as_deref(),
                ..Default::default()
            });

        Ok(PeekedRequest {
            axiam_idp_hint: stored.params.axiam_idp_hint,
            fresh_authentication: asked.demands_fresh_authentication(),
            interaction: asked.asks_for_interaction(),
        })
    }
}

/// Whether the browser that presented the binding cookies `browser` may use a
/// request bound to `bound`. Answered as a request that does not exist.
fn check_browser(bound: Option<&str>, browser: &[String]) -> Result<(), OAuth2Error> {
    match bound {
        Some(hash) if !browser.iter().any(|held| held == hash) => {
            Err(OAuth2Error::InvalidRequest(REQUEST_URI_GONE.into()))
        }
        _ => Ok(()),
    }
}

/// A pushed request that has just been spent: the authorization request itself,
/// and what [`ParService::resume`] needs to store it again.
#[derive(Debug, Clone)]
pub struct ConsumedRequest {
    /// The parameters the client pushed.
    pub params: PushedAuthParams,
    /// When it pushed them.
    pub pushed_at: DateTime<Utc>,
    /// The browser the spent `request_uri` was bound to, if any.
    pub browser_binding_hash: Option<String>,
}

/// What [`ParService::peek`] hands back about a still-spendable pushed request:
/// the presentation the sign-in page needs before the request is consumed, and
/// deliberately nothing that could be used to authorize (see `peek`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeekedRequest {
    /// G-B (#817) — the pushed `axiam_idp_hint`, unresolved; bounded at push
    /// time (F4-W3-09), and run by the caller through `authn_params` and the
    /// provider resolver exactly as the inline one. It never reaches a page
    /// as a string: what crosses into the front channel is only the id of
    /// the provider it resolved to (`/login?…&idp=<uuid>`), a provider the
    /// tenant's public listing already shows, or nothing.
    pub axiam_idp_hint: Option<String>,
    /// #835 (D-N28) — whether the pushed request demands a fresh
    /// authentication (`prompt` naming `login`, or `max_age=0`), decided by
    /// [`crate::authn_params::AuthnRequestParams::demands_fresh_authentication`]
    /// on the pushed values. The caller applies it on the honour lane only and
    /// turns it into the hop's `fresh=1`; the pushed values themselves are not
    /// handed out.
    pub fresh_authentication: bool,
    /// H-009 — whether the pushed request asks for an interaction at all
    /// ([`crate::authn_params::AuthnRequestParams::asks_for_interaction`]), so
    /// that the caller records the first leg its return leg will need. A bool,
    /// for the reasons above.
    pub interaction: bool,
}

/// The single answer given for a `request_uri` that is unknown, expired or
/// already consumed.
///
/// A constant because two places need to agree on it: [`ParService::consume`]
/// produces it, and the authorization endpoint recognises it to tell a
/// **login-hop return leg** whose window closed (W3, plan §4.0 and
/// F10) apart from a client that sent nonsense. See [`is_request_uri_gone`].
pub const REQUEST_URI_GONE: &str = "request_uri is unknown, expired, or used";

/// Is this the "the pushed request is gone" refusal?
///
/// The recogniser lives here, next to the producer, so the two cannot drift:
/// a caller matching on the message itself would keep compiling after the
/// wording changed and would silently stop recognising the case.
///
/// Deliberately narrow. `request_uri was not issued to this client` is a
/// different failure — a client spending someone else's handle — and must keep
/// its own answer even on a return leg.
pub fn is_request_uri_gone(e: &OAuth2Error) -> bool {
    matches!(e, OAuth2Error::InvalidRequest(msg) if msg == REQUEST_URI_GONE)
}

// `has_inline_params` used to live here: it reported whether an authorize
// request carried `response_type`/`redirect_uri`/`scope`/`code_challenge`
// alongside a `request_uri`, and the authorization endpoint refused such a
// request as "the two forms do not mix".
//
// It is gone rather than merely unused, because the rule it encoded is not the
// one the specifications state. RFC 9126 §4 delegates the shape of the
// authorization request to RFC 9101, whose §5 says a client MAY duplicate the
// pushed parameters in the query string and whose §6.3 says the authorization
// server MUST only *use* the ones from the pushed request. Ignore, not refuse
// — and the endpoint reads every field from the pushed copy already, so
// ignoring is what it now does. See the comment at the `request_uri` branch in
// `axiam_api_rest::handlers::oauth2`.

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // Doubles for `peek`
    // -----------------------------------------------------------------------
    //
    // `peek` asks the pushed-request repository one question and the CLIENT
    // repository none at all, and the doubles are shaped to prove it: every
    // method of `NoClients` panics, so a `peek` that grew a registration lookup
    // would fail these tests loudly rather than quietly doing a second read on
    // a refusal path.
    //
    // `OneRow` answers `find_unconsumed` from a single optional row and records
    // that `consume` was never called. That second half is the whole point —
    // the refusal this method exists for must not spend the handle it is
    // refusing, or the "present it again before the first authorization
    // completes" case stops working.
    mod doubles {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axiam_core::error::{AxiamError, AxiamResult};
        use axiam_core::models::oauth2_client::{
            CreateOAuth2Client, CreatePushedAuthRequest, OAuth2Client, PushedAuthParams,
            PushedAuthRequest, UpdateOAuth2Client,
        };
        use axiam_core::repository::{
            OAuth2ClientRepository, PaginatedResult, Pagination, PushedAuthRequestRepository,
        };
        use chrono::{Duration, Utc};
        use uuid::Uuid;

        pub struct NoClients;

        impl OAuth2ClientRepository for NoClients {
            async fn create_with_registration_access_token(
                &self,
                _: axiam_core::models::oauth2_client::CreateOAuth2Client,
                _: &str,
                _: u32,
            ) -> axiam_core::error::AxiamResult<
                Option<(axiam_core::models::oauth2_client::OAuth2Client, String)>,
            > {
                unimplemented!("RFC 7592 is not exercised by this double")
            }
            async fn get_by_registration_access_token(
                &self,
                _: uuid::Uuid,
                _: &str,
                _: &str,
            ) -> axiam_core::error::AxiamResult<
                Option<axiam_core::models::oauth2_client::OAuth2Client>,
            > {
                unimplemented!("RFC 7592 is not exercised by this double")
            }
            async fn replace_dcr_registration(
                &self,
                _: uuid::Uuid,
                _: &str,
                _: &str,
                _: &str,
                _: axiam_core::models::oauth2_client::DcrRegistrationReplacement,
            ) -> axiam_core::error::AxiamResult<
                Option<axiam_core::models::oauth2_client::OAuth2Client>,
            > {
                unimplemented!("RFC 7592 is not exercised by this double")
            }
            async fn delete_by_registration_access_token(
                &self,
                _: uuid::Uuid,
                _: &str,
                _: &str,
            ) -> axiam_core::error::AxiamResult<
                Option<axiam_core::models::oauth2_client::OAuth2Client>,
            > {
                unimplemented!("RFC 7592 is not exercised by this double")
            }
            async fn create(&self, _: CreateOAuth2Client) -> AxiamResult<(OAuth2Client, String)> {
                unreachable!("peek must not touch the client registration")
            }
            async fn upsert_cimd_client(
                &self,
                _: &str,
                _: CreateOAuth2Client,
                _: u32,
            ) -> AxiamResult<Option<OAuth2Client>> {
                unreachable!("peek must not touch the client registration")
            }
            async fn get_by_id(&self, _: Uuid, _: Uuid) -> AxiamResult<OAuth2Client> {
                unreachable!("peek must not touch the client registration")
            }
            async fn get_by_client_id(&self, _: Uuid, _: &str) -> AxiamResult<OAuth2Client> {
                unreachable!("peek must not touch the client registration")
            }
            async fn update(
                &self,
                _: Uuid,
                _: Uuid,
                _: UpdateOAuth2Client,
            ) -> AxiamResult<OAuth2Client> {
                unreachable!("peek must not touch the client registration")
            }
            async fn delete(&self, _: Uuid, _: Uuid) -> AxiamResult<()> {
                unreachable!("peek must not touch the client registration")
            }
            async fn list(
                &self,
                _: Uuid,
                _: Pagination,
            ) -> AxiamResult<PaginatedResult<OAuth2Client>> {
                unreachable!("peek must not touch the client registration")
            }
            async fn upgrade_client_secret_hash(
                &self,
                _: Uuid,
                _: &str,
                _: &str,
                _: &str,
            ) -> AxiamResult<bool> {
                unreachable!("peek must not touch the client registration")
            }
            async fn count_by_managed_by(
                &self,
                _tid: Uuid,
                _managed_by: axiam_core::models::oauth2_client::ManagedBy,
            ) -> AxiamResult<u64> {
                unimplemented!()
            }

            async fn count_confidential_with_grant(
                &self,
                _grant_types: &[&str],
            ) -> AxiamResult<axiam_core::models::oauth2_client::ConfidentialGrantCount>
            {
                unimplemented!()
            }

            async fn list_all_by_managed_by(
                &self,
                _managed_by: axiam_core::models::oauth2_client::ManagedBy,
            ) -> AxiamResult<Vec<OAuth2Client>> {
                unimplemented!()
            }

            async fn touch_last_authorized(
                &self,
                _tid: Uuid,
                _client_id: &str,
                _at: chrono::DateTime<chrono::Utc>,
            ) -> AxiamResult<()> {
                // T21.4 — a no-op rather than `unimplemented!()`: the
                // authorization path calls this for an external client, so a
                // panic here would fail a test about something else entirely.
                Ok(())
            }
        }

        #[derive(Default)]
        pub struct OneRow {
            pub row: Option<PushedAuthRequest>,
            pub consumes: AtomicUsize,
            pub reads: AtomicUsize,
            /// SA-41 — when set, `consume` spends the row (returns it and
            /// removes it) instead of failing.
            pub spendable: bool,
            pub spent: std::sync::atomic::AtomicBool,
        }

        impl OneRow {
            /// A live, unconsumed, unexpired row for `client_id`.
            pub fn live(tenant_id: Uuid, client_id: &str) -> Self {
                Self {
                    row: Some(PushedAuthRequest {
                        id: Uuid::now_v7(),
                        tenant_id,
                        client_id: client_id.to_owned(),
                        request_uri_hash: String::new(),
                        params: PushedAuthParams {
                            response_type: "code".into(),
                            redirect_uri: "https://rp.example.test/cb".into(),
                            ..Default::default()
                        },
                        consumed: false,
                        expires_at: Utc::now() + Duration::seconds(60),
                        created_at: Utc::now(),
                        browser_binding_hash: None,
                    }),
                    ..Default::default()
                }
            }

            /// Nothing matched: unknown, expired, or already consumed. The
            /// repository cannot tell them apart and neither may the caller.
            pub fn gone() -> Self {
                Self::default()
            }
        }

        impl PushedAuthRequestRepository for OneRow {
            async fn create(&self, _: CreatePushedAuthRequest) -> AxiamResult<PushedAuthRequest> {
                unreachable!("peek does not create")
            }
            async fn consume(&self, _: Uuid, _: &str) -> AxiamResult<Option<PushedAuthRequest>> {
                self.consumes.fetch_add(1, Ordering::SeqCst);
                if self.spendable {
                    self.spent.store(true, Ordering::SeqCst);
                    return Ok(self.row.clone());
                }
                Err(AxiamError::Internal(
                    "peek must never consume the handle it is asked about".into(),
                ))
            }
            async fn find_unconsumed(
                &self,
                _: Uuid,
                _: &str,
            ) -> AxiamResult<Option<PushedAuthRequest>> {
                self.reads.fetch_add(1, Ordering::SeqCst);
                if self.spent.load(Ordering::SeqCst) {
                    return Ok(None);
                }
                Ok(self.row.clone())
            }
            async fn cleanup_expired(&self, _: Uuid) -> AxiamResult<u64> {
                unreachable!("peek does not clean up")
            }
            async fn delete_all_for_client(&self, _: Uuid, _: &str) -> AxiamResult<u64> {
                unreachable!("peek deletes nothing")
            }
        }
    }

    use std::sync::atomic::Ordering;

    use doubles::{NoClients, OneRow};

    fn service(repo: OneRow) -> ParService<NoClients, OneRow> {
        ParService::new(NoClients, repo)
    }

    /// SA-41 — a party presenting another client's handle must not burn it:
    /// the refusal happens before `consume`, and the owner can still redeem.
    #[tokio::test]
    async fn consume_by_another_client_does_not_spend_the_handle() {
        let tenant = Uuid::now_v7();
        let mut repo = OneRow::live(tenant, "client-a");
        repo.spendable = true;
        let svc = service(repo);
        let uri = generate_request_uri();

        let err = svc
            .consume(tenant, "client-b", &uri, &[])
            .await
            .expect_err("another client's handle must be refused");
        assert!(
            err.to_string().contains("not issued to this client"),
            "{err}"
        );
        assert_eq!(
            svc.par_repo.consumes.load(Ordering::SeqCst),
            0,
            "the handle must not be spent by a client it was not issued to"
        );
        assert!(
            svc.consume(tenant, "client-a", &uri, &[]).await.is_ok(),
            "the owning client can still redeem its handle"
        );
    }

    /// S2-R3 — a request stored again for one browser is gone for every other,
    /// on both paths, and another browser does not spend it.
    #[tokio::test]
    async fn a_resumed_request_serves_its_own_browser_only() {
        let tenant = Uuid::now_v7();
        let mut repo = OneRow::live(tenant, "client-a");
        repo.spendable = true;
        if let Some(row) = repo.row.as_mut() {
            row.browser_binding_hash = Some("mine".into());
        }
        let svc = service(repo);
        let uri = generate_request_uri();
        for browser in [vec![], vec!["other".to_owned()]] {
            let peeked = svc.peek(tenant, "client-a", &uri, &browser).await;
            assert!(is_request_uri_gone(&peeked.expect_err("not this browser")));
            let spent = svc.consume(tenant, "client-a", &uri, &browser).await;
            assert!(is_request_uri_gone(&spent.expect_err("not this browser")));
        }
        assert_eq!(svc.par_repo.consumes.load(Ordering::SeqCst), 0);

        let browser = ["other".to_owned(), "mine".to_owned()];
        assert!(svc.peek(tenant, "client-a", &uri, &browser).await.is_ok());
        let consumed = svc
            .consume(tenant, "client-a", &uri, &browser)
            .await
            .expect("the browser it was stored for");
        assert_eq!(consumed.browser_binding_hash.as_deref(), Some("mine"));
    }

    /// A live handle is spendable, and **stays** spendable.
    ///
    /// The second assertion is the one that matters. `peek` exists so that a
    /// dead `request_uri` can be refused before a person is asked to sign in
    /// for it; if it spent the handle on the way past, it would break the
    /// opposite case — the OIDF module
    /// `par-ensure-reused-request-uri-prior-to-auth-completion-succeeds`
    /// presents one `request_uri` twice before any authorization completes and
    /// requires the login page both times.
    #[tokio::test]
    async fn a_live_handle_passes_and_is_not_spent() {
        let tenant = Uuid::now_v7();
        let svc = service(OneRow::live(tenant, "client-a"));
        let uri = generate_request_uri();

        assert!(svc.peek(tenant, "client-a", &uri, &[]).await.is_ok());
        assert_eq!(
            svc.par_repo.consumes.load(Ordering::SeqCst),
            0,
            "peek must never call consume — the single-use decision belongs in \
             the handler, after a principal exists"
        );
        assert_eq!(svc.par_repo.reads.load(Ordering::SeqCst), 1);
    }

    /// G-B (#817) — the pushed `axiam_idp_hint` is the one value `peek`
    /// returns, so the first leg's sign-in page sees the hint a `require_par`
    /// client pushed; and the handle is still not spent.
    #[tokio::test]
    async fn peek_returns_the_pushed_idp_hint_and_nothing_else() {
        let tenant = Uuid::now_v7();
        let mut repo = OneRow::live(tenant, "client-a");
        if let Some(row) = repo.row.as_mut() {
            row.params.axiam_idp_hint = Some("corp-okta".into());
            row.params.login_hint = Some("ada@example.com".into());
        }
        let svc = service(repo);
        let peeked = svc
            .peek(tenant, "client-a", &generate_request_uri(), &[])
            .await
            .expect("a live handle");
        assert_eq!(
            peeked,
            PeekedRequest {
                axiam_idp_hint: Some("corp-okta".into()),
                fresh_authentication: false,
                interaction: false,
            }
        );
        assert_eq!(svc.par_repo.consumes.load(Ordering::SeqCst), 0);

        let plain = service(OneRow::live(tenant, "client-a"))
            .peek(tenant, "client-a", &generate_request_uri(), &[])
            .await
            .expect("a live handle");
        assert_eq!(plain, PeekedRequest::default());
    }

    /// #835 (D-N28) — `peek` reports whether the pushed request demands a
    /// fresh authentication, read through the honour lane's parse (so `00`,
    /// `+0` and a tab-separated `prompt` count), as a bool and nothing more;
    /// and the handle is still not spent.
    #[tokio::test]
    async fn peek_reports_a_pushed_fresh_authentication_demand_as_a_bool() {
        let tenant = Uuid::now_v7();
        for (prompt, max_age, fresh) in [
            (Some("login"), None, true),
            (Some("consent\tlogin"), None, true),
            (None, Some("0"), true),
            (None, Some("00"), true),
            (None, Some("+0"), true),
            (None, Some(" 0"), true),
            (Some("consent"), None, false),
            (None, Some("3600"), false),
            (None, None, false),
        ] {
            let mut repo = OneRow::live(tenant, "client-a");
            if let Some(row) = repo.row.as_mut() {
                row.params.prompt = prompt.map(str::to_owned);
                row.params.max_age = max_age.map(str::to_owned);
            }
            let svc = service(repo);
            let peeked = svc
                .peek(tenant, "client-a", &generate_request_uri(), &[])
                .await
                .expect("a live handle");
            assert_eq!(
                peeked,
                PeekedRequest {
                    axiam_idp_hint: None,
                    fresh_authentication: fresh,
                    interaction: fresh || prompt.is_some(),
                },
                "prompt={prompt:?} max_age={max_age:?}"
            );
            assert_eq!(svc.par_repo.consumes.load(Ordering::SeqCst), 0);
        }
    }

    /// Unknown, expired and already-used are one answer, and it is the same
    /// sentence `consume` produces — so a refusal does not change its wording
    /// depending on how far the request got.
    #[tokio::test]
    async fn a_gone_handle_is_refused_with_the_shared_sentence() {
        let tenant = Uuid::now_v7();
        let svc = service(OneRow::gone());
        let err = svc
            .peek(tenant, "client-a", &generate_request_uri(), &[])
            .await
            .expect_err("a handle that matched nothing must be refused");
        assert!(
            is_request_uri_gone(&err),
            "the recogniser the authorization endpoint matches on must accept \
             this refusal: {err}"
        );
        assert_eq!(svc.par_repo.consumes.load(Ordering::SeqCst), 0);
    }

    /// A handle belongs to the client that pushed it, and this is a **different**
    /// refusal from "gone" — deliberately, and the recogniser says so.
    #[tokio::test]
    async fn another_clients_handle_is_refused_by_name() {
        let tenant = Uuid::now_v7();
        let svc = service(OneRow::live(tenant, "client-a"));
        let err = svc
            .peek(tenant, "client-b", &generate_request_uri(), &[])
            .await
            .expect_err("a handle issued to another client must be refused");
        assert!(
            !is_request_uri_gone(&err),
            "a wrong-client refusal must keep its own answer: {err}"
        );
        assert!(
            err.to_string().contains("not issued to this client"),
            "{err}"
        );
        assert_eq!(svc.par_repo.consumes.load(Ordering::SeqCst), 0);
    }

    /// A value that is not a PAR handle is refused before the datastore is
    /// asked, exactly as `consume` refuses it — the authorization endpoint
    /// classifies a request object by reference separately and must keep the
    /// OIDC code that goes with it.
    #[tokio::test]
    async fn a_value_without_the_urn_prefix_never_reaches_the_datastore() {
        let tenant = Uuid::now_v7();
        let svc = service(OneRow::live(tenant, "client-a"));
        let err = svc
            .peek(
                tenant,
                "client-a",
                "https://attacker.example/request.jwt",
                &[],
            )
            .await
            .expect_err("a non-PAR request_uri is not a handle");
        assert!(
            err.to_string()
                .contains("not a pushed authorization request URI"),
            "{err}"
        );
        assert_eq!(
            svc.par_repo.reads.load(Ordering::SeqCst),
            0,
            "the prefix check must come first, as it does in consume"
        );
    }

    #[test]
    fn generated_request_uri_carries_the_rfc_prefix() {
        assert!(generate_request_uri().starts_with(REQUEST_URI_PREFIX));
    }

    #[test]
    fn generated_request_uris_are_distinct() {
        let a = generate_request_uri();
        let b = generate_request_uri();
        assert_ne!(a, b, "request_uri must be CSPRNG, not a counter");
    }

    #[test]
    fn hash_ignores_the_prefix() {
        // The prefix is constant, so hashing it adds nothing; what matters is
        // that a caller passing the full URI and one passing the bare
        // component resolve to the same stored row.
        let uri = generate_request_uri();
        let bare = uri.strip_prefix(REQUEST_URI_PREFIX).unwrap();
        assert_eq!(hash_request_uri(&uri), hash_request_uri(bare));
    }

    #[test]
    fn hash_is_not_the_plaintext() {
        let uri = generate_request_uri();
        let h = hash_request_uri(&uri);
        assert!(!uri.contains(&h));
        assert_eq!(h.len(), 64, "hex-encoded SHA-256");
    }

    #[test]
    fn the_fapi_opaque_cap_admits_entropy_and_refuses_the_suite_probes() {
        // The boundary is not a taste question, so it is asserted rather than
        // commented. Below: what a conformant client actually sends — 32 bytes
        // base64url is 43 characters, and doubling the entropy is still 86.
        // Above: the two values the OpenID Foundation's FAPI 2.0 suite pushes
        // and requires to be refused. A future edit that "relaxes" the cap
        // past either of them breaks certification, and this fails to compile
        // rather than waiting for a 56-module plan to say so.
        const {
            assert!(MAX_FAPI_OPAQUE_PARAM_CHARS >= 86);
            assert!(MAX_FAPI_OPAQUE_PARAM_CHARS < 384); // -with-long-nonce
            assert!(MAX_FAPI_OPAQUE_PARAM_CHARS < 1000); // -with-long-state
        }
    }

    #[test]
    fn lifetime_is_short_enough_to_bound_replay() {
        // Guards the constant against a well-meaning future edit: RFC 9126
        // §2.2 wants seconds-to-minutes, and the window only has to cover one
        // browser redirect. In a `const` block so a bad edit fails to compile
        // rather than waiting for someone to run the suite.
        const {
            assert!(REQUEST_URI_LIFETIME_SECS <= 120);
            assert!(REQUEST_URI_LIFETIME_SECS >= 30);
        }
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
    fn the_registry_names_the_stored_digest() {
        assert_eq!(
            hash_request_uri("uri"),
            hex::encode(digest("stored-token-digest", b"uri"))
        );
    }
}
