//! The record of a login hop's first leg, at the authorization endpoint
//! (H-009, #1035).
//!
//! `axiam_login_hop` in a query string says that the browser came back from the
//! sign-in page. Anybody can write it, so for a request that demands an
//! interaction the marker's value is the handle of a record this module stored
//! when it sent the browser away ([`axiam_core::models::login_hop`]).
//! [`find`] reads that record for the browser, tenant, client and request it
//! was written for, and `axiam_oauth2::honour` compares the session's
//! authentication with it. The pattern is the SAML IdP's
//! (`crate::handlers::saml_idp`), and the primitives are the same ones
//! (`crate::browser_handle`).

use actix_web::HttpRequest;
use actix_web::cookie_0_18::{Cookie, SameSite};
use axiam_core::error::AxiamResult;
use axiam_core::models::login_hop::{LOGIN_HOP_TTL_SECS, NewLoginHop};
use axiam_core::repository::LoginHopRepository;
use axiam_oauth2::error::OAuth2Error;
use axiam_oauth2::honour::FirstLeg;
use axiam_oauth2::login_hop::{request_digest, resume_query};
use axiam_oauth2::par::ConsumedRequest;
use chrono::{Duration, Utc};
use subtle::ConstantTimeEq;
use surrealdb::Connection;
use uuid::Uuid;

use crate::browser_handle::{is_handle, random_token, sha256_hex};
use crate::state::AppState;

/// The browser-binding cookie's name prefix. The full name is the prefix and
/// sixteen hex digits of the digest of the handle, or of the `request_uri` when
/// there is no record, so two tabs each keep their own.
pub const BINDING_COOKIE_PREFIX: &str = "axiam_login_hop_";

/// A first leg about to be stored: the handle its `return_to` carries.
pub(crate) struct NewHop {
    handle: String,
    binding: String,
}

impl NewHop {
    /// Mint the handle.
    pub(crate) fn mint() -> Self {
        Self {
            handle: random_token(),
            binding: random_token(),
        }
    }

    /// The value of `axiam_login_hop` in the `return_to`.
    pub(crate) fn handle(&self) -> &str {
        &self.handle
    }

    /// Store the first leg, and return the cookies that bind it to the
    /// browser, preceded by the removal of the ones it holds too many of.
    /// `authorize_path` is the path the request arrived at and will come back
    /// to; the cookies are sent nowhere else. `query` is the client's own.
    pub(crate) async fn store<C: Connection + Clone>(
        self,
        state: &AppState<C>,
        req: &HttpRequest,
        first: SentAway<'_>,
    ) -> AxiamResult<Vec<Cookie<'static>>> {
        let handle_hash = sha256_hex(&self.handle);
        let created_at = Utc::now();
        state
            .oauth2
            .login_hop_repo
            .create(NewLoginHop {
                tenant_id: first.tenant_id,
                client_id: first.client_id.to_owned(),
                request_digest: request_digest(first.query),
                reauthenticate: first.reauthenticate,
                handle_hash: handle_hash.clone(),
                binding_hash: sha256_hex(&self.binding),
                created_at,
                expires_at: created_at + Duration::seconds(LOGIN_HOP_TTL_SECS),
            })
            .await?;
        Ok(bind_browser(
            req,
            &handle_hash,
            self.binding,
            first.authorize_path,
        ))
    }
}

/// The cookie that binds the browser to what `id_hash` names, preceded by the
/// removal of the ones it holds too many of.
fn bind_browser(
    req: &HttpRequest,
    id_hash: &str,
    binding: String,
    authorize_path: &str,
) -> Vec<Cookie<'static>> {
    let mut cookies = surplus_binding_cookies(req, authorize_path);
    cookies.push(binding_cookie(
        id_hash,
        binding,
        authorize_path,
        LOGIN_HOP_TTL_SECS,
    ));
    cookies
}

/// SHA-256 (hex) of the value of every binding cookie in `req`.
pub(crate) fn browser_bindings(req: &HttpRequest) -> Vec<String> {
    binding_cookies(req)
        .into_iter()
        .map(|cookie| sha256_hex(cookie.value()))
        .collect()
}

/// The way back for a pushed request whose `request_uri` is spent.
pub(crate) struct ResumedLeg {
    /// The client's query with the new `request_uri`.
    pub(crate) query: String,
    /// The binding cookie, when the browser holds none for this request yet.
    pub(crate) cookies: Vec<Cookie<'static>>,
}

/// Store the pushed request `spent` again for the browser that is about to be
/// sent away, and let the record it came back with serve the new query.
///
/// The new `request_uri` is bound to a cookie of this browser: the one `new`
/// will set, else the one of the record `found`, else the one the spent
/// `request_uri` was bound to, else a new one.
///
/// # Errors
///
/// The browser must not be sent away: the request could not be stored
/// (`server_error`), or `found` is gone meanwhile (`login_required`).
pub(crate) async fn resume_pushed<C: Connection + Clone>(
    state: &AppState<C>,
    req: &HttpRequest,
    sent: &SentAway<'_>,
    spent: ConsumedRequest,
    consent_scope: Option<&str>,
    new: Option<&NewHop>,
    found: Option<&FoundHop>,
) -> Result<ResumedLeg, OAuth2Error> {
    let not_recorded = |error: &dyn std::fmt::Display| {
        tracing::error!(%error, tenant_id = %sent.tenant_id, "could not keep a pushed request");
        OAuth2Error::ServerError("could not record the authorization request".into())
    };
    let mut fresh = None;
    let binding_hash = match (new, found, &spent.browser_binding_hash) {
        (Some(new), _, _) => sha256_hex(&new.binding),
        (None, Some(found), _) => found.binding_hash.clone(),
        (None, None, Some(bound)) => bound.clone(),
        (None, None, None) => sha256_hex(fresh.insert(random_token())),
    };
    let redirect_uri = spent.params.redirect_uri.clone();
    let resource = spent.params.resource.clone();
    let request_uri = state
        .oauth2
        .par_service
        .resume(sent.tenant_id, sent.client_id, spent, binding_hash)
        .await
        .map_err(|e| not_recorded(&e))?;
    let query = resume_query(
        sent.query,
        &request_uri,
        &redirect_uri,
        consent_scope,
        resource.as_deref(),
    );
    if let (None, Some(found)) = (new, found) {
        let kept = state
            .oauth2
            .login_hop_repo
            .rebind(
                sent.tenant_id,
                &found.handle_hash,
                &request_digest(sent.query),
                &request_digest(&query),
            )
            .await
            .map_err(|e| not_recorded(&e))?;
        if !kept {
            return Err(OAuth2Error::LoginRequired(
                "the sign-in this authorization request came back from is no longer on record"
                    .into(),
            ));
        }
    }
    let cookies = fresh.map_or_else(Vec::new, |binding| {
        bind_browser(req, &sha256_hex(&request_uri), binding, sent.authorize_path)
    });
    Ok(ResumedLeg { query, cookies })
}

/// The removal of the binding cookies whose value hashes to `binding_hash`,
/// once the pushed request bound to it is spent for good.
pub(crate) fn clear_binding(
    req: &HttpRequest,
    binding_hash: &str,
    authorize_path: &str,
) -> Vec<Cookie<'static>> {
    binding_cookies(req)
        .into_iter()
        .filter(|cookie| sha256_hex(cookie.value()) == binding_hash)
        .map(|cookie| removal(cookie.name().to_owned(), authorize_path))
        .collect()
}

/// The request a browser is sent away with.
#[derive(Clone, Copy)]
pub(crate) struct SentAway<'a> {
    /// See [`NewLoginHop::tenant_id`].
    pub(crate) tenant_id: Uuid,
    /// See [`NewLoginHop::client_id`].
    pub(crate) client_id: &'a str,
    /// The path the request arrived at, and the binding cookie's.
    pub(crate) authorize_path: &'a str,
    /// The query in the `return_to`; markers in it do not matter.
    pub(crate) query: &'a str,
    /// See [`NewLoginHop::reauthenticate`].
    pub(crate) reauthenticate: bool,
}

/// The most binding cookies one browser keeps, a new one included: more
/// sign-ins than a person has open at a time, and few enough that a page that
/// sends the browser here again and again cannot fill its `Cookie` header.
const MAX_BINDING_COOKIES: usize = 10;

/// The removal of the oldest binding cookies in `req` that a further one would
/// make too many. A browser sends the ones of one path oldest first (RFC 6265
/// §5.4).
fn surplus_binding_cookies(req: &HttpRequest, authorize_path: &str) -> Vec<Cookie<'static>> {
    let held = binding_cookies(req);
    let surplus = (held.len() + 1).saturating_sub(MAX_BINDING_COOKIES);
    held[..surplus]
        .iter()
        .map(|cookie| removal(cookie.name().to_owned(), authorize_path))
        .collect()
}

/// The binding cookies in `req`, in the order the browser sent them.
fn binding_cookies(req: &HttpRequest) -> Vec<Cookie<'static>> {
    let Ok(cookies) = req.cookies_0_18() else {
        return Vec::new();
    };
    cookies
        .iter()
        .filter(|cookie| {
            cookie
                .name()
                .strip_prefix(BINDING_COOKIE_PREFIX)
                .is_some_and(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        .map(|cookie| cookie.clone().into_owned())
        .collect()
}

/// A live record that belongs to this request.
pub(crate) struct FoundHop {
    /// What the honour lane reads.
    pub(crate) first_leg: FirstLeg,
    handle_hash: String,
    binding_hash: String,
}

/// The record `marker` names, when it is pending, unexpired and was written for
/// this tenant, this client, this browser and this request, whose query as the
/// client sent it is `query`. A read: it spends nothing.
///
/// `None` for every other case, a failed read included: the return leg is then
/// refused, never admitted.
pub(crate) async fn find<C: Connection + Clone>(
    state: &AppState<C>,
    req: &HttpRequest,
    tenant_id: Uuid,
    client_id: &str,
    query: &str,
    marker: Option<&str>,
) -> Option<FoundHop> {
    let handle = marker.filter(|value| is_handle(value))?;
    let handle_hash = sha256_hex(handle);
    let cookie = req.cookie_0_18(&binding_cookie_name(&handle_hash))?;
    let record = match state
        .oauth2
        .login_hop_repo
        .get_pending(tenant_id, &handle_hash)
        .await
    {
        Ok(record) => record?,
        Err(error) => {
            tracing::warn!(%error, %tenant_id, "could not read a login hop's record");
            return None;
        }
    };
    let same_browser: bool = sha256_hex(cookie.value())
        .as_bytes()
        .ct_eq(record.binding_hash.as_bytes())
        .into();
    let same_request =
        record.client_id == client_id && record.request_digest == request_digest(query);
    (same_browser && same_request).then_some(FoundHop {
        first_leg: FirstLeg {
            created_at: record.created_at,
            reauthenticate: record.reauthenticate,
        },
        handle_hash,
        binding_hash: record.binding_hash,
    })
}

impl FoundHop {
    /// Spend the record: `true` for exactly one caller.
    pub(crate) async fn consume<C: Connection + Clone>(
        &self,
        state: &AppState<C>,
        tenant_id: Uuid,
    ) -> AxiamResult<bool> {
        state
            .oauth2
            .login_hop_repo
            .consume(tenant_id, &self.handle_hash)
            .await
    }

    /// The removal of the binding cookie, once the record is spent.
    pub(crate) fn clear_cookie(&self, authorize_path: &str) -> Cookie<'static> {
        removal(binding_cookie_name(&self.handle_hash), authorize_path)
    }
}

/// The removal of the binding cookie called `name`.
fn removal(name: String, authorize_path: &str) -> Cookie<'static> {
    let mut cookie = named_cookie(name, String::new(), authorize_path, 0);
    cookie.make_removal();
    cookie
}

fn binding_cookie_name(handle_hash: &str) -> String {
    format!("{BINDING_COOKIE_PREFIX}{}", &handle_hash[..16])
}

/// `HttpOnly; Secure; SameSite=Lax`: the return leg is a same-site navigation
/// from the sign-in page, or the end of a federated one.
fn binding_cookie(
    handle_hash: &str,
    value: String,
    path: &str,
    max_age_secs: i64,
) -> Cookie<'static> {
    named_cookie(binding_cookie_name(handle_hash), value, path, max_age_secs)
}

fn named_cookie(name: String, value: String, path: &str, max_age_secs: i64) -> Cookie<'static> {
    Cookie::build((name, value))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .path(path.to_owned())
        .max_age(actix_web::cookie_0_18::time::Duration::seconds(
            max_age_secs,
        ))
        .build()
}
