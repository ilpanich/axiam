//! The CORS policy of the REST listener.
//!
//! A listed origin that can be trusted with the browser session gets
//! credentials and what a session needs (axiam-rust-sdk#180). actix-cors sets
//! credentials for a whole list, so there are two instances: each request is
//! answered by one of them, chosen by its `Origin`.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

use actix_cors::{Cors, CorsConfigError};
use actix_web::Error;
use actix_web::body::{EitherBody, MessageBody};
use actix_web::dev::{Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::http::Uri;
use actix_web::http::header::{self, HeaderValue};
use url::{Host, Url};

use crate::middleware::csrf::HEADER_CSRF;

/// How long a browser keeps the answer to a preflight, and so how long it goes
/// on sending requests from an origin after it left the list.
const PREFLIGHT_MAX_AGE_SECS: usize = 300;

/// Build CORS middleware from configuration.
///
/// An empty `allowed_origins` slice yields a restrictive default policy
/// (denying cross-origin requests). Browsers are refused the answer; a request
/// that needs no preflight is still processed.
///
/// A populated slice restricts CORS to the specified origins. Those that are
/// `https`, or `http` on the loopback, are **trusted with the browser
/// session**: they may send credentials, name a tenant (`X-Tenant-ID`,
/// `X-Axiam-Tenant`) and read `X-CSRF-Token` and `Retry-After`. Any other
/// listed origin may read answers to requests without credentials.
///
/// Two entries are special. `*` is refused: actix-cors fails to build the
/// service, so the server does not start. `null`, the origin of sandboxed and
/// local documents, which anyone can produce, is left out.
///
/// [`check_origin_lists`] tells the operator about both, and about entries
/// that cannot work.
pub fn build_cors(allowed_origins: &[String]) -> CorsPolicy {
    let mut plain = base();
    let mut session = base()
        .supports_credentials()
        .allowed_header("X-Tenant-ID")
        .allowed_header("X-Axiam-Tenant")
        .expose_headers([HEADER_CSRF, header::RETRY_AFTER.as_str()]);
    let mut trusted = HashSet::new();

    for origin in allowed_origins {
        if origin.eq_ignore_ascii_case("null") {
            continue;
        }
        plain = plain.allowed_origin(origin);
        if may_hold_session(origin)
            && let Ok(value) = HeaderValue::from_str(origin)
        {
            session = session.allowed_origin(origin);
            trusted.insert(value);
        }
    }

    CorsPolicy {
        plain,
        session,
        trusted: Rc::new(trusted),
    }
}

/// What every listed origin is allowed.
fn base() -> Cors {
    Cors::default()
        .allowed_methods(vec!["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
        .allowed_headers(vec![
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
        ])
        .allowed_header("X-CSRF-Token")
        .max_age(PREFLIGHT_MAX_AGE_SECS)
}

/// Whether an entry is an origin that may use the browser session: written as
/// a browser writes it, and `https`, or `http` on the loopback. An `http`
/// origin elsewhere can be served by anyone on the network path. In doubt,
/// no.
fn may_hold_session(origin: &str) -> bool {
    let Ok(url) = Url::parse(origin) else {
        return false;
    };
    if url.origin().ascii_serialization() != origin {
        return false;
    }
    match (url.scheme(), url.host()) {
        ("https", Some(_)) => true,
        ("http", Some(Host::Domain(name))) => name == "localhost" || name.ends_with(".localhost"),
        ("http", Some(Host::Ipv4(address))) => address.is_loopback(),
        ("http", Some(Host::Ipv6(address))) => address.is_loopback(),
        _ => false,
    }
}

/// The middleware [`build_cors`] returns.
pub struct CorsPolicy {
    plain: Cors,
    session: Cors,
    /// The origins answered by `session`, matched byte for byte.
    trusted: Rc<HashSet<HeaderValue>>,
}

impl CorsPolicy {
    /// The first configuration error, if the middleware could not be built.
    pub fn validate(&self) -> Result<(), CorsConfigError> {
        self.plain.validate()?;
        self.session.validate()
    }
}

/// One actix-cors instance around the shared inner service.
type Wrapped<S> = <Cors as Transform<Rc<S>, ServiceRequest>>::Transform;

impl<S, B> Transform<S, ServiceRequest> for CorsPolicy
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type InitError = ();
    type Transform = CorsPolicyService<S>;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Transform, ()>>>>;

    fn new_transform(&self, service: S) -> Self::Future {
        let service = Rc::new(service);
        let plain = self.plain.new_transform(Rc::clone(&service));
        let session = self.session.new_transform(service);
        let trusted = Rc::clone(&self.trusted);
        Box::pin(async move {
            Ok(CorsPolicyService {
                plain: plain.await?,
                session: session.await?,
                trusted,
            })
        })
    }
}

/// The service of [`CorsPolicy`].
pub struct CorsPolicyService<S>
where
    Cors: Transform<Rc<S>, ServiceRequest>,
    Rc<S>: Service<ServiceRequest>,
{
    plain: Wrapped<S>,
    session: Wrapped<S>,
    trusted: Rc<HashSet<HeaderValue>>,
}

impl<S, B> Service<ServiceRequest> for CorsPolicyService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = <Wrapped<S> as Service<ServiceRequest>>::Future;

    fn poll_ready(
        &self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        // Both wrap the same inner service.
        self.plain.poll_ready(cx)
    }

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let trusted = req
            .headers()
            .get(header::ORIGIN)
            .is_some_and(|origin| self.trusted.contains(origin));
        if trusted {
            self.session.call(req)
        } else {
            self.plain.call(req)
        }
    }
}

const CORS_SETTING: &str = "AXIAM__SERVER__CORS_ALLOWED_ORIGINS";
const SSO_SETTING: &str = "AXIAM__AUTH__SSO_SPA_ORIGINS";

/// Check the two origin lists when the configuration is loaded, before
/// anything starts.
///
/// Returns the warnings to log, one per entry that does not do what it says.
///
/// # Errors
///
/// An entry of the CORS list that [`build_cors`] could not take, `*` or no URI
/// at all: the listener would fail on it anyway, after the consumers and jobs
/// had started. The sign-in list refuses nothing; an entry it cannot read is
/// ignored.
pub fn check_origin_lists(cors: &[String], sso: &[String]) -> Result<Vec<String>, String> {
    let mut warnings = Vec::new();
    for entry in cors {
        let shown = shown(entry);
        if entry.eq_ignore_ascii_case("null") {
            warnings.push(format!(
                "{CORS_SETTING}: `{shown}` is ignored, it names no origin that could be trusted"
            ));
            continue;
        }
        if entry == "*" || Uri::try_from(entry.as_str()).is_err() {
            return Err(format!(
                "{CORS_SETTING}: `{shown}` is not an origin; name each origin as \
                 scheme://host[:port]"
            ));
        }
        match browser_form(entry) {
            None => warnings.push(format!(
                "{CORS_SETTING}: `{shown}` can never match a browser's Origin, write it as \
                 scheme://host[:port]"
            )),
            Some(form) if form != *entry => warnings.push(format!(
                "{CORS_SETTING}: `{shown}` can never match a browser's Origin, write it as \
                 `{form}`"
            )),
            Some(_) if !may_hold_session(entry) => warnings.push(format!(
                "{CORS_SETTING}: `{shown}` is listed without credentials: only https origins, \
                 and http ones on the loopback, may use the browser session"
            )),
            Some(_) => {}
        }
    }
    for entry in sso {
        // As the sign-in reads it: an entry without an origin is skipped.
        if !Url::parse(entry).is_ok_and(|url| url.origin().is_tuple()) {
            warnings.push(format!(
                "{SSO_SETTING}: `{}` names no origin and is ignored, write it as \
                 scheme://host[:port]",
                shown(entry)
            ));
        }
    }
    Ok(warnings)
}

/// How a browser writes the origin of `entry`, or `None` if it names none.
fn browser_form(entry: &str) -> Option<String> {
    let url = Url::parse(entry).ok()?;
    let origin = url.origin();
    if origin.is_tuple() {
        return Some(origin.ascii_serialization());
    }
    // A scheme of an application's own (`tauri://localhost`): its web view
    // sends scheme and host.
    url.host_str()
        .filter(|host| !host.is_empty())
        .map(|host| match url.port() {
            Some(port) => format!("{}://{host}:{port}", url.scheme()),
            None => format!("{}://{host}", url.scheme()),
        })
}

/// An entry as it may be logged: one with user information could hold a
/// password.
fn shown(entry: &str) -> &str {
    if entry.contains('@') {
        "<an entry with user information>"
    } else {
        entry
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(entry: &str) -> Result<Vec<String>, String> {
        check_origin_lists(&[entry.to_owned()], &[])
    }

    #[test]
    fn an_application_scheme_is_only_named_for_having_no_credentials() {
        let warnings = check("tauri://localhost").unwrap();
        assert!(warnings.len() == 1 && warnings[0].contains("credentials"));
        assert!(check("tauri://localhost/").unwrap()[0].contains("write it as"));
    }

    #[test]
    fn user_information_is_not_repeated() {
        let entry = format!("https://user:{}@app.example.test", uuid::Uuid::new_v4());
        let warnings = check(&entry).unwrap();
        assert!(warnings.len() == 1 && !warnings[0].contains("user:"));
    }
}
