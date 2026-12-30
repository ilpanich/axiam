//! A request body that is read when the handler asks for it, not before.
//!
//! # Why
//!
//! actix polls the extractors of a handler's signature together and answers
//! with the first that fails. A `web::Json` there has therefore answered a
//! malformed, oversized or undeclared body, naming the schema, before the
//! handler could refuse its caller, and before an authentication that waits on
//! the datastore could. A handler that authenticates its caller must decide in
//! this order instead:
//!
//! 1. authentication (the extractor);
//! 2. the permission, and every other guard that needs no body: organization
//!    principal, own organization, own tenant;
//! 3. the body, with [`read_or_return!`](crate::read_or_return), before any
//!    lookup of what the request is about, so that a permitted caller is still
//!    told of a bad body first;
//! 4. whatever depends on the body's content.
//!
//! ```ignore
//! pub async fn create<C: Connection + Clone>(
//!     user: AuthenticatedUser,
//!     authz: AuthzData,
//!     body: DeferredJson<CreateThing>,
//! ) -> Result<HttpResponse, AxiamApiError> {
//!     RequirePermission::new("things:create", Uuid::nil())
//!         .check(&user, authz.get_ref().as_ref())
//!         .await?;
//!     let req = read_or_return!(body).into_inner();
//!     // …
//! }
//! ```
//!
//! `tests/permission_before_body_test.rs` holds every route to it. A handler
//! without a caller to refuse (sign-in, the token endpoint) keeps `web::Json`
//! or `web::Form` and is named there.
//!
//! # How
//!
//! [`Deferred<E>`] runs the first half of the extractor `E` with the request,
//! as the signature would: `E` picks its configuration (`web::JsonConfig` or
//! `web::PayloadConfig` of the resource, the scope or the application, else the
//! default) and takes the payload. Nothing is polled, so nothing is read and
//! nothing can fail. [`Deferred::read`] is the second half. The answer to a bad
//! body is thus `E`'s own, through the configured error handler.
//!
//! # A body nobody reads
//!
//! When a guard refuses, the body is dropped with the handler's future and actix
//! deals with the rest of it as for any refusal before the handler (the `401` of
//! [`AuthzMiddleware`](crate::middleware::authz::AuthzMiddleware)). The answer
//! never waits for the body. On HTTP/1.1 the connection is kept when the body
//! had arrived by then or is chunked (the rest is skipped), and otherwise ends
//! after the answer (`Connection: close`). On HTTP/2 the stream ends and the
//! connection stays.

use std::convert::Infallible;
use std::future::{Ready, ready};

use actix_web::dev::Payload;
use actix_web::{Error, FromRequest, HttpRequest, web};

/// The body extractor `E`, held back until [`read`](Self::read). See the
/// module documentation for where a handler reads it.
#[must_use = "a body that is never read is never validated"]
pub struct Deferred<E: FromRequest>(E::Future);

/// A JSON body, read after the handler's guards.
pub type DeferredJson<T> = Deferred<web::Json<T>>;

impl<E: FromRequest + 'static> FromRequest for Deferred<E> {
    type Error = Infallible;
    type Future = Ready<Result<Self, Infallible>>;

    fn from_request(req: &HttpRequest, payload: &mut Payload) -> Self::Future {
        ready(Ok(Self(E::from_request(req, payload))))
    }
}

impl<E: FromRequest> Deferred<E> {
    /// Read the body.
    ///
    /// # Errors
    ///
    /// The error with which `E` itself, in the signature, refuses the body. Its
    /// answer is `HttpResponse::from_error`, as actix makes it;
    /// [`read_or_return!`](crate::read_or_return) returns that.
    pub async fn read(self) -> Result<E, Error> {
        self.0.await.map_err(Into::into)
    }

    /// Read a body the request may leave out: `None` for one that is missing or
    /// cannot be read, as `Option<E>` in the signature.
    pub async fn read_optional(self) -> Option<E> {
        self.read().await.ok()
    }
}

/// Read a [`Deferred`] body, or answer the request with the refusal of it.
///
/// For a handler returning `Result<HttpResponse, _>`. The refusal is returned
/// as `Ok(response)`: it is the extractor's finished answer and not an error of
/// the handler's own type.
#[macro_export]
macro_rules! read_or_return {
    ($body:expr) => {
        match $body.read().await {
            Ok(body) => body,
            Err(refusal) => return Ok(::actix_web::HttpResponse::from_error(refusal)),
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
    use actix_web::{App, HttpResponse, error::JsonPayloadError, test};
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Named {
        name: String,
    }

    type Answer = Result<HttpResponse, crate::AxiamApiError>;

    async fn at_once(body: web::Json<Named>) -> Answer {
        Ok(HttpResponse::Ok().body(body.into_inner().name))
    }
    async fn deferred(body: DeferredJson<Named>) -> Answer {
        let body = read_or_return!(body).into_inner();
        Ok(HttpResponse::Ok().body(body.name))
    }
    async fn bytes_at_once(body: web::Bytes) -> Answer {
        Ok(HttpResponse::Ok().body(body))
    }
    async fn bytes_deferred(body: Deferred<web::Bytes>) -> Answer {
        Ok(HttpResponse::Ok().body(read_or_return!(body)))
    }
    async fn optional_at_once(body: Option<web::Json<Named>>) -> HttpResponse {
        HttpResponse::Ok().body(body.map_or("none".into(), |b| b.into_inner().name))
    }
    async fn optional_deferred(body: DeferredJson<Named>) -> HttpResponse {
        let body = body.read_optional().await;
        HttpResponse::Ok().body(body.map_or("none".into(), |b| b.into_inner().name))
    }

    /// Every answer to a body, good or bad, is the one the extractor itself
    /// gives in the signature: status, headers and body, under the defaults,
    /// under a configuration of the scope, and under one of the resource, for
    /// each kind of configuration in use.
    #[actix_web::test]
    async fn a_deferred_body_is_answered_as_the_extractor_answers_it() {
        fn routes(cfg: &mut web::ServiceConfig) {
            cfg.route("/json/now", web::post().to(at_once))
                .route("/json/later", web::post().to(deferred))
                .route("/bytes/now", web::post().to(bytes_at_once))
                .route("/bytes/later", web::post().to(bytes_deferred))
                .route("/optional/now", web::post().to(optional_at_once))
                .route("/optional/later", web::post().to(optional_deferred));
        }
        let named = || {
            crate::handlers::common::json_config(
                64,
                "named thing",
                crate::handlers::common::SerdeDetail::Raw,
            )
        };
        let app = test::init_service(
            App::new()
                .service(web::scope("/default").configure(routes))
                .service(
                    web::scope("/limited")
                        .app_data(web::JsonConfig::default().limit(128))
                        .app_data(web::PayloadConfig::new(128))
                        .configure(routes),
                )
                .service(
                    web::scope("/shared")
                        .app_data(web::Data::new(named()))
                        .configure(routes),
                )
                .service(
                    web::scope("/lax")
                        .app_data(
                            web::JsonConfig::default()
                                .content_type_required(false)
                                .error_handler(|e: JsonPayloadError, _| {
                                    actix_web::error::ErrorImATeapot(e.to_string())
                                }),
                        )
                        .configure(routes),
                )
                .service(
                    web::scope("/resource")
                        .app_data(web::JsonConfig::default().limit(1))
                        .service(
                            web::resource("/json/now")
                                .app_data(named())
                                .route(web::post().to(at_once)),
                        )
                        .service(
                            web::resource("/json/later")
                                .app_data(named())
                                .route(web::post().to(deferred)),
                        ),
                ),
        )
        .await;

        let long = format!("{{\"name\": \"{}\"}}", "x".repeat(200));
        let huge = " ".repeat(3 << 20);
        let bodies: [(&str, Option<&str>, Option<&str>); 9] = [
            ("{\"name\": \"a\"}", Some("application/json"), None),
            ("{\"name\": \"a\"}", Some("application/scim+json"), None),
            ("{\"name\": \"a\"}", Some("text/plain"), None),
            ("{\"name\": \"a\"}", None, None),
            ("{\"name\": ", Some("application/json"), None),
            ("{\"title\": 1}", Some("application/json"), None),
            ("", Some("application/json"), None),
            (&long, Some("application/json"), Some("207")),
            (&huge, Some("application/json"), None),
        ];
        let mut statuses = std::collections::BTreeSet::new();
        for scope in ["/default", "/limited", "/shared", "/lax", "/resource"] {
            for kind in ["json", "bytes", "optional"] {
                for (body, content_type, length) in bodies {
                    let mut answers = Vec::new();
                    for when in ["now", "later"] {
                        let mut req = test::TestRequest::post()
                            .uri(&format!("{scope}/{kind}/{when}"))
                            .set_payload(body.to_owned());
                        if let Some(content_type) = content_type {
                            req = req.insert_header((CONTENT_TYPE, content_type));
                        }
                        if let Some(length) = length {
                            req = req.insert_header((CONTENT_LENGTH, length));
                        }
                        let resp = test::call_service(&app, req.to_request()).await;
                        let status = resp.status();
                        let headers = format!("{:?}", resp.headers());
                        answers.push((status, headers, test::read_body(resp).await));
                    }
                    statuses.insert(answers[0].0.as_u16());
                    assert!(
                        answers[0] == answers[1],
                        "{scope}/{kind}, {} bytes of {content_type:?}: {:?} at once, {:?} deferred",
                        body.len(),
                        answers[0].0,
                        answers[1].0
                    );
                }
            }
        }
        // The cases met every kind of refusal, the teapot being the scope's own.
        for status in [200, 400, 413, 415, 418] {
            assert!(statuses.contains(&status), "{status} not met: {statuses:?}");
        }
    }

    /// Nothing is read, and nothing fails, until the handler asks.
    #[actix_web::test]
    async fn a_body_nobody_reads_is_not_judged() {
        async fn refuse(body: DeferredJson<Named>) -> HttpResponse {
            drop(body);
            HttpResponse::Forbidden().finish()
        }
        let app = test::init_service(App::new().route("/", web::post().to(refuse))).await;
        let req = test::TestRequest::post().set_payload("{").to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 403);
    }
}
