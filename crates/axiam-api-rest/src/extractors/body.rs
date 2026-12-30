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
//! # A body that is held back
//!
//! The guards have decided when the body is read, and nobody asks them again. A
//! caller that keeps the body back would therefore keep the permission it had
//! at the start, so the whole read has [`READ_LIMIT`]. After that the answer is
//! `408 Request Timeout`, in the form [`LateBody`] sets, and the connection
//! ends. A body the request may leave out is no exception: one that has begun
//! and does not arrive is not a missing one. The request deadline, where there
//! is one, includes this time and answers `503` if it ends first.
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
use std::time::Duration;

use actix_web::dev::Payload;
use actix_web::error::InternalError;
use actix_web::http::ConnectionType;
use actix_web::{Error, FromRequest, HttpRequest, web};

/// How long reading a body may take, from the moment the handler asks for it.
pub const READ_LIMIT: Duration = Duration::from_secs(30);

/// Makes the answer to a body that did not arrive within [`READ_LIMIT`]. A
/// scope whose errors have a form of their own registers one with `app_data`;
/// the default is the API's `{error, message}`.
#[derive(Clone, Copy)]
pub struct LateBody(pub fn() -> Error);

impl Default for LateBody {
    fn default() -> Self {
        Self(|| {
            let message = format!(
                "the request body did not arrive within {} seconds",
                READ_LIMIT.as_secs()
            );
            let answer = crate::error::request_timeout(message);
            InternalError::from_response("request body timeout", answer).into()
        })
    }
}

impl LateBody {
    /// The error, its answer ending the connection: the rest of the body may
    /// still come.
    fn refusal(self) -> Error {
        let mut answer = (self.0)().error_response();
        answer.head_mut().set_connection_type(ConnectionType::Close);
        InternalError::from_response("request body timeout", answer).into()
    }
}

/// The body extractor `E`, held back until [`read`](Self::read). See the
/// module documentation for where a handler reads it.
#[must_use = "a body that is never read is never validated"]
pub struct Deferred<E: FromRequest> {
    body: E::Future,
    late: LateBody,
}

/// A JSON body, read after the handler's guards.
pub type DeferredJson<T> = Deferred<web::Json<T>>;

impl<E: FromRequest + 'static> FromRequest for Deferred<E> {
    type Error = Infallible;
    type Future = Ready<Result<Self, Infallible>>;

    fn from_request(req: &HttpRequest, payload: &mut Payload) -> Self::Future {
        ready(Ok(Self {
            body: E::from_request(req, payload),
            late: req.app_data::<LateBody>().copied().unwrap_or_default(),
        }))
    }
}

impl<E: FromRequest> Deferred<E> {
    /// The extractor's own result, or the refusal of a body that is late.
    async fn within_limit(self) -> Result<Result<E, E::Error>, Error> {
        tokio::time::timeout(READ_LIMIT, self.body)
            .await
            .map_err(|_| self.late.refusal())
    }

    /// Read the body.
    ///
    /// # Errors
    ///
    /// The error with which `E` itself, in the signature, refuses the body, or
    /// the `408` of one that takes longer than [`READ_LIMIT`]. Its answer is
    /// `HttpResponse::from_error`, as actix makes it;
    /// [`read_or_return!`](crate::read_or_return) returns that.
    pub async fn read(self) -> Result<E, Error> {
        self.within_limit().await?.map_err(Into::into)
    }

    /// Read a body the request may leave out: `None` for one that is missing or
    /// cannot be read, as `Option<E>` in the signature.
    ///
    /// # Errors
    ///
    /// The `408` of a body that takes longer than [`READ_LIMIT`]: it was not
    /// left out. [`read_optional_or_return!`](crate::read_optional_or_return)
    /// returns that.
    pub async fn read_optional(self) -> Result<Option<E>, Error> {
        Ok(self.within_limit().await?.ok())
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

/// [`read_or_return!`](crate::read_or_return) for a body the request may leave
/// out: an `Option`, or the request answered because the body did not arrive in
/// time.
#[macro_export]
macro_rules! read_optional_or_return {
    ($body:expr) => {
        match $body.read_optional().await {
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
    use futures::StreamExt as _;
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
        let body = body.read_optional().await.unwrap();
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

    /// A request to `uri` whose body begins and never ends.
    fn held_back(uri: &str) -> actix_http::Request {
        let begun = futures::stream::iter([Ok(web::Bytes::from_static(b"{\"name"))]);
        let payload: actix_http::BoxedPayloadStream =
            Box::pin(begun.chain(futures::stream::pending()));
        test::TestRequest::post()
            .uri(uri)
            .insert_header((CONTENT_TYPE, "application/json"))
            .to_request()
            .replace_payload(Payload::Stream { payload })
            .0
    }

    /// A body held back is refused after the limit, optional or not, in the
    /// form of the API or of the scope, and the connection ends. A request
    /// deadline that is shorter answers first.
    #[actix_web::test]
    async fn a_body_held_back_is_refused_after_the_limit() {
        use crate::middleware::request_deadline::RequestDeadline;

        async fn optional(body: DeferredJson<Named>) -> Answer {
            let body = read_optional_or_return!(body);
            Ok(HttpResponse::Ok().body(body.map_or("none".into(), |b| b.into_inner().name)))
        }
        let own: LateBody = LateBody(|| actix_web::error::ErrorImATeapot("late"));
        let app = test::init_service(
            App::new()
                .route("/json", web::post().to(deferred))
                .route("/bytes", web::post().to(bytes_deferred))
                .route("/optional", web::post().to(optional))
                .service(
                    web::scope("/own")
                        .app_data(own)
                        .route("/json", web::post().to(deferred)),
                )
                .service(
                    web::scope("/hurried")
                        .wrap(RequestDeadline::new(Some(READ_LIMIT / 2)))
                        .route("/json", web::post().to(deferred)),
                ),
        )
        .await;
        tokio::time::pause();
        for (uri, status) in [
            ("/json", 408),
            ("/bytes", 408),
            ("/optional", 408),
            ("/own/json", 418),
            ("/hurried/json", 503),
        ] {
            let started = tokio::time::Instant::now();
            let answer =
                tokio::time::timeout(READ_LIMIT * 2, test::try_call_service(&app, held_back(uri)))
                    .await
                    .unwrap_or_else(|_| panic!("{uri}: still waiting for the body"));
            let resp = match answer {
                Ok(resp) => resp.into_parts().1.map_into_boxed_body(),
                Err(error) => error.error_response(),
            };
            assert_eq!(resp.status().as_u16(), status, "{uri}");
            if status == 503 {
                assert!(started.elapsed() < READ_LIMIT, "{uri}");
                continue;
            }
            assert!(started.elapsed() >= READ_LIMIT, "{uri}");
            assert_eq!(
                resp.head().connection_type(),
                ConnectionType::Close,
                "{uri}"
            );
            if status == 408 {
                let body = actix_web::body::to_bytes(resp.into_body()).await.unwrap();
                let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(body["error"], "request_timeout", "{uri}");
                assert!(body["message"].is_string(), "{uri}");
            }
        }
    }

    /// The same over a socket, where the bytes keep coming: the limit is on the
    /// whole read, the answer arrives and the connection is closed.
    #[actix_web::test]
    async fn a_late_body_ends_the_connection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn frozen(body: DeferredJson<Named>) -> Answer {
            // The clock of the server's worker, which then runs ahead on its own.
            tokio::time::pause();
            deferred(body).await
        }
        let server = actix_web::HttpServer::new(|| App::new().route("/", web::post().to(frozen)))
            .workers(1)
            .bind(("127.0.0.1", 0))
            .unwrap();
        let addr = server.addrs()[0];
        let server = server.run();
        let handle = server.handle();
        actix_web::rt::spawn(server);
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
                  Content-Length: 100\r\n\r\n{\"name",
            )
            .await
            .unwrap();
        let mut answer = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(20),
            stream.read_to_string(&mut answer),
        )
        .await
        .expect("the connection is closed")
        .unwrap();
        let answer = answer.to_ascii_lowercase();
        assert!(answer.starts_with("http/1.1 408 "), "{answer}");
        assert!(answer.contains("connection: close"), "{answer}");
        handle.stop(false).await;
    }
}
