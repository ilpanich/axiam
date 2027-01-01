//! TA-80: what the in-process per-route limiter does, seen from outside.
//!
//! Everything above the section of TA-81 goes through [`build_governor`] and
//! actix-web's own traits, so it names no type of the implementation: the same
//! tests ran against the middleware that `middleware::request_quota` replaced.

use std::future::ready;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use actix_web::body::to_bytes;
use actix_web::dev::{
    Service, ServiceFactory, ServiceRequest, ServiceResponse, Transform, fn_service,
};
use actix_web::http::{Method, StatusCode};
use actix_web::test::{self, TestRequest};
use actix_web::{App, HttpMessage, HttpResponse, web};
use axiam_api_rest::middleware::request_quota::SharedQuotas;
use axiam_api_rest::{RateLimitConfig, build_governor, register_api_v1_routes};

const PEER: &str = "203.0.113.40:5000";
const OTHER: &str = "203.0.113.41:5000";

fn from(peer: &str) -> TestRequest {
    TestRequest::get()
        .uri("/")
        .peer_addr(peer.parse::<SocketAddr>().unwrap())
}

/// An app with one limited resource at `/` whose handler counts its calls and
/// answers `status` with one header.
macro_rules! app {
    ($limiter:expr, $calls:expr, $status:expr) => {{
        let calls: Arc<AtomicUsize> = Arc::clone(&$calls);
        test::init_service(
            App::new().service(web::resource("/").wrap($limiter).to(move || {
                calls.fetch_add(1, Ordering::SeqCst);
                let status: StatusCode = $status;
                async move {
                    HttpResponse::build(status)
                        .insert_header(("x-handler", "yes"))
                        .body("handled")
                }
            })),
        )
        .await
    }};
}

fn header_list(res: &ServiceResponse<impl actix_web::body::MessageBody>) -> Vec<(String, String)> {
    let mut list: Vec<_> = res
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_owned()))
        .collect();
    list.sort();
    list
}

fn pair(k: &str, v: &str) -> (String, String) {
    (k.to_owned(), v.to_owned())
}

/// The whole refusal: status, every header, body; and nothing is added to a
/// response that was let through.
#[actix_web::test]
async fn the_refusal_and_the_accepted_response_are_exactly_these() {
    let calls = Arc::new(AtomicUsize::new(0));
    let app = app!(build_governor(1), calls, StatusCode::OK);

    let ok = test::call_service(&app, from(PEER).to_request()).await;
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(header_list(&ok), [pair("x-handler", "yes")]);
    assert_eq!(test::read_body(ok).await, "handled");

    let refused = test::call_service(&app, from(PEER).to_request()).await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    let headers = header_list(&refused);
    let body = String::from_utf8(test::read_body(refused).await.to_vec()).unwrap();
    println!("refusal: {headers:?} {body}");
    // One a minute: a little under 60 s are left, rounded down to seconds.
    let wait = headers
        .iter()
        .find(|(k, _)| k == "retry-after")
        .map(|(_, v)| v.clone())
        .expect("retry-after");
    assert!((30..60).contains(&wait.parse::<u64>().unwrap()), "{wait}");
    assert_eq!(
        headers,
        [
            pair("content-type", "application/json"),
            pair("retry-after", &wait),
            pair("x-ratelimit-after", &wait),
        ]
    );
    assert_eq!(
        body,
        format!(r#"{{"error":"rate_limit_exceeded","retry_after":{wait}}}"#)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1, "a refusal runs no handler");
}

/// A wait of less than a second is announced as `0`.
#[actix_web::test]
async fn the_wait_is_rounded_down_to_seconds() {
    let calls = Arc::new(AtomicUsize::new(0));
    // 120 a minute: a cell every 500 ms.
    let app = app!(build_governor(120), calls, StatusCode::OK);
    loop {
        let res = test::call_service(&app, from(PEER).to_request()).await;
        if res.status() == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(res.headers().get("retry-after").unwrap(), "0");
            assert_eq!(res.headers().get("x-ratelimit-after").unwrap(), "0");
            assert_eq!(res.headers().get("x-ratelimit-after").unwrap(), "0");
            return;
        }
    }
}

/// `n` a minute is a burst of `n`, refilled one at a time every 60/n seconds.
#[actix_web::test]
async fn the_burst_is_the_rate_and_refills_evenly() {
    let calls = Arc::new(AtomicUsize::new(0));
    let app = app!(build_governor(600), calls, StatusCode::OK);
    let start = Instant::now();
    let mut admitted = 0u128;
    while start.elapsed() < Duration::from_millis(2500) {
        let before = start.elapsed().as_millis() / 100;
        let res = test::call_service(&app, from(PEER).to_request()).await;
        if res.status() == StatusCode::OK {
            admitted += 1;
        } else {
            assert!(admitted >= 600 + before.saturating_sub(2), "{admitted}");
        }
        // Two cells of tolerance: the limiter reads another clock than this test.
        let after = start.elapsed().as_millis() / 100 + 2;
        assert!(admitted <= 600 + after, "{admitted} by {after} cells");
    }
    assert!(admitted > 600, "the bucket refilled");
}

/// Every method and every outcome of the handler spends the same allowance;
/// another address has its own.
#[actix_web::test]
async fn no_method_and_no_status_is_exempt() {
    for status in [
        StatusCode::OK,
        StatusCode::UNAUTHORIZED,
        StatusCode::NOT_FOUND,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        let calls = Arc::new(AtomicUsize::new(0));
        let app = app!(build_governor(5), calls, status);
        for method in [
            Method::GET,
            Method::HEAD,
            Method::OPTIONS,
            Method::POST,
            Method::DELETE,
        ] {
            let res = test::call_service(&app, from(PEER).method(method).to_request()).await;
            assert_eq!(res.status(), status);
        }
        for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
            let res = test::call_service(&app, from(PEER).method(method).to_request()).await;
            assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        }
        let res = test::call_service(&app, from(OTHER).to_request()).await;
        assert_eq!(res.status(), status, "another address is another bucket");
    }
}

/// A request without a key is refused, never let through, and spends nothing.
#[actix_web::test]
async fn a_request_without_a_key_is_refused() {
    let calls = Arc::new(AtomicUsize::new(0));
    let app = app!(build_governor(1), calls, StatusCode::OK);
    for _ in 0..3 {
        // A service error, which the server renders as this response.
        let err = test::try_call_service(&app, TestRequest::get().uri("/").to_request())
            .await
            .expect_err("refused");
        let res = err.error_response();
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let headers: Vec<_> = res.headers().iter().collect();
        println!("no key: {headers:?}");
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].0, "content-type");
        assert_eq!(headers[0].1, "text/plain; charset=utf-8");
        let body = to_bytes(res.into_body()).await.unwrap();
        assert_eq!(body, "no peer address");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let res = test::call_service(&app, from(PEER).to_request()).await;
    assert_eq!(res.status(), StatusCode::OK);
}

/// A service for the limiter to wrap that counts its calls.
async fn counted(
    calls: &Arc<AtomicUsize>,
) -> impl Service<ServiceRequest, Response = ServiceResponse, Error = actix_web::Error> + 'static {
    let calls = Arc::clone(calls);
    fn_service(move |req: ServiceRequest| {
        calls.fetch_add(1, Ordering::SeqCst);
        ready(Ok::<_, actix_web::Error>(
            req.into_response(HttpResponse::Ok().finish()),
        ))
    })
    .new_service(())
    .await
    .unwrap()
}

/// One limiter wrapped around two services is one allowance; two calls of the
/// constructor are two.
#[actix_web::test]
async fn one_value_shares_its_state_and_two_constructions_do_not() {
    let calls = Arc::new(AtomicUsize::new(0));
    let (limiter, separate) = (build_governor(1), build_governor(1));
    let first = limiter.new_transform(counted(&calls).await).await.unwrap();
    let second = limiter.new_transform(counted(&calls).await).await.unwrap();
    let other = separate.new_transform(counted(&calls).await).await.unwrap();
    let res = first.call(from(PEER).to_srv_request()).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = second.call(from(PEER).to_srv_request()).await.unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    let res = other.call(from(PEER).to_srv_request()).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

/// Four threads spending one allowance together get that allowance, not more.
#[::core::prelude::v1::test]
fn threads_sharing_a_limiter_share_one_allowance() {
    let limiter = Arc::new(build_governor(4)); // the next cell comes after 15 s
    let calls = Arc::new(AtomicUsize::new(0));
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let (limiter, calls) = (Arc::clone(&limiter), Arc::clone(&calls));
            std::thread::spawn(move || {
                actix_web::rt::System::new().block_on(async move {
                    let service = limiter.new_transform(counted(&calls).await).await.unwrap();
                    for _ in 0..25 {
                        service.call(from(PEER).to_srv_request()).await.unwrap();
                    }
                })
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(calls.load(Ordering::SeqCst), 4);
}

/// The order with the layers around it: the charge is made when the request
/// arrives, before the service beneath is called or any future is polled.
#[actix_web::test]
async fn the_charge_is_made_on_arrival() {
    let calls = Arc::new(AtomicUsize::new(0));
    let service = build_governor(1)
        .new_transform(counted(&calls).await)
        .await
        .unwrap();
    drop(service.call(from(PEER).to_srv_request()));
    let res = service.call(from(PEER).to_srv_request()).await.unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// A refusal keeps the request it answers, with its extensions: the layers
/// outside read them off the response (the shared counter's refund, the log).
#[actix_web::test]
async fn a_refusal_still_carries_its_request() {
    let app = test::init_service(
        App::new().service(
            web::resource("/")
                .wrap(build_governor(1))
                .wrap_fn(|req, srv| {
                    req.extensions_mut().insert(7u8);
                    let answer = srv.call(req);
                    async move {
                        let res = answer.await?;
                        assert_eq!(res.request().extensions().get::<u8>(), Some(&7));
                        assert_eq!(res.request().path(), "/");
                        Ok(res)
                    }
                })
                .to(HttpResponse::Ok),
        ),
    )
    .await;
    let res = test::call_service(&app, from(PEER).to_request()).await;
    assert_eq!(res.status(), StatusCode::OK);
    let res = test::call_service(&app, from(PEER).to_request()).await;
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
}

/// An error of the service beneath passes through unchanged, and was charged.
#[actix_web::test]
async fn an_inner_error_passes_through_and_is_charged() {
    let inner = fn_service(|_req: ServiceRequest| {
        ready(Err::<ServiceResponse, _>(actix_web::error::ErrorImATeapot(
            "inner",
        )))
    });
    let inner = inner.new_service(()).await.unwrap();
    let service = build_governor(1).new_transform(inner).await.unwrap();
    let err = service.call(from(PEER).to_srv_request()).await.unwrap_err();
    assert_eq!(err.error_response().status(), StatusCode::IM_A_TEAPOT);
    let res = service.call(from(PEER).to_srv_request()).await.unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    let body = to_bytes(res.into_body()).await;
    assert!(body.is_ok());
}

/// A limit of zero stops the process at construction; it never means "no limit".
#[::core::prelude::v1::test]
#[should_panic]
fn a_limit_of_zero_does_not_build() {
    let _ = build_governor(0);
}

// --- TA-81: one set of limiters for the app builds of all worker threads -----

/// The same place in two builds over one set is one allowance, on any thread;
/// another place, and another set, is another.
#[actix_web::test]
async fn app_builds_over_one_set_share_each_limiter() {
    let calls = Arc::new(AtomicUsize::new(0));
    let build = || (build_governor(1), build_governor(1));
    let set = SharedQuotas::default();
    let (here, beside) = set.build(build);
    let (there, _) = std::thread::scope(|s| s.spawn(|| set.build(build)).join().unwrap());
    let (elsewhere, _) = SharedQuotas::default().build(build);
    assert_eq!(set.len(), 2);
    for (limiter, expected) in [
        (here, StatusCode::OK),
        (there, StatusCode::TOO_MANY_REQUESTS),
        (beside, StatusCode::OK),
        (elsewhere, StatusCode::OK),
    ] {
        let service = limiter.new_transform(counted(&calls).await).await.unwrap();
        let res = service.call(from(PEER).to_srv_request()).await.unwrap();
        assert_eq!(res.status(), expected);
    }
}

/// Every route of the API finds its own limiter again in the next build, under
/// each option that adds or leaves out routes.
#[actix_web::test]
async fn the_whole_api_registers_its_limits_in_the_same_order() {
    type Db = surrealdb::engine::local::Db;
    let set = SharedQuotas::default();
    let build = || {
        set.build(|| {
            App::new()
                .configure(|cfg| register_api_v1_routes::<Db>(cfg, &RateLimitConfig::default()))
        })
    };
    let _first = build();
    let limits = set.len();
    assert!(limits > 100, "{limits}");
    let _second = build();
    assert_eq!(set.len(), limits);
}

/// Builds that differ do not count in each other's buckets.
#[test]
#[should_panic(expected = "the same limits in the same order")]
fn a_build_with_another_limit_is_refused() {
    let set = SharedQuotas::default();
    let _ = set.build(|| build_governor(5));
    let _ = set.build(|| build_governor(6));
}
