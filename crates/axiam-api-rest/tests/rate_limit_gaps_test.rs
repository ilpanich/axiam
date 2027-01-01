//! TA-21 (#1175, #1164, H-110, H-112, N-010 to N-013): the routes that had no
//! limiter, the address a limiter keys on, and the two probe-like answers that
//! read the database on every call.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use actix_governor::KeyExtractor;
use actix_web::test::{self, TestRequest};
use actix_web::{App, web};
use axiam_api_rest::config::rate_limit::RateLimitKeyMode;
use axiam_api_rest::extractors::rate_limit::XForwardedForKeyExtractor;
use axiam_api_rest::health::HealthChecker;
use axiam_api_rest::server::health_routes;
use axiam_api_rest::state::AppState;
use axiam_api_rest::{
    RateLimitConfig, RouteOptions, register_api_v1_routes, register_api_v1_routes_with,
};
use axiam_auth::config::AuthConfig;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db as TestDb, Mem};

async fn db() -> Surreal<TestDb> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

/// Small limits, so that each route's bucket is emptied by a handful of calls.
fn tight() -> RateLimitConfig {
    RateLimitConfig {
        login_per_min: 2,
        register_per_min: 2,
        password_reset_per_min: 2,
        par_per_min: 2,
        introspect_per_min: 2,
        token_per_min: 2,
        revoke_per_min: 2,
        bc_authorize_per_min: 2,
        ..RateLimitConfig::default()
    }
}

macro_rules! app {
    ($state:expr, $cfg:expr) => {{
        let limits: RateLimitConfig = $cfg;
        test::init_service(
            App::new()
                .app_data(web::Data::new($state))
                .configure(move |c| register_api_v1_routes::<TestDb>(c, &limits)),
        )
        .await
    }};
}

fn post(uri: &str, peer: &str) -> TestRequest {
    TestRequest::post()
        .uri(uri)
        .peer_addr(peer.parse::<SocketAddr>().unwrap())
        .insert_header(("Content-Type", "application/json"))
        .set_payload("{}")
}

/// The routes that gain both layers, with the request each is probed with.
const NEWLY_LIMITED: &[&str] = &[
    "/api/v1/auth/verify-email",
    "/api/v1/auth/resend-verification",
    "/api/v1/auth/reset/confirm",
    "/api/v1/admin/bootstrap",
    "/oauth2/userinfo",
    "/oauth2/par",
];

fn probe(uri: &str, peer: &str) -> TestRequest {
    // userinfo's scope asks for a credential before the route is reached.
    post(uri, peer).insert_header(("Authorization", "Bearer not-a-token"))
}

#[actix_rt::test]
async fn every_newly_limited_route_answers_429() {
    for uri in NEWLY_LIMITED {
        let app = app!(
            AppState::for_test(db().await, AuthConfig::default()),
            tight()
        );
        let mut last = 0;
        for _ in 0..3 {
            let req = probe(uri, "203.0.113.5:1000").to_request();
            last = test::call_service(&app, req).await.status().as_u16();
        }
        assert_eq!(last, 429, "{uri} has no limit of its own");
    }
}

/// Two apps with governors of their own over one `AppState` counter are two
/// replicas: only the shared layer can refuse the second one's first request.
#[actix_rt::test]
async fn every_newly_limited_route_counts_across_replicas() {
    for uri in NEWLY_LIMITED {
        let state = AppState::for_test(db().await, AuthConfig::default());
        let first = app!(state.clone(), tight());
        let second = app!(state, tight());
        for _ in 0..2 {
            let req = probe(uri, "203.0.113.6:1000").to_request();
            assert_ne!(test::call_service(&first, req).await.status(), 429, "{uri}");
        }
        let req = probe(uri, "203.0.113.6:1000").to_request();
        assert_eq!(
            test::call_service(&second, req).await.status(),
            429,
            "{uri} has no shared bucket"
        );
    }
}

#[actix_rt::test]
async fn an_ipv6_64_shares_one_allowance() {
    let app = app!(
        AppState::for_test(db().await, AuthConfig::default()),
        tight()
    );
    let mut last = 0;
    for host in 1..=3 {
        let req = post(
            "/api/v1/auth/reset",
            &format!("[2001:db8:1:2::{host}]:1000"),
        );
        last = test::call_service(&app, req.to_request())
            .await
            .status()
            .as_u16();
    }
    assert_eq!(last, 429, "a walk through one /64 must meet the one limit");
    let req = post("/api/v1/auth/reset", "[2001:db8:1:3::1]:1000").to_request();
    assert_ne!(
        test::call_service(&app, req).await.status(),
        429,
        "another /64 has its own allowance"
    );
}

#[::core::prelude::v1::test]
fn the_rest_key_is_the_64_and_a_mapped_address_is_its_ipv4() {
    let key = |peer: &str| {
        XForwardedForKeyExtractor::default()
            .extract(
                &TestRequest::get()
                    .peer_addr(peer.parse().unwrap())
                    .to_srv_request(),
            )
            .unwrap()
            .to_string()
    };
    assert_eq!(key("[2001:db8:1:2:aaaa::1]:1"), key("[2001:db8:1:2::9]:1"));
    assert_ne!(key("[2001:db8:1:2::1]:1"), key("[2001:db8:1:3::1]:1"));
    assert_eq!(key("[::ffff:203.0.113.9]:1"), "203.0.113.9");
    assert_eq!(key("203.0.113.9:1"), "203.0.113.9");
    assert_eq!(key("203.0.113.10:1"), "203.0.113.10");
}

#[actix_rt::test]
async fn an_invented_client_id_does_not_mint_allowance_without_end() {
    for uri in [
        "/oauth2/token",
        "/oauth2/revoke",
        "/oauth2/introspect",
        "/oauth2/bc-authorize",
    ] {
        for key in [RateLimitKeyMode::ClientId, RateLimitKeyMode::IpClientId] {
            let limits = RateLimitConfig { key, ..tight() };
            let app = app!(
                AppState::for_test(db().await, AuthConfig::default()),
                limits
            );
            let mut last = 0;
            // The backstop is ten times the per-client limit of 2.
            for i in 0..21 {
                let req = TestRequest::post()
                    .uri(uri)
                    .peer_addr("203.0.113.7:1000".parse().unwrap())
                    .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
                    .set_payload(format!("client_id=invented-{i}&grant_type=x&token=x"))
                    .to_request();
                last = test::call_service(&app, req).await.status().as_u16();
            }
            assert_eq!(last, 429, "{uri} in {key:?} mode has no address backstop");
        }
    }
}

struct Counting {
    calls: AtomicUsize,
    healthy: AtomicBool,
}

impl HealthChecker for Counting {
    fn check(&self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
        Box::pin(async {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(50)).await;
            if self.healthy.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err("down".into())
            }
        })
    }
}

#[actix_rt::test]
async fn ready_probes_the_database_once_for_many_callers_and_never_caches_ill_as_well() {
    let checker = Arc::new(Counting {
        calls: AtomicUsize::new(0),
        healthy: AtomicBool::new(false),
    });
    let mut state = AppState::for_test(db().await, AuthConfig::default());
    state.health_checker = checker.clone();
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(state))
            .configure(health_routes::<TestDb>),
    )
    .await;
    let ready = || async {
        test::call_service(&app, TestRequest::get().uri("/ready").to_request())
            .await
            .status()
            .as_u16()
    };

    let answers = futures::future::join_all((0..8).map(|_| ready())).await;
    assert_eq!(
        answers,
        vec![503; 8],
        "a failure is never answered as ready"
    );
    assert_eq!(
        checker.calls.load(Ordering::SeqCst),
        1,
        "concurrent callers share one probe"
    );

    checker.healthy.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(ready().await, 200, "the cached answer lives for a second");
    assert_eq!(ready().await, 200);
    assert_eq!(checker.calls.load(Ordering::SeqCst), 2);
}

#[actix_rt::test]
async fn the_revocation_feed_is_read_once_a_second_and_is_never_older() {
    let db = db().await;
    let state = AppState::for_test(db.clone(), AuthConfig::default());
    let app = test::init_service(App::new().app_data(web::Data::new(state)).configure(|c| {
        register_api_v1_routes_with::<TestDb>(
            c,
            &RateLimitConfig::default(),
            RouteOptions {
                revocation_feed_enabled: true,
                ..RouteOptions::default()
            },
        )
    }))
    .await;
    let revoked = || async {
        let req = TestRequest::get().uri("/oauth2/revocations").to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers().get("Cache-Control").unwrap(),
            "public, max-age=15"
        );
        let body: serde_json::Value = test::read_body_json(resp).await;
        body["revoked"].as_array().unwrap().len()
    };

    assert_eq!(revoked().await, 0);
    db.query("CREATE revoked_session SET sid_hash = 'x', expires_at = time::now() + 1h")
        .await
        .unwrap()
        .check()
        .unwrap();
    assert_eq!(revoked().await, 0, "answered from the value just computed");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(revoked().await, 1, "a revocation is at most a second later");
}
