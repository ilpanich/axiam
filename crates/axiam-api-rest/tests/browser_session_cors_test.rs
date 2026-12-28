//! axiam-rust-sdk#180, server half: what a page on another origin of the CORS
//! list may do with a cookie session, and `X-CSRF-Token` on `GET /auth/me`.

use std::net::SocketAddr;
use std::sync::Arc;

use actix_web::http::Method;
use actix_web::{App, test, web};
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::state::AppState;
use axiam_api_rest::{RateLimitConfig, build_cors, register_api_v1_routes};
use axiam_auth::config::AuthConfig;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{OrganizationRepository, TenantRepository, UserRepository};
use axiam_db::repository::{
    SurrealOrganizationRepository, SurrealTenantRepository, SurrealUserRepository,
};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

const PEER: &str = "127.0.0.1:12345";
const LISTED: &str = "https://app.example.test";
const UNLISTED: &str = "https://other.example.test";

// Test-only Ed25519 keypair with no real-world value. nosemgrep
fn auth_config() -> AuthConfig {
    AuthConfig {
        jwt_private_key_pem: concat!(
            "-----BEGIN PRIVATE KEY-----\n",
            "MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n",
            "-----END PRIVATE KEY-----"
        )
        .into(),
        jwt_public_key_pem: concat!(
            "-----BEGIN PUBLIC KEY-----\n",
            "MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n",
            "-----END PUBLIC KEY-----"
        )
        .into(),
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        ..AuthConfig::default()
    }
}

struct World {
    db: Surreal<TestDb>,
    org_id: Uuid,
    tenant_id: Uuid,
    password: String,
}

async fn world() -> World {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Browser Org".into(),
            slug: "browser-org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Browser Tenant".into(),
            slug: "browser-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let password = axiam_test_support::test_password();
    let users = SurrealUserRepository::new(db.clone());
    let user = users
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "browser-user".into(),
            email: "browser-user@example.com".into(),
            password: password.clone(),
            metadata: None,
        })
        .await
        .unwrap();
    users
        .update(
            tenant.id,
            user.id,
            UpdateUser {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    World {
        db,
        org_id: org.id,
        tenant_id: tenant.id,
        password,
    }
}

/// The API as the server composes it: the CORS middleware around the routes.
macro_rules! app {
    ($world:expr, $origins:expr) => {{
        let auth = auth_config();
        let origins: Vec<String> = $origins.iter().map(|o| o.to_string()).collect();
        test::init_service(
            App::new()
                .wrap(build_cors(&origins))
                .app_data(web::Data::new(auth.clone()))
                .app_data(web::Data::new(AppState::for_test($world.db.clone(), auth)))
                .app_data(web::Data::new(
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                ))
                .configure(|cfg| {
                    register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())
                }),
        )
        .await
    }};
}

/// Sign in from `$origin`; the response.
macro_rules! sign_in {
    ($app:expr, $world:expr, $origin:expr) => {{
        let req = test::TestRequest::post()
            .peer_addr(PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/auth/login")
            .insert_header(("Origin", $origin))
            .set_json(serde_json::json!({
                "tenant_id": $world.tenant_id,
                "org_id": $world.org_id,
                "username_or_email": "browser-user",
                "password": $world.password,
            }))
            .to_request();
        let resp = test::call_service(&$app, req).await;
        assert_eq!(resp.status().as_u16(), 200, "sign-in");
        resp
    }};
}

fn cookie<B>(resp: &actix_web::dev::ServiceResponse<B>, name: &str) -> String {
    resp.response()
        .cookies_0_18()
        .find(|c| c.name() == name)
        .map(|c| c.value().to_owned())
        .unwrap_or_else(|| panic!("no {name} cookie"))
}

fn header<B>(resp: &actix_web::dev::ServiceResponse<B>, name: &str) -> Option<String> {
    resp.headers()
        .get(name)
        .map(|v| v.to_str().unwrap().to_ascii_lowercase())
}

fn preflight(origin: &str) -> actix_http::Request {
    test::TestRequest::default()
        .method(Method::OPTIONS)
        .uri("/api/v1/auth/me")
        .peer_addr(PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Origin", origin))
        .insert_header(("Access-Control-Request-Method", "GET"))
        .insert_header((
            "Access-Control-Request-Headers",
            "content-type, x-csrf-token, x-tenant-id, x-axiam-tenant",
        ))
        .to_request()
}

fn me(origin: &str, cookies: &str) -> actix_web::test::TestRequest {
    test::TestRequest::get()
        .uri("/api/v1/auth/me")
        .peer_addr(PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Origin", origin))
        .insert_header(("Cookie", cookies.to_owned()))
}

#[actix_rt::test]
async fn a_listed_origin_gets_a_credentialed_cross_origin_session() {
    let w = world().await;
    let app = app!(w, [LISTED]);

    let resp = test::call_service(&app, preflight(LISTED)).await;
    assert_eq!(resp.status().as_u16(), 200, "preflight");
    assert_eq!(
        header(&resp, "access-control-allow-origin").unwrap(),
        LISTED
    );
    assert_eq!(
        header(&resp, "access-control-allow-credentials").as_deref(),
        Some("true")
    );
    let allowed = header(&resp, "access-control-allow-headers").unwrap();
    for name in ["x-csrf-token", "x-tenant-id", "x-axiam-tenant"] {
        assert!(allowed.contains(name), "{name} is not allowed");
    }

    let resp = sign_in!(app, w, LISTED);
    assert_eq!(
        header(&resp, "access-control-allow-origin").unwrap(),
        LISTED
    );
    assert_eq!(
        header(&resp, "access-control-allow-credentials").as_deref(),
        Some("true")
    );
    let exposed = header(&resp, "access-control-expose-headers").unwrap();
    for name in ["x-csrf-token", "retry-after"] {
        assert!(exposed.contains(name), "{name} is not exposed");
    }

    // A refusal is readable too, or the page could not tell why.
    let cookies = format!(
        "axiam_access={}; axiam_csrf={}",
        cookie(&resp, "axiam_access"),
        cookie(&resp, "axiam_csrf")
    );
    let req = test::TestRequest::post()
        .uri("/api/v1/auth/logout")
        .peer_addr(PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Origin", LISTED))
        .insert_header(("Cookie", cookies))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 403, "no CSRF header");
    assert_eq!(
        header(&resp, "access-control-allow-origin").unwrap(),
        LISTED
    );
}

#[actix_rt::test]
async fn an_unlisted_or_null_origin_is_given_nothing_to_read() {
    let w = world().await;
    // `null` stays unlisted even when an operator writes it into the list.
    let app = app!(w, [LISTED, "null"]);
    let session = sign_in!(app, w, LISTED);
    let cookies = format!(
        "axiam_access={}; axiam_csrf={}",
        cookie(&session, "axiam_access"),
        cookie(&session, "axiam_csrf")
    );

    for origin in [UNLISTED, "null"] {
        let resp = test::call_service(&app, preflight(origin)).await;
        assert_eq!(resp.status().as_u16(), 400, "preflight from {origin}");
        assert_eq!(header(&resp, "access-control-allow-origin"), None);
        assert_eq!(header(&resp, "access-control-allow-credentials"), None);

        // Without `Access-Control-Allow-Origin` a browser hands the page
        // neither the body nor any header of the answer.
        let resp = test::call_service(&app, me(origin, &cookies).to_request()).await;
        assert_eq!(header(&resp, "access-control-allow-origin"), None);
    }
}

#[actix_rt::test]
async fn without_a_list_nothing_is_allowed_and_no_cors_header_is_sent() {
    let w = world().await;
    let app = app!(w, Vec::<String>::new());

    let resp = test::call_service(&app, preflight(LISTED)).await;
    assert_eq!(resp.status().as_u16(), 400);
    let resp = sign_in!(app, w, LISTED);
    let cors: Vec<&str> = resp
        .headers()
        .keys()
        .map(|k| k.as_str())
        .filter(|k| k.starts_with("access-control-"))
        .collect();
    assert!(cors.is_empty(), "{cors:?}");
}

/// A `*` never becomes a credentialed wildcard: the server does not start.
#[actix_rt::test]
async fn a_wildcard_is_refused() {
    for origins in [vec!["*"], vec![LISTED, "*"], vec!["*", LISTED]] {
        let origins: Vec<String> = origins.into_iter().map(String::from).collect();
        assert!(build_cors(&origins).validate().is_err(), "{origins:?}");
    }
}

#[actix_rt::test]
async fn me_returns_the_csrf_token_of_a_cookie_session() {
    let w = world().await;
    let app = app!(w, [LISTED]);
    let session = sign_in!(app, w, LISTED);
    let access = cookie(&session, "axiam_access");
    let csrf = cookie(&session, "axiam_csrf");

    let cookies = format!("axiam_access={access}; axiam_csrf={csrf}");
    let resp = test::call_service(&app, me(LISTED, &cookies).to_request()).await;
    assert_eq!(resp.status().as_u16(), 200);
    assert!(
        header(&resp, "x-csrf-token").as_deref() == Some(csrf.as_str()),
        "the header is the cookie's value"
    );
    assert_eq!(header(&resp, "cache-control").as_deref(), Some("no-store"));
    let exposed = header(&resp, "access-control-expose-headers").unwrap();
    assert!(exposed.contains("x-csrf-token"));

    // A missing cookie, and values AXIAM never issues: nothing is echoed.
    for tail in [
        String::new(),
        "; axiam_csrf=".into(),
        format!("; axiam_csrf={}", &csrf[1..]),
        format!("; axiam_csrf={csrf}0"),
        format!("; axiam_csrf={}", "Z".repeat(64)),
        format!("; axiam_csrf={}", "A".repeat(64)),
    ] {
        let cookies = format!("axiam_access={access}{tail}");
        let resp = test::call_service(&app, me(LISTED, &cookies).to_request()).await;
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(header(&resp, "x-csrf-token"), None);
    }

    // A bearer caller has no cookie session, whatever cookie it also sends.
    let req = me(LISTED, &format!("axiam_csrf={csrf}"))
        .insert_header(("Authorization", format!("Bearer {access}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(header(&resp, "x-csrf-token"), None);
}
