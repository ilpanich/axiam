//! Integration tests for the OAuth2 Authorization Code (+ PKCE) flow.
//!
//! Each test exercises the full authorize → token exchange round-trip through
//! the real HTTP layer, using an in-memory SurrealDB instance.

use actix_web::{App, test, web};
use std::net::SocketAddr;

use axiam_api_rest::RateLimitConfig;

/// Loopback peer address for test requests so the rate-limiter key extractor
/// can resolve a client IP without a real socket.
const TEST_PEER: &str = "127.0.0.1:12345";
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::issue_access_token;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::CreateUser;
use axiam_core::repository::{OrganizationRepository, TenantRepository, UserRepository};
use axiam_db::repository::{
    SurrealOrganizationRepository, SurrealTenantRepository, SurrealUserRepository,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

#[path = "support/live_session.rs"]
mod live_session;
use live_session::live_session;

/// Arbitrary CSRF token for the double-submit check (SEC-046). These
/// Bearer-token tests have no login/`axiam_csrf` cookie, so we send a matching
/// `axiam_csrf` cookie + `X-CSRF-Token` header; the middleware only checks they
/// are equal (no session lookup). Safe (GET) requests ignore it.
/// `/oauth2/*` endpoints are CSRF-exempt and intentionally receive no token.
const CSRF_TOKEN: &str = "test-csrf-token";

// ---------------------------------------------------------------------------
// Test scaffolding — mirrors webhook_test.rs conventions exactly
// ---------------------------------------------------------------------------

fn test_keypair() -> (String, String) {
    let private_key = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM
-----END PRIVATE KEY-----";
    let public_key = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=
-----END PUBLIC KEY-----";
    (private_key.into(), public_key.into())
}

fn test_auth_config() -> AuthConfig {
    let (priv_pem, pub_pem) = test_keypair();
    AuthConfig {
        jwt_private_key_pem: priv_pem,
        jwt_public_key_pem: pub_pem,
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        oauth2_issuer_url: "https://localhost".into(),
        sso_spa_origins: Vec::new(),
        ..AuthConfig::default()
    }
}

async fn setup_db() -> (Surreal<TestDb>, Uuid, Uuid) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org = org_repo
        .create(CreateOrganization {
            name: "Test Org".into(),
            slug: "test-org".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let tenant = tenant_repo
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Test Tenant".into(),
            slug: "test-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();

    (db, org.id, tenant.id)
}

async fn create_admin_user(db: &Surreal<TestDb>, tenant_id: Uuid) -> Uuid {
    let user_repo = SurrealUserRepository::new(db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id,
            username: "admin".into(),
            email: "admin@example.com".into(),
            password: "password12345".into(),
            metadata: None,
        })
        .await
        .unwrap();
    user.id
}

async fn mint_token(
    db: &Surreal<TestDb>,
    auth: &AuthConfig,
    user_id: Uuid,
    tenant_id: Uuid,
    org_id: Uuid,
) -> String {
    issue_access_token(
        user_id,
        tenant_id,
        org_id,
        &[],
        auth,
        live_session(db, tenant_id, user_id).await.to_string(),
        axiam_auth::token::AUD_USER,
    )
    .unwrap()
}

/// The shipped limits with the browser-endpoint preset (`end_session_per_min`,
/// which sizes the `oauth2_authorize` bucket) lifted out of reach. The preset
/// gives a peer first seen partway through a minute its whole budget (the
/// counter's cold-entry seed is not applied to the browser-endpoint buckets),
/// so the lift is not for timing; it is because 30 a minute is a count a test
/// driving many authorizations from one peer can meet across a run (#532). The
/// limit is pinned by
/// `oauth2_tenant_path_sso_test::p23w3_09_authorize_is_rate_limited_on_both_mounts`.
fn permissive_rate_limits() -> RateLimitConfig {
    RateLimitConfig {
        end_session_per_min: 100_000,
        ..RateLimitConfig::default()
    }
}

macro_rules! test_app {
    ($db:expr, $auth:expr) => {{
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new(AppState::for_test(
                    $db.clone(),
                    $auth.clone(),
                )))
                .app_data(web::Data::new(
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                ))
                .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &permissive_rate_limits())),
        )
        .await
    }};
}

// ---------------------------------------------------------------------------
// PKCE helpers
// ---------------------------------------------------------------------------

/// Generate a PKCE S256 challenge from a verifier string.
fn pkce_challenge(verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

// ---------------------------------------------------------------------------
// Flow helpers
// ---------------------------------------------------------------------------

/// Create a confidential OAuth2 client via the CRUD API.
/// Returns `(client_id, client_secret, redirect_uri)`.
async fn create_client(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    token: &str,
) -> (String, String, String) {
    let redirect_uri = "https://app.example.com/callback";
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/oauth2-clients")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "Flow Test Client",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"],
            "scopes": ["openid", "profile"]
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert_eq!(resp.status().as_u16(), 201);
    let body: serde_json::Value = test::read_body_json(resp).await;
    (
        body["client_id"].as_str().unwrap().to_string(),
        body["client_secret"].as_str().unwrap().to_string(),
        redirect_uri.to_string(),
    )
}

/// Call GET /oauth2/authorize and extract the authorization code from the
/// Location header redirect (302).
async fn do_authorize(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    token: &str,
    client_id: &str,
    redirect_uri: &str,
    state: Option<&str>,
    code_challenge: Option<&str>,
) -> String {
    let mut uri = format!(
        "/oauth2/authorize?response_type=code&client_id={client_id}&redirect_uri={redirect_uri}"
    );
    if let Some(s) = state {
        uri.push_str("&state=");
        uri.push_str(s);
    }
    if let Some(ch) = code_challenge {
        uri.push_str("&code_challenge=");
        uri.push_str(ch);
        uri.push_str("&code_challenge_method=S256");
    }

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&uri)
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        302,
        "authorize must redirect with 302"
    );

    let location = resp
        .headers()
        .get("Location")
        .expect("Location header missing")
        .to_str()
        .unwrap()
        .to_string();

    // Extract the code query parameter from the redirect location
    let url = url::Url::parse(&location).unwrap();
    url.query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code not found in redirect Location")
}

/// POST to /oauth2/token with form-encoded params, return the response body.
async fn do_token_exchange(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    tenant_id: Uuid,
    client_id: &str,
    client_secret: &str,
    code: &str,
    redirect_uri: &str,
    code_verifier: Option<&str>,
) -> actix_web::dev::ServiceResponse {
    let mut form = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={redirect_uri}\
         &client_id={client_id}&client_secret={client_secret}"
    );
    if let Some(v) = code_verifier {
        form.push_str("&code_verifier=");
        form.push_str(v);
    }

    test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request()
        .pipe(|req| test::call_service(app, req))
        .await
}

// Workaround: actix test doesn't provide a direct `.pipe()` — define a trait
trait PipeExt: Sized {
    fn pipe<F, O>(self, f: F) -> O
    where
        F: FnOnce(Self) -> O;
}
impl<T> PipeExt for T {
    fn pipe<F, O>(self, f: F) -> O
    where
        F: FnOnce(Self) -> O,
    {
        f(self)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn full_authorization_code_flow() {
    // Complete flow without PKCE:
    //   1. Create OAuth2 client
    //   2. Authenticate user and call authorize endpoint → get code
    //   3. Exchange code for tokens → get access_token + refresh_token
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;

    let code = do_authorize(
        &app,
        &user_jwt,
        &client_id,
        &redirect_uri,
        Some("abc123"),
        None,
    )
    .await;

    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;

    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(body["access_token"].is_string(), "access_token missing");
    assert!(body["refresh_token"].is_string(), "refresh_token missing");
    assert_eq!(body["token_type"], "Bearer");
    assert!(body["expires_in"].is_number());
}

#[actix_rt::test]
async fn full_authorization_code_flow_with_pkce() {
    // Same as above, but with PKCE S256.
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;

    let verifier = "my-pkce-code-verifier-for-test-1234567890ab";
    let challenge = pkce_challenge(verifier);

    let code = do_authorize(
        &app,
        &user_jwt,
        &client_id,
        &redirect_uri,
        Some("pkce-state"),
        Some(&challenge),
    )
    .await;

    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        Some(verifier),
    )
    .await;

    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(body["access_token"].is_string());
    assert!(body["refresh_token"].is_string());
    assert_eq!(body["token_type"], "Bearer");
}

#[actix_rt::test]
async fn auth_code_is_single_use() {
    // The authorization code must be invalidated after the first exchange.
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;
    let code = do_authorize(&app, &user_jwt, &client_id, &redirect_uri, None, None).await;

    // First exchange succeeds
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);

    // Second exchange with the same code must fail (invalid_grant)
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;
    assert_eq!(
        resp.status().as_u16(),
        400,
        "reused code must return 400 invalid_grant"
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "invalid_grant");
}

#[actix_rt::test]
async fn pkce_verification_failure() {
    // Providing the wrong code_verifier must return invalid_grant.
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;

    let correct_verifier = "correct-verifier-string-1234567890abcdefghi";
    let challenge = pkce_challenge(correct_verifier);

    let code = do_authorize(
        &app,
        &user_jwt,
        &client_id,
        &redirect_uri,
        None,
        Some(&challenge),
    )
    .await;

    // Use the wrong verifier
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        Some("wrong-verifier-that-does-not-match-at-all99"),
    )
    .await;

    assert_eq!(resp.status().as_u16(), 400);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "invalid_grant");
}

#[actix_rt::test]
async fn invalid_redirect_uri_rejected_at_authorize() {
    // An unregistered redirect_uri at the authorize step must produce an
    // error redirect (302 with error=invalid_request) rather than success.
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, _client_secret, _redirect_uri) = create_client(&app, &user_jwt).await;

    let bad_redirect = "https://evil.com/steal";
    let uri = format!(
        "/oauth2/authorize?response_type=code&client_id={client_id}&redirect_uri={bad_redirect}"
    );

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&uri)
        .insert_header(("Authorization", format!("Bearer {user_jwt}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    // Per RFC 6749 section 3.1.2.4: if the redirect_uri is invalid or
    // unregistered, the authorization server MUST NOT redirect and
    // SHOULD inform the resource owner of the error.
    assert_eq!(resp.status().as_u16(), 400);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "invalid_request");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap_or("")
            .contains("redirect_uri"),
        "error_description should mention redirect_uri"
    );
}

/// H-008 — a database error while looking the client up happens before the
/// client and its `redirect_uri` are validated: nothing may be redirected, and
/// the database's own text never leaves the server.
#[actix_rt::test]
async fn h008_a_client_lookup_failure_is_never_redirected() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);
    let (client_id, _secret, _redirect_uri) = create_client(&app, &user_jwt).await;

    // Make the stored row unreadable.
    db.query(
        "DEFINE FIELD OVERWRITE require_par ON TABLE oauth2_client TYPE any; \
         UPDATE oauth2_client SET require_par = 'h008-not-a-bool';",
    )
    .await
    .unwrap()
    .check()
    .unwrap();

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/oauth2/authorize?response_type=code&client_id={client_id}\
             &redirect_uri=https://evil.example/steal&state=s"
        ))
        .insert_header(("Authorization", format!("Bearer {user_jwt}")))
        .to_request();
    let resp = test::call_service(&app, req).await;

    let location = resp.headers().get("Location").cloned();
    assert!(location.is_none(), "redirected to {location:?}");
    assert_eq!(resp.status().as_u16(), 500);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "server_error");
    assert_eq!(
        body["error_description"],
        "the server could not complete the request"
    );
}

/// H-008 — after validation a `server_error` may be redirected, but it carries
/// a generic description, never the failing layer's text.
#[actix_rt::test]
async fn h008_a_redirected_server_error_carries_no_internal_text() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);
    let (client_id, _secret, redirect_uri) = create_client(&app, &user_jwt).await;

    // Refuse every new authorization code.
    db.query(
        "DEFINE FIELD OVERWRITE code_hash ON TABLE oauth2_auth_code TYPE string ASSERT false;",
    )
    .await
    .unwrap()
    .check()
    .unwrap();

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/oauth2/authorize?response_type=code&client_id={client_id}\
             &redirect_uri={redirect_uri}&state=s"
        ))
        .insert_header(("Authorization", format!("Bearer {user_jwt}")))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status().as_u16(), 302);
    let location = resp.headers().get("Location").unwrap().to_str().unwrap();
    let url = url::Url::parse(location).unwrap();
    assert!(location.starts_with(&redirect_uri), "{location}");
    let params: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(params["error"], "server_error");
    assert_eq!(
        params["error_description"],
        "the server could not complete the request"
    );
}

#[actix_rt::test]
async fn invalid_client_secret_rejected() {
    // Token exchange with a wrong client secret must return 401 invalid_client.
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, _correct_secret, redirect_uri) = create_client(&app, &user_jwt).await;
    let code = do_authorize(&app, &user_jwt, &client_id, &redirect_uri, None, None).await;

    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        "wrong-secret-value",
        &code,
        &redirect_uri,
        None,
    )
    .await;

    assert_eq!(resp.status().as_u16(), 401);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "invalid_client");
}

#[actix_rt::test]
async fn unsupported_response_type_rejected() {
    // response_type != "code" must produce an error redirect.
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, _secret, redirect_uri) = create_client(&app, &user_jwt).await;

    let uri = format!(
        "/oauth2/authorize?response_type=token&client_id={client_id}&redirect_uri={redirect_uri}"
    );
    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&uri)
        .insert_header(("Authorization", format!("Bearer {user_jwt}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 302);
    let location = resp.headers().get("Location").unwrap().to_str().unwrap();
    assert!(
        location.contains("error=unsupported_response_type"),
        "expected unsupported_response_type error, got: {location}"
    );
}

#[actix_rt::test]
async fn missing_code_returns_error() {
    // Token request without a code parameter must return 400 invalid_request.
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;

    // Send form without "code"
    let form = format!(
        "grant_type=authorization_code&redirect_uri={redirect_uri}\
         &client_id={client_id}&client_secret={client_secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "invalid_request");
}

#[actix_rt::test]
async fn unsupported_grant_type_returns_error() {
    // grant_type != "authorization_code" at the token endpoint must return 400.
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;

    let form = format!(
        "grant_type=implicit&code=fakecode&redirect_uri={redirect_uri}\
         &client_id={client_id}&client_secret={client_secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "unsupported_grant_type");
}

#[actix_rt::test]
async fn redirect_uri_mismatch_at_token_rejected() {
    // A redirect_uri in the token request that differs from the one used in
    // authorize must return 400 invalid_grant (RFC 6749 §4.1.3).
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;
    let code = do_authorize(&app, &user_jwt, &client_id, &redirect_uri, None, None).await;

    // Swap the redirect_uri in the token request
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        "https://different.example.com/callback",
        None,
    )
    .await;

    assert_eq!(resp.status().as_u16(), 400);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "invalid_grant");
}

#[actix_rt::test]
async fn state_parameter_echoed_in_redirect() {
    // The state parameter must be echoed back in the redirect Location.
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, _secret, redirect_uri) = create_client(&app, &user_jwt).await;

    let state_value = "csrf-token-xyz-789";
    let uri = format!(
        "/oauth2/authorize?response_type=code&client_id={client_id}\
         &redirect_uri={redirect_uri}&state={state_value}"
    );

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&uri)
        .insert_header(("Authorization", format!("Bearer {user_jwt}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 302);

    let location = resp.headers().get("Location").unwrap().to_str().unwrap();

    let url = url::Url::parse(location).unwrap();
    let returned_state = url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .expect("state not echoed in Location");

    assert_eq!(returned_state, state_value);
}

#[actix_rt::test]
async fn pkce_required_when_challenge_registered() {
    // If a code_challenge was registered, omitting code_verifier in the
    // token exchange must return invalid_grant.
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;

    let verifier = "a-valid-code-verifier-string-1234567890abcd";
    let challenge = pkce_challenge(verifier);

    let code = do_authorize(
        &app,
        &user_jwt,
        &client_id,
        &redirect_uri,
        None,
        Some(&challenge),
    )
    .await;

    // Omit code_verifier entirely
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None, // no verifier
    )
    .await;

    assert_eq!(resp.status().as_u16(), 400);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "invalid_grant");
}

// ===========================================================================
// T10.2 — Client Credentials Grant
// ===========================================================================

/// Helper: create an OAuth2 client with `client_credentials` grant type.
async fn create_cc_client(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    token: &str,
) -> (String, String) {
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/oauth2-clients")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "M2M Client",
            "redirect_uris": ["https://app.example.com/callback"],
            "grant_types": ["client_credentials"],
            "scopes": ["read:data", "write:data"]
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert_eq!(resp.status().as_u16(), 201);
    let body: serde_json::Value = test::read_body_json(resp).await;
    (
        body["client_id"].as_str().unwrap().to_string(),
        body["client_secret"].as_str().unwrap().to_string(),
    )
}

#[actix_rt::test]
async fn client_credentials_grant() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret) = create_cc_client(&app, &user_jwt).await;

    let form = format!(
        "grant_type=client_credentials\
         &client_id={client_id}&client_secret={client_secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(body["access_token"].is_string());
    assert_eq!(body["token_type"], "Bearer");
    // Client credentials should NOT return a refresh token
    assert!(
        body.get("refresh_token").is_none() || body["refresh_token"].is_null(),
        "client_credentials must not return refresh_token"
    );
    assert_eq!(body["scope"], "read:data write:data");
}

#[actix_rt::test]
async fn client_credentials_wrong_secret() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, _) = create_cc_client(&app, &user_jwt).await;

    let form = format!(
        "grant_type=client_credentials\
         &client_id={client_id}&client_secret=wrong-secret"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "invalid_client");
}

#[actix_rt::test]
async fn client_credentials_unauthorized_grant() {
    // Client registered for authorization_code only — client_credentials
    // must be rejected with unauthorized_client.
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    // create_client registers with grant_types: ["authorization_code"]
    let (client_id, client_secret, _) = create_client(&app, &user_jwt).await;

    let form = format!(
        "grant_type=client_credentials\
         &client_id={client_id}&client_secret={client_secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "unauthorized_client");
}

// ===========================================================================
// T10.2 — Refresh Token Grant
// ===========================================================================

#[actix_rt::test]
async fn refresh_token_grant() {
    // Full flow: auth_code → tokens → use refresh_token → new tokens
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;

    // Step 1: authorize + exchange code
    let code = do_authorize(&app, &user_jwt, &client_id, &redirect_uri, None, None).await;
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    let refresh_token = body["refresh_token"].as_str().unwrap();

    // Step 2: use refresh token to get new tokens
    let form = format!(
        "grant_type=refresh_token&refresh_token={refresh_token}\
         &client_id={client_id}&client_secret={client_secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(body["access_token"].is_string());
    assert!(body["refresh_token"].is_string());
    // New refresh token must differ from the old one (rotation)
    assert_ne!(
        body["refresh_token"].as_str().unwrap(),
        refresh_token,
        "refresh token must be rotated"
    );
}

/// TA-64 (R-13): neither the code exchange nor a refresh puts a self-chosen name
/// that reads as an address into the ID token.
#[actix_rt::test]
async fn ta_64_the_id_token_omits_a_chosen_name_that_reads_as_an_address() {
    use axiam_core::models::user::UpdateUser;
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    SurrealUserRepository::new(db.clone())
        .update(
            tenant_id,
            user_id,
            UpdateUser {
                username: Some("ceo@bank.example".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);
    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;

    let claims = |body: &serde_json::Value| -> serde_json::Value {
        let token = body["id_token"].as_str().expect("an id_token");
        let payload = token.split('.').nth(1).unwrap();
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
    };
    let uri = format!(
        "/oauth2/authorize?response_type=code&client_id={client_id}\
         &redirect_uri={redirect_uri}&scope=openid%20profile"
    );
    let resp = test::call_service(
        &app,
        test::TestRequest::get()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&uri)
            .insert_header(("Authorization", format!("Bearer {user_jwt}")))
            .to_request(),
    )
    .await;
    let location = resp.headers().get("Location").unwrap().to_str().unwrap();
    let code = url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("a code");
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    let issued = claims(&body);
    assert_eq!(issued["sub"], user_id.to_string());
    assert!(issued.get("preferred_username").is_none(), "{issued}");

    let form = format!(
        "grant_type=refresh_token&refresh_token={}\
         &client_id={client_id}&client_secret={client_secret}",
        body["refresh_token"].as_str().unwrap()
    );
    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
            .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
            .set_payload(form)
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    if body.get("id_token").is_some() {
        assert!(claims(&body).get("preferred_username").is_none());
    }
}

/// **F4 P23W1-01.** Locking a user revokes no credential, so the refresh grant
/// re-reads the account, as the session refresh path does: a suspended
/// account's refresh token mints nothing, is not consumed by the refusal, and
/// works again once the account is reactivated. Before the review it kept
/// rotating — each rotation stamping a fresh `expires_at` — for as long as the
/// relying party kept refreshing.
#[actix_rt::test]
async fn p23w1_01_a_suspended_accounts_refresh_token_mints_nothing_until_reactivated() {
    use axiam_core::models::user::{UpdateUser, UserStatus};

    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;
    let code = do_authorize(&app, &user_jwt, &client_id, &redirect_uri, None, None).await;
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    let refresh_token = body["refresh_token"].as_str().unwrap().to_owned();

    let set_status = |status: UserStatus| {
        let repo = SurrealUserRepository::new(db.clone());
        async move {
            repo.update(
                tenant_id,
                user_id,
                UpdateUser {
                    status: Some(status),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        }
    };
    let refresh = |token: String| {
        let form = format!(
            "grant_type=refresh_token&refresh_token={token}\
             &client_id={client_id}&client_secret={client_secret}"
        );
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
            .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
            .set_payload(form)
            .to_request()
    };

    for status in [UserStatus::Locked, UserStatus::Inactive] {
        set_status(status.clone()).await;
        let resp = test::call_service(&app, refresh(refresh_token.clone())).await;
        assert_eq!(resp.status().as_u16(), 400, "{status:?}");
        let body: serde_json::Value = test::read_body_json(resp).await;
        assert_eq!(body["error"], "invalid_grant", "{status:?}: {body}");
        assert!(body.get("access_token").is_none(), "{status:?}");
    }

    set_status(UserStatus::Active).await;
    let resp = test::call_service(&app, refresh(refresh_token.clone())).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "the refusal consumed nothing: a reactivated account's grant still works"
    );
}

/// **#520, P23W1-12.** UserInfo and introspection re-read the account. A
/// suspended (locked or inactive) user's access token is answered `401` at
/// UserInfo, on GET and on POST, and introspection reports both that access
/// token and the user's refresh token `active: false` — before the fix the
/// three answered as if nothing had happened until `exp`. A pending account
/// is not suspended (every federated account is pending for life), and a
/// reactivated one is answered exactly as before: nothing was revoked.
#[actix_rt::test]
async fn p23w1_12_userinfo_and_introspection_answer_for_a_suspended_account() {
    use axiam_core::models::user::{UpdateUser, UserStatus};

    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    // SA-41: introspection reports a token inactive once the session its `jti`
    // names is gone, so the signed-in user needs a session row, as in production.
    let (_session_id, user_jwt) = signed_in_session(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;
    let code = do_authorize(&app, &user_jwt, &client_id, &redirect_uri, None, None).await;
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    let access_token = body["access_token"].as_str().unwrap().to_owned();
    let refresh_token = body["refresh_token"].as_str().unwrap().to_owned();

    let set_status = |status: UserStatus| {
        let repo = SurrealUserRepository::new(db.clone());
        async move {
            repo.update(
                tenant_id,
                user_id,
                UpdateUser {
                    status: Some(status),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        }
    };
    let introspect = |token: &str| {
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/introspect?tenant_id={tenant_id}"))
            .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
            .set_payload(format!(
                "token={token}&client_id={client_id}&client_secret={client_secret}"
            ))
            .to_request()
    };
    let userinfo_get = || {
        test::TestRequest::get()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/oauth2/userinfo")
            .insert_header(("Authorization", format!("Bearer {user_jwt}")))
            .to_request()
    };
    let userinfo_post = || {
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/oauth2/userinfo")
            .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
            .set_payload(format!("access_token={user_jwt}"))
            .to_request()
    };

    // `expect_active` is what an acting account is answered: a 200 at
    // UserInfo and `active: true` for both tokens.
    for (status, expect_active) in [
        (UserStatus::Active, true),
        (UserStatus::Locked, false),
        (UserStatus::Inactive, false),
        (UserStatus::PendingVerification, true),
        (UserStatus::Active, true),
    ] {
        set_status(status.clone()).await;
        for (what, token) in [("access", &access_token), ("refresh", &refresh_token)] {
            let resp = test::call_service(&app, introspect(token)).await;
            assert_eq!(resp.status().as_u16(), 200, "{status:?} {what}");
            let body: serde_json::Value = test::read_body_json(resp).await;
            assert_eq!(body["active"], expect_active, "{status:?} {what}: {body}");
            if !expect_active {
                assert!(body["sub"].is_null(), "{status:?} {what}: {body}");
            }
        }
        for (method, req) in [("GET", userinfo_get()), ("POST", userinfo_post())] {
            let resp = test::call_service(&app, req).await;
            let want = if expect_active { 200 } else { 401 };
            assert_eq!(resp.status().as_u16(), want, "{status:?} UserInfo {method}");
        }
    }
}

/// **#520, P23W1-13.** Narrowing a client's registered scopes narrows the
/// grants it already holds. A grant for `openid profile` is made; an
/// administrator then removes `profile` from the registration
/// (`PUT /api/v1/oauth2-clients/{id}`; an RFC 7592 `PUT` writes the same
/// column). The next refresh mints an access token carrying only `openid`, says
/// so in `scope`, and rotates to a refresh token holding only `openid` — so
/// putting `profile` back on the registration does not restore it to the grant.
/// Before the fix the refresh copied the wider list forward on every rotation.
#[actix_rt::test]
async fn p23w1_13_narrowing_a_clients_scopes_narrows_its_refresh_tokens() {
    use axiam_core::repository::OAuth2ClientRepository;
    use axiam_db::repository::SurrealOAuth2ClientRepository;

    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;
    let client_row_id = SurrealOAuth2ClientRepository::new(db.clone())
        .get_by_client_id(tenant_id, &client_id)
        .await
        .unwrap()
        .id;

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/oauth2/authorize?response_type=code&client_id={client_id}\
             &redirect_uri={redirect_uri}&scope=openid%20profile"
        ))
        .insert_header(("Authorization", format!("Bearer {user_jwt}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 302);
    let location = resp.headers().get("Location").unwrap().to_str().unwrap();
    let code = url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("a code");
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["scope"], "openid profile");
    let mut refresh_token = body["refresh_token"].as_str().unwrap().to_owned();

    let set_scopes = |scopes: serde_json::Value| {
        test::TestRequest::put()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/api/v1/oauth2-clients/{client_row_id}"))
            .insert_header(("Authorization", format!("Bearer {user_jwt}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .set_json(serde_json::json!({ "scopes": scopes }))
            .to_request()
    };
    let refresh = |token: &str| {
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
            .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
            .set_payload(format!(
                "grant_type=refresh_token&refresh_token={token}\
                 &client_id={client_id}&client_secret={client_secret}"
            ))
            .to_request()
    };
    let access_scope = |jwt: &str| -> serde_json::Value {
        let payload = jwt.split('.').nth(1).unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        claims["scope"].clone()
    };

    let resp = test::call_service(&app, set_scopes(serde_json::json!(["openid"]))).await;
    assert_eq!(resp.status().as_u16(), 200, "narrow the registration");

    let resp = test::call_service(&app, refresh(&refresh_token)).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["scope"], "openid", "{body}");
    assert_eq!(
        access_scope(body["access_token"].as_str().unwrap()),
        "openid"
    );
    refresh_token = body["refresh_token"].as_str().unwrap().to_owned();

    // The rotated token holds the narrowed grant: widening the registration
    // again gives the grant nothing back.
    let resp = test::call_service(&app, set_scopes(serde_json::json!(["openid", "profile"]))).await;
    assert_eq!(resp.status().as_u16(), 200, "widen the registration again");
    let resp = test::call_service(&app, refresh(&refresh_token)).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["scope"], "openid", "{body}");
    assert_eq!(
        access_scope(body["access_token"].as_str().unwrap()),
        "openid"
    );
}

/// **T-254, invariant 4.** After rotation, a `standard` client's old refresh
/// token is gone: a second presentation is refused, and the refusal says the
/// token was consumed.
///
/// This test asserted exactly that before 065f37c. Between 065f37c and the
/// T-254 decision it asserted the opposite — rotation *superseded*, leaving
/// the predecessor redeemable for sixty seconds — because FAPI 2.0 Security
/// Profile §5.3.2.1-9 requires that window and AXIAM applied it to every
/// profile. The maintainer's decision of 2026-09-12 confines the window to the
/// profile that requires it, and that sender-constrains every token so a
/// replay inside it needs the client's private key as well. On `standard` a
/// refresh token is a bearer credential, and it is back to being single-use.
///
/// The FAPI half of the decision — the window still exists for a `fapi2`
/// client, still on the grace clock, and a replay inside it is accepted — is
/// asserted in `axiam-oauth2`'s `tests/token_service.rs`
/// (`t254_a_fapi2_rotation_supersedes_on_the_grace_clock`,
/// `t254_a_replay_inside_the_fapi_grace_is_accepted_and_marked`), because a
/// `fapi2` client authenticates by certificate and this in-process harness has
/// no TLS listener — the same reason
/// `p2_a_fapi_client_sending_none_of_them_is_unaffected` below is exercised at
/// the gates rather than over HTTP.
#[actix_rt::test]
async fn refresh_token_rotation_retires_old_on_a_standard_client() {
    use axiam_auth::token::hash_refresh_token;
    use axiam_core::repository::RefreshTokenRepository;
    use axiam_db::repository::SurrealRefreshTokenRepository;

    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;

    let code = do_authorize(&app, &user_jwt, &client_id, &redirect_uri, None, None).await;
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;
    let body: serde_json::Value = test::read_body_json(resp).await;
    let old_refresh = body["refresh_token"].as_str().unwrap().to_string();

    // Use old refresh token (succeeds, rotates)
    let form = format!(
        "grant_type=refresh_token&refresh_token={old_refresh}\
         &client_id={client_id}&client_secret={client_secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    // Try the old refresh token again — on `standard` there is no window to
    // accept it in.
    let form = format!(
        "grant_type=refresh_token&refresh_token={old_refresh}\
         &client_id={client_id}&client_secret={client_secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        400,
        "a rotated refresh token must not redeem twice on the standard profile"
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "invalid_grant");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap_or_default()
            .contains("already consumed"),
        "the refusal must name the reason — a rotated token was presented \
         again — rather than the generic stale-credential wording; got {:?}",
        body["error_description"]
    );

    // And the row itself: revoked, and stamped as *rotated* rather than
    // merely revoked. That stamp is what lets the refusal above be recognised
    // as a replay instead of an ordinary expired credential.
    let repo = SurrealRefreshTokenRepository::new(db.clone());
    let hash = hash_refresh_token(&old_refresh);
    assert!(
        repo.get_by_token_hash(tenant_id, &hash).await.is_err(),
        "the predecessor must not be readable on the live path any more"
    );
    let rotated = repo
        .find_rotated(tenant_id, &hash)
        .await
        .expect("the lookup succeeds")
        .expect("the row is still there and says it was rotated");
    assert!(
        rotated.revoked,
        "a standard client's predecessor is revoked"
    );
    assert!(
        rotated.rotated_at.is_some(),
        "rotation stamps rotated_at on both lanes — it is what tells a replay \
         from a credential revoked at logout"
    );
}

/// **T-254.** The refused replay above is not silent: it reaches the audit log
/// under its own action in the `oauth2.*` family, naming the client, the
/// profile that decided the refusal, and never the token.
///
/// The other half of the record — the counter on the session the token
/// belonged to — needs a session, and the grant this harness drives has none:
/// `mint_token` issues an access token directly rather than signing in, so the
/// authorization code carries no `sid` to propagate. That half is asserted
/// where each of its links lives: that the token endpoint asks for the right
/// marker with the right arguments in `axiam-oauth2`'s
/// `tests/token_service.rs` (`t254_a_replay_…_is_…_and_marked`), and that the
/// write itself is atomic, additive and outcome-separated in
/// `axiam-db`'s `session.rs` tests
/// (`mark_refresh_replay_counts_each_outcome_separately`).
#[actix_rt::test]
async fn a_refused_refresh_replay_is_audited() {
    use axiam_core::repository::{AuditLogFilter, AuditLogRepository, Pagination};
    use axiam_db::repository::SurrealAuditLogRepository;

    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;
    let code = do_authorize(&app, &user_jwt, &client_id, &redirect_uri, None, None).await;
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;
    let body: serde_json::Value = test::read_body_json(resp).await;
    let old_refresh = body["refresh_token"].as_str().unwrap().to_string();

    let refresh_once = || {
        let form = format!(
            "grant_type=refresh_token&refresh_token={old_refresh}\
             &client_id={client_id}&client_secret={client_secret}"
        );
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
            .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
            .set_payload(form)
            .to_request()
    };
    assert_eq!(
        test::call_service(&app, refresh_once())
            .await
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        test::call_service(&app, refresh_once())
            .await
            .status()
            .as_u16(),
        400
    );

    let entries = SurrealAuditLogRepository::new(db.clone())
        .list(
            tenant_id,
            AuditLogFilter {
                action: Some(axiam_oauth2::token::REFRESH_REPLAY_AUDIT_ACTION.into()),
                ..Default::default()
            },
            Pagination::default(),
        )
        .await
        .expect("audit log read back");
    assert_eq!(entries.items.len(), 1, "one replay, one audit row");
    let entry = &entries.items[0];
    assert_eq!(
        entry.outcome,
        axiam_core::models::audit::AuditOutcome::Failure
    );
    assert_eq!(entry.metadata["disposition"], "refused");
    assert_eq!(entry.metadata["client_id"], client_id);
    assert_eq!(entry.metadata["client_profile"], "standard");
    assert!(
        !serde_json::to_string(&entry.metadata)
            .unwrap()
            .contains(&old_refresh),
        "the token value must never reach the audit log"
    );
}

// ===========================================================================
// G-C (#818) — a refused refresh-token replay revokes its session
// ===========================================================================

/// One refresh-grant request; the status and the decoded body.
async fn refresh_with(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    tenant_id: Uuid,
    client_id: &str,
    client_secret: &str,
    refresh_token: &str,
) -> (u16, serde_json::Value) {
    let form = format!(
        "grant_type=refresh_token&refresh_token={refresh_token}\
         &client_id={client_id}&client_secret={client_secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(app, req).await;
    let status = resp.status().as_u16();
    let body: serde_json::Value = test::read_body_json(resp).await;
    (status, body)
}

/// A real session row for `user_id` and an access token that arrives as it
/// (`jti` = session id, the D-15 convention the authorize handler reads), so
/// the code — and every refresh token minted from it — names the session.
async fn signed_in_session(
    db: &Surreal<TestDb>,
    auth: &AuthConfig,
    user_id: Uuid,
    tenant_id: Uuid,
    org_id: Uuid,
) -> (Uuid, String) {
    use axiam_core::models::session::{Amr, CreateSession};
    use axiam_core::repository::SessionRepository;
    use axiam_db::repository::SurrealSessionRepository;

    let session = SurrealSessionRepository::new(db.clone())
        .create(CreateSession {
            tenant_id,
            user_id,
            token_hash: Uuid::new_v4().to_string(),
            ip_address: None,
            user_agent: None,
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            authenticated_at: chrono::Utc::now(),
            amr: vec![Amr::Pwd],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .expect("session");
    let jwt = issue_access_token(
        user_id,
        tenant_id,
        org_id,
        &[],
        auth,
        session.id.to_string(),
        axiam_auth::token::AUD_USER,
    )
    .unwrap();
    (session.id, jwt)
}

/// **G-C, end to end, on the default policy.** A `standard` client's refresh
/// token is rotated, and the rotated predecessor is replayed. The replay is
/// refused with `invalid_grant` as before, and now:
///
/// - the session the token names is gone, and the revocation feed lists it;
/// - the successor the first rotation issued — what an attacker who won the
///   race would hold — is refused too;
/// - a refresh token of **another** session of the same user and client keeps
///   working;
/// - the audit row says `response: "revoked_session"` and carries no token.
///
/// The token service is rebuilt over a session repository with the feed on
/// (`AppState::for_test` leaves it off) and the settings-backed policy, which
/// is what `axiam-server`'s composition root wires.
#[actix_rt::test]
async fn g_c_a_refused_refresh_replay_revokes_its_session_end_to_end() {
    use axiam_core::repository::{
        AuditLogFilter, AuditLogRepository, Pagination, SessionRepository,
    };
    use axiam_db::repository::{
        SurrealAuditLogRepository, SurrealAuthorizationCodeRepository,
        SurrealOAuth2ClientRepository, SurrealRefreshTokenRepository,
        SurrealServiceAccountRepository, SurrealSessionRepository, SurrealSettingsRepository,
    };

    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let (replayed_session, jwt_a) = signed_in_session(&db, &auth, user_id, tenant_id, org_id).await;
    let (other_session, jwt_b) = signed_in_session(&db, &auth, user_id, tenant_id, org_id).await;

    let mut state = AppState::for_test(db.clone(), auth.clone());
    let feed_sessions = SurrealSessionRepository::new(db.clone())
        .with_revocation_feed(chrono::Duration::seconds(900));
    state.oauth2.token_service = axiam_oauth2::token::TokenService::new(
        SurrealOAuth2ClientRepository::new(db.clone()),
        SurrealServiceAccountRepository::new(db.clone()),
        SurrealAuthorizationCodeRepository::new(db.clone()),
        SurrealTenantRepository::new(db.clone()),
        SurrealRefreshTokenRepository::new(db.clone()),
        SurrealUserRepository::new(db.clone()),
        feed_sessions,
        SurrealAuditLogRepository::new(db.clone()),
        auth.clone(),
        2_592_000,
        Arc::new(axiam_oauth2::mtls::InventoryCertificateLookup::new(
            axiam_db::SurrealCertificateRepository::new(db.clone()),
            axiam_db::SurrealCaCertificateRepository::new(db.clone()),
        )),
    )
    .with_refresh_reuse_policy(Arc::new(
        axiam_api_rest::scope_policy::SettingsScopePolicy::new(
            SurrealTenantRepository::new(db.clone()),
            SurrealSettingsRepository::new(db.clone()),
            Arc::new(Default::default()),
        ),
    ));
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(auth.clone()))
            .app_data(web::Data::new(state))
            .app_data(web::Data::new(
                Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
            ))
            .configure(|cfg| {
                axiam_api_rest::register_api_v1_routes_with::<TestDb>(
                    cfg,
                    &permissive_rate_limits(),
                    axiam_api_rest::RouteOptions {
                        revocation_feed_enabled: true,
                        ..axiam_api_rest::RouteOptions::default()
                    },
                )
            }),
    )
    .await;

    let (client_id, client_secret, redirect_uri) = create_client(&app, &jwt_a).await;
    let grant = |jwt: String| {
        let (client_id, client_secret, redirect_uri) = (
            client_id.clone(),
            client_secret.clone(),
            redirect_uri.clone(),
        );
        let app = &app;
        async move {
            let code = do_authorize(app, &jwt, &client_id, &redirect_uri, None, None).await;
            let resp = do_token_exchange(
                app,
                tenant_id,
                &client_id,
                &client_secret,
                &code,
                &redirect_uri,
                None,
            )
            .await;
            assert_eq!(resp.status().as_u16(), 200, "the code exchange succeeds");
            let body: serde_json::Value = test::read_body_json(resp).await;
            body["refresh_token"]
                .as_str()
                .expect("a refresh token is issued")
                .to_owned()
        }
    };
    let predecessor = grant(jwt_a).await;
    let other_device = grant(jwt_b).await;

    let (status, body) =
        refresh_with(&app, tenant_id, &client_id, &client_secret, &predecessor).await;
    assert_eq!(status, 200, "the honest first rotation succeeds");
    let successor = body["refresh_token"]
        .as_str()
        .expect("rotation issues a successor")
        .to_owned();

    // The replay: refused exactly as before.
    let (status, body) =
        refresh_with(&app, tenant_id, &client_id, &client_secret, &predecessor).await;
    assert_eq!(status, 400, "a replay is refused");
    assert_eq!(
        body["error"], "invalid_grant",
        "and refused as invalid_grant"
    );

    // The session it named is gone, and the feed says so.
    let sessions = SurrealSessionRepository::new(db.clone());
    assert!(
        sessions
            .get_by_id(tenant_id, replayed_session)
            .await
            .is_err(),
        "the replayed token's session is invalidated"
    );
    let feed = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/oauth2/revocations")
            .to_request(),
    )
    .await;
    assert_eq!(feed.status().as_u16(), 200);
    let feed: serde_json::Value = test::read_body_json(feed).await;
    let revoked: Vec<&str> = feed["revoked"]
        .as_array()
        .expect("an array")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert!(
        revoked.contains(&axiam_core::revocation_feed::revocation_hash(replayed_session).as_str()),
        "the revocation feed lists the replayed session"
    );
    assert!(
        !revoked.contains(&axiam_core::revocation_feed::revocation_hash(other_session).as_str()),
        "and not the other one"
    );

    // The successor — the token an attacker who won the race would hold — is
    // refused, and its presentation is a stale credential, not a replay.
    let (status, body) =
        refresh_with(&app, tenant_id, &client_id, &client_secret, &successor).await;
    assert_eq!(
        status, 400,
        "the session's other refresh tokens are revoked"
    );
    assert_eq!(body["error"], "invalid_grant");

    // Another session of the same user and client is untouched.
    let (status, _) =
        refresh_with(&app, tenant_id, &client_id, &client_secret, &other_device).await;
    assert_eq!(
        status, 200,
        "a refresh token of another session keeps working"
    );
    sessions
        .get_by_id(tenant_id, other_session)
        .await
        .expect("the other session is untouched");

    let entries = SurrealAuditLogRepository::new(db.clone())
        .list(
            tenant_id,
            AuditLogFilter {
                action: Some(axiam_oauth2::token::REFRESH_REPLAY_AUDIT_ACTION.into()),
                ..Default::default()
            },
            Pagination::default(),
        )
        .await
        .expect("audit log read back");
    assert_eq!(entries.items.len(), 1, "one replay, one audit row");
    let entry = &entries.items[0];
    assert_eq!(entry.metadata["disposition"], "refused");
    assert_eq!(entry.metadata["response"], "revoked_session");
    let rendered = serde_json::to_string(&entry.metadata).unwrap();
    for token in [&predecessor, &successor, &other_device] {
        assert!(
            !rendered.contains(token.as_str()),
            "no refresh token value may reach the audit log"
        );
    }
}

/// **D-N39 (#839, F4-R12-01) — RP-initiated logout ends the session's
/// refresh tokens.** An authorization-code grant's refresh token names the
/// session it was authorized from, and every rotation copies it; logging that
/// session out with a signed `id_token_hint` now revokes the current token of
/// the chain, which before kept rotating with a dead `sid`. Presenting it is a
/// stale credential (no replay row), and another session of the same user and
/// client is untouched.
#[actix_rt::test]
async fn d_n39_rp_logout_revokes_the_code_grants_refresh_token() {
    use axiam_core::repository::{AuditLogFilter, AuditLogRepository, Pagination};
    use axiam_db::repository::SurrealAuditLogRepository;

    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let (logged_out, jwt_a) = signed_in_session(&db, &auth, user_id, tenant_id, org_id).await;
    let (_kept, jwt_b) = signed_in_session(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &jwt_a).await;
    let mut refresh_of = Vec::new();
    for jwt in [&jwt_a, &jwt_b] {
        let code = do_authorize(&app, jwt, &client_id, &redirect_uri, None, None).await;
        let resp = do_token_exchange(
            &app,
            tenant_id,
            &client_id,
            &client_secret,
            &code,
            &redirect_uri,
            None,
        )
        .await;
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = test::read_body_json(resp).await;
        refresh_of.push(body["refresh_token"].as_str().unwrap().to_owned());
    }
    // One honest rotation, so the token logout must reach is a successor that
    // inherited the session id rather than the one the code exchange minted.
    let (status, body) =
        refresh_with(&app, tenant_id, &client_id, &client_secret, &refresh_of[0]).await;
    assert_eq!(status, 200, "{body}");
    let current = body["refresh_token"].as_str().unwrap().to_owned();

    let hint = axiam_auth::token::issue_id_token(
        user_id,
        &client_id,
        None,
        None,
        &["openid".to_string()],
        &auth,
        Some(logged_out),
        &axiam_auth::token::IdTokenEvidence::NONE,
        None,
    )
    .unwrap();
    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/oauth2/end_session?tenant_id={tenant_id}&id_token_hint={hint}"
        ))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 302);

    let (status, body) = refresh_with(&app, tenant_id, &client_id, &client_secret, &current).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant")),
        "the logged-out session's refresh token is revoked: {body}"
    );
    assert!(body.get("access_token").is_none(), "nothing is minted");

    let (status, body) =
        refresh_with(&app, tenant_id, &client_id, &client_secret, &refresh_of[1]).await;
    assert_eq!(status, 200, "another session keeps its grant: {body}");

    let replays = SurrealAuditLogRepository::new(db.clone())
        .list(
            tenant_id,
            AuditLogFilter {
                action: Some(axiam_oauth2::token::REFRESH_REPLAY_AUDIT_ACTION.into()),
                ..Default::default()
            },
            Pagination::default(),
        )
        .await
        .unwrap();
    assert!(
        replays.items.is_empty(),
        "a token revoked at logout is not a replay"
    );
}

/// **G-C, the escape hatch.** An organization on
/// `oauth2.refresh_reuse_response = refuse` gets the 1.1.x behaviour through
/// the real settings wiring: the replay is refused and audited
/// (`response: "refused"`), and the successor and the session survive.
#[actix_rt::test]
async fn g_c_an_organization_on_refuse_keeps_the_previous_behaviour_end_to_end() {
    use axiam_core::models::settings::{RefreshReuseResponse, SetOrgSettings, system_defaults};
    use axiam_core::repository::{
        AuditLogFilter, AuditLogRepository, Pagination, SessionRepository, SettingsRepository,
    };
    use axiam_db::repository::{
        SurrealAuditLogRepository, SurrealSessionRepository, SurrealSettingsRepository,
    };

    let (db, org_id, tenant_id) = setup_db().await;
    SurrealSettingsRepository::new(db.clone())
        .set_org_settings(
            org_id,
            SetOrgSettings {
                refresh_reuse_response: RefreshReuseResponse::Refuse,
                ..system_defaults()
            },
        )
        .await
        .expect("org settings");
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let (session_id, jwt) = signed_in_session(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &jwt).await;
    let code = do_authorize(&app, &jwt, &client_id, &redirect_uri, None, None).await;
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;
    let body: serde_json::Value = test::read_body_json(resp).await;
    let predecessor = body["refresh_token"].as_str().unwrap().to_owned();

    let (status, body) =
        refresh_with(&app, tenant_id, &client_id, &client_secret, &predecessor).await;
    assert_eq!(status, 200);
    let successor = body["refresh_token"].as_str().unwrap().to_owned();

    let (status, body) =
        refresh_with(&app, tenant_id, &client_id, &client_secret, &predecessor).await;
    assert_eq!(status, 400, "the replay is refused under either policy");
    assert_eq!(body["error"], "invalid_grant");

    SurrealSessionRepository::new(db.clone())
        .get_by_id(tenant_id, session_id)
        .await
        .expect("under `refuse` the session survives the replay");
    let (status, _) = refresh_with(&app, tenant_id, &client_id, &client_secret, &successor).await;
    assert_eq!(status, 200, "under `refuse` the successor keeps working");

    let entries = SurrealAuditLogRepository::new(db.clone())
        .list(
            tenant_id,
            AuditLogFilter {
                action: Some(axiam_oauth2::token::REFRESH_REPLAY_AUDIT_ACTION.into()),
                ..Default::default()
            },
            Pagination::default(),
        )
        .await
        .expect("audit log read back");
    assert_eq!(entries.items.len(), 1);
    assert_eq!(entries.items[0].metadata["disposition"], "refused");
    assert_eq!(entries.items[0].metadata["response"], "refused");
}

// ===========================================================================
// T10.2 — Token Revocation (RFC 7009)
// ===========================================================================

#[actix_rt::test]
async fn revoke_refresh_token() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;

    // Get a refresh token via auth_code flow
    let code = do_authorize(&app, &user_jwt, &client_id, &redirect_uri, None, None).await;
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;
    let body: serde_json::Value = test::read_body_json(resp).await;
    let refresh_token = body["refresh_token"].as_str().unwrap();

    // Revoke it
    let form = format!(
        "token={refresh_token}&token_type_hint=refresh_token\
         &client_id={client_id}&client_secret={client_secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/revoke?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    // Try using the revoked refresh token
    let form = format!(
        "grant_type=refresh_token&refresh_token={refresh_token}\
         &client_id={client_id}&client_secret={client_secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "invalid_grant");
}

#[actix_rt::test]
async fn revoke_unknown_token_returns_200() {
    // Per RFC 7009, revoking an unknown token must still return 200.
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, _) = create_client(&app, &user_jwt).await;

    let form = format!(
        "token=nonexistent-token-value\
         &client_id={client_id}&client_secret={client_secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/revoke?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
}

// ===========================================================================
// T10.2 — Token Introspection (RFC 7662)
// ===========================================================================

#[actix_rt::test]
async fn introspect_active_access_token() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    // SA-41: introspection reports a token inactive once the session its `jti`
    // names is gone, so the signed-in user needs a session row, as in production.
    let (_session_id, user_jwt) = signed_in_session(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;

    // Get an access token via auth_code flow
    let code = do_authorize(&app, &user_jwt, &client_id, &redirect_uri, None, None).await;
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;
    let body: serde_json::Value = test::read_body_json(resp).await;
    let access_token = body["access_token"].as_str().unwrap();

    // Introspect it
    let form = format!(
        "token={access_token}&token_type_hint=access_token\
         &client_id={client_id}&client_secret={client_secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/introspect?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["active"], true);
    assert_eq!(body["token_type"], "Bearer");
    assert!(body["sub"].is_string());
    assert!(body["exp"].is_number());
    assert!(body["iat"].is_number());
}

#[actix_rt::test]
async fn introspect_unknown_token_returns_inactive() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, _) = create_client(&app, &user_jwt).await;

    let form = format!(
        "token=totally-bogus-token-value\
         &client_id={client_id}&client_secret={client_secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/introspect?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["active"], false);
}

#[actix_rt::test]
async fn introspect_requires_client_auth() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, _, _) = create_client(&app, &user_jwt).await;

    let form = format!(
        "token=some-token\
         &client_id={client_id}&client_secret=wrong-secret"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/introspect?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "invalid_client");
}

#[actix_rt::test]
async fn introspect_revoked_refresh_token() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;

    // Get refresh token
    let code = do_authorize(&app, &user_jwt, &client_id, &redirect_uri, None, None).await;
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;
    let body: serde_json::Value = test::read_body_json(resp).await;
    let refresh_token = body["refresh_token"].as_str().unwrap();

    // Revoke it
    let form = format!(
        "token={refresh_token}\
         &client_id={client_id}&client_secret={client_secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/revoke?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    test::call_service(&app, req).await;

    // Introspect the revoked token — must be inactive
    let form = format!(
        "token={refresh_token}\
         &client_id={client_id}&client_secret={client_secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/introspect?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["active"], false);
}

// ===========================================================================
// T10.3 — OpenID Connect
// ===========================================================================

#[actix_rt::test]
async fn oidc_discovery_document() {
    let (db, _org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let _user_id = create_admin_user(&db, tenant_id).await;
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/.well-known/openid-configuration")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["issuer"], "https://localhost");
    assert!(body["authorization_endpoint"].is_string());
    assert!(body["token_endpoint"].is_string());
    assert!(body["userinfo_endpoint"].is_string());
    assert!(body["jwks_uri"].is_string());
    let scopes = body["scopes_supported"].as_array().unwrap();
    assert!(
        scopes.iter().any(|s| s == "openid"),
        "scopes_supported must include openid"
    );
    let algs = body["id_token_signing_alg_values_supported"]
        .as_array()
        .unwrap();
    assert!(
        algs.iter().any(|a| a == "EdDSA"),
        "must advertise EdDSA signing"
    );
}

#[actix_rt::test]
async fn oidc_jwks_endpoint() {
    let (db, _org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let _user_id = create_admin_user(&db, tenant_id).await;
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/oauth2/jwks")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    let keys = body["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["kty"], "OKP");
    assert_eq!(keys[0]["crv"], "Ed25519");
    assert_eq!(keys[0]["alg"], "EdDSA");
    assert_eq!(keys[0]["use"], "sig");
    assert!(keys[0]["x"].is_string());
    assert!(keys[0]["kid"].is_string());
}

/// S1 gate B F7: a failure answers the generic description; what failed is for
/// the log.
#[actix_rt::test]
async fn oidc_jwks_failure_says_nothing_internal() {
    let (db, _org_id, _tenant_id) = setup_db().await;
    let mut auth = test_auth_config();
    auth.jwt_public_key_pem = "not a key".into();
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/oauth2/jwks")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 500);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "server_error");
    assert_eq!(
        body["error_description"],
        axiam_oauth2::error::SERVER_ERROR_DESCRIPTION
    );
}

#[actix_rt::test]
async fn oidc_userinfo_returns_sub() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/oauth2/userinfo")
        .insert_header(("Authorization", format!("Bearer {user_jwt}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["sub"], user_id.to_string());
    assert_eq!(body["tenant_id"], tenant_id.to_string());
    assert_eq!(body["org_id"], org_id.to_string());
}

#[actix_rt::test]
async fn oidc_userinfo_requires_auth() {
    let (db, _org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let _user_id = create_admin_user(&db, tenant_id).await;
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/oauth2/userinfo")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

#[actix_rt::test]
async fn oidc_userinfo_with_email_scope() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let scopes = vec!["openid".to_owned(), "email".to_owned()];
    let user_jwt = issue_access_token(
        user_id,
        tenant_id,
        org_id,
        &scopes,
        &auth,
        uuid::Uuid::new_v4().to_string(),
        axiam_auth::token::AUD_USER,
    )
    .unwrap();
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/oauth2/userinfo")
        .insert_header(("Authorization", format!("Bearer {user_jwt}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["sub"], user_id.to_string());
    assert_eq!(body["email"], "admin@example.com");
}

#[actix_rt::test]
async fn oidc_userinfo_with_profile_scope() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let scopes = vec!["openid".to_owned(), "profile".to_owned()];
    let user_jwt = issue_access_token(
        user_id,
        tenant_id,
        org_id,
        &scopes,
        &auth,
        uuid::Uuid::new_v4().to_string(),
        axiam_auth::token::AUD_USER,
    )
    .unwrap();
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/oauth2/userinfo")
        .insert_header(("Authorization", format!("Bearer {user_jwt}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["sub"], user_id.to_string());
    assert_eq!(body["preferred_username"], "admin");
}

#[actix_rt::test]
async fn oidc_id_token_in_auth_code_flow() {
    // When `openid` scope is requested, the token response must
    // include an id_token JWT with the expected claims.
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;

    // Authorize with openid scope and a nonce
    let uri = format!(
        "/oauth2/authorize?response_type=code&client_id={client_id}\
         &redirect_uri={redirect_uri}&scope=openid%20profile\
         &nonce=test-nonce-123"
    );
    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&uri)
        .insert_header(("Authorization", format!("Bearer {user_jwt}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 302);

    let location = resp
        .headers()
        .get("Location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let url = url::Url::parse(&location).unwrap();
    let code = url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();

    // Exchange for tokens
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(body["access_token"].is_string());
    assert!(body["refresh_token"].is_string());
    assert!(
        body["id_token"].is_string(),
        "id_token must be present when openid scope is requested"
    );

    // Verify the id_token is a valid JWT
    let id_token = body["id_token"].as_str().unwrap();
    let parts: Vec<&str> = id_token.split('.').collect();
    assert_eq!(parts.len(), 3, "id_token must be a valid JWT");

    // Decode and inspect claims
    let payload = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
    let claims: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(claims["sub"], user_id.to_string());
    assert_eq!(claims["aud"], client_id);
    assert_eq!(claims["iss"], "https://localhost");
    assert_eq!(claims["nonce"], "test-nonce-123");
    assert!(claims["iat"].is_number());
    assert!(claims["exp"].is_number());
}

#[actix_rt::test]
async fn oidc_no_id_token_without_openid_scope() {
    // When `openid` is NOT in the requested scopes, no id_token
    // should be returned.
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    // Create a client registered with only "read:data" scope (no openid)
    let redirect_uri = "https://app.example.com/callback";
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/oauth2-clients")
        .insert_header(("Authorization", format!("Bearer {user_jwt}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "No OpenID Client",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code"],
            "scopes": ["read:data"]
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201);
    let body: serde_json::Value = test::read_body_json(resp).await;
    let client_id = body["client_id"].as_str().unwrap().to_string();
    let client_secret = body["client_secret"].as_str().unwrap().to_string();

    // Authorize WITHOUT openid scope
    let code = do_authorize(&app, &user_jwt, &client_id, redirect_uri, None, None).await;

    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        redirect_uri,
        None,
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(body["access_token"].is_string());
    assert!(
        body.get("id_token").is_none() || body["id_token"].is_null(),
        "id_token must not be present without openid scope"
    );
}

// ---------------------------------------------------------------------------
// SEC-087 — the failed-client-auth audit row is written on an UNAUTHENTICATED
// endpoint, so every input to it is attacker-controlled.
// ---------------------------------------------------------------------------

/// POST a deliberately-failing client authentication, with full control over
/// the tenant, client id and forwarding header.
async fn failing_token_post(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    tenant_id: Uuid,
    client_id: &str,
    forwarded_for: Option<&str>,
) -> actix_web::dev::ServiceResponse {
    let form =
        format!("grant_type=client_credentials&client_id={client_id}&client_secret=wrong-secret");
    let mut r = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"));
    if let Some(f) = forwarded_for {
        r = r.insert_header(("X-Forwarded-For", f));
    }
    test::call_service(app, r.set_payload(form).to_request()).await
}

async fn client_auth_failure_rows(
    db: &Surreal<TestDb>,
    tenant_id: Uuid,
) -> Vec<axiam_core::models::audit::AuditLogEntry> {
    use axiam_core::repository::{AuditLogFilter, AuditLogRepository};
    axiam_db::SurrealAuditLogRepository::new(db.clone())
        .list(
            tenant_id,
            AuditLogFilter {
                action: Some("oauth2.client_auth_failed".into()),
                ..Default::default()
            },
            axiam_core::repository::Pagination::default(),
        )
        .await
        .unwrap()
        .items
}

/// Rows in the **system partition** (`tenant_id = nil`) — where a failure that
/// cannot be attributed to a real tenant is recorded (§22.3 residual 2).
async fn client_auth_failure_system_rows(
    db: &Surreal<TestDb>,
) -> Vec<axiam_core::models::audit::AuditLogEntry> {
    use axiam_core::repository::{AuditLogFilter, AuditLogRepository};
    // The whole partition: a row for an unknown tenant records no
    // organization, so no organization's `list_system` returns it (SA-02, N1).
    axiam_db::SurrealAuditLogRepository::new(db.clone())
        .list(
            uuid::Uuid::nil(),
            AuditLogFilter {
                action: Some("oauth2.client_auth_failed".into()),
                ..Default::default()
            },
            axiam_core::repository::Pagination::default(),
        )
        .await
        .unwrap()
        .items
}

/// The audit write is deliberately **off the response path** (§22.3 residual 1),
/// so a row appears shortly after the 401 rather than before it. Poll instead of
/// sleeping a fixed amount: a fixed sleep is either flaky or slow, and this also
/// documents that the detachment is the intended behaviour rather than a race.
async fn eventually<F, Fut, T>(mut f: F) -> Vec<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Vec<T>>,
{
    for _ in 0..100 {
        let rows = f().await;
        if !rows.is_empty() {
            return rows;
        }
        actix_web::rt::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    Vec::new()
}

#[actix_rt::test]
async fn a_failed_client_auth_is_audited_against_a_real_tenant() {
    // The control case. Detection is the whole point of this row (§17.2
    // residual 3), so the SEC-087 hardening must not silence the true event:
    // a failed authentication against a tenant that exists is still recorded,
    // and against that tenant, not the system partition.
    let (db, _org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let resp = failing_token_post(&app, tenant_id, "oa_nosuchclient", None).await;
    assert_eq!(resp.status().as_u16(), 401);

    let rows = eventually(|| client_auth_failure_rows(&db, tenant_id)).await;
    assert_eq!(rows.len(), 1, "the real event must still be recorded");
    assert!(
        rows[0].metadata["unattributed_reason"].is_null(),
        "a row for a real tenant must not be marked unattributed"
    );
}

#[actix_rt::test]
async fn an_anonymous_caller_cannot_write_audit_rows_into_an_unknown_tenant() {
    // SEC-087. `/oauth2/token` needs no credential and takes `tenant_id`
    // straight from the query string, so before the fix any anonymous caller
    // could append rows to an append-only log under *any* uuid.
    //
    // §22.3 residual 2 changed what happens to the refused row rather than
    // whether it is refused: it is no longer dropped, it is routed to the
    // system partition. The property that matters is unchanged and asserted
    // here — the caller still cannot place a row under an id of their choosing.
    let (db, _org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let victim = Uuid::new_v4(); // never created
    let resp = failing_token_post(&app, victim, "oa_nosuchclient", None).await;

    // The caller must not be able to tell where the row went.
    assert_eq!(
        resp.status().as_u16(),
        401,
        "routing the audit row must not change the response"
    );

    // The signal is preserved...
    let system = eventually(|| client_auth_failure_system_rows(&db)).await;
    assert_eq!(
        system.len(),
        1,
        "the failure must still be recorded somewhere"
    );
    assert_eq!(
        system[0].metadata["unattributed_reason"].as_str(),
        Some("unknown_tenant")
    );
    assert_eq!(
        system[0].metadata["claimed_tenant_id_untrusted"].as_str(),
        Some(victim.to_string().as_str()),
        "the caller-named tenant is kept as evidence, marked untrusted"
    );

    // ...but not under the id the caller named.
    let rows = client_auth_failure_rows(&db, victim).await;
    assert!(
        rows.is_empty(),
        "no audit row may be written into a tenant the caller merely named"
    );
}

#[actix_rt::test]
async fn the_audited_client_id_is_truncated_and_the_forwarded_ip_is_untrusted() {
    // Two smaller SEC-087 defects in the same row, both stemming from the same
    // cause — this endpoint is unauthenticated, so both values are supplied by
    // whoever is attacking it.
    let (db, _org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    // `client_id` was recorded verbatim, unlike the sibling ip/user-agent
    // helpers which have always capped their inputs.
    let huge = format!("oa_{}", "A".repeat(5000));
    let resp = failing_token_post(&app, tenant_id, &huge, Some("203.0.113.9")).await;
    assert_eq!(resp.status().as_u16(), 401);

    let rows = eventually(|| client_auth_failure_rows(&db, tenant_id)).await;
    assert_eq!(rows.len(), 1);
    let meta = &rows[0].metadata;

    let recorded = meta["client_id"].as_str().expect("client_id recorded");
    assert!(
        recorded.len() <= 128,
        "client_id must be truncated, got {} bytes",
        recorded.len()
    );

    // The IP an operator would act on must be the transport peer, which a
    // caller cannot forge — not the X-Forwarded-For value, which anyone can
    // assert on an unauthenticated endpoint. Blocking a forged IP means acting
    // against an innocent host.
    let ip = rows[0].ip_address.as_deref().expect("ip recorded");
    assert!(
        ip.starts_with("127.0.0.1"),
        "ip_address must be the unforgeable peer address, got {ip}"
    );
    assert_eq!(
        meta["forwarded_for_untrusted"].as_str(),
        Some("203.0.113.9"),
        "the forgeable value is kept, but only under a name that says so"
    );
}

#[actix_rt::test]
async fn a_multibyte_client_id_is_capped_in_bytes_not_code_points() {
    // §22.3 residual 3. The cap used `chars().take(128)`, so a multibyte id
    // stored up to 512 bytes — and the previous test could not see it, because
    // its payload was ASCII and so byte length and code-point count agreed.
    // 'é' is two bytes in UTF-8, so 5000 of them is 10 000 bytes and would have
    // stored 256.
    let (db, _org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let multibyte = format!("oa_{}", "é".repeat(5000));
    let resp = failing_token_post(&app, tenant_id, &multibyte, None).await;
    assert_eq!(resp.status().as_u16(), 401);

    let rows = eventually(|| client_auth_failure_rows(&db, tenant_id)).await;
    assert_eq!(rows.len(), 1);
    let recorded = rows[0].metadata["client_id"]
        .as_str()
        .expect("client_id recorded");

    assert!(
        recorded.len() <= 128,
        "the cap is a BYTE bound: got {} bytes ({} chars)",
        recorded.len(),
        recorded.chars().count()
    );
    // And the stored value must still be valid UTF-8 — truncating mid-character
    // would either panic or corrupt the record.
    assert!(
        std::str::from_utf8(recorded.as_bytes()).is_ok(),
        "truncation must land on a character boundary"
    );
}

#[actix_rt::test]
async fn an_audit_sink_problem_does_not_cost_the_failure_signal() {
    // §22.3 residual 2: a tenant read that fails for any reason other than
    // NotFound used to drop the row entirely, so a database fault cost exactly
    // the telemetry this row exists to provide — and a database fault is
    // plausibly correlated with an incident.
    //
    // The indeterminate branch cannot be provoked through the HTTP surface
    // without tearing down the DB mid-request, so this asserts the reachable
    // half of the same property: every failed client authentication lands
    // SOMEWHERE queryable, whatever the tenant turns out to be.
    let (db, _org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    // A real tenant → its own partition.
    let r1 = failing_token_post(&app, tenant_id, "oa_a", None).await;
    assert_eq!(r1.status().as_u16(), 401);
    let real = eventually(|| client_auth_failure_rows(&db, tenant_id)).await;
    assert_eq!(real.len(), 1);

    // An unknown tenant → the system partition, never lost.
    let r2 = failing_token_post(&app, Uuid::new_v4(), "oa_b", None).await;
    assert_eq!(r2.status().as_u16(), 401);
    let system = eventually(|| client_auth_failure_system_rows(&db)).await;
    assert_eq!(
        system.len(),
        1,
        "an unattributable failure must be recorded, not dropped"
    );
}

// ---------------------------------------------------------------------------
// X7.1 — invariant 4, as a test rather than an aspiration (plan §7, P1/P2)
// ---------------------------------------------------------------------------
//
// The plan's fourth invariant is that **no client registered today changes
// behaviour**. W1 adds nine parameters to what the authorization endpoint
// deserialises, so the way that invariant breaks is not a refusal — it is a
// request that used to be served one way and is now served fractionally
// differently. These two tests are the proof, run through the real HTTP layer:
//
// * **P1** — a `standard`/`ignore` client (every client that exists today) is
//   sent *every* new parameter at once and must produce the same redirect, the
//   same token response and the same ID token as the identical flow without
//   them.
// * **P2** — a `fapi2` client is sent *none* of them and must be unaffected by
//   everything this wave added. This is the property that lets FAPI
//   conformance run #1 equal the W0 baseline.
//
// "Identical" means identical modulo the parts that are random or clock-driven
// by construction: the code, the tokens, `jti`, `iat`/`exp`, and the session
// id. Those are named explicitly below rather than compared loosely, so a
// value that starts varying for a *new* reason fails the test.

/// The nine parameters, in the query-string form a relying party sends them.
const EVERY_AUTHN_PARAM: &str = "&prompt=login%20consent\
     &max_age=0\
     &acr_values=urn%3Aaxiam%3Aacr%3Amfa\
     &claims=%7B%22id_token%22%3A%7B%22acr%22%3A%7B%22essential%22%3Atrue%7D%7D%7D\
     &id_token_hint=ey.header.payload\
     &login_hint=admin%40example.com\
     &display=page\
     &ui_locales=en-GB%20en\
     &claims_locales=en";

/// Run one authorize → token round trip and return
/// `(location_header, token_response_body)`.
///
/// `extra` is appended to the authorize query string verbatim, which is how
/// the same flow is run with and without the new parameters.
async fn flow_with(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    user_jwt: &str,
    tenant_id: Uuid,
    client_id: &str,
    client_secret: &str,
    redirect_uri: &str,
    extra: &str,
) -> (String, serde_json::Value) {
    let uri = format!(
        "/oauth2/authorize?response_type=code&client_id={client_id}\
         &redirect_uri={redirect_uri}&scope=openid&state=p1-state{extra}"
    );
    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&uri)
        .insert_header(("Authorization", format!("Bearer {user_jwt}")))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        302,
        "authorize must still redirect: {uri}"
    );
    let location = resp
        .headers()
        .get("Location")
        .expect("Location header missing")
        .to_str()
        .unwrap()
        .to_string();

    let code = url::Url::parse(&location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("the redirect must carry a code");

    let resp = do_token_exchange(
        app,
        tenant_id,
        client_id,
        client_secret,
        &code,
        redirect_uri,
        None,
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200, "token exchange must succeed");
    let body: serde_json::Value = test::read_body_json(resp).await;
    (location, body)
}

/// Decode a JWT's claims without verifying it — these tests compare claim
/// sets, and the signature is covered by `axiam-auth`'s own suite.
fn claims_of(jwt: &str) -> serde_json::Value {
    let payload = jwt.split('.').nth(1).expect("a JWT has three parts");
    let bytes = URL_SAFE_NO_PAD.decode(payload).expect("base64url payload");
    serde_json::from_slice(&bytes).expect("the payload is JSON")
}

/// Strip the members that are random or clock-driven by construction, so what
/// remains is the part that must not change.
fn stable_claims(mut claims: serde_json::Value) -> serde_json::Value {
    let obj = claims.as_object_mut().expect("claims are an object");
    for varying in ["iat", "exp", "auth_time", "jti", "nonce", "sid"] {
        obj.remove(varying);
    }
    claims
}

/// Strip the query members that are random by construction from a redirect.
fn stable_redirect(location: &str) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .filter(|(k, _)| k != "code")
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    pairs.sort();
    pairs
}

/// **P1** — the `standard`/`ignore` golden path.
#[actix_rt::test]
async fn p1_a_standard_client_is_unchanged_by_every_new_parameter() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &user_jwt).await;

    let (bare_location, bare_tokens) = flow_with(
        &app,
        &user_jwt,
        tenant_id,
        &client_id,
        &client_secret,
        &redirect_uri,
        "",
    )
    .await;
    let (loaded_location, loaded_tokens) = flow_with(
        &app,
        &user_jwt,
        tenant_id,
        &client_id,
        &client_secret,
        &redirect_uri,
        EVERY_AUTHN_PARAM,
    )
    .await;

    // 1. The redirect. Same destination, same `state`, same `iss`, and no new
    //    query member — a parameter that leaked into the response would show
    //    up here.
    assert_eq!(
        stable_redirect(&bare_location),
        stable_redirect(&loaded_location),
        "the redirect must not change"
    );

    // 2. The token response. Same shape, same token type, same granted scope.
    for member in ["token_type", "expires_in", "scope"] {
        assert_eq!(
            bare_tokens.get(member),
            loaded_tokens.get(member),
            "token response member {member:?} changed"
        );
    }
    assert_eq!(
        bare_tokens.as_object().unwrap().keys().collect::<Vec<_>>(),
        loaded_tokens
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        "the token response grew or lost a member"
    );

    // 3. The ID token. The claim set is the heart of it: `auth_time`, `acr`
    //    and `amr` must NOT appear merely because the request asked for them,
    //    and no other claim may change either.
    let bare_id = claims_of(bare_tokens["id_token"].as_str().expect("an ID token"));
    let loaded_id = claims_of(loaded_tokens["id_token"].as_str().expect("an ID token"));
    assert_eq!(
        stable_claims(bare_id.clone()),
        stable_claims(loaded_id.clone()),
        "the ID token claim set must not change"
    );
    for claim in ["auth_time", "acr", "amr"] {
        assert!(
            loaded_id.get(claim).is_none(),
            "an ignore-lane client must not receive {claim} just for asking"
        );
    }
}

/// **P2** — the `fapi2` golden path: a client sending none of the nine is
/// unaffected by everything W1 added.
///
/// Exercised at the registration layer plus the two request-time gates rather
/// than through a full HTTP flow, because a `fapi2` client requires PAR and
/// mutual TLS, which this in-process harness has no listener for. The full
/// FAPI round trip is what the conformance run covers, and the plan's promise
/// there is that run #1 equals the W0 baseline.
#[actix_rt::test]
async fn p2_a_fapi_client_sending_none_of_them_is_unaffected() {
    use axiam_core::models::oauth2_client::{
        AuthnRequestParamsMode, ClientAuthMethod, ClientProfile,
    };
    use axiam_oauth2::authn_params::AuthnRequestParams;
    use axiam_oauth2::fapi::{enforce_authorization_request, validate_registration};

    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let user_jwt = mint_token(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    // Register a complete FAPI 2.0 client through the real admin API, so the
    // stored row is the one an operator would actually get.
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/oauth2-clients")
        .insert_header(("Authorization", format!("Bearer {user_jwt}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "FAPI Client",
            "redirect_uris": ["https://app.example.com/callback"],
            "grant_types": ["authorization_code"],
            "scopes": ["openid"],
            "profile": "fapi2",
            "require_par": true,
            "token_endpoint_auth_method": "tls_client_auth",
            "tls_client_auth_san_dns": "app.example.com",
            "tls_client_certificate_bound_access_tokens": true
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        201,
        "a complete fapi2 registration must still be accepted"
    );
    let created: serde_json::Value = test::read_body_json(resp).await;

    // Read the registration back through the CRUD API: the create response
    // deliberately carries only the secret and the identifiers, and what this
    // test is about is the *stored* posture.
    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/api/v1/oauth2-clients/{}",
            created["id"]
                .as_str()
                .expect("the created client has an id")
        ))
        .insert_header(("Authorization", format!("Bearer {user_jwt}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200, "the client must read back");
    let body: serde_json::Value = test::read_body_json(resp).await;

    // The registration reads back with the stricter lane, without anybody
    // having asked for it — invariant 3.
    assert_eq!(body["profile"], "fapi2");
    assert_eq!(body["authn_request_params"], "ignore");
    assert_eq!(body["browser_sso"], serde_json::json!(false));

    // And the request-time gate lets it straight through, exactly as before.
    let client = axiam_core::models::oauth2_client::OAuth2Client {
        id: Uuid::new_v4(),
        tenant_id,
        client_id: created["client_id"].as_str().unwrap().to_string(),
        client_secret_hash: "hash".into(),
        name: "FAPI Client".into(),
        redirect_uris: vec!["https://app.example.com/callback".into()],
        grant_types: vec!["authorization_code".into()],
        scopes: vec!["openid".into()],
        post_logout_redirect_uris: vec![],
        backchannel_logout_uri: None,
        require_par: true,
        profile: ClientProfile::Fapi2,
        token_endpoint_auth_method: ClientAuthMethod::TlsClientAuth,
        tls_client_auth_subject_dn: None,
        tls_client_auth_san_dns: Some("app.example.com".into()),
        tls_client_auth_san_uri: None,
        self_signed_tls_client_auth_thumbprints: vec![],
        tls_client_certificate_bound_access_tokens: true,
        jwks: None,
        jwks_uri: None,
        dpop_bound_access_tokens: false,
        dpop_require_nonce: false,
        authn_request_params: AuthnRequestParamsMode::Ignore,
        browser_sso: false,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        allowed_resources: Vec::new(),
        managed_by: axiam_core::models::oauth2_client::ManagedBy::Admin,
        registered_with_initial_access_token: false,
        last_authorized_at: None,
        ciba: Default::default(),
        default_idp: None,
        id_token_signed_response_alg: None,
    };
    assert_eq!(validate_registration(&client), Ok(()));
    assert!(
        enforce_authorization_request(
            &client,
            Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
            &AuthnRequestParams::default(),
            // W7 — the requested scopes. Empty here: this is P2, the `fapi2`
            // golden path, and a request asking for nothing sensitive is what
            // it has always been.
            &[],
        )
        .is_ok(),
        "a fapi2 client sending none of the nine must pass the gate untouched"
    );
}

/// M1-M4's HTTP shape: a `fapi2` client that *does* send one of the
/// security-bearing parameters is refused with `invalid_request`, rather than
/// being told a freshness or authentication guarantee it did not get.
///
/// Driven through the authorization service's own gate for the reason P2
/// gives: a `fapi2` client needs PAR and mTLS, which this harness has no
/// listener for. The refusal's *wire* shape is covered by the handler's
/// existing error-response tests, which all of them reach by the same path.
///
/// `claims` is a fifth case **only in its `id_token.acr` form** (T23.1.1) and its
/// **essential `id_token.auth_time`** form (D-12, T23.1.4). It
/// is refused when AXIAM would *drop* it: the `userinfo` member is honoured on
/// every lane (OIDC Core §5.5, `axiam_oauth2::claims_request`) and is not
/// refused, but `id_token.acr` is read on the honour lane only, which a `fapi2`
/// client is never on. The boundary is stated and tested in
/// `axiam_oauth2::fapi::tests::a_fapi2_client_may_send_claims_for_userinfo_but_not_for_id_token_acr`;
/// the pushed-request carrier is `par_test.rs::a_fapi2_client_is_refused_what_it_pushed_exactly_as_what_it_sent_inline`.
#[actix_rt::test]
async fn a_fapi_client_is_refused_the_security_bearing_parameters() {
    use axiam_core::models::oauth2_client::{
        AuthnRequestParamsMode, ClientAuthMethod, ClientProfile,
    };
    use axiam_oauth2::authn_params::{AuthnRequestParams, RawAuthnParams};
    use axiam_oauth2::fapi::enforce_authorization_request;

    let client = axiam_core::models::oauth2_client::OAuth2Client {
        id: Uuid::new_v4(),
        tenant_id: Uuid::new_v4(),
        client_id: "oa_fapi".into(),
        client_secret_hash: "hash".into(),
        name: "FAPI Client".into(),
        redirect_uris: vec!["https://app.example.com/callback".into()],
        grant_types: vec!["authorization_code".into()],
        scopes: vec!["openid".into()],
        post_logout_redirect_uris: vec![],
        backchannel_logout_uri: None,
        require_par: true,
        profile: ClientProfile::Fapi2,
        token_endpoint_auth_method: ClientAuthMethod::TlsClientAuth,
        tls_client_auth_subject_dn: None,
        tls_client_auth_san_dns: Some("app.example.com".into()),
        tls_client_auth_san_uri: None,
        self_signed_tls_client_auth_thumbprints: vec![],
        tls_client_certificate_bound_access_tokens: true,
        jwks: None,
        jwks_uri: None,
        dpop_bound_access_tokens: false,
        dpop_require_nonce: false,
        authn_request_params: AuthnRequestParamsMode::Ignore,
        browser_sso: false,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        allowed_resources: Vec::new(),
        managed_by: axiam_core::models::oauth2_client::ManagedBy::Admin,
        registered_with_initial_access_token: false,
        last_authorized_at: None,
        ciba: Default::default(),
        default_idp: None,
        id_token_signed_response_alg: None,
    };

    let cases: [(&str, RawAuthnParams<'_>); 6] = [
        (
            "prompt",
            RawAuthnParams {
                prompt: Some("none"),
                ..Default::default()
            },
        ),
        (
            "max_age",
            RawAuthnParams {
                max_age: Some("0"),
                ..Default::default()
            },
        ),
        (
            "acr_values",
            RawAuthnParams {
                acr_values: Some("urn:axiam:acr:mfa"),
                ..Default::default()
            },
        ),
        (
            "id_token_hint",
            RawAuthnParams {
                id_token_hint: Some("ey.header.payload"),
                ..Default::default()
            },
        ),
        (
            "claims",
            RawAuthnParams {
                claims: Some(r#"{"id_token":{"acr":{"essential":true}}}"#),
                ..Default::default()
            },
        ),
        // D-12 (T23.1.4): the second `claims` member that a `fapi2` ID token
        // can never carry.
        (
            "claims",
            RawAuthnParams {
                claims: Some(r#"{"id_token":{"auth_time":{"essential":true}}}"#),
                ..Default::default()
            },
        ),
    ];

    for (name, raw) in cases {
        // `expect_err` takes a literal, so the {name} it used to carry reached
        // the failure output verbatim and named nothing.
        let Err(err) = enforce_authorization_request(
            &client,
            Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
            &AuthnRequestParams::parse(&raw),
            &[],
        ) else {
            panic!("a fapi2 client must be refused {name}");
        };
        assert_eq!(err.error_code(), "invalid_request", "{name}");
        assert!(err.to_string().contains(name), "{name} unnamed in: {err}");
    }
}

/// **T2.6 (plan §4.3) — the golden ID token, with the evidence actually
/// present.**
///
/// P1 above proves that *asking* for the new parameters changes nothing. This
/// proves the stronger and more surprising half: the session behind the
/// request now carries a real `authenticated_at` and a real `amr`, the
/// authorization code carries a snapshot of both — and the ID token the client
/// receives is still, member for member, the token it received before X7.2
/// existed.
///
/// That is invariant 4 stated where it can fail: recording evidence and
/// emitting it are two decisions, and this wave takes only the first. A client
/// on the `ignore` lane — which is every client that exists — is told nothing
/// new.
///
/// The expected set is no longer literally "what it carried before X7.2":
/// `tenant_id`, `org_id` and `email` left the ID token afterwards, for an
/// unrelated reason (OIDC Core §5.4 — see `IdTokenClaims::tenant_id` and
/// `IdTokenClaims::email`, and the two OIDF modules that name them). That
/// change moved the baseline; it did not weaken what this test is for. The
/// assertion is still on the *exact* set, so the three members X7.2 could
/// wrongly add — `auth_time`, `acr`, `amr` — still fail it the moment one
/// appears, which is the property being guarded.
#[actix_rt::test]
async fn t2_6_an_ignore_lane_client_gets_the_same_id_token_though_the_session_now_has_evidence() {
    use axiam_core::models::session::{Amr, CreateSession};
    use axiam_core::repository::{AuthorizationCodeRepository, SessionRepository};
    use axiam_db::repository::{SurrealAuthorizationCodeRepository, SurrealSessionRepository};

    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;

    // A real session row, with an authentication event that is emphatically
    // not "now": if any part of the pipeline restamped it, the assertions
    // below would not be able to tell the difference from a fresh login.
    let authenticated_at = chrono::Utc::now() - chrono::Duration::hours(3);
    let session = SurrealSessionRepository::new(db.clone())
        .create(CreateSession {
            tenant_id,
            user_id,
            token_hash: Uuid::new_v4().to_string(),
            ip_address: None,
            user_agent: None,
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            authenticated_at,
            amr: vec![Amr::Pwd, Amr::Otp, Amr::Mfa],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .expect("session");

    // `jti` = session id is the D-15 convention the authorize handler reads,
    // so this token arrives as that session.
    let user_jwt = issue_access_token(
        user_id,
        tenant_id,
        org_id,
        &[],
        &auth,
        session.id.to_string(),
        axiam_auth::token::AUD_USER,
    )
    .unwrap();

    let app = test_app!(db, auth);

    // A client registered for `email` and `profile` as well as `openid`, so
    // that the golden claim set below is the *widest* one an ID token can
    // carry — a narrower registration would prove less about what W2 does not
    // add. `create_client` registers only `openid profile`, hence the inline
    // registration.
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/oauth2-clients")
        .insert_header(("Authorization", format!("Bearer {user_jwt}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "Evidence Golden Client",
            "redirect_uris": ["https://app.example.com/callback"],
            "grant_types": ["authorization_code"],
            "scopes": ["openid", "email", "profile"],
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201, "client registration");
    let created: serde_json::Value = test::read_body_json(resp).await;
    let client_id = created["client_id"].as_str().unwrap().to_string();
    let client_secret = created["client_secret"].as_str().unwrap().to_string();
    let redirect_uri = "https://app.example.com/callback".to_string();

    // Authorize, then read the stored code *before* redeeming it.
    let uri = format!(
        "/oauth2/authorize?response_type=code&client_id={client_id}\
         &redirect_uri={redirect_uri}&scope=openid%20email%20profile&state=xyz&nonce=n-1"
    );
    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&uri)
        .insert_header(("Authorization", format!("Bearer {user_jwt}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 302, "authorize must redirect");
    let location = resp
        .headers()
        .get("Location")
        .expect("Location")
        .to_str()
        .unwrap()
        .to_string();
    let code = url::Url::parse(&location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("a code");

    let stored = SurrealAuthorizationCodeRepository::new(db.clone())
        .get_by_hash(
            tenant_id,
            &axiam_oauth2::authorize::hash_code(&code),
            &client_id,
            &redirect_uri,
        )
        .await
        .expect("the stored code");

    // 1. The snapshot is real, and it is the session's, not the clock's.
    assert_eq!(
        stored.auth_time.map(|t| t.timestamp()),
        Some(authenticated_at.timestamp()),
        "the code must snapshot the session's authentication instant, not the \
         moment the code was issued"
    );
    assert_eq!(stored.amr, vec![Amr::Pwd, Amr::Otp, Amr::Mfa]);
    assert_eq!(
        stored.acr, None,
        "no ACR is derived in this wave: deriving one is the honour lane's"
    );

    // 2. And none of it reaches the client.
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200, "token exchange must succeed");
    let body: serde_json::Value = test::read_body_json(resp).await;
    let id_token = claims_of(body["id_token"].as_str().expect("an ID token"));

    let mut members: Vec<&str> = id_token
        .as_object()
        .expect("claims are an object")
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    assert_eq!(
        members,
        [
            "aud",
            "exp",
            "iat",
            "iss",
            "nonce",
            "preferred_username",
            "sid",
            "sub",
        ],
        "an ignore-lane client's ID token must carry exactly this set — \
         no auth_time, no acr, no amr, and no nulls"
    );
}

// ===========================================================================
// D-N40 (#841) — an administrator's MFA reset revokes the user's refresh tokens
// ===========================================================================

/// **D-N40 (#841).** `POST /api/v1/users/{id}/reset-mfa` ended the user's
/// sessions and evicted their factors but revoked no OAuth2 refresh token, so a
/// grant minted before the reset kept minting access tokens for the account the
/// administrator had just locked down. It now revokes them, as a password reset
/// does: the refresh token issued before the reset is refused after it, and
/// nothing is minted. The administrator's own grant is untouched.
#[actix_rt::test]
async fn d_n40_an_admin_mfa_reset_revokes_the_users_refresh_tokens() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let admin_id = create_admin_user(&db, tenant_id).await;
    let target_id = SurrealUserRepository::new(db.clone())
        .create(CreateUser {
            tenant_id,
            username: "mfa-reset-target".into(),
            email: "mfa-reset-target@example.com".into(),
            password: "password12345".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let (_admin_session, admin_jwt) =
        signed_in_session(&db, &auth, admin_id, tenant_id, org_id).await;
    let (_target_session, target_jwt) =
        signed_in_session(&db, &auth, target_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &admin_jwt).await;
    let mut refresh_of = Vec::new();
    for jwt in [&target_jwt, &admin_jwt] {
        let code = do_authorize(&app, jwt, &client_id, &redirect_uri, None, None).await;
        let resp = do_token_exchange(
            &app,
            tenant_id,
            &client_id,
            &client_secret,
            &code,
            &redirect_uri,
            None,
        )
        .await;
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = test::read_body_json(resp).await;
        refresh_of.push(body["refresh_token"].as_str().unwrap().to_owned());
    }

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/api/v1/users/{target_id}/reset-mfa"))
        .insert_header(("Authorization", format!("Bearer {admin_jwt}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status().as_u16(),
        204,
        "the administrator's reset succeeds"
    );

    let (status, body) =
        refresh_with(&app, tenant_id, &client_id, &client_secret, &refresh_of[0]).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant")),
        "a refresh token issued before the reset is refused after it: {body}"
    );
    assert!(body.get("access_token").is_none(), "nothing is minted");

    let (status, body) =
        refresh_with(&app, tenant_id, &client_id, &client_secret, &refresh_of[1]).await;
    assert_eq!(status, 200, "another user's grant is untouched: {body}");
}

// ===========================================================================
// D-N41 (#842) — an authorization-code replay revokes its session's refresh tokens
// ===========================================================================

/// **D-N41 (#842).** A replayed authorization code invalidated the session it
/// was issued from (RFC 6749 §10.5), which stops the access tokens at the
/// session check — but the refresh grant does not ask whether a session is
/// live, so the code's own refresh token and every sibling grant on the same
/// session kept minting. The replay now also revokes every refresh token of
/// that session, as a refused refresh-token replay (G-C) and a logout (D-N39)
/// do. Here the sibling is another client's grant authorized from the same
/// session; another session of the same user keeps its grant, and a token
/// revoked this way is a stale credential, not a refresh-token replay.
#[actix_rt::test]
async fn d_n41_a_code_replay_revokes_every_refresh_token_of_its_session() {
    use axiam_core::repository::{AuditLogFilter, AuditLogRepository, Pagination};
    use axiam_db::repository::SurrealAuditLogRepository;

    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let (_replayed, jwt_a) = signed_in_session(&db, &auth, user_id, tenant_id, org_id).await;
    let (_kept, jwt_b) = signed_in_session(&db, &auth, user_id, tenant_id, org_id).await;
    let app = test_app!(db, auth);

    let (client_id, client_secret, redirect_uri) = create_client(&app, &jwt_b).await;
    let (sibling_id, sibling_secret, sibling_redirect) = create_client(&app, &jwt_b).await;

    // Session A: the code that will be replayed, and a sibling grant to
    // another client on the same session.
    let code = do_authorize(&app, &jwt_a, &client_id, &redirect_uri, None, None).await;
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    let codes_refresh = body["refresh_token"].as_str().unwrap().to_owned();

    let grant = |jwt: String, id: String, secret: String, redirect: String| {
        let app = &app;
        async move {
            let code = do_authorize(app, &jwt, &id, &redirect, None, None).await;
            let resp =
                do_token_exchange(app, tenant_id, &id, &secret, &code, &redirect, None).await;
            assert_eq!(resp.status().as_u16(), 200);
            let body: serde_json::Value = test::read_body_json(resp).await;
            body["refresh_token"].as_str().unwrap().to_owned()
        }
    };
    let sibling_refresh = grant(
        jwt_a.clone(),
        sibling_id.clone(),
        sibling_secret.clone(),
        sibling_redirect.clone(),
    )
    .await;
    // Session B: the same user and client, another sign-in.
    let other_session_refresh = grant(
        jwt_b.clone(),
        client_id.clone(),
        client_secret.clone(),
        redirect_uri.clone(),
    )
    .await;

    // The replay: refused exactly as before.
    let resp = do_token_exchange(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &code,
        &redirect_uri,
        None,
    )
    .await;
    assert_eq!(resp.status().as_u16(), 400, "a replayed code is refused");
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "invalid_grant");

    let (status, body) = refresh_with(
        &app,
        tenant_id,
        &sibling_id,
        &sibling_secret,
        &sibling_refresh,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant")),
        "a sibling grant on the replayed code's session is revoked: {body}"
    );
    assert!(body.get("access_token").is_none(), "nothing is minted");

    let (status, body) =
        refresh_with(&app, tenant_id, &client_id, &client_secret, &codes_refresh).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant")),
        "the code's own refresh token is revoked: {body}"
    );

    let (status, body) = refresh_with(
        &app,
        tenant_id,
        &client_id,
        &client_secret,
        &other_session_refresh,
    )
    .await;
    assert_eq!(status, 200, "another session keeps its grant: {body}");

    let replays = SurrealAuditLogRepository::new(db.clone())
        .list(
            tenant_id,
            AuditLogFilter {
                action: Some(axiam_oauth2::token::REFRESH_REPLAY_AUDIT_ACTION.into()),
                ..Default::default()
            },
            Pagination::default(),
        )
        .await
        .unwrap();
    assert!(
        replays.items.is_empty(),
        "a token revoked by a code replay is a stale credential, not a refresh replay"
    );
}

// ---------------------------------------------------------------------------
// TA-07 (F-15) — a code whose session has ended mints nothing
// ---------------------------------------------------------------------------

/// A signed-in user, a client with the refresh grant, and an unredeemed code
/// issued from the session.
struct PendingCode {
    db: Surreal<TestDb>,
    auth: AuthConfig,
    tenant_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
    jwt: String,
    client_id: String,
    client_secret: String,
    redirect_uri: String,
    code: String,
}

impl PendingCode {
    async fn issue() -> Self {
        let (db, org_id, tenant_id) = setup_db().await;
        let auth = test_auth_config();
        let user_id = create_admin_user(&db, tenant_id).await;
        let (session_id, jwt) = signed_in_session(&db, &auth, user_id, tenant_id, org_id).await;
        let app = test_app!(db, auth);
        let (client_id, client_secret, redirect_uri) = create_client(&app, &jwt).await;
        let code = do_authorize(&app, &jwt, &client_id, &redirect_uri, None, None).await;
        Self {
            db,
            auth,
            tenant_id,
            user_id,
            session_id,
            jwt,
            client_id,
            client_secret,
            redirect_uri,
            code,
        }
    }

    async fn redeem(&self) -> (u16, serde_json::Value) {
        let app = test_app!(self.db, self.auth);
        let resp = do_token_exchange(
            &app,
            self.tenant_id,
            &self.client_id,
            &self.client_secret,
            &self.code,
            &self.redirect_uri,
            None,
        )
        .await;
        let status = resp.status().as_u16();
        (status, test::read_body_json(resp).await)
    }

    /// `invalid_grant`, no token in the answer and none live in the store.
    async fn assert_refused(&self) {
        let (status, body) = self.redeem().await;
        assert_eq!(
            (status, body["error"].as_str()),
            (400, Some("invalid_grant")),
            "{body}"
        );
        assert!(body.get("access_token").is_none(), "{body}");
        assert!(body.get("refresh_token").is_none(), "{body}");
        assert_eq!(self.live_refresh_tokens().await, 0);
    }

    async fn live_refresh_tokens(&self) -> usize {
        let mut res = self
            .db
            .query("SELECT VALUE token_hash FROM oauth2_refresh_token WHERE revoked = false")
            .await
            .unwrap();
        res.take::<Vec<String>>(0).unwrap().len()
    }

    /// What a console refresh does to the row: the old one is consumed, a new
    /// one takes over its lineage.
    async fn rotate(&self, session_id: Uuid) -> Uuid {
        use axiam_core::models::session::CreateSession;
        use axiam_core::repository::SessionRepository;
        use axiam_db::repository::SurrealSessionRepository;

        let sessions = SurrealSessionRepository::new(self.db.clone());
        let old = sessions
            .get_by_id(self.tenant_id, session_id)
            .await
            .unwrap();
        assert!(sessions.consume(self.tenant_id, session_id).await.unwrap());
        sessions
            .create(CreateSession {
                tenant_id: old.tenant_id,
                user_id: old.user_id,
                token_hash: Uuid::new_v4().to_string(),
                ip_address: None,
                user_agent: None,
                expires_at: old.expires_at,
                authenticated_at: old.authenticated_at,
                amr: old.amr,
                browser_token_hash: None,
                lineage_id: Some(old.lineage_id),
            })
            .await
            .unwrap()
            .id
    }

    async fn run(&self, statements: &str) {
        self.db
            .query(statements)
            .await
            .unwrap()
            .check()
            .expect("test statement");
    }
}

#[actix_rt::test]
async fn ta07_a_code_is_refused_after_a_logout() {
    let p = PendingCode::issue().await;
    let app = test_app!(p.db, p.auth);
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/logout")
        .insert_header(("Authorization", format!("Bearer {}", p.jwt)))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();
    let status = test::call_service(&app, req).await.status();
    assert!(status.is_success(), "logout answered {status}");
    p.assert_refused().await;
}

#[actix_rt::test]
async fn ta07_a_code_is_refused_after_an_mfa_reset() {
    let p = PendingCode::issue().await;
    let app = test_app!(p.db, p.auth);
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/api/v1/users/{}/reset-mfa", p.user_id))
        .insert_header(("Authorization", format!("Bearer {}", p.jwt)))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "current_password": "password12345" }))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 204);
    p.assert_refused().await;
}

/// The session ends after the check and its revocation ran before the refresh
/// token existed: the event deletes the session in the transaction that writes
/// the token.
#[actix_rt::test]
async fn ta07_a_session_ending_with_the_refresh_token_write_revokes_it() {
    let p = PendingCode::issue().await;
    p.run(
        "DEFINE EVENT ta07_race ON TABLE oauth2_refresh_token WHEN $event = 'CREATE' THEN { \
             DELETE session WHERE user_id = $after.user_id; }",
    )
    .await;
    p.assert_refused().await;
    let mut res =
        p.db.query("SELECT VALUE token_hash FROM oauth2_refresh_token")
            .await
            .unwrap();
    assert_eq!(
        res.take::<Vec<String>>(0).unwrap().len(),
        1,
        "the token was written, then revoked"
    );
}

/// The control: a console refresh replaces the row, twice here, and the user is
/// still signed in. The stored lineage alone must carry it, so the participant
/// record (best effort) is removed.
#[actix_rt::test]
async fn ta07_a_code_survives_two_console_refreshes() {
    let mut p = PendingCode::issue().await;
    let second = p.rotate(p.session_id).await;
    let app = test_app!(p.db, p.auth);
    let jwt = issue_access_token(
        p.user_id,
        p.tenant_id,
        Uuid::new_v4(),
        &[],
        &p.auth,
        second.to_string(),
        axiam_auth::token::AUD_USER,
    )
    .unwrap();
    p.code = do_authorize(&app, &jwt, &p.client_id, &p.redirect_uri, None, None).await;
    p.run("DELETE session_client").await;
    let third = p.rotate(second).await;
    p.rotate(third).await;

    let (status, body) = p.redeem().await;
    assert_eq!(status, 200, "{body}");
    assert!(body["refresh_token"].is_string());
    let mut res =
        p.db.query("SELECT VALUE lineage_id FROM oauth2_refresh_token WHERE revoked = false")
            .await
            .unwrap();
    assert_eq!(
        res.take::<Vec<String>>(0).unwrap(),
        [p.session_id.to_string()],
        "the refresh token is in the lineage a logout ends"
    );
}

/// A code from 1.9.0 carries no lineage: it is resolved through the live row or
/// the participant record, and an ended session is refused all the same.
#[actix_rt::test]
async fn ta07_a_code_without_a_lineage_is_resolved_or_refused() {
    let without_lineage = "UPDATE oauth2_auth_code SET lineage_id = NONE";

    let p = PendingCode::issue().await;
    p.run(without_lineage).await;
    assert_eq!(p.redeem().await.0, 200, "live session");

    let p = PendingCode::issue().await;
    p.run(without_lineage).await;
    p.rotate(p.session_id).await;
    assert_eq!(p.redeem().await.0, 200, "rotated session");

    let p = PendingCode::issue().await;
    p.run(without_lineage).await;
    p.run("DELETE session").await;
    p.assert_refused().await;
}

/// Neither an expired session nor another user's counts as live.
#[actix_rt::test]
async fn ta07_an_expired_or_foreign_session_is_not_live() {
    for change in [
        "UPDATE session SET expires_at = time::now() - 1s",
        "UPDATE session SET user_id = 'someone-else'",
    ] {
        let p = PendingCode::issue().await;
        p.run(change).await;
        p.assert_refused().await;
    }
}

/// A refresh consumes the old session row and then writes the new one. A code
/// redeemed in between waits for it.
#[actix_rt::test]
async fn ta07_a_code_redeemed_during_a_console_refresh_is_not_refused() {
    let p = PendingCode::issue().await;
    let mut res = p.db.query("SELECT * OMIT id FROM session").await.unwrap();
    let row: Vec<surrealdb::types::Value> = res.take(0).unwrap();
    p.run("DELETE session").await;
    let finish_refresh = async {
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        p.db.query("CREATE session CONTENT $row")
            .bind(("row", row.into_iter().next().unwrap()))
            .await
            .unwrap()
            .check()
            .unwrap();
    };
    let ((status, body), ()) = futures::future::join(p.redeem(), finish_refresh).await;
    assert_eq!(status, 200, "{body}");
}

/// A session store that cannot be read refuses; it never passes the grant.
#[actix_rt::test]
async fn ta07_a_failed_session_read_refuses_the_code() {
    // Before the write: nothing is minted.
    let p = PendingCode::issue().await;
    p.run("DEFINE FIELD boom ON session COMPUTED (THROW 'session read failed')")
        .await;
    let (status, body) = p.redeem().await;
    assert_eq!(
        (status, body["error"].as_str()),
        (500, Some("server_error")),
        "{body}"
    );
    assert_eq!(p.live_refresh_tokens().await, 0);
}

/// TA-61 (R-05): the console refreshed its session after the code was issued,
/// so the row the code names is gone. The replay ends the session that took its
/// place, and a sign-in of the same user elsewhere stays. A 1.9.0 code, which
/// names no lineage, is resolved through the participant record.
#[actix_rt::test]
async fn ta61_a_code_replay_ends_the_session_the_console_refreshed() {
    use axiam_core::repository::SessionRepository;
    use axiam_db::repository::SurrealSessionRepository;

    for change in ["", "UPDATE oauth2_auth_code SET lineage_id = NONE"] {
        let p = PendingCode::issue().await;
        let (elsewhere, _) =
            signed_in_session(&p.db, &p.auth, p.user_id, p.tenant_id, Uuid::new_v4()).await;
        assert_eq!(p.redeem().await.0, 200);
        p.run(change).await;
        let second = p.rotate(p.session_id).await;
        let third = p.rotate(second).await;

        p.assert_refused().await;
        let sessions = SurrealSessionRepository::new(p.db.clone());
        assert!(
            sessions.get_by_id(p.tenant_id, third).await.is_err(),
            "the refreshed session outlived the replay ({change:?})"
        );
        assert!(
            sessions.get_by_id(p.tenant_id, elsewhere).await.is_ok(),
            "another sign-in is untouched"
        );
    }
}
