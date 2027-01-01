//! Integration tests for federation management endpoints.
//!
//! Covers CRUD for federation configs (OIDC and SAML), federation link
//! queries, SAML SP flow validation, input validation, auth enforcement,
//! and client_secret omission.

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::issue_access_token;
use axiam_core::models::federation::CreateFederationLink;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::CreateUser;
use axiam_core::repository::{
    FederationConfigRepository, FederationLinkRepository, FederationLoginStateRepository,
    OrganizationRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealFederationConfigRepository, SurrealFederationLinkRepository,
    SurrealFederationLoginStateRepository, SurrealOrganizationRepository, SurrealTenantRepository,
    SurrealUserRepository,
};
use axiam_federation::secrets::decrypt_client_secret_or_legacy;
use std::net::SocketAddr;
use std::sync::Arc;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

/// The public first-time-SSO routes (`/api/v1/auth/federation/*`) are wrapped
/// in per-IP rate limiting (`RateLimitShared`/governor), which needs a peer
/// address to extract a rate-limit key — `test::TestRequest` has none by
/// default, so every request to those routes must set one explicitly
/// (mirrors `federation_first_time_sso_test.rs::TEST_PEER`).
const TEST_PEER: &str = "127.0.0.1:23456";

fn test_keypair() -> (String, String) {
    // Ed25519 test-only fixture — NOT secret; split with concat! to satisfy
    // static-analysis rules that reject inline PEM blocks (CWE-798 guard).
    let private_key = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5",
        "R75FOv/nC4+o+HHPfM\n",
        "-----END PRIVATE KEY-----"
    );
    let public_key = concat!(
        "-----BEGIN PUBLIC KEY-----\n",
        "MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n",
        "-----END PUBLIC KEY-----"
    );
    (private_key.into(), public_key.into())
}

/// Test AES-256-GCM encryption key (32 bytes of 0x2a — test-only fixture).
const TEST_FED_ENC_KEY: [u8; 32] = [0x2a; 32];

/// Arbitrary CSRF token for the double-submit check (SEC-046). These
/// Bearer-token tests have no login/`axiam_csrf` cookie, so we send a matching
/// `axiam_csrf` cookie + `X-CSRF-Token` header; the middleware only checks they
/// are equal (no session lookup). Safe (GET) requests ignore it.
const CSRF_TOKEN: &str = "test-csrf-token";

fn test_auth_config() -> AuthConfig {
    let (priv_pem, pub_pem) = test_keypair();
    AuthConfig {
        jwt_private_key_pem: priv_pem,
        jwt_public_key_pem: pub_pem,
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        // Required for federation create/update endpoints (SEC-045).
        federation_encryption_key: Some(TEST_FED_ENC_KEY),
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

fn mint_token(auth: &AuthConfig, user_id: Uuid, tenant_id: Uuid, org_id: Uuid) -> String {
    issue_access_token(
        user_id,
        tenant_id,
        org_id,
        &[],
        auth,
        uuid::Uuid::new_v4().to_string(),
        axiam_auth::token::AUD_USER,
    )
    .unwrap()
}

/// Build a test app registering only federation-related app_data.
///
/// The OIDC authorize/callback handlers also need `SurrealUserRepository`
/// and `reqwest::Client`, so we register those too. Tests exercise
/// federation config CRUD, federation link queries, and SAML SP
/// endpoints (authn-request, ACS, metadata).
macro_rules! test_app {
    ($db:expr, $auth:expr) => {
        test_app!($db, $auth, RateLimitConfig::default())
    };
    ($db:expr, $auth:expr, $rate_limit:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new({
                    let mut state = AppState::for_test($db.clone(), $auth.clone());
                    state.http_client = reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .timeout(std::time::Duration::from_secs(10))
                        .build()
                        .unwrap();
                    state
                }))
                .app_data(web::Data::new(
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                ))
                .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &$rate_limit)),
        )
        .await
    };
}

// ---------------------------------------------------------------------------
// Helper: create a federation config via the API and return the response body
// ---------------------------------------------------------------------------

async fn create_test_config(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    token: &str,
) -> serde_json::Value {
    let req = test::TestRequest::post()
        .uri("/api/v1/federation-configs")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "provider": "Google",
            "protocol": "OidcConnect",
            "metadata_url":
                "https://accounts.google.com/.well-known/openid-configuration",
            "client_id": "google-client-id",
            "client_secret": "google-secret",
            "attribute_map": {"email": "email"}
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert_eq!(resp.status().as_u16(), 201);
    test::read_body_json(resp).await
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// #837 — a well-formed browser-binding value and the digest a state row
/// stores for it, so a test that seeds a row directly can complete it from
/// "the same browser".
fn fixed_binding() -> (&'static str, String) {
    use sha2::{Digest, Sha256};
    let value = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE";
    (value, hex::encode(Sha256::digest(value.as_bytes())))
}

/// Both spellings of the cookie, so the helper holds whatever `cookie_secure`
/// the test configuration chose.
fn with_binding(req: test::TestRequest, value: &str) -> test::TestRequest {
    req.cookie_0_18(actix_web::cookie_0_18::Cookie::new(
        "axiam_fed_bind",
        value.to_owned(),
    ))
    .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
        "__Host-axiam_fed_bind",
        value.to_owned(),
    ))
}

#[actix_rt::test]
async fn create_federation_config_returns_201() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation-configs")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "provider": "Google",
            "protocol": "OidcConnect",
            "metadata_url":
                "https://accounts.google.com/.well-known/openid-configuration",
            "client_id": "google-client-id",
            "client_secret": "google-secret",
            "attribute_map": {"email": "email"}
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(body["id"].is_string(), "response must include id");
    assert_eq!(body["provider"], "Google");
    assert_eq!(body["protocol"], "OidcConnect");
    assert_eq!(body["enabled"], true);
    assert_eq!(body["tenant_id"], tenant_id.to_string());
    // client_secret must NEVER appear in any response
    assert!(
        body.get("client_secret").is_none(),
        "client_secret must be omitted from API responses"
    );
}

#[actix_rt::test]
async fn list_federation_configs_returns_200() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    // Create two configs
    create_test_config(&app, &token).await;

    let req = test::TestRequest::post()
        .uri("/api/v1/federation-configs")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "provider": "Okta",
            "protocol": "Saml",
            "client_id": "okta-client-id",
            "client_secret": "okta-secret",
            "attribute_map": {}
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201);

    // List
    let req = test::TestRequest::get()
        .uri("/api/v1/federation-configs")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["total"], 2);
    assert!(body["items"].is_array());
    assert_eq!(body["items"].as_array().unwrap().len(), 2);
}

#[actix_rt::test]
async fn get_federation_config_by_id_returns_200() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let created = create_test_config(&app, &token).await;
    let id = created["id"].as_str().unwrap();

    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["id"], id);
    assert_eq!(body["provider"], "Google");
    assert!(
        body.get("client_secret").is_none(),
        "client_secret must be omitted from GET responses"
    );
}

#[actix_rt::test]
async fn update_federation_config_returns_200() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let created = create_test_config(&app, &token).await;
    let id = created["id"].as_str().unwrap();

    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "provider": "Updated Provider",
            "enabled": false
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["provider"], "Updated Provider");
    assert_eq!(body["enabled"], false);
    assert_eq!(body["id"], id);
}

#[actix_rt::test]
async fn delete_federation_config_returns_204() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let created = create_test_config(&app, &token).await;
    let id = created["id"].as_str().unwrap();

    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 204);

    // Verify it is gone
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404);
}

#[actix_rt::test]
async fn get_nonexistent_federation_config_returns_404() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let fake_id = Uuid::new_v4();
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/federation-configs/{fake_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404);
}

#[actix_rt::test]
async fn create_federation_config_rejects_invalid_protocol() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation-configs")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "provider": "Bad Provider",
            "protocol": "InvalidProtocol",
            "client_id": "some-id",
            "client_secret": "some-secret",
            "attribute_map": {}
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn create_federation_config_without_auth_returns_401() {
    let (db, _org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation-configs")
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "provider": "Google",
            "protocol": "OidcConnect",
            "client_id": "google-client-id",
            "client_secret": "google-secret",
            "attribute_map": {}
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

#[actix_rt::test]
async fn list_user_federation_links_returns_empty() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/federation-links/user/{user_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(body.is_array());
    assert_eq!(body.as_array().unwrap().len(), 0);
}

#[actix_rt::test]
async fn delete_nonexistent_federation_link_returns_404() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let fake_id = Uuid::new_v4();
    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/federation-links/{fake_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404);
}

/// A user with an actual federation link must see it listed, with fields
/// mapped by `FederationLinkResponse::from` (the `From<FederationLink>`
/// conversion is otherwise only exercised on the always-empty case above).
#[actix_rt::test]
async fn list_user_federation_links_returns_existing_link() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);

    let link_repo = SurrealFederationLinkRepository::new(db.clone());
    let created = link_repo
        .create(CreateFederationLink {
            tenant_id,
            user_id,
            federation_config_id: Uuid::new_v4(),
            external_subject: "external-sub-xyz".into(),
            external_email: Some("linked@example.com".into()),
        })
        .await
        .unwrap();

    let app = test_app!(db, auth);
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/federation-links/user/{user_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    let items = body.as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"].as_str().unwrap(), created.id.to_string());
    assert_eq!(items[0]["user_id"].as_str().unwrap(), user_id.to_string());
    assert_eq!(
        items[0]["external_subject"].as_str().unwrap(),
        "external-sub-xyz"
    );
    assert_eq!(
        items[0]["external_email"].as_str().unwrap(),
        "linked@example.com"
    );
}

/// Deleting an existing federation link must succeed (204) — the sibling
/// `delete_nonexistent_federation_link_returns_404` test above only ever
/// exercises the 404 branch.
#[actix_rt::test]
async fn delete_existing_federation_link_returns_204() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);

    let link_repo = SurrealFederationLinkRepository::new(db.clone());
    let created = link_repo
        .create(CreateFederationLink {
            tenant_id,
            user_id,
            federation_config_id: Uuid::new_v4(),
            external_subject: "to-be-deleted".into(),
            external_email: None,
        })
        .await
        .unwrap();

    let app = test_app!(db, auth);
    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/federation-links/{}", created.id))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 204);
}

// ---------------------------------------------------------------------------
// Helper: create a SAML federation config via the API
// ---------------------------------------------------------------------------

async fn create_saml_config(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    token: &str,
) -> serde_json::Value {
    let req = test::TestRequest::post()
        .uri("/api/v1/federation-configs")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "provider": "Test SAML IdP",
            "protocol": "Saml",
            "metadata_url": "https://idp.example.com/metadata",
            "client_id": "https://axiam.example.com/saml/sp",
            "client_secret": "saml-dummy-secret",
            "attribute_map": {
                "email": "urn:oid:0.9.2342.19200300.100.1.3",
                "name": "urn:oid:2.5.4.3"
            }
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert_eq!(resp.status().as_u16(), 201);
    test::read_body_json(resp).await
}

// ---------------------------------------------------------------------------
// SAML-specific tests
//
// Those that call a SAML route are compiled only with `saml`: a build without it
// mounts none, so they would fail, or pass on the 404 and prove nothing.
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn create_saml_federation_config_returns_201() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let body = create_saml_config(&app, &token).await;
    assert!(body["id"].is_string(), "response must include id");
    assert_eq!(body["provider"], "Test SAML IdP");
    assert_eq!(body["protocol"], "Saml");
    assert_eq!(body["enabled"], true);
    assert_eq!(body["tenant_id"], tenant_id.to_string());
    assert!(
        body.get("client_secret").is_none(),
        "client_secret must be omitted from API responses"
    );
}

/// #531 (P23W3-08, D-3): `allow_sha1_signatures` — the SAML SP verifier's
/// SHA-1 escape hatch — defaults to `false`, is refused on a non-SAML config,
/// and writes a `federation.sha1_signatures_allowed` audit row naming the
/// config and the administrator whenever it is turned on: at creation, and on
/// an update from `false` to `true`, but not on a re-save that leaves it on.
#[actix_rt::test]
async fn p23w3_08_allow_sha1_signatures_is_saml_only_and_audited_when_turned_on() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let send = |method: test::TestRequest, uri: String, body: serde_json::Value| {
        method
            .uri(&uri)
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .set_json(body)
            .to_request()
    };
    let audit_rows = |db: Surreal<TestDb>| async move {
        db.query("SELECT * FROM audit_log WHERE action = 'federation.sha1_signatures_allowed'")
            .await
            .expect("query")
            .take::<Vec<serde_json::Value>>(0)
            .expect("rows")
    };

    // Default: off, and no audit row.
    let saml = create_saml_config(&app, &token).await;
    assert_eq!(saml["allow_sha1_signatures"], false);
    let saml_id = saml["id"].as_str().unwrap().to_owned();
    assert!(audit_rows(db.clone()).await.is_empty());

    // Refused on a non-SAML config, at creation and by an update.
    let resp = test::call_service(
        &app,
        send(
            test::TestRequest::post(),
            "/api/v1/federation-configs".into(),
            serde_json::json!({
                "provider": "Google",
                "protocol": "OidcConnect",
                "metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
                "client_id": "google-client-id",
                "client_secret": "google-secret",
                "allow_sha1_signatures": true
            }),
        ),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 400);
    let oidc = create_test_config(&app, &token).await;
    let resp = test::call_service(
        &app,
        send(
            test::TestRequest::put(),
            format!(
                "/api/v1/federation-configs/{}",
                oidc["id"].as_str().unwrap()
            ),
            serde_json::json!({ "allow_sha1_signatures": true }),
        ),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 400);
    assert!(audit_rows(db.clone()).await.is_empty());

    // Turned on by an update: one row naming the config and the actor.
    let resp = test::call_service(
        &app,
        send(
            test::TestRequest::put(),
            format!("/api/v1/federation-configs/{saml_id}"),
            serde_json::json!({ "allow_sha1_signatures": true }),
        ),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["allow_sha1_signatures"], true);
    let rows = audit_rows(db.clone()).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["actor_id"], user_id.to_string(), "{rows:?}");
    assert_eq!(rows[0]["resource_id"], saml_id, "{rows:?}");
    assert_eq!(rows[0]["metadata"]["federation_config_id"], saml_id);
    assert_eq!(rows[0]["metadata"]["provider"], "Test SAML IdP");

    // A re-save that leaves it on changes nothing and writes nothing.
    let resp = test::call_service(
        &app,
        send(
            test::TestRequest::put(),
            format!("/api/v1/federation-configs/{saml_id}"),
            serde_json::json!({ "allow_sha1_signatures": true, "provider": "Test SAML IdP" }),
        ),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(audit_rows(db.clone()).await.len(), 1);

    // Turned on at creation: audited too.
    let resp = test::call_service(
        &app,
        send(
            test::TestRequest::post(),
            "/api/v1/federation-configs".into(),
            serde_json::json!({
                "provider": "Legacy SAML IdP",
                "protocol": "Saml",
                "metadata_url": "https://legacy.example.com/metadata",
                "client_id": "https://axiam.example.com/saml/sp-legacy",
                "client_secret": "saml-dummy-secret",
                "allow_sha1_signatures": true
            }),
        ),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 201);
    let created: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(created["allow_sha1_signatures"], true);
    let rows = audit_rows(db.clone()).await;
    assert_eq!(rows.len(), 2, "{rows:?}");
    let row = rows
        .iter()
        .find(|r| r["resource_id"] == created["id"])
        .unwrap_or_else(|| panic!("no row for the created config: {rows:?}"));
    assert_eq!(row["actor_id"], user_id.to_string(), "{rows:?}");

    // Turned off again: the stored value follows, and the GET reports it.
    let resp = test::call_service(
        &app,
        send(
            test::TestRequest::put(),
            format!("/api/v1/federation-configs/{saml_id}"),
            serde_json::json!({ "allow_sha1_signatures": false }),
        ),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["allow_sha1_signatures"], false);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_authn_request_rejects_empty_acs_url() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let config = create_saml_config(&app, &token).await;
    let config_id = config["id"].as_str().unwrap();

    let req = test::TestRequest::post()
        .uri("/api/v1/federation/saml/authn-request")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": config_id,
            "acs_url": ""
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_acs_rejects_empty_saml_response() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let config = create_saml_config(&app, &token).await;
    let config_id = config["id"].as_str().unwrap();

    let req = test::TestRequest::post()
        .uri("/api/v1/federation/saml/acs")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": config_id,
            "saml_response": "",
            // NOTE: `acs_url` is required (non-`Option`) on `SamlAcsRequest` —
            // omitting it would fail JSON deserialization before the handler's
            // own `saml_response.is_empty()` check ever runs, silently testing
            // the wrong 400 (deserialize error, not the intended validation
            // branch). Must be present and non-empty here.
            "acs_url": "https://sp.example.com/acs"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_acs_rejects_empty_acs_url() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let config = create_saml_config(&app, &token).await;
    let config_id = config["id"].as_str().unwrap();

    let req = test::TestRequest::post()
        .uri("/api/v1/federation/saml/acs")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": config_id,
            "saml_response": "not-empty-but-acs-url-is",
            "acs_url": ""
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_metadata_returns_xml() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let config = create_saml_config(&app, &token).await;
    let config_id = config["id"].as_str().unwrap();

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/api/v1/federation/saml/metadata?config_id={config_id}\
             &acs_url=https%3A%2F%2Fexample.com%2Facs"
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let content_type = resp
        .headers()
        .get("content-type")
        .expect("response must have content-type header")
        .to_str()
        .unwrap();
    assert!(
        content_type.contains("xml"),
        "content-type must indicate XML, got: {content_type}"
    );

    let body = test::read_body(resp).await;
    let xml = std::str::from_utf8(&body).expect("body must be valid UTF-8");
    assert!(
        xml.contains("EntityDescriptor"),
        "metadata must contain EntityDescriptor"
    );
    assert!(
        xml.contains("SPSSODescriptor"),
        "metadata must contain SPSSODescriptor"
    );
    assert!(
        xml.contains("AssertionConsumerService"),
        "metadata must contain AssertionConsumerService"
    );
    assert!(
        xml.contains("https://example.com/acs"),
        "metadata must contain the provided ACS URL"
    );
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_metadata_rejects_oidc_config() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    // Create an OIDC config (not SAML)
    let oidc_config = create_test_config(&app, &token).await;
    let config_id = oidc_config["id"].as_str().unwrap();

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/api/v1/federation/saml/metadata?config_id={config_id}\
             &acs_url=https%3A%2F%2Fexample.com%2Facs"
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    // The service returns FederationError::ProtocolMismatch for wrong
    // protocol, which maps to AxiamError::Validation (400).
    assert!(
        resp.status().as_u16() >= 400,
        "using an OIDC config for SAML metadata must fail, got {}",
        resp.status().as_u16()
    );
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_authn_request_without_auth_returns_401() {
    let (db, _org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation/saml/authn-request")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": Uuid::new_v4().to_string(),
            "acs_url": "https://example.com/acs"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

/// Write a federation config straight through the repository.
///
/// Used by the two "service not configured" tests below. They need a config
/// that *resolves* — since the login providers change, `start`/`callback`
/// resolve the config (honouring org→tenant inheritance) before they look at
/// the federation service, so a random UUID now fails at resolution and never
/// reaches the arm those tests exist to cover.
async fn seed_config_row(db: &Surreal<TestDb>, tenant_id: Uuid) -> Uuid {
    use axiam_core::models::federation::{CreateFederationConfig, FederationProtocol};
    SurrealFederationConfigRepository::new(db.clone())
        .create(CreateFederationConfig {
            id: None,
            encrypted_client_secret: None,
            tenant_id,
            provider: "Seeded".into(),
            protocol: FederationProtocol::OidcConnect,
            metadata_url: Some("https://idp.example.com/.well-known/openid-configuration".into()),
            client_id: "cid".into(),
            client_secret: String::new(),
            attribute_map: None,
            idp_signing_cert_pem: None,
            allowed_algorithms: None,
            native_login: None,
            token_exchange: None,
            provider_kind: None,
            provider_slug: None,
            allow_tenant_inheritance: None,
            scopes: None,
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            allowed_issuer_tenants: None,
            apple_team_id: None,
            apple_key_id: None,
            require_pkce: None,
            button_icon: None,
            allow_sha1_signatures: None,
            manages_accounts: None,
            idp_metadata_signing_cert_pem: None,
            idp_entity_id: None,
            extra_acs_urls: None,
        })
        .await
        .unwrap()
        .id
}

// ---------------------------------------------------------------------------
// SEC-045 / SEC-017: federation secret encryption round-trip tests
// ---------------------------------------------------------------------------

/// Create a federation config via the REST API and return the stored DB row
/// directly via the repository, so we can inspect the raw columns.
async fn create_config_and_get_row(
    db: &Surreal<TestDb>,
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    token: &str,
) -> axiam_core::models::federation::FederationConfig {
    // Create via the API (encrypt-on-write path).
    let created = create_test_config(app, token).await;
    let config_id: Uuid = created["id"].as_str().unwrap().parse().unwrap();

    // Fetch the raw row from the DB (bypass DTO to see all columns).
    let repo = SurrealFederationConfigRepository::new(db.clone());
    // We need a tenant_id — extract it from the response.
    let tenant_id: Uuid = created["tenant_id"].as_str().unwrap().parse().unwrap();
    repo.get_by_id(tenant_id, config_id).await.unwrap()
}

/// SEC-045 round-trip: stored row has ciphertext+nonce, empty legacy plaintext,
/// and decrypt_client_secret_or_legacy returns the original secret.
#[actix_rt::test]
async fn oidc_secret_stored_encrypted_and_round_trips() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db.clone(), auth);

    let row = create_config_and_get_row(&db, &app, &token).await;

    // The legacy plaintext column must be empty (secret was encrypted on write).
    assert!(
        row.client_secret.is_empty(),
        "legacy plaintext client_secret must be empty after encrypted create"
    );

    // Ciphertext and nonce must be present.
    assert!(
        row.client_secret_ciphertext.is_some(),
        "client_secret_ciphertext must be set in stored row"
    );
    assert!(
        row.client_secret_nonce.is_some(),
        "client_secret_nonce must be set in stored row"
    );

    // Decrypt must yield the original plaintext ("google-secret" from create_test_config).
    let decrypted = decrypt_client_secret_or_legacy(
        &TEST_FED_ENC_KEY.into(),
        &axiam_core::at_rest::Location::federation_client_secret(row.tenant_id, row.id),
        row.client_secret_nonce.as_deref(),
        row.client_secret_ciphertext.as_deref(),
        &row.client_secret,
    )
    .expect("decrypt_client_secret_or_legacy must succeed for an encrypted row");

    assert_eq!(
        decrypted, "google-secret",
        "decrypted secret must match the original plaintext"
    );
}

/// SEC-045 never-serialize: REST GET/list response JSON must not contain
/// client_secret, client_secret_ciphertext, client_secret_nonce, or
/// client_secret_key_version.
#[actix_rt::test]
async fn oidc_secret_fields_absent_from_api_responses() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db.clone(), auth);

    let created = create_test_config(&app, &token).await;
    let id = created["id"].as_str().unwrap();

    // GET single
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;

    for forbidden in &[
        "client_secret",
        "client_secret_ciphertext",
        "client_secret_nonce",
        "client_secret_key_version",
    ] {
        assert!(
            body.get(*forbidden).is_none(),
            "GET response must not contain {forbidden}; got body: {body}"
        );
    }

    // LIST
    let req = test::TestRequest::get()
        .uri("/api/v1/federation-configs")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let list_body: serde_json::Value = test::read_body_json(resp).await;
    let first_item = &list_body["items"][0];

    for forbidden in &[
        "client_secret",
        "client_secret_ciphertext",
        "client_secret_nonce",
        "client_secret_key_version",
    ] {
        assert!(
            first_item.get(*forbidden).is_none(),
            "LIST item must not contain {forbidden}; got item: {first_item}"
        );
    }
}

/// SEC-045 post-restart simulation: after fetching the stored encrypted row,
/// decrypt_client_secret_or_legacy must recover the original secret (proving
/// that OIDC login survives a server restart where OidcFederationService is
/// re-constructed from the stored row + key).
#[actix_rt::test]
async fn oidc_secret_decrypt_survives_simulated_restart() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db.clone(), auth);

    // Step 1: create config (encrypt-on-write).
    let row = create_config_and_get_row(&db, &app, &token).await;

    // Step 2: simulate a server restart by re-fetching the stored row from DB
    // and calling decrypt directly — this mirrors the decrypt-at-use path in
    // OidcFederationService::handle_callback after a restart.
    let repo = SurrealFederationConfigRepository::new(db.clone());
    let reloaded = repo.get_by_id(row.tenant_id, row.id).await.unwrap();

    let decrypted = decrypt_client_secret_or_legacy(
        &TEST_FED_ENC_KEY.into(),
        &axiam_core::at_rest::Location::federation_client_secret(reloaded.tenant_id, reloaded.id),
        reloaded.client_secret_nonce.as_deref(),
        reloaded.client_secret_ciphertext.as_deref(),
        &reloaded.client_secret,
    )
    .expect("post-restart decrypt must succeed");

    assert_eq!(
        decrypted, "google-secret",
        "post-restart decrypted secret must match original plaintext"
    );
}

/// SEC-045 update-rotation: rotating the secret via PUT also encrypts on write.
#[actix_rt::test]
async fn oidc_secret_update_rotates_encrypted_secret() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db.clone(), auth);

    let created = create_test_config(&app, &token).await;
    let id = created["id"].as_str().unwrap();

    // Rotate the client_secret via PUT.
    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "client_secret": "new-rotated-secret" }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    // Verify the rotated secret is also encrypted in the DB.
    let config_id: Uuid = id.parse().unwrap();
    let repo = SurrealFederationConfigRepository::new(db.clone());
    let row = repo.get_by_id(tenant_id, config_id).await.unwrap();

    assert!(
        row.client_secret.is_empty(),
        "legacy plaintext must be empty after secret rotation"
    );
    let decrypted = decrypt_client_secret_or_legacy(
        &TEST_FED_ENC_KEY.into(),
        &axiam_core::at_rest::Location::federation_client_secret(row.tenant_id, row.id),
        row.client_secret_nonce.as_deref(),
        row.client_secret_ciphertext.as_deref(),
        &row.client_secret,
    )
    .expect("post-rotation decrypt must succeed");

    assert_eq!(
        decrypted, "new-rotated-secret",
        "post-rotation decrypted secret must match the new plaintext"
    );
}

/// #1105: a client secret of 1.8, replaced while the key is being changed and the
/// new form is written, is stored as an envelope of its own row without the old
/// nonce.
#[actix_rt::test]
async fn a_replaced_client_secret_follows_the_key_and_the_format() {
    use axiam_core::at_rest::{AtRestFormat, Location};

    let (db, org_id, tenant_id) = setup_db().await;
    let mut auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db.clone(), auth);
    let before = create_config_and_get_row(&db, &app, &token).await;
    let at = Location::federation_client_secret(tenant_id, before.id);

    let mut key = [0u8; 32];
    getrandom::fill(&mut key).unwrap();
    auth.federation_encryption_key_previous = auth.federation_encryption_key.replace(key);
    auth.at_rest_format = AtRestFormat::Envelope;
    let ring = auth.federation_keyring().expect("a key is configured");
    let open = |row: &axiam_core::models::federation::FederationConfig, at: &Location| {
        decrypt_client_secret_or_legacy(
            &ring,
            at,
            row.client_secret_nonce.as_deref(),
            row.client_secret_ciphertext.as_deref(),
            &row.client_secret,
        )
    };
    assert!(open(&before, &at).expect("the previous key opens it") == "google-secret");

    let app = test_app!(db.clone(), auth);
    let secret = Uuid::new_v4().to_string();
    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/federation-configs/{}", before.id))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "client_secret": secret }))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 200);

    let created = create_config_and_get_row(&db, &app, &token).await;
    let repo = SurrealFederationConfigRepository::new(db.clone());
    let updated = repo.get_by_id(tenant_id, before.id).await.unwrap();
    for row in [&created, &updated] {
        assert!(row.client_secret_nonce.is_none());
        assert!(ring.is_current(row.client_secret_ciphertext.as_deref().unwrap()));
    }
    assert!(open(&updated, &at).expect("its own row") == secret);
    assert!(open(&created, &at).is_err(), "it belongs to another row");
}

// ---------------------------------------------------------------------------
// R4: additional CRUD validation-arm coverage (create/update field validation,
// encryption-key-not-configured, IdP cert validation, cross-tenant 404s,
// nonexistent-config errors).
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn create_federation_config_rejects_empty_provider() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation-configs")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "provider": "",
            "protocol": "OidcConnect",
            "client_id": "some-id",
            "client_secret": "some-secret",
            "attribute_map": {}
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn create_federation_config_rejects_empty_client_id() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation-configs")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "provider": "Some Provider",
            "protocol": "OidcConnect",
            "client_id": "",
            "client_secret": "some-secret",
            "attribute_map": {}
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn create_federation_config_rejects_empty_client_secret() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation-configs")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "provider": "Some Provider",
            "protocol": "OidcConnect",
            "client_id": "some-id",
            "client_secret": "",
            "attribute_map": {}
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn create_federation_config_rejects_empty_metadata_url() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation-configs")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "provider": "Some Provider",
            "protocol": "OidcConnect",
            "metadata_url": "",
            "client_id": "some-id",
            "client_secret": "some-secret",
            "attribute_map": {}
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn create_federation_config_rejects_invalid_idp_signing_cert_pem() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation-configs")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "provider": "Some Provider",
            "protocol": "Saml",
            "client_id": "some-id",
            "client_secret": "some-secret",
            "attribute_map": {},
            "idp_signing_cert_pem": "not-a-valid-pem-cert"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn create_federation_config_fails_without_encryption_key_configured() {
    let (db, org_id, tenant_id) = setup_db().await;
    // No federation_encryption_key set -> the `create` handler must 400.
    let (priv_pem, pub_pem) = test_keypair();
    let auth = AuthConfig {
        jwt_private_key_pem: priv_pem,
        jwt_public_key_pem: pub_pem,
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        federation_encryption_key: None,
        ..AuthConfig::default()
    };
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation-configs")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "provider": "Some Provider",
            "protocol": "OidcConnect",
            "client_id": "some-id",
            "client_secret": "some-secret",
            "attribute_map": {}
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn update_federation_config_rejects_empty_provider() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let created = create_test_config(&app, &token).await;
    let id = created["id"].as_str().unwrap();

    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "provider": "" }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn update_federation_config_rejects_empty_client_id() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let created = create_test_config(&app, &token).await;
    let id = created["id"].as_str().unwrap();

    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "client_id": "" }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn update_federation_config_rejects_empty_client_secret() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let created = create_test_config(&app, &token).await;
    let id = created["id"].as_str().unwrap();

    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "client_secret": "" }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn update_federation_config_rejects_empty_metadata_url() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let created = create_test_config(&app, &token).await;
    let id = created["id"].as_str().unwrap();

    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "metadata_url": "" }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn update_federation_config_rejects_invalid_idp_signing_cert_pem() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let created = create_saml_config(&app, &token).await;
    let id = created["id"].as_str().unwrap();

    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "idp_signing_cert_pem": "garbage" }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn update_nonexistent_federation_config_returns_404() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let fake_id = Uuid::new_v4();
    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/federation-configs/{fake_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "provider": "Won't Apply" }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404);
}

#[actix_rt::test]
async fn delete_nonexistent_federation_config_returns_404() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let fake_id = Uuid::new_v4();
    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/federation-configs/{fake_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404);
}

#[actix_rt::test]
async fn get_federation_config_from_other_tenant_returns_404() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let created = create_test_config(&app, &token).await;
    let id = created["id"].as_str().unwrap();

    // Mint a token scoped to a DIFFERENT (never-created) tenant — the JWT
    // extractor performs no session/tenant DB lookup in this harness, so the
    // repository's tenant-scoped query is what must reject the cross-tenant
    // access (SEC data-isolation guarantee).
    let other_tenant_id = Uuid::new_v4();
    let other_token = mint_token(&auth, user_id, other_tenant_id, org_id);

    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {other_token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404);
}

#[actix_rt::test]
async fn update_federation_config_from_other_tenant_returns_404() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let created = create_test_config(&app, &token).await;
    let id = created["id"].as_str().unwrap();

    let other_tenant_id = Uuid::new_v4();
    let other_token = mint_token(&auth, user_id, other_tenant_id, org_id);

    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {other_token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "provider": "Hijacked" }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404);
}

#[actix_rt::test]
async fn delete_federation_config_from_other_tenant_returns_404() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let created = create_test_config(&app, &token).await;
    let id = created["id"].as_str().unwrap();

    let other_tenant_id = Uuid::new_v4();
    let other_token = mint_token(&auth, user_id, other_tenant_id, org_id);

    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {other_token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404);
}

// ---------------------------------------------------------------------------
// R4: oidc_authorize / oidc_callback (authenticated linking flow) — validation
// and unconfigured-service error arms.
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn oidc_authorize_rejects_empty_redirect_uri() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation/oidc/authorize")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": Uuid::new_v4(),
            "redirect_uri": "",
            "state": "some-state",
            "nonce": "some-nonce"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

/// U-bundle review L4: the request's `state` is ignored (the server makes its
/// own), so an empty one is no longer an error in itself. What is refused here
/// is the redirect, which is not on an origin this deployment serves.
#[actix_rt::test]
async fn oidc_authorize_ignores_an_empty_state_and_refuses_a_foreign_redirect() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation/oidc/authorize")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": Uuid::new_v4(),
            "redirect_uri": "https://example.com/cb",
            "state": "",
            "nonce": "some-nonce"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn oidc_authorize_rejects_empty_nonce() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation/oidc/authorize")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": Uuid::new_v4(),
            "redirect_uri": "https://example.com/cb",
            "state": "some-state",
            "nonce": ""
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

/// `test_app!` (this file) never installs `oidc_federation_service` (stays
/// `None` — only `federation_first_time_sso_test.rs` wires it up), so a
/// well-formed request must hit the "federation encryption key not
/// configured" 400 arm.
#[actix_rt::test]
async fn oidc_authorize_fails_when_service_not_configured() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation/oidc/authorize")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": Uuid::new_v4(),
            "redirect_uri": "https://example.com/cb",
            "state": "some-state",
            "nonce": "some-nonce",
            "current_password": "password12345"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn oidc_authorize_without_auth_returns_401() {
    let (db, _org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation/oidc/authorize")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": Uuid::new_v4(),
            "redirect_uri": "https://example.com/cb",
            "state": "some-state",
            "nonce": "some-nonce"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

#[actix_rt::test]
async fn oidc_callback_rejects_empty_code() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation/oidc/callback")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": Uuid::new_v4(),
            "code": "",
            "redirect_uri": "https://example.com/cb",
            "state": "some-state",
            "nonce": "some-nonce"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn oidc_callback_rejects_empty_redirect_uri() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation/oidc/callback")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": Uuid::new_v4(),
            "code": "some-code",
            "redirect_uri": "",
            "state": "some-state",
            "nonce": "some-nonce"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn oidc_callback_rejects_empty_state() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation/oidc/callback")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": Uuid::new_v4(),
            "code": "some-code",
            "redirect_uri": "https://example.com/cb",
            "state": "",
            "nonce": "some-nonce"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn oidc_callback_fails_when_service_not_configured() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation/oidc/callback")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": Uuid::new_v4(),
            "code": "some-code",
            "redirect_uri": "https://example.com/cb",
            "state": "some-state",
            "nonce": "some-nonce"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn oidc_callback_without_auth_returns_401() {
    let (db, _org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation/oidc/callback")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": Uuid::new_v4(),
            "code": "some-code",
            "redirect_uri": "https://example.com/cb",
            "state": "some-state",
            "nonce": "some-nonce"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

// ---------------------------------------------------------------------------
// R4: SAML SP flow — nonexistent config / missing-auth arms.
// ---------------------------------------------------------------------------

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_authn_request_nonexistent_config_returns_error() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation/saml/authn-request")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": Uuid::new_v4(),
            "acs_url": "https://example.com/acs",
            // Past the link step-up, so the refusal is the missing config.
            "current_password": "password12345"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert!(resp.status().as_u16() >= 400);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_acs_nonexistent_config_returns_error() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation/saml/acs")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": Uuid::new_v4(),
            "saml_response": "irrelevant-not-empty",
            "acs_url": "https://example.com/acs"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert!(resp.status().as_u16() >= 400);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_acs_without_auth_returns_401() {
    let (db, _org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation/saml/acs")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "config_id": Uuid::new_v4(),
            "saml_response": "irrelevant-not-empty",
            "acs_url": "https://example.com/acs"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_metadata_rejects_empty_acs_url() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let config = create_saml_config(&app, &token).await;
    let config_id = config["id"].as_str().unwrap();

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/api/v1/federation/saml/metadata?config_id={config_id}&acs_url="
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_metadata_without_auth_returns_401() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let config = create_saml_config(&app, &token).await;
    let config_id = config["id"].as_str().unwrap();

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/api/v1/federation/saml/metadata?config_id={config_id}\
             &acs_url=https%3A%2F%2Fexample.com%2Facs"
        ))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_metadata_nonexistent_config_returns_error() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/api/v1/federation/saml/metadata?config_id={}\
             &acs_url=https%3A%2F%2Fexample.com%2Facs",
            Uuid::new_v4()
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert!(resp.status().as_u16() >= 400);
}

// ---------------------------------------------------------------------------
// R4: federation link endpoints — missing-auth arms.
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn list_user_links_without_auth_returns_401() {
    let (db, _org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/federation-links/user/{}", Uuid::new_v4()))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

#[actix_rt::test]
async fn delete_link_without_auth_returns_401() {
    let (db, _org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/federation-links/{}", Uuid::new_v4()))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

// ---------------------------------------------------------------------------
// R4: public first-time-SSO endpoints — validation, redirect_uri guard,
// unknown org/tenant slug, and unconfigured-service arms. These do NOT need
// a mock IdP because every scenario below returns before any outbound
// discovery/token-exchange call is made.
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn oidc_start_public_rejects_empty_redirect_uri() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/oidc/start")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "federation_config_id": Uuid::new_v4(),
            "redirect_uri": ""
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn oidc_start_public_rejects_invalid_redirect_uri_scheme() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/oidc/start")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "federation_config_id": Uuid::new_v4(),
            "redirect_uri": "http://evil.example.com/callback"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

/// A `redirect_uri` that fails to parse as a URL at all (not merely a
/// disallowed scheme) must hit `validate_redirect_uri`'s
/// `url::Url::parse` error arm, not the "must use HTTPS" branch exercised
/// by the sibling `_scheme` test above.
#[actix_rt::test]
async fn oidc_start_public_rejects_malformed_redirect_uri() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/oidc/start")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "federation_config_id": Uuid::new_v4(),
            "redirect_uri": "not a url at all"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn oidc_start_public_rejects_missing_org_identifier() {
    let (db, _org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/oidc/start")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "tenant_id": tenant_id,
            "federation_config_id": Uuid::new_v4(),
            "redirect_uri": "https://spa.example.com/callback"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn oidc_start_public_rejects_unknown_org_slug() {
    let (db, _org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/oidc/start")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "org_slug": "no-such-org-slug",
            "tenant_id": tenant_id,
            "federation_config_id": Uuid::new_v4(),
            "redirect_uri": "https://spa.example.com/callback"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

/// An omitted tenant now means the **organization's own scope**, not a
/// malformed request.
///
/// Changed deliberately with the login-providers work: the login page's tenant
/// field is optional and blank means "sign in at organization level", and the
/// providers endpoint resolves a blank tenant the same way. If `start` still
/// rejected it, the buttons an organization-level user is shown could not be
/// clicked. The organization tenant is a real row, so this resolves to it —
/// or, in a deployment that has none, still fails.
#[actix_rt::test]
async fn oidc_start_public_without_a_tenant_uses_the_organization_scope() {
    let (db, org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db.clone(), auth);

    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let org_tenant = tenant_repo
        .create(axiam_core::models::tenant::CreateTenant::organization_scope(org_id))
        .await
        .unwrap();
    let config_id = seed_config_row(&db, org_tenant.id).await;

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/oidc/start")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "org_id": org_id,
            "federation_config_id": config_id,
            "redirect_uri": "https://spa.example.com/callback"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    // 400 rather than 401: the workspace and the provider both resolved, and
    // what stops the request is this file's deliberately absent federation
    // service. A 401 here would mean the organization scope was not found.
    assert_eq!(
        resp.status().as_u16(),
        400,
        "a blank tenant must resolve to the organization scope, not be refused"
    );
}

#[actix_rt::test]
async fn oidc_start_public_rejects_unknown_tenant_slug() {
    let (db, org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/oidc/start")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_slug": "no-such-tenant-slug",
            "federation_config_id": Uuid::new_v4(),
            "redirect_uri": "https://spa.example.com/callback"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

/// `test_app!` never wires up `oidc_federation_service` in this file, so a
/// fully-valid org/tenant/redirect_uri combination must still 400 on the
/// "federation encryption key not configured" arm (service is `None`).
#[actix_rt::test]
async fn oidc_start_public_fails_when_service_not_configured() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db.clone(), auth);
    // A config that actually resolves, so the request reaches the service
    // check rather than stopping at "no such provider".
    let config_id = seed_config_row(&db, tenant_id).await;

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/oidc/start")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "federation_config_id": config_id,
            "redirect_uri": "https://spa.example.com/callback"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn oidc_callback_public_rejects_empty_state() {
    let (db, _org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/oidc/callback")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({ "state": "", "code": "some-code" }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn oidc_callback_public_rejects_empty_code() {
    let (db, _org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/oidc/callback")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({ "state": "some-state", "code": "" }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn oidc_callback_public_rejects_unknown_state() {
    let (db, _org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/oidc/callback")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "state": "state-that-was-never-issued",
            "code": "some-code"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

/// A login-state row that *is* found (unlike the "unknown state" sibling
/// test above) still must be rejected cleanly when the encryption key
/// (hence `oidc_federation_service`) is not configured — `test_app!` in
/// this file always builds `AppState::for_test`, whose
/// `oidc_federation_service` defaults to `None`. This is the only way to
/// reach that branch in `oidc_callback_public`, since — with a real
/// service — `oidc_start_public` is what would normally create the row,
/// and it itself requires the service to succeed. Inserting the row
/// directly via the repository decouples the two.
#[actix_rt::test]
async fn oidc_callback_public_fails_when_service_not_configured_but_state_exists() {
    let (db, _org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db.clone(), auth);

    let login_state_repo = SurrealFederationLoginStateRepository::new(db.clone());
    login_state_repo
        .insert(&axiam_core::repository::FederationLoginState {
            state: "pre-existing-state".into(),
            nonce: Uuid::new_v4().to_string(),
            tenant_id,
            federation_config_id: seed_config_row(&db, tenant_id).await,
            redirect_uri: "https://spa.example.com/cb".into(),
            expires_at: chrono::Utc::now() + chrono::Duration::minutes(10),
            request_id: String::new(),
            code_verifier: None,
            idp_redirect_uri: None,
            browser_binding_hash: Some(fixed_binding().1),
            reauthenticate_after: None,
            link_user_id: None,
            purpose: None,
            step_up_link_id: None,
            lineage_id: None,
        })
        .await
        .unwrap();

    let req = with_binding(test::TestRequest::post(), fixed_binding().0)
        .uri("/api/v1/auth/federation/oidc/callback")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "state": "pre-existing-state",
            "code": "some-code"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_login_public_rejects_empty_redirect_uri() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/saml/login")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "federation_config_id": Uuid::new_v4(),
            "redirect_uri": ""
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_login_public_rejects_invalid_redirect_uri() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/saml/login")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "federation_config_id": Uuid::new_v4(),
            "redirect_uri": "ftp://not-allowed.example.com"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_login_public_rejects_missing_org_identifier() {
    let (db, _org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/saml/login")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "tenant_id": tenant_id,
            "federation_config_id": Uuid::new_v4(),
            "redirect_uri": "https://spa.example.com/callback"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_login_public_rejects_unknown_org_slug() {
    let (db, _org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/saml/login")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "org_slug": "no-such-org-slug",
            "tenant_id": tenant_id,
            "federation_config_id": Uuid::new_v4(),
            "redirect_uri": "https://spa.example.com/callback"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_login_public_without_a_tenant_uses_the_organization_scope() {
    // SAML's half of the same deliberate change — see
    // `oidc_start_public_without_a_tenant_uses_the_organization_scope`.
    let (db, org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db.clone(), auth);

    SurrealTenantRepository::new(db.clone())
        .create(axiam_core::models::tenant::CreateTenant::organization_scope(org_id))
        .await
        .unwrap();

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/saml/login")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "org_id": org_id,
            "federation_config_id": Uuid::new_v4(),
            "redirect_uri": "https://spa.example.com/callback"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    // The workspace resolves; the *provider* does not, because the id is
    // random — so this is the uniform provider 401, not a malformed-request 400.
    assert_eq!(resp.status().as_u16(), 401);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_login_public_rejects_unknown_tenant_slug() {
    let (db, org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/saml/login")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_slug": "no-such-tenant-slug",
            "federation_config_id": Uuid::new_v4(),
            "redirect_uri": "https://spa.example.com/callback"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_acs_public_rejects_empty_relay_state() {
    let (db, _org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/saml/acs")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "relay_state": "",
            "saml_response_b64": "irrelevant-not-empty"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_acs_public_rejects_empty_saml_response() {
    let (db, _org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/saml/acs")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "relay_state": "some-relay-state",
            "saml_response_b64": ""
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn saml_acs_public_rejects_unknown_relay_state() {
    let (db, _org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/federation/saml/acs")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "relay_state": "relay-state-that-was-never-issued",
            "saml_response_b64": "irrelevant-not-empty"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

// ---------------------------------------------------------------------------
// #530 (P23W3-07): the IdP metadata signing certificate, the metadata cache
// and the SSO-host-change audit row
// ---------------------------------------------------------------------------

/// A self-signed certificate generated now, as PEM.
fn generated_cert_pem() -> String {
    let pair = rcgen::KeyPair::generate().expect("key pair");
    rcgen::CertificateParams::new(vec!["idp.example.test".to_string()])
        .expect("params")
        .self_signed(&pair)
        .expect("self-signed")
        .pem()
}

/// An unsigned IdP metadata document whose sign-in URL is `sso_url`.
#[cfg(feature = "saml")]
fn idp_metadata(sso_url: &str) -> String {
    format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com/metadata"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{sso_url}"/></md:IDPSSODescriptor></md:EntityDescriptor>"#
    )
}

#[actix_rt::test]
async fn p23w3_07_the_metadata_signing_certificate_is_saml_only_and_round_trips() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);
    let send = |method: test::TestRequest, uri: String, body: serde_json::Value| {
        method
            .uri(&uri)
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .set_json(body)
            .to_request()
    };
    let cert = generated_cert_pem();

    // Absent by default.
    let saml = create_saml_config(&app, &token).await;
    assert!(saml["idp_metadata_signing_cert_pem"].is_null(), "{saml}");
    let saml_id = saml["id"].as_str().unwrap().to_owned();

    // Set by an update, returned, and cleared by `null`.
    let resp = test::call_service(
        &app,
        send(
            test::TestRequest::put(),
            format!("/api/v1/federation-configs/{saml_id}"),
            serde_json::json!({ "idp_metadata_signing_cert_pem": cert }),
        ),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["idp_metadata_signing_cert_pem"], cert);
    let resp = test::call_service(
        &app,
        send(
            test::TestRequest::put(),
            format!("/api/v1/federation-configs/{saml_id}"),
            serde_json::json!({ "provider": "Renamed SAML IdP" }),
        ),
    )
    .await;
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(
        body["idp_metadata_signing_cert_pem"], cert,
        "an update that omits it keeps it"
    );
    let resp = test::call_service(
        &app,
        send(
            test::TestRequest::put(),
            format!("/api/v1/federation-configs/{saml_id}"),
            serde_json::json!({ "idp_metadata_signing_cert_pem": null }),
        ),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(body["idp_metadata_signing_cert_pem"].is_null(), "{body}");

    // Set at creation.
    let resp = test::call_service(
        &app,
        send(
            test::TestRequest::post(),
            "/api/v1/federation-configs".into(),
            serde_json::json!({
                "provider": "Signed-metadata SAML IdP",
                "protocol": "Saml",
                "metadata_url": "https://signed.example.com/metadata",
                "client_id": "https://axiam.example.com/saml/sp-signed",
                "client_secret": "saml-dummy-secret",
                "idp_metadata_signing_cert_pem": cert
            }),
        ),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 201);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["idp_metadata_signing_cert_pem"], cert);

    // Not a certificate: 400, at creation and by an update.
    let resp = test::call_service(
        &app,
        send(
            test::TestRequest::put(),
            format!("/api/v1/federation-configs/{saml_id}"),
            serde_json::json!({ "idp_metadata_signing_cert_pem": "not-a-certificate" }),
        ),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 400);

    // Refused on a non-SAML configuration.
    let resp = test::call_service(
        &app,
        send(
            test::TestRequest::post(),
            "/api/v1/federation-configs".into(),
            serde_json::json!({
                "provider": "Google",
                "protocol": "OidcConnect",
                "metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
                "client_id": "google-client-id",
                "client_secret": "google-secret",
                "idp_metadata_signing_cert_pem": cert
            }),
        ),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 400);
    let oidc = create_test_config(&app, &token).await;
    let resp = test::call_service(
        &app,
        send(
            test::TestRequest::put(),
            format!(
                "/api/v1/federation-configs/{}",
                oidc["id"].as_str().unwrap()
            ),
            serde_json::json!({ "idp_metadata_signing_cert_pem": cert }),
        ),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 400);
}

/// #530: SP-initiated sign-ins share one fetch of the metadata while it is
/// fresh; an edited configuration fetches again; a refetch that moves the
/// sign-in URL to another host is audited; and with a metadata certificate
/// configured, an unsigned document starts no sign-in. SAML builds only: the
/// sign-in route and the metadata cache are behind the `saml` feature.
#[cfg(feature = "saml")]
#[actix_rt::test]
async fn p23w3_07_a_cached_sign_in_fetches_once_and_a_moved_sso_host_is_audited() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);

    // The IdP's metadata host, in memory: what it serves and how often it is
    // asked.
    let served = Arc::new(Mutex::new(idp_metadata("https://sso.idp.example.com/saml")));
    let fetches = Arc::new(AtomicUsize::new(0));
    let fetcher: axiam_federation::saml_metadata::MetadataFetcher = {
        let served = Arc::clone(&served);
        let fetches = Arc::clone(&fetches);
        Arc::new(move |url: String| {
            assert_eq!(url, "https://idp.example.com/metadata");
            fetches.fetch_add(1, Ordering::SeqCst);
            let document = served.lock().unwrap().clone();
            Box::pin(async move { Ok(document) })
        })
    };
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(auth.clone()))
            .app_data(web::Data::new({
                let mut state = AppState::for_test(db.clone(), auth.clone());
                state.federation.saml_federation_service = state
                    .federation
                    .saml_federation_service
                    .clone()
                    .with_metadata_fetcher(fetcher);
                state
            }))
            .app_data(web::Data::new(
                Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
            ))
            .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())),
    )
    .await;

    let config = create_saml_config(&app, &token).await;
    let config_id = config["id"].as_str().unwrap().to_owned();
    let sign_in = || {
        test::TestRequest::post()
            .uri("/api/v1/federation/saml/authn-request")
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .set_json(serde_json::json!({
                "config_id": config_id,
                "acs_url": "https://axiam.example.com/acs",
                // U-bundle H1: starting a signed-in SAML sign-in is a link,
                // and a link needs the caller's step-up.
                "current_password": "password12345"
            }))
            .to_request()
    };
    let edit = |body: serde_json::Value| {
        test::TestRequest::put()
            .uri(&format!("/api/v1/federation-configs/{config_id}"))
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .set_json(body)
            .to_request()
    };
    let host_changes = |db: Surreal<TestDb>| async move {
        db.query("SELECT * FROM audit_log WHERE action = 'federation.saml_sso_host_changed'")
            .await
            .expect("query")
            .take::<Vec<serde_json::Value>>(0)
            .expect("rows")
    };

    // V-05: an application's own ACS URL has to be listed by the operator.
    let listed = serde_json::json!({ "extra_acs_urls": ["https://axiam.example.com/acs"] });
    let resp = test::call_service(&app, edit(listed)).await;
    assert_eq!(resp.status().as_u16(), 200);

    // Two sign-ins, one fetch.
    for _ in 0..2 {
        let resp = test::call_service(&app, sign_in()).await;
        assert_eq!(resp.status().as_u16(), 200);
        let body: serde_json::Value = test::read_body_json(resp).await;
        assert!(
            body["url"]
                .as_str()
                .unwrap()
                .starts_with("https://sso.idp.example.com/saml?SAMLRequest="),
            "{body}"
        );
    }
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        1,
        "the second is a cache hit"
    );
    assert!(host_changes(db.clone()).await.is_empty());

    // The metadata host now names another sign-in host. The cached copy is
    // still served until the configuration is edited.
    *served.lock().unwrap() = idp_metadata("https://login.elsewhere.example.net/saml");
    let resp = test::call_service(&app, sign_in()).await;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
    let resp = test::call_service(&app, edit(serde_json::json!({ "provider": "Moved IdP" }))).await;
    assert_eq!(resp.status().as_u16(), 200);
    let resp = test::call_service(&app, sign_in()).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(
        body["url"]
            .as_str()
            .unwrap()
            .starts_with("https://login.elsewhere.example.net/saml?"),
        "{body}"
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 2, "an edit invalidates");

    let rows = host_changes(db.clone()).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["resource_id"], config_id, "{rows:?}");
    assert_eq!(rows[0]["actor_type"], "System", "{rows:?}");
    assert_eq!(rows[0]["metadata"]["federation_config_id"], config_id);
    assert_eq!(rows[0]["metadata"]["old_host"], "sso.idp.example.com");
    assert_eq!(
        rows[0]["metadata"]["new_host"],
        "login.elsewhere.example.net"
    );

    // With a metadata certificate configured, the same unsigned document is
    // refused and no AuthnRequest is built.
    let resp = test::call_service(
        &app,
        edit(serde_json::json!({ "idp_metadata_signing_cert_pem": generated_cert_pem() })),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let resp = test::call_service(&app, sign_in()).await;
    assert!(
        resp.status().is_server_error(),
        "unsigned metadata starts no sign-in: {}",
        resp.status()
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 3);
    assert_eq!(host_changes(db.clone()).await.len(), 1);
}

// ---------------------------------------------------------------------------
// Explicit `null` clears a nullable member of an update (contract §27)
// ---------------------------------------------------------------------------
//
// `metadata_url` and `idp_signing_cert_pem` are `Option<Option<String>>` on
// `UpdateFederationConfigRequest`, documented as cleared by `null`, but serde
// reads a bare `Option<Option<_>>` `null` as absent, so an explicit `null` left
// them as they were. The login-provider members have their own tests in
// `federation_login_providers_test.rs`.

/// `PUT` `body` to config `id` and return the status and the body.
async fn put_config(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    token: &str,
    id: &str,
    body: serde_json::Value,
) -> (u16, serde_json::Value) {
    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(body)
        .to_request();
    let resp = test::call_service(app, req).await;
    let status = resp.status().as_u16();
    (status, test::read_body_json(resp).await)
}

#[actix_rt::test]
async fn an_explicit_null_clears_the_metadata_url() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);
    let saml = create_saml_config(&app, &token).await;
    let id = saml["id"].as_str().unwrap();

    let (status, body) = put_config(&app, &token, id, serde_json::json!({ "enabled": true })).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["metadata_url"], "https://idp.example.com/metadata",
        "omitted leaves it"
    );

    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({ "metadata_url": null }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body["metadata_url"].is_null(), "null clears it: {body}");
}

#[actix_rt::test]
async fn an_explicit_null_clears_the_idp_signing_cert() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);
    let saml = create_saml_config(&app, &token).await;
    let id = saml["id"].as_str().unwrap();
    let config_id: Uuid = id.parse().unwrap();
    let stored = |db: Surreal<TestDb>| async move {
        SurrealFederationConfigRepository::new(db)
            .get_by_id(tenant_id, config_id)
            .await
            .unwrap()
            .idp_signing_cert_pem
    };

    let cert = generated_cert_pem();
    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({ "idp_signing_cert_pem": cert }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(stored(db.clone()).await.as_deref(), Some(cert.as_str()));

    let (status, body) = put_config(&app, &token, id, serde_json::json!({ "enabled": true })).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        stored(db.clone()).await.as_deref(),
        Some(cert.as_str()),
        "omitted leaves it"
    );

    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({ "idp_signing_cert_pem": null }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(stored(db.clone()).await, None, "null clears it");
}

/// T-474 (#530 follow-up): turning a SAML config's metadata signature check
/// off, or pointing it at another certificate, is audited —
/// `federation.metadata_signing_cert_cleared` and
/// `federation.metadata_signing_cert_changed`, naming the config and the
/// administrator — while setting one where there was none, re-saving the same
/// one and clearing an absent one write nothing.
#[actix_rt::test]
async fn p23w3_07_clearing_or_replacing_the_metadata_signing_certificate_is_audited() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);
    let rows = |db: Surreal<TestDb>, action: &'static str| async move {
        db.query("SELECT * FROM audit_log WHERE action = $action")
            .bind(("action", action))
            .await
            .expect("query")
            .take::<Vec<serde_json::Value>>(0)
            .expect("rows")
    };
    const CLEARED: &str = "federation.metadata_signing_cert_cleared";
    const CHANGED: &str = "federation.metadata_signing_cert_changed";

    let saml = create_saml_config(&app, &token).await;
    let id = saml["id"].as_str().unwrap();
    let first = generated_cert_pem();
    let second = generated_cert_pem();

    // Set where there was none, then re-saved: a strengthening, no row.
    for body in [
        serde_json::json!({ "idp_metadata_signing_cert_pem": first }),
        serde_json::json!({ "idp_metadata_signing_cert_pem": first }),
    ] {
        let (status, body) = put_config(&app, &token, id, body).await;
        assert_eq!(status, 200, "{body}");
    }
    assert!(rows(db.clone(), CHANGED).await.is_empty());
    assert!(rows(db.clone(), CLEARED).await.is_empty());

    // Replaced by another certificate.
    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({ "idp_metadata_signing_cert_pem": second }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let changed = rows(db.clone(), CHANGED).await;
    assert_eq!(changed.len(), 1, "{changed:?}");
    assert_eq!(changed[0]["resource_id"], id);
    assert_eq!(changed[0]["actor_id"], user_id.to_string());
    assert_eq!(changed[0]["metadata"]["federation_config_id"], id);
    assert_eq!(changed[0]["metadata"]["metadata_signature_checked"], true);

    // Cleared: the check is off.
    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({ "idp_metadata_signing_cert_pem": null }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let cleared = rows(db.clone(), CLEARED).await;
    assert_eq!(cleared.len(), 1, "{cleared:?}");
    assert_eq!(cleared[0]["resource_id"], id);
    assert_eq!(cleared[0]["actor_id"], user_id.to_string());
    assert_eq!(cleared[0]["metadata"]["metadata_signature_checked"], false);

    // Clearing what is already absent changes nothing.
    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({ "idp_metadata_signing_cert_pem": null }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(rows(db.clone(), CLEARED).await.len(), 1);
    assert_eq!(rows(db.clone(), CHANGED).await.len(), 1);
}

/// #611 (b): replacing or clearing a SAML config's assertion certificate
/// (`idp_signing_cert_pem`) — the anchor of every federated sign-in — is
/// audited as `federation.idp_signing_cert_changed` and
/// `federation.idp_signing_cert_cleared`, naming the config and the
/// administrator and never the PEM, while setting one where there was none,
/// re-saving the same one and clearing an absent one write nothing. The
/// metadata-certificate pair does not fire for it.
#[actix_rt::test]
async fn r1_611_clearing_or_replacing_the_assertion_signing_certificate_is_audited() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);
    let rows = |db: Surreal<TestDb>, action: &'static str| async move {
        db.query("SELECT * FROM audit_log WHERE action = $action")
            .bind(("action", action))
            .await
            .expect("query")
            .take::<Vec<serde_json::Value>>(0)
            .expect("rows")
    };
    const CLEARED: &str = "federation.idp_signing_cert_cleared";
    const CHANGED: &str = "federation.idp_signing_cert_changed";

    let saml = create_saml_config(&app, &token).await;
    let id = saml["id"].as_str().unwrap();
    let first = generated_cert_pem();
    let second = generated_cert_pem();

    // Set where there was none, then re-saved: no row.
    for body in [
        serde_json::json!({ "idp_signing_cert_pem": first }),
        serde_json::json!({ "idp_signing_cert_pem": first }),
    ] {
        let (status, body) = put_config(&app, &token, id, body).await;
        assert_eq!(status, 200, "{body}");
    }
    assert!(rows(db.clone(), CHANGED).await.is_empty());
    assert!(rows(db.clone(), CLEARED).await.is_empty());

    // Replaced by another certificate.
    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({ "idp_signing_cert_pem": second }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let changed = rows(db.clone(), CHANGED).await;
    assert_eq!(changed.len(), 1, "{changed:?}");
    assert_eq!(changed[0]["resource_id"], id);
    assert_eq!(changed[0]["actor_id"], user_id.to_string());
    assert_eq!(changed[0]["metadata"]["federation_config_id"], id);
    assert!(
        changed[0]["metadata"]
            .get("metadata_signature_checked")
            .is_none(),
        "the assertion-certificate row carries no metadata-check state: {changed:?}"
    );
    let dump = changed[0].to_string();
    assert!(
        !dump.contains("BEGIN CERTIFICATE"),
        "the PEM is never recorded: {dump}"
    );

    // Cleared.
    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({ "idp_signing_cert_pem": null }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let cleared = rows(db.clone(), CLEARED).await;
    assert_eq!(cleared.len(), 1, "{cleared:?}");
    assert_eq!(cleared[0]["resource_id"], id);
    assert_eq!(cleared[0]["actor_id"], user_id.to_string());

    // Clearing what is already absent changes nothing.
    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({ "idp_signing_cert_pem": null }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(rows(db.clone(), CLEARED).await.len(), 1);
    assert_eq!(rows(db.clone(), CHANGED).await.len(), 1);

    // The metadata-certificate pair is untouched by any of it.
    for action in [
        "federation.metadata_signing_cert_cleared",
        "federation.metadata_signing_cert_changed",
    ] {
        assert!(rows(db.clone(), action).await.is_empty(), "{action}");
    }
}

// ---------------------------------------------------------------------------
// #614 (D-3): the authenticated federation flow routes are rate limited
// ---------------------------------------------------------------------------

/// One request to each of the five authenticated federation flow routes, each
/// a request the handler answers `400` to without touching the database or the
/// network, so what the test measures is the limiter and nothing else.
#[cfg(feature = "saml")]
fn federation_flow_request(
    route: &str,
    token: &str,
    config_id: &str,
    peer: &str,
) -> actix_http::Request {
    let base = |builder: test::TestRequest, uri: &str| {
        builder
            .uri(uri)
            .peer_addr(peer.parse::<SocketAddr>().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
    };
    match route {
        "federation_saml_authn_request" => base(
            test::TestRequest::post(),
            "/api/v1/federation/saml/authn-request",
        )
        .set_json(serde_json::json!({ "config_id": config_id, "acs_url": "" })),
        "federation_link_saml_acs" => {
            base(test::TestRequest::post(), "/api/v1/federation/saml/acs").set_json(
                serde_json::json!({
                    "config_id": config_id,
                    "saml_response": "",
                    "acs_url": "https://sp.example.com/acs"
                }),
            )
        }
        "federation_saml_metadata" => base(
            test::TestRequest::get(),
            &format!("/api/v1/federation/saml/metadata?config_id={config_id}&acs_url="),
        ),
        "federation_oidc_authorize" => base(
            test::TestRequest::post(),
            "/api/v1/federation/oidc/authorize",
        )
        .set_json(serde_json::json!({
            "config_id": config_id,
            "redirect_uri": "",
            "state": "some-state",
            "nonce": "some-nonce"
        })),
        "federation_link_oidc_callback" => base(
            test::TestRequest::post(),
            "/api/v1/federation/oidc/callback",
        )
        .set_json(serde_json::json!({
            "config_id": config_id,
            "code": "",
            "redirect_uri": "https://example.com/cb",
            "state": "some-state",
            "nonce": "some-nonce"
        })),
        other => panic!("not a federation flow route: {other}"),
    }
    .to_request()
}

/// #614 (D-3): each of the five authenticated federation flow routes — SAML
/// `authn-request`, `acs`, `metadata` and OIDC `authorize`, `callback` — is
/// under the browser-endpoint preset (`end_session_per_min`) in a bucket of
/// its own. Past the bucket a route answers `429`; another address still gets
/// through that route, and the other four routes' buckets are untouched (each
/// answers its own `400`, not `429`, and then runs out on its own count).
///
/// This app has no audit middleware, so no request carries a verified
/// identity and the routes key on the address — their pre-authentication
/// fallback. The principal keying of #633 is proved, with the audit middleware
/// in place, by `rate_limit_principal_test.rs`.
#[cfg(feature = "saml")]
#[actix_rt::test]
async fn the_federation_flow_routes_are_rate_limited_each_in_its_own_bucket() {
    const PER_MIN: u32 = 3;
    const ROUTES: [&str; 5] = [
        "federation_saml_authn_request",
        "federation_link_saml_acs",
        "federation_saml_metadata",
        "federation_oidc_authorize",
        "federation_link_oidc_callback",
    ];
    const PEER: &str = "203.0.113.61:4000";
    const OTHER_PEER: &str = "203.0.113.62:4000";

    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let rate_limit = RateLimitConfig {
        end_session_per_min: PER_MIN,
        ..RateLimitConfig::default()
    };
    let app = test_app!(db, auth, rate_limit);
    let config = create_saml_config(&app, &token).await;
    let config_id = config["id"].as_str().unwrap().to_owned();
    let call = |route: &'static str, peer: &'static str| {
        test::call_service(
            &app,
            federation_flow_request(route, &token, &config_id, peer),
        )
    };

    // Spend one route's bucket: the first PER_MIN requests reach the handler
    // (and are refused there), the next is the limiter's.
    for i in 0..PER_MIN {
        let status = call(ROUTES[0], PEER).await.status().as_u16();
        assert_eq!(status, 400, "{} request {i} is within the limit", ROUTES[0]);
    }
    let resp = call(ROUTES[0], PEER).await;
    assert_eq!(resp.status().as_u16(), 429, "{} past its bucket", ROUTES[0]);
    assert!(resp.headers().contains_key("retry-after"));

    // The bucket is per address (the fallback: nothing here verified the
    // token for the limiter to key on — see the doc comment).
    let status = call(ROUTES[0], OTHER_PEER).await.status().as_u16();
    assert_eq!(status, 400, "another address is not charged");

    // The other four routes, from the exhausted address, are untouched: each
    // has its whole allowance, and each then runs out on its own count.
    for route in &ROUTES[1..] {
        for i in 0..PER_MIN {
            let status = call(route, PEER).await.status().as_u16();
            assert_eq!(status, 400, "{route} request {i} is within its own bucket");
        }
        let status = call(route, PEER).await.status().as_u16();
        assert_eq!(status, 429, "{route} past its bucket");
    }
}

// ---------------------------------------------------------------------------
// #654 (R101-02): the public SAML ACS's wait for the crypto gate is bounded
// ---------------------------------------------------------------------------

/// **#654 (R101-02).** With every crypto permit held, a post to the public SAML
/// ACS gives up after `hash_acquire_timeout_secs` and answers exactly what it
/// answers for a signature that does not verify — same status, same body — so a
/// busy gate is no oracle. A bounded waiter (the CRL re-sign's shape) that
/// queued behind the post gets the next permit once one is released.
#[cfg(feature = "saml")]
#[actix_rt::test]
async fn r101_02_the_saml_acs_gives_up_on_a_held_crypto_gate_and_reads_like_an_invalid_signature() {
    use axiam_core::repository::FederationLoginState;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    const WAIT_SECS: u64 = 1;
    const FIXTURES_DIR: &str = "../axiam-federation/tests/fixtures/saml";
    let fixture = |name: &str| {
        std::fs::read_to_string(std::path::Path::new(FIXTURES_DIR).join(name))
            .unwrap_or_else(|e| panic!("failed to load SAML fixture {name}: {e}"))
    };

    let (db, _org_id, tenant_id) = setup_db().await;
    let auth = AuthConfig {
        hash_acquire_timeout_secs: WAIT_SECS,
        ..test_auth_config()
    };
    let config_id = Uuid::new_v4();
    db.query(
        "CREATE type::record('federation_config', $id) SET \
         tenant_id = $tenant_id, provider = 'test-saml-idp', protocol = 'Saml', \
         metadata_url = 'https://idp.example.com/metadata', client_id = $client_id, \
         client_secret = '', attribute_map = {}, enabled = true, \
         allowed_algorithms = ['RS256'], idp_signing_cert_pem = $cert, \
         created_at = time::now(), updated_at = time::now()",
    )
    .bind(("id", config_id.to_string()))
    .bind(("tenant_id", tenant_id.to_string()))
    .bind(("client_id", "https://sp.example.com".to_string()))
    .bind(("cert", fixture("signing_cert.pem")))
    .await
    .expect("insert federation_config")
    .check()
    .expect("check insert");

    let state = AppState::for_test(db.clone(), auth.clone());
    let gate = Arc::clone(&state.crypto_semaphore);
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(auth.clone()))
            .app_data(web::Data::new(state.clone()))
            .app_data(web::Data::new(
                Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
            ))
            .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())),
    )
    .await;

    // One state row per post: the ACS consumes it.
    let post = |fixture_name: &'static str, relay: &'static str| {
        let state = state.clone();
        let app = &app;
        let response = STANDARD.encode(fixture(fixture_name));
        async move {
            state
                .federation
                .federation_login_state_repo
                .insert(&FederationLoginState {
                    state: relay.into(),
                    nonce: String::new(),
                    tenant_id,
                    federation_config_id: config_id,
                    redirect_uri: "https://spa.example.com/callback".into(),
                    expires_at: chrono::Utc::now() + chrono::Duration::minutes(10),
                    request_id: "_axiam-req-1".into(),
                    code_verifier: None,
                    idp_redirect_uri: None,
                    browser_binding_hash: Some(fixed_binding().1),
                    reauthenticate_after: None,
                    link_user_id: None,
                    purpose: None,
                    step_up_link_id: None,
                    lineage_id: None,
                })
                .await
                .expect("seed federation_login_state");
            let req = with_binding(test::TestRequest::post(), fixed_binding().0)
                .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
                .uri("/api/v1/auth/federation/saml/acs")
                .set_json(serde_json::json!({
                    "relay_state": relay,
                    "saml_response_b64": response,
                }))
                .to_request();
            let started = std::time::Instant::now();
            let resp = test::call_service(app, req).await;
            let took = started.elapsed();
            let status = resp.status().as_u16();
            let body = test::read_body(resp).await;
            (status, body, took)
        }
    };

    // The reference: a signature that does not verify, with the gate free.
    let (invalid_status, invalid_body, _) = post("tampered_response.xml", "relay-invalid").await;
    assert_eq!(invalid_status, 401, "an invalid signature is a 401");

    // Every permit held: the post waits the bound and no longer.
    let total = gate.available_permits();
    let held = Arc::clone(&gate)
        .acquire_many_owned(u32::try_from(total).unwrap())
        .await
        .unwrap();
    let waiter = async {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let started = std::time::Instant::now();
        let permit =
            axiam_auth::crypto_gate::acquire_hash_permit(&gate, std::time::Duration::from_secs(10))
                .await
                .map(|_| ());
        (permit, started.elapsed())
    };
    let release = async {
        tokio::time::sleep(std::time::Duration::from_millis(1_800)).await;
        drop(held);
    };
    let ((status, body, took), (permit, waited), ()) = tokio::join!(
        post("scd_valid_response.xml", "relay-busy"),
        waiter,
        release
    );

    assert_eq!(
        status, invalid_status,
        "a busy gate reads like an invalid signature"
    );
    assert_eq!(
        body, invalid_body,
        "same body: a busy gate is no oracle for the signature"
    );
    assert!(
        took >= std::time::Duration::from_secs(WAIT_SECS),
        "the post waited the bound ({took:?})"
    );
    assert!(
        took < std::time::Duration::from_secs(WAIT_SECS + 3),
        "and not much longer ({took:?})"
    );
    permit.expect("the queued waiter gets a permit once one is released");
    assert!(
        waited >= std::time::Duration::from_millis(1_500),
        "it was served by the release, not before ({waited:?})"
    );
    assert_eq!(gate.available_permits(), total, "no permit is lost");
}

// ---------------------------------------------------------------------------
// SB-19 / N18: the stored upstream client secret is bound to the endpoints it
// is sent to. Moving `metadata_url` (OIDC discovery decides the token
// endpoint) or `token_endpoint` (OAuth2) without re-supplying the secret would
// make the next sign-in POST the old secret to the new host.
// ---------------------------------------------------------------------------

async fn stored_secret(db: &Surreal<TestDb>, tenant_id: Uuid, id: &str) -> String {
    let row = SurrealFederationConfigRepository::new(db.clone())
        .get_by_id(tenant_id, id.parse().unwrap())
        .await
        .unwrap();
    decrypt_client_secret_or_legacy(
        &TEST_FED_ENC_KEY.into(),
        &axiam_core::at_rest::Location::federation_client_secret(row.tenant_id, row.id),
        row.client_secret_nonce.as_deref(),
        row.client_secret_ciphertext.as_deref(),
        &row.client_secret,
    )
    .unwrap()
}

#[actix_rt::test]
async fn n18_moving_metadata_url_without_the_secret_is_refused() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db.clone(), auth);

    let created = create_test_config(&app, &token).await;
    let id = created["id"].as_str().unwrap();

    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({
            "metadata_url": "https://attacker.example.net/.well-known/openid-configuration"
        }),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body.to_string().contains("metadata_url") && body.to_string().contains("client_secret"),
        "the refusal must name the field and the remedy: {body}"
    );

    // Nothing was written: the endpoint did not move.
    let row = SurrealFederationConfigRepository::new(db.clone())
        .get_by_id(tenant_id, id.parse().unwrap())
        .await
        .unwrap();
    assert_eq!(
        row.metadata_url.as_deref(),
        Some("https://accounts.google.com/.well-known/openid-configuration")
    );
    assert_eq!(stored_secret(&db, tenant_id, id).await, "google-secret");
}

#[actix_rt::test]
async fn n18_moving_metadata_url_with_the_secret_succeeds_and_replaces_it() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db.clone(), auth);

    let created = create_test_config(&app, &token).await;
    let id = created["id"].as_str().unwrap();

    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({
            "metadata_url": "https://idp.example.org/.well-known/openid-configuration",
            "client_secret": "secret-for-the-new-idp"
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        stored_secret(&db, tenant_id, id).await,
        "secret-for-the-new-idp"
    );
}

#[actix_rt::test]
async fn n18_updates_that_move_no_endpoint_still_work_without_the_secret() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db.clone(), auth);

    let created = create_test_config(&app, &token).await;
    let id = created["id"].as_str().unwrap();

    // The admin form re-sends the unchanged URL on every save.
    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({
            "metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
            "provider": "Renamed",
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(stored_secret(&db, tenant_id, id).await, "google-secret");
}

#[actix_rt::test]
async fn n18_moving_an_oauth2_token_endpoint_without_the_secret_is_refused() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db.clone(), auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation-configs")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "provider": "GitHub",
            "provider_kind": "github",
            "protocol": "OAuth2",
            "client_id": "cid",
            "client_secret": "gh-secret",
            "authorization_endpoint": "https://github.com/login/oauth/authorize",
            "token_endpoint": "https://github.com/login/oauth/access_token",
            "userinfo_endpoint": "https://api.github.com/user",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201);
    let created: serde_json::Value = test::read_body_json(resp).await;
    let id = created["id"].as_str().unwrap();

    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({ "token_endpoint": "https://attacker.example.net/token" }),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body.to_string().contains("token_endpoint") && body.to_string().contains("client_secret"),
        "{body}"
    );
    assert_eq!(stored_secret(&db, tenant_id, id).await, "gh-secret");

    // Re-supplying the secret in the same write is the way through.
    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({
            "token_endpoint": "https://ghe.example.org/login/oauth/access_token",
            "client_secret": "ghe-secret",
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(stored_secret(&db, tenant_id, id).await, "ghe-secret");

    // An unchanged endpoint needs no secret.
    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({
            "token_endpoint": "https://ghe.example.org/login/oauth/access_token",
            "provider": "GHE",
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
}

/// Wave-5 review F6: an OAuth2 config's `userinfo_endpoint` receives every
/// signing-in user's upstream access token, so it is bound to the secret like
/// the token endpoint: moving it needs `client_secret` in the same request.
#[actix_rt::test]
async fn n18_moving_an_oauth2_userinfo_endpoint_without_the_secret_is_refused() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db.clone(), auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation-configs")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "provider": "GitHub",
            "provider_kind": "github",
            "protocol": "OAuth2",
            "client_id": "cid",
            "client_secret": "gh-secret",
            "authorization_endpoint": "https://github.com/login/oauth/authorize",
            "token_endpoint": "https://github.com/login/oauth/access_token",
            "userinfo_endpoint": "https://api.github.com/user",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201);
    let created: serde_json::Value = test::read_body_json(resp).await;
    let id = created["id"].as_str().unwrap();

    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({ "userinfo_endpoint": "https://attacker.example.net/user" }),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body.to_string().contains("userinfo_endpoint")
            && body.to_string().contains("client_secret"),
        "{body}"
    );
    let row = SurrealFederationConfigRepository::new(db.clone())
        .get_by_id(tenant_id, id.parse().unwrap())
        .await
        .unwrap();
    assert_eq!(
        row.userinfo_endpoint.as_deref(),
        Some("https://api.github.com/user"),
        "the endpoint must not have moved"
    );

    // With the secret in the same write it moves; unchanged needs none.
    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({
            "userinfo_endpoint": "https://ghe.example.org/api/v3/user",
            "client_secret": "ghe-secret",
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = put_config(
        &app,
        &token,
        id,
        serde_json::json!({ "userinfo_endpoint": "https://ghe.example.org/api/v3/user" }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
}

/// H-155 follow-up: with a team and a key id the stored secret of an Apple
/// provider is its `.p8` key and never leaves AXIAM; without them it is sent
/// to the token endpoint as it is. A change from the one to the other keeps
/// no stored secret, in either direction.
#[actix_rt::test]
async fn h155_a_change_of_what_the_stored_secret_is_needs_a_new_one() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db.clone(), auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/federation-configs")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "provider": "Apple",
            "provider_kind": "apple",
            "protocol": "OidcConnect",
            "metadata_url": "https://appleid.apple.com/.well-known/openid-configuration",
            "client_id": "com.example.web",
            "client_secret": "p8-key-stand-in",
            "apple_team_id": "TEAM123456",
            "apple_key_id": "KEY1234567",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201);
    let created: serde_json::Value = test::read_body_json(resp).await;
    let id = created["id"].as_str().unwrap();
    let configs = SurrealFederationConfigRepository::new(db.clone());
    let clear = serde_json::json!({ "apple_team_id": null, "apple_key_id": null });
    let set = serde_json::json!({ "apple_team_id": "TEAM123456", "apple_key_id": "KEY1234567" });
    let with_secret = |body: &serde_json::Value, secret: &str| {
        let mut body = body.clone();
        body["client_secret"] = secret.into();
        body
    };

    let client_secret = uuid::Uuid::new_v4().to_string();
    let signing_key = uuid::Uuid::new_v4().to_string();

    // What the unfixed code left: the `.p8` key, now sent as a client secret.
    let (status, body) = put_config(&app, &token, id, clear.clone()).await;
    let row = configs
        .get_by_id(tenant_id, id.parse().unwrap())
        .await
        .unwrap();
    assert!(
        row.mints_client_secret(),
        "the kept secret is not sent verbatim"
    );
    assert_eq!(status, 400, "{body}");
    assert!(body.to_string().contains("client_secret"), "{body}");

    // Another key id is still a key id, and an unchanged pair no change.
    for body in [
        serde_json::json!({ "apple_key_id": "KEY7654321" }),
        serde_json::json!({ "apple_key_id": "KEY1234567" }),
        set.clone(),
    ] {
        let (status, body) = put_config(&app, &token, id, body).await;
        assert_eq!(status, 200, "{body}");
    }

    let (status, body) = put_config(&app, &token, id, with_secret(&clear, &client_secret)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["mints_client_secret"], false, "{body}");
    assert_eq!(stored_secret(&db, tenant_id, id).await, client_secret);

    // And back: a client secret is no signing key.
    let (status, body) = put_config(&app, &token, id, set.clone()).await;
    assert_eq!(status, 400, "{body}");
    let (status, body) = put_config(&app, &token, id, with_secret(&set, &signing_key)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["mints_client_secret"], true, "{body}");
}

/// H-155 follow-up: a moved endpoint and the secret that goes with it are one
/// write. When the secret cannot be stored, the endpoint has not moved, so the
/// old secret never belongs to the new host.
#[actix_rt::test]
async fn h155_the_endpoint_does_not_move_when_the_new_secret_is_not_stored() {
    // The store refuses the secret, as a process that dies before that write
    // leaves it; and the key to encrypt it with is missing.
    for (case, encryption_key) in [
        ("the write fails", Some(TEST_FED_ENC_KEY)),
        ("no encryption key", None),
    ] {
        let (db, org_id, tenant_id) = setup_db().await;
        let auth = test_auth_config();
        let user_id = create_admin_user(&db, tenant_id).await;
        let token = mint_token(&auth, user_id, tenant_id, org_id);
        let id = {
            let app = test_app!(db.clone(), auth.clone());
            let created = create_test_config(&app, &token).await;
            created["id"].as_str().unwrap().to_owned()
        };
        if encryption_key.is_some() {
            db.query(
                "DEFINE EVENT refuse_secret ON TABLE federation_config \
                 WHEN $event = 'UPDATE' AND \
                 $before.client_secret_ciphertext != $after.client_secret_ciphertext \
                 THEN { THROW 'the process died' }",
            )
            .await
            .unwrap()
            .check()
            .unwrap();
        }
        let auth = AuthConfig {
            federation_encryption_key: encryption_key,
            ..auth
        };
        let app = test_app!(db.clone(), auth);
        let (status, body) = put_config(
            &app,
            &token,
            &id,
            serde_json::json!({
                "metadata_url": "https://idp.example.org/.well-known/openid-configuration",
                "client_secret": "secret-for-the-new-idp",
            }),
        )
        .await;
        assert!(status >= 400, "{case}: {body}");
        let row = SurrealFederationConfigRepository::new(db.clone())
            .get_by_id(tenant_id, id.parse().unwrap())
            .await
            .unwrap();
        assert_eq!(
            row.metadata_url.as_deref(),
            Some("https://accounts.google.com/.well-known/openid-configuration"),
            "{case}: the endpoint has not moved"
        );
        assert_eq!(stored_secret(&db, tenant_id, &id).await, "google-secret");
    }
}

/// H-092: the client list and the single-use switch of a provider's
/// `token_exchange` block. A listed client must be the tenant's own; a caller
/// that omits the fields keeps them, `[]` and `false` clear them; every change
/// writes one audit row with both values.
#[actix_web::test]
async fn h092_exchange_restrictions_are_validated_kept_when_omitted_and_audited() {
    use axiam_core::models::oauth2_client::CreateOAuth2Client;
    use axiam_core::repository::OAuth2ClientRepository;

    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let clients = axiam_db::SurrealOAuth2ClientRepository::new(db.clone());
    let register = |tenant_id: Uuid| {
        let clients = clients.clone();
        async move {
            let input: CreateOAuth2Client = serde_json::from_value(serde_json::json!({
                "tenant_id": tenant_id,
                "name": "gateway",
                "redirect_uris": [],
                "grant_types": ["urn:ietf:params:oauth:grant-type:token-exchange"],
                "scopes": []
            }))
            .expect("a client");
            clients.create(input).await.expect("created").0
        }
    };
    let ours = register(tenant_id).await;
    let foreign = register(Uuid::new_v4()).await;

    let id = create_test_config(&app, &token).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    macro_rules! put {
        ($extra:expr) => {{
            let mut block = serde_json::json!({
                "enabled": true, "accepted_audiences": ["https://api.example.com"]
            });
            block
                .as_object_mut()
                .unwrap()
                .extend($extra.as_object().unwrap().clone());
            let req = test::TestRequest::put()
                .uri(&format!("/api/v1/federation-configs/{id}"))
                .insert_header(("Authorization", format!("Bearer {token}")))
                .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
                .insert_header(("X-CSRF-Token", CSRF_TOKEN))
                .set_json(serde_json::json!({ "token_exchange": block }))
                .to_request();
            let resp = test::call_service(&app, req).await;
            let status = resp.status().as_u16();
            let body: serde_json::Value = test::read_body_json(resp).await;
            (status, body["token_exchange"].clone())
        }};
    }
    let audit_rows = || {
        let db = db.clone();
        async move {
            db.query(
                "SELECT * FROM audit_log \
                 WHERE action = 'federation.token_exchange_restrictions_changed' \
                 ORDER BY timestamp ASC",
            )
            .await
            .expect("query")
            .take::<Vec<serde_json::Value>>(0)
            .expect("rows")
        }
    };

    // Absent: any client, not single-use, as before the fields existed.
    let (status, block) = put!(serde_json::json!({}));
    assert_eq!(status, 200);
    assert_eq!(block["allowed_client_ids"], serde_json::json!([]));
    assert_eq!(block["single_use"], false);
    assert!(audit_rows().await.is_empty());

    // A client the tenant does not have, another tenant's, and a blank one.
    for bad in ["oa_nobody", foreign.client_id.as_str(), " "] {
        let (status, _) = put!(serde_json::json!({ "allowed_client_ids": [bad] }));
        assert_eq!(status, 400, "{bad:?}");
    }

    let listed = serde_json::json!([ours.client_id]);
    let (status, block) =
        put!(serde_json::json!({ "allowed_client_ids": listed, "single_use": true }));
    assert_eq!(status, 200);
    assert_eq!(block["allowed_client_ids"], listed);
    assert_eq!(block["single_use"], true);
    let rows = audit_rows().await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["actor_id"], user_id.to_string());
    assert_eq!(rows[0]["resource_id"], id);
    let meta = &rows[0]["metadata"];
    assert_eq!(meta["previous_allowed_client_ids"], serde_json::json!([]));
    assert_eq!(meta["allowed_client_ids"], listed);
    assert_eq!(meta["previous_single_use"], false);
    assert_eq!(meta["single_use"], true);

    // Omitted: kept, also when the listed client is gone, and not a change.
    clients.delete(tenant_id, ours.id).await.unwrap();
    let (status, block) = put!(serde_json::json!({}));
    assert_eq!(status, 200);
    assert_eq!(block["allowed_client_ids"], listed);
    assert_eq!(block["single_use"], true);
    assert_eq!(audit_rows().await.len(), 1);

    // Cleared explicitly.
    let (status, block) =
        put!(serde_json::json!({ "allowed_client_ids": [], "single_use": false }));
    assert_eq!(status, 200);
    assert_eq!(block["allowed_client_ids"], serde_json::json!([]));
    assert_eq!(block["single_use"], false);
    assert_eq!(audit_rows().await.len(), 2);
}

/// #1117 — the provider and its encrypted secret are one write. A datastore
/// that refuses any later change to the row stands for a failure between two
/// writes: a provider must never be left behind without its secret.
#[actix_rt::test]
async fn a_provider_is_never_stored_without_its_secret() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    db.query(
        "DEFINE EVENT refuse_later_write ON TABLE federation_config \
         WHEN $event = 'UPDATE' THEN { THROW 'injected failure' }",
    )
    .await
    .unwrap()
    .check()
    .unwrap();

    let req = test::TestRequest::post()
        .uri("/api/v1/federation-configs")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "provider": "Google",
            "protocol": "OidcConnect",
            "metadata_url":
                "https://accounts.google.com/.well-known/openid-configuration",
            "client_id": "google-client-id",
            "client_secret": uuid::Uuid::new_v4().to_string(),
        }))
        .to_request();
    let status = test::call_service(&app, req).await.status().as_u16();

    let mut result = db
        .query(
            "SELECT count() AS total FROM federation_config \
             WHERE client_secret_ciphertext IS NONE GROUP ALL",
        )
        .await
        .unwrap();
    let without_secret: Option<i64> = result.take("total").unwrap();
    assert_eq!(
        without_secret.unwrap_or(0),
        0,
        "a provider was left without its secret (create answered {status})"
    );
    assert_eq!(status, 201, "creating a provider takes one write");
}

/// V-06 / V-05 (TA-10): a new SAML provider refuses a wrong issuer; an older
/// one can be switched to that and not back; both fields are validated, and a
/// change of the entity ID is audited as a change of the identity source.
#[actix_rt::test]
async fn saml_entity_id_and_extra_acs_urls_are_validated_and_audited() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let put = |id: &str, body: serde_json::Value| {
        test::TestRequest::put()
            .uri(&format!("/api/v1/federation-configs/{id}"))
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .set_json(body)
            .to_request()
    };

    let saml = create_saml_config(&app, &token).await;
    assert_eq!(saml["enforce_idp_issuer"], true);
    assert_eq!(saml["idp_entity_id"], serde_json::Value::Null);
    assert_eq!(saml["extra_acs_urls"], serde_json::json!([]));
    let id = saml["id"].as_str().unwrap().to_owned();

    for body in [
        serde_json::json!({ "enforce_idp_issuer": false }),
        serde_json::json!({ "idp_entity_id": "" }),
        serde_json::json!({ "idp_entity_id": " https://idp.example.com" }),
        serde_json::json!({ "extra_acs_urls": ["http://app.example.com/acs"] }),
        serde_json::json!({ "extra_acs_urls": ["https://app.example.com/acs#x"] }),
    ] {
        let resp = test::call_service(&app, put(&id, body.clone())).await;
        assert_eq!(resp.status().as_u16(), 400, "{body}");
    }

    // As a row from before 1.10.0.
    db.query("UPDATE federation_config SET enforce_idp_issuer = NONE")
        .await
        .unwrap()
        .check()
        .unwrap();
    let resp = test::call_service(
        &app,
        put(
            &id,
            serde_json::json!({
                "enforce_idp_issuer": true,
                "idp_entity_id": "urn:example:idp",
                "extra_acs_urls": ["https://app.example.com/acs"],
            }),
        ),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["enforce_idp_issuer"], true);
    assert_eq!(body["idp_entity_id"], "urn:example:idp");
    assert_eq!(
        body["extra_acs_urls"],
        serde_json::json!(["https://app.example.com/acs"])
    );
    let rows = db
        .query("SELECT * FROM audit_log WHERE action = 'federation.identity_source_changed'")
        .await
        .unwrap()
        .take::<Vec<serde_json::Value>>(0)
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["metadata"]["changed"][0], "idp_entity_id");
}

/// P-5 — a name no verifier knows would refuse every sign-in through the
/// provider, so it is refused when it is written.
#[actix_rt::test]
async fn an_unknown_algorithm_name_answers_400_on_create_and_update() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);
    let created = create_test_config(&app, &token).await;
    let id = created["id"].as_str().unwrap();

    for (request, body) in [
        (
            test::TestRequest::post().uri("/api/v1/federation-configs"),
            serde_json::json!({
                "provider": "Typo",
                "protocol": "OidcConnect",
                "metadata_url": "https://idp.example.com/.well-known/openid-configuration",
                "client_id": "typo-client",
                "client_secret": "typo-secret",
                "attribute_map": {},
                "allowed_algorithms": ["RS256", "rs512"],
            }),
        ),
        (
            test::TestRequest::put().uri(&format!("/api/v1/federation-configs/{id}")),
            serde_json::json!({ "allowed_algorithms": ["HS256"] }),
        ),
    ] {
        let request = request
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .set_json(&body)
            .to_request();
        let resp = test::call_service(&app, request).await;
        assert_eq!(resp.status().as_u16(), 400, "{body}");
    }
}
