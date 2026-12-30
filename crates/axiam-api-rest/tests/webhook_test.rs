//! Integration tests for webhook management endpoints.

use std::sync::Arc;

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_api_rest::webhook::WebhookDeliveryService;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::issue_access_token;
use axiam_core::at_rest::{AtRestFormat, AtRestKeyring, Location};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::CreateUser;
use axiam_core::repository::{
    OrganizationRepository, TenantRepository, UserRepository, WebhookRepository,
};
use axiam_db::repository::{
    SurrealOrganizationRepository, SurrealTenantRepository, SurrealUserRepository,
    SurrealWebhookRepository,
};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

/// Fixed AES-256-GCM key used by tests that need a *present* webhook
/// encryption key (D-02 ciphertext-at-rest proof). Distinct from any
/// production key; never used outside this test module.
const TEST_WEBHOOK_ENC_KEY: [u8; 32] = [0x42u8; 32];

type TestDb = surrealdb::engine::local::Db;

/// Arbitrary CSRF token for the double-submit check (SEC-046). These
/// Bearer-token tests have no login/`axiam_csrf` cookie, so we send a matching
/// `axiam_csrf` cookie + `X-CSRF-Token` header; the middleware only checks they
/// are equal (no session lookup). Safe (GET) requests ignore it.
const CSRF_TOKEN: &str = "test-csrf-token";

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

macro_rules! test_app {
    ($db:expr, $auth:expr) => {
        test_app!($db, $auth, Some(TEST_WEBHOOK_ENC_KEY.into()))
    };
    ($db:expr, $auth:expr, $enc_key:expr) => {{
        let authz: Arc<dyn AuthzChecker> = Arc::new(AllowAllAuthzChecker);
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new({
                    let mut state = AppState::for_test($db.clone(), $auth.clone());
                    state.events.webhook_delivery =
                        WebhookDeliveryService::new(state.events.webhook_repo.clone(), $enc_key);
                    state
                }))
                .app_data(web::Data::new(authz))
                .configure(|cfg| {
                    register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())
                }),
        )
        .await
    }};
}

#[actix_rt::test]
async fn create_webhook_returns_201() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "https://example.com/hook",
            "events": ["user.created", "auth.login"],
            "secret": "my-webhook-secret"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["url"], "https://example.com/hook");
    assert_eq!(body["events"][0], "user.created");
    assert_eq!(body["events"][1], "auth.login");
    assert_eq!(body["enabled"], true);
    assert!(body["id"].is_string());
}

#[actix_rt::test]
async fn create_webhook_omits_secret() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "https://example.com/hook",
            "events": ["user.created"],
            "secret": "my-webhook-secret"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(body.get("secret").is_none());
    assert!(body.get("secret_hash").is_none());
}

#[actix_rt::test]
async fn create_webhook_validates_empty_url() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "",
            "events": ["user.created"],
            "secret": "my-secret"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn create_webhook_validates_empty_events() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "https://example.com/hook",
            "events": [],
            "secret": "my-secret"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn list_webhooks_returns_200() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    // Create a webhook first
    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "https://example.com/hook",
            "events": ["user.created"],
            "secret": "my-secret"
        }))
        .to_request();
    test::call_service(&app, req).await;

    let req = test::TestRequest::get()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["total"], 1);
    assert_eq!(body["items"][0]["url"], "https://example.com/hook");
}

#[actix_rt::test]
async fn get_webhook_returns_200() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "https://example.com/hook",
            "events": ["user.created"],
            "secret": "my-secret"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let created: serde_json::Value = test::read_body_json(resp).await;
    let id = created["id"].as_str().unwrap();

    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/webhooks/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["id"], id);
    assert_eq!(body["url"], "https://example.com/hook");
}

#[actix_rt::test]
async fn get_nonexistent_webhook_returns_404() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let fake_id = Uuid::new_v4();
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/webhooks/{fake_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404);
}

#[actix_rt::test]
async fn update_webhook_returns_200() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "https://example.com/hook",
            "events": ["user.created"],
            "secret": "my-secret"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let created: serde_json::Value = test::read_body_json(resp).await;
    let id = created["id"].as_str().unwrap();

    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/webhooks/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "https://example.com/new-hook",
            "enabled": false
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["url"], "https://example.com/new-hook");
    assert_eq!(body["enabled"], false);
}

#[actix_rt::test]
async fn delete_webhook_returns_204() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "https://example.com/hook",
            "events": ["user.created"],
            "secret": "my-secret"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let created: serde_json::Value = test::read_body_json(resp).await;
    let id = created["id"].as_str().unwrap();

    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/webhooks/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 204);

    // Verify it's gone
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/webhooks/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404);
}

#[actix_rt::test]
async fn delete_nonexistent_webhook_returns_404() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let fake_id = Uuid::new_v4();
    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/webhooks/{fake_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404);
}

#[actix_rt::test]
async fn create_webhook_with_custom_retry_policy() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "https://example.com/hook",
            "events": ["user.created"],
            "secret": "my-secret",
            "retry_policy": {
                "max_retries": 3,
                "initial_delay_secs": 5,
                "backoff_multiplier": 1.5
            }
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["retry_policy"]["max_retries"], 3);
    assert_eq!(body["retry_policy"]["initial_delay_secs"], 5);
    assert_eq!(body["retry_policy"]["backoff_multiplier"], 1.5);
}

#[actix_rt::test]
async fn webhook_tenant_isolation() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);

    // Create a second tenant
    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let tenant2 = tenant_repo
        .create(CreateTenant {
            organization_id: org_id,
            kind: TenantKind::Standard,
            name: "Tenant 2".into(),
            slug: "tenant-2".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let user_repo = SurrealUserRepository::new(db.clone());
    let user2 = user_repo
        .create(CreateUser {
            tenant_id: tenant2.id,
            username: "admin2".into(),
            email: "admin2@example.com".into(),
            password: "password12345".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let token2 = mint_token(&auth, user2.id, tenant2.id, org_id);

    let app = test_app!(db, auth);

    // Create webhook in tenant 1
    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "https://example.com/hook",
            "events": ["user.created"],
            "secret": "my-secret"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let created: serde_json::Value = test::read_body_json(resp).await;
    let id = created["id"].as_str().unwrap();

    // Tenant 2 cannot see tenant 1's webhook
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/webhooks/{id}"))
        .insert_header(("Authorization", format!("Bearer {token2}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404);

    // Tenant 2's list is empty
    let req = test::TestRequest::get()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token2}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["total"], 0);
}

#[actix_rt::test]
async fn create_webhook_rejects_http_url() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "http://example.com/hook",
            "events": ["user.created"],
            "secret": "my-secret"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn create_webhook_rejects_private_ip() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    for url in [
        "https://127.0.0.1/hook",
        "https://10.0.0.1/hook",
        "https://192.168.1.1/hook",
        "https://169.254.169.254/metadata",
        "https://localhost/hook",
    ] {
        let req = test::TestRequest::post()
            .uri("/api/v1/webhooks")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .set_json(serde_json::json!({
                "url": url,
                "events": ["user.created"],
                "secret": "my-secret"
            }))
            .to_request();

        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status().as_u16(), 400, "expected 400 for URL: {url}");
    }
}

#[actix_rt::test]
async fn update_webhook_rejects_invalid_url() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    // Create a valid webhook first
    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "https://example.com/hook",
            "events": ["user.created"],
            "secret": "my-secret"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let created: serde_json::Value = test::read_body_json(resp).await;
    let id = created["id"].as_str().unwrap();

    // Update with HTTP URL should fail
    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/webhooks/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "http://example.com/hook"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);

    // Update with empty events should fail
    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/webhooks/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "events": []
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_rt::test]
async fn create_webhook_rejects_invalid_retry_policy() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    // max_retries too large
    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "https://example.com/hook",
            "events": ["user.created"],
            "secret": "my-secret",
            "retry_policy": {
                "max_retries": 100,
                "initial_delay_secs": 10,
                "backoff_multiplier": 2.0
            }
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);

    // negative backoff_multiplier
    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "https://example.com/hook",
            "events": ["user.created"],
            "secret": "my-secret",
            "retry_policy": {
                "max_retries": 3,
                "initial_delay_secs": 10,
                "backoff_multiplier": -1.0
            }
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);

    // initial_delay_secs = 0
    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "https://example.com/hook",
            "events": ["user.created"],
            "secret": "my-secret",
            "retry_policy": {
                "max_retries": 3,
                "initial_delay_secs": 0,
                "backoff_multiplier": 2.0
            }
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

// ---------------------------------------------------------------------------
// SECFIX-03 (SEC-059/SEC-031) negative tests — D-01 fail-closed key handling
// and D-02 encrypt-on-write.
// ---------------------------------------------------------------------------

/// D-01: webhook registration must be refused (explicit error, never a
/// silent 201) when no encryption key is configured — proves the
/// fail-closed posture that replaced the old `unwrap_or([0u8; 32])`
/// all-zero fallback.
#[actix_rt::test]
async fn create_webhook_fails_closed_without_encryption_key() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    // No encryption key configured — mirrors AXIAM__AUTH__PKI_ENCRYPTION_KEY unset.
    let app = test_app!(db, auth, None);

    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "https://example.com/hook",
            "events": ["user.created"],
            "secret": "my-webhook-secret"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        503,
        "registration must be refused (not a silent 201) when the encryption key is absent"
    );

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "service_unavailable");
}

/// D-02: the secret persisted to the DB must be ciphertext, never the
/// submitted plaintext, and must decrypt back to the original plaintext —
/// proving encrypt-on-write plus the delivery-side decrypt round trip.
#[actix_rt::test]
async fn create_webhook_stores_ciphertext_not_plaintext() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let plaintext_secret = "my-webhook-secret";
    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "url": "https://example.com/hook",
            "events": ["user.created"],
            "secret": plaintext_secret
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201);
    let created: serde_json::Value = test::read_body_json(resp).await;
    let id: Uuid = created["id"].as_str().unwrap().parse().unwrap();

    // Read the persisted row directly from the repository (bypasses the
    // API response, which never serializes the secret at all).
    let webhook_repo = SurrealWebhookRepository::new(db.clone());
    let stored = webhook_repo.get_by_id(tenant_id, id).await.unwrap();

    assert_ne!(
        stored.secret, plaintext_secret,
        "stored secret must be ciphertext, not the submitted plaintext"
    );

    let decrypted = AtRestKeyring::from(TEST_WEBHOOK_ENC_KEY)
        .open(
            &Location::webhook_secret(tenant_id, id),
            stored.secret.as_str(),
        )
        .expect("stored secret must decrypt with the configured key");
    let decrypted = std::str::from_utf8(&decrypted).expect("utf8");
    assert_eq!(
        decrypted, plaintext_secret,
        "decrypting the stored ciphertext must round-trip to the original plaintext"
    );
}

// ---------------------------------------------------------------------------
// 25-02 (SECHRD-02 / D-01c) negative test — webhook delivery pins the
// resolved IP; no second DNS resolution occurs at send time.
// ---------------------------------------------------------------------------

/// Proves the exact property `webhook.rs`'s delivery loop now depends on:
/// once `axiam_federation::ssrf` resolves and validates a delivery target,
/// the actual POST is pinned to that validated `IpAddr` — a second,
/// independent DNS resolution at send time (the DNS-rebind TOCTOU
/// RESEARCH Pitfall 1 describes: "re-resolves per retry but does NOT pin
/// per send") cannot silently redirect the connection elsewhere.
///
/// Hermetic (loopback only, no live external egress): Linux routes the
/// entire `127.0.0.0/8` range to `lo`, so `127.0.0.2` is a valid, bindable
/// loopback address without any extra host configuration.
///
/// - `"localhost"` resolves to a loopback address — that's where the REAL
///   mock server listens. On a dual-stack host it may resolve to `::1`
///   BEFORE `127.0.0.1` (GitHub's runners do exactly this), and
///   `resolve_and_pick` pins the first address returned, so the mock
///   listens on BOTH loopback families at the same port. Binding only
///   `127.0.0.1` would make the final `guarded_fetch` leg fail with a
///   connection error on any IPv6-first host.
/// - `ssrf::pinned_client` is the exact mechanism `guarded_fetch` (and
///   therefore `webhook.rs`'s delivery loop) uses to build the per-attempt
///   client. Pinning it to `127.0.0.2` (deliberately NOT where "localhost"
///   truly resolves, and where nothing listens) simulates a stale/rebind-
///   immune pin: if the client independently re-resolved "localhost" at
///   send time instead of honoring the pin, the request would succeed
///   against the real listener at `127.0.0.1`. Because the override is
///   authoritative, the request instead fails against `127.0.0.2` —
///   proving no second resolution occurs.
/// - A companion positive case pins to the correct `127.0.0.1` and proves
///   delivery reaches the real listener, ruling out "the test just always
///   fails" as an explanation.
/// - Finally, the full production code path — `ssrf::guarded_fetch` used
///   exactly as `webhook.rs` uses it (resolve + validate + pin + send in
///   one call) — is exercised end-to-end and proven to reach the real
///   listener, confirming the wiring `webhook.rs` now relies on works.
#[tokio::test]
async fn webhook_pins_resolved_ip() {
    use axiam_federation::ssrf;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // The REAL destination: a loopback address "localhost" resolves to. A
    // legitimate, correctly-pinned send lands here.
    let real_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind real listener");
    let real_port = real_listener.local_addr().expect("local_addr").port();

    let real_hit = Arc::new(AtomicBool::new(false));

    // Serve the mock 200 on an accepted connection, flagging that the real
    // listener was reached.
    async fn serve(listener: TcpListener, hit: Arc<AtomicBool>) {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            hit.store(true, Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(response).await;
        }
    }

    // Dual-stack: on an IPv6-first host (GitHub's runners), "localhost"
    // resolves to ::1 before 127.0.0.1, and `resolve_and_pick` pins the first
    // address — so the final `guarded_fetch` leg would connect to [::1] and
    // find nothing listening. Also serve the IPv6 loopback on the SAME port.
    // Best-effort: a host without IPv6 loopback simply skips it (there,
    // "localhost" can only resolve to 127.0.0.1 anyway).
    if let Ok(v6_listener) = TcpListener::bind((Ipv6Addr::LOCALHOST, real_port)).await {
        tokio::spawn(serve(v6_listener, real_hit.clone()));
    }
    tokio::spawn(serve(real_listener, real_hit.clone()));

    let url = format!("http://localhost:{real_port}/webhook");

    // --- Negative case: pin to the WRONG loopback address -----------------
    // Nothing listens on 127.0.0.2:{real_port}. If the client were to
    // independently re-resolve "localhost" at send time instead of honoring
    // the pin, this would still succeed (reaching the real listener at
    // 127.0.0.1). It must instead fail, proving the pin — not a fresh DNS
    // lookup — determines where the connection lands.
    let wrong_pin = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let wrong_client =
        ssrf::pinned_client("localhost", wrong_pin, real_port).expect("build wrong-pin client");
    let wrong_result = wrong_client.post(&url).body("{}").send().await;
    assert!(
        wrong_result.is_err(),
        "request pinned to 127.0.0.2 (nothing listening) must fail — if it \
         succeeded, the client re-resolved \"localhost\" independently \
         instead of honoring the pin, got: {wrong_result:?}"
    );
    assert!(
        !real_hit.load(Ordering::SeqCst),
        "the real listener at 127.0.0.1 must NOT have been reached by the \
         127.0.0.2-pinned request"
    );

    // --- Positive control: pin to the CORRECT loopback address ------------
    // Proves the mechanism genuinely works (rules out "always fails").
    let correct_pin = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let correct_client = ssrf::pinned_client("localhost", correct_pin, real_port)
        .expect("build correctly-pinned client");
    let correct_result = correct_client.post(&url).body("{}").send().await;
    assert!(
        correct_result.is_ok(),
        "request pinned to 127.0.0.1 (real listener) must succeed, got: {correct_result:?}"
    );
    assert!(
        real_hit.load(Ordering::SeqCst),
        "the real listener at 127.0.0.1 must have been reached by the correctly-pinned request"
    );

    // --- End-to-end: the exact call shape webhook.rs's delivery loop uses --
    // `allow_private=true` is the documented first-hop test seam (mirrors
    // production `deliver()`'s use of `guarded_fetch`, which passes `false`
    // against real, non-loopback targets).
    let e2e_result = ssrf::guarded_fetch(&url, true, |c, u| c.post(u).body("{}")).await;
    assert!(
        e2e_result.is_ok(),
        "guarded_fetch (the exact function webhook.rs's delivery loop calls) \
         must resolve \"localhost\" to 127.0.0.1, pin it, and reach the real \
         listener, got: {e2e_result:?}"
    );
}

// ---------------------------------------------------------------------------
// R4: `WebhookDeliveryService::deliver_once` / `encrypt_secret` direct calls
// (previously never invoked by any test — every prior test only reached
// delivery indirectly through the HTTP CRUD handlers or the AMQP consumer's
// `#[ignore]`d live-broker test). No live broker or reachable HTTP sink is
// needed — every scenario below returns before/instead of a successful
// non-loopback POST, mirroring `webhook_consumer_test.rs`'s SSRF-blocked
// rationale.
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn deliver_once_fails_without_encryption_key_configured() {
    let (db, _org_id, tenant_id) = setup_db().await;
    let webhook_repo = SurrealWebhookRepository::new(db.clone());
    // No encryption key -> the service must fail-closed before ever looking
    // up the webhook row.
    let delivery_service = WebhookDeliveryService::new(webhook_repo, None);

    let result = delivery_service
        .deliver_once(
            tenant_id,
            Uuid::new_v4(),
            Uuid::new_v4(),
            "user.created",
            &serde_json::json!({"key": "value"}),
        )
        .await;

    assert!(
        result.is_err(),
        "deliver_once must fail when no encryption key is configured"
    );
}

#[actix_rt::test]
async fn deliver_once_fails_for_unknown_webhook_id() {
    let (db, _org_id, tenant_id) = setup_db().await;
    let webhook_repo = SurrealWebhookRepository::new(db.clone());
    let delivery_service =
        WebhookDeliveryService::new(webhook_repo, Some(TEST_WEBHOOK_ENC_KEY.into()));

    let result = delivery_service
        .deliver_once(
            tenant_id,
            Uuid::new_v4(), // never created
            Uuid::new_v4(),
            "user.created",
            &serde_json::json!({"key": "value"}),
        )
        .await;

    assert!(
        result.is_err(),
        "deliver_once must fail for a webhook_id that doesn't exist"
    );
}

/// Mirrors `webhook_consumer_test.rs`'s documented rationale: `deliver_once`'s
/// SSRF guard hardcodes `allow_private=false`, so any loopback/private URL
/// deterministically fails with `WebhookError::SsrfBlocked` — this proves the
/// guard is genuinely wired into `deliver_once` (not just unit-tested in
/// isolation against `ssrf::is_disallowed_ip`).
#[actix_rt::test]
async fn deliver_once_blocks_ssrf_loopback_url() {
    let (db, _org_id, tenant_id) = setup_db().await;
    let webhook_repo = SurrealWebhookRepository::new(db.clone());
    let delivery_service =
        WebhookDeliveryService::new(webhook_repo.clone(), Some(TEST_WEBHOOK_ENC_KEY.into()));

    let id = Uuid::new_v4();
    let encrypted_secret = delivery_service
        .encrypt_secret(tenant_id, id, "test-secret")
        .expect("encrypt test secret");

    let webhook = webhook_repo
        .create(axiam_core::models::webhook::CreateWebhook {
            id: Some(id),
            tenant_id,
            url: "https://127.0.0.1:9/webhook-delivery-test".into(),
            events: vec!["user.created".into()],
            secret: encrypted_secret,
            retry_policy: None,
        })
        .await
        .expect("create test webhook");

    let result = delivery_service
        .deliver_once(
            tenant_id,
            webhook.id,
            Uuid::new_v4(),
            "user.created",
            &serde_json::json!({"key": "value"}),
        )
        .await;

    assert!(
        result.is_err(),
        "deliver_once must reject a loopback URL via the SSRF guard"
    );
}

/// P23W5-10 (T-112): the deliverer never follows a redirect. A loopback
/// receiver answers `307` to a second loopback URL; the second receives
/// nothing, the first exactly one POST, and the attempt is a retry whose
/// reason says the redirect was not followed (the old `guarded_fetch` would
/// have followed it and, refusing the loopback hop, failed with a different
/// reason).
#[actix_rt::test]
async fn a_307_from_the_receiver_is_never_followed_and_the_delivery_is_retried() {
    use axiam_core::outbound::{DeliveryOutcome, OutboundDeliverer, OutboundKind, OutboundMessage};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn serve(listener: TcpListener, hits: Arc<AtomicUsize>, response: String) {
        while let Ok((mut stream, _)) = listener.accept().await {
            hits.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let _ = stream.write_all(response.as_bytes()).await;
        }
    }

    let target = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_port = target.local_addr().expect("addr").port();
    let target_hits = Arc::new(AtomicUsize::new(0));
    tokio::spawn(serve(
        target,
        target_hits.clone(),
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
    ));

    let receiver = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind receiver");
    let receiver_port = receiver.local_addr().expect("addr").port();
    let receiver_hits = Arc::new(AtomicUsize::new(0));
    tokio::spawn(serve(
        receiver,
        receiver_hits.clone(),
        format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{target_port}/final\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    ));

    let (db, _org_id, tenant_id) = setup_db().await;
    let webhook_repo = SurrealWebhookRepository::new(db.clone());
    let service =
        WebhookDeliveryService::new(webhook_repo.clone(), Some(TEST_WEBHOOK_ENC_KEY.into()))
            .admitting_private_networks_for_tests();
    let id = Uuid::new_v4();
    let webhook = webhook_repo
        .create(axiam_core::models::webhook::CreateWebhook {
            id: Some(id),
            tenant_id,
            url: format!("http://127.0.0.1:{receiver_port}/hook"),
            events: vec!["user.created".into()],
            secret: service
                .encrypt_secret(tenant_id, id, "test-secret")
                .expect("encrypt"),
            retry_policy: None,
        })
        .await
        .expect("create test webhook");

    let msg = OutboundMessage {
        kind: OutboundKind::Webhook,
        tenant_id,
        target_id: webhook.id,
        delivery_id: Uuid::new_v4(),
        event_type: "user.created".into(),
        payload: serde_json::json!({"key": "value"}),
        attempt: 0,
    };
    let outcome = service.deliver_attempt(&msg).await.expect("an outcome");

    assert_eq!(
        outcome,
        DeliveryOutcome::Retry {
            reason: "the receiver answered with a redirect, which is not followed".into()
        }
    );
    assert_eq!(receiver_hits.load(Ordering::SeqCst), 1, "one POST, no more");
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "the redirect target received nothing"
    );
}

/// A webhook secret encrypted under one key cannot be decrypted with a
/// DIFFERENT key — `deliver_once` must surface a decrypt failure rather than
/// panicking or silently proceeding with garbage HMAC input.
#[actix_rt::test]
async fn deliver_once_fails_secret_decrypt_with_wrong_key() {
    let (db, _org_id, tenant_id) = setup_db().await;
    let webhook_repo = SurrealWebhookRepository::new(db.clone());

    // Encrypt the stored secret under a DIFFERENT key than the one the
    // delivery service will be constructed with below.
    let wrong_key = [0x99u8; 32];
    let wrong_key_service =
        WebhookDeliveryService::new(webhook_repo.clone(), Some(wrong_key.into()));
    let id = Uuid::new_v4();
    let encrypted_secret = wrong_key_service
        .encrypt_secret(tenant_id, id, "test-secret")
        .expect("encrypt with wrong key");

    let webhook = webhook_repo
        .create(axiam_core::models::webhook::CreateWebhook {
            id: Some(id),
            tenant_id,
            url: "https://127.0.0.1:9/webhook-delivery-test".into(),
            events: vec!["user.created".into()],
            secret: encrypted_secret,
            retry_policy: None,
        })
        .await
        .expect("create test webhook");

    // Now construct the service the delivery attempt actually uses, with the
    // ORIGINAL TEST_WEBHOOK_ENC_KEY — decrypting `wrong_key`-encrypted
    // ciphertext must fail.
    let delivery_service =
        WebhookDeliveryService::new(webhook_repo, Some(TEST_WEBHOOK_ENC_KEY.into()));
    let result = delivery_service
        .deliver_once(
            tenant_id,
            webhook.id,
            Uuid::new_v4(),
            "user.created",
            &serde_json::json!({"key": "value"}),
        )
        .await;

    assert!(
        result.is_err(),
        "deliver_once must fail when the stored secret can't be decrypted with the configured key"
    );
}

#[actix_rt::test]
async fn encrypt_secret_fails_without_encryption_key_configured() {
    let (db, _org_id, _tenant_id) = setup_db().await;
    let webhook_repo = SurrealWebhookRepository::new(db.clone());
    let delivery_service = WebhookDeliveryService::new(webhook_repo, None);

    let result = delivery_service.encrypt_secret(Uuid::new_v4(), Uuid::new_v4(), "some-secret");
    assert!(
        result.is_err(),
        "encrypt_secret must fail when no encryption key is configured"
    );
}

// ---------------------------------------------------------------------------
// SA-14 (N3): `deliver_once` is the sink of a queued webhook message, so it
// must itself refuse a webhook that is disabled or not subscribed to the
// message's event. `emit` filters on both, but a message already on the queue
// (or one forged onto it) reached the receiver regardless.
// ---------------------------------------------------------------------------

/// A loopback receiver counting the POSTs it is sent.
async fn counting_receiver() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        }
    });
    (port, hits)
}

/// One delivery attempt of `event_type` to a webhook subscribed to
/// `user.created`, `enabled` as given. Returns the outcome and the POST count.
async fn attempt_on_webhook(
    enabled: bool,
    event_type: &str,
) -> (axiam_core::outbound::DeliveryOutcome, usize) {
    use axiam_core::outbound::{OutboundDeliverer, OutboundKind, OutboundMessage};
    use std::sync::atomic::Ordering;

    let (port, hits) = counting_receiver().await;
    let (db, _org_id, tenant_id) = setup_db().await;
    let webhook_repo = SurrealWebhookRepository::new(db.clone());
    let service =
        WebhookDeliveryService::new(webhook_repo.clone(), Some(TEST_WEBHOOK_ENC_KEY.into()))
            .admitting_private_networks_for_tests();
    let id = Uuid::new_v4();
    let webhook = webhook_repo
        .create(axiam_core::models::webhook::CreateWebhook {
            id: Some(id),
            tenant_id,
            url: format!("http://127.0.0.1:{port}/hook"),
            events: vec!["user.created".into()],
            secret: service
                .encrypt_secret(tenant_id, id, "test-secret")
                .expect("encrypt"),
            retry_policy: None,
        })
        .await
        .expect("create test webhook");
    if !enabled {
        webhook_repo
            .update(
                tenant_id,
                webhook.id,
                axiam_core::models::webhook::UpdateWebhook {
                    url: None,
                    events: None,
                    enabled: Some(false),
                    retry_policy: None,
                    secret: None,
                    ..Default::default()
                },
            )
            .await
            .expect("disable webhook");
    }

    let msg = OutboundMessage {
        kind: OutboundKind::Webhook,
        tenant_id,
        target_id: webhook.id,
        delivery_id: Uuid::new_v4(),
        event_type: event_type.into(),
        payload: serde_json::json!({"forged": true}),
        attempt: 0,
    };
    let outcome = service.deliver_attempt(&msg).await.expect("an outcome");
    (outcome, hits.load(Ordering::SeqCst))
}

/// Control: an enabled webhook subscribed to the event is delivered to.
#[actix_rt::test]
async fn sa14_an_enabled_subscribed_webhook_is_delivered() {
    let (outcome, hits) = attempt_on_webhook(true, "user.created").await;
    assert_eq!(
        outcome,
        axiam_core::outbound::DeliveryOutcome::Delivered {
            response_status: Some(200)
        }
    );
    assert_eq!(hits, 1);
}

/// SA-14 (N3): a disabled webhook receives nothing, and the delivery is
/// dead-lettered rather than retried against a webhook that will stay off.
#[actix_rt::test]
async fn sa14_a_disabled_webhook_is_not_delivered_to() {
    let (outcome, hits) = attempt_on_webhook(false, "user.created").await;
    assert_eq!(hits, 0, "a disabled webhook must not be POSTed to");
    assert!(
        matches!(
            outcome,
            axiam_core::outbound::DeliveryOutcome::DeadLetter { .. }
        ),
        "{outcome:?}"
    );
}

/// SA-14 (N3): an event the webhook is not subscribed to is not delivered.
#[actix_rt::test]
async fn sa14_an_unsubscribed_event_is_not_delivered() {
    let (outcome, hits) = attempt_on_webhook(true, "user.deleted").await;
    assert_eq!(hits, 0, "an unsubscribed event must not be POSTed");
    assert!(
        matches!(
            outcome,
            axiam_core::outbound::DeliveryOutcome::DeadLetter { .. }
        ),
        "{outcome:?}"
    );
}

// ---------------------------------------------------------------------------
// H-131, CA-08: signature `v2` covers the delivery id and the event type, and a
// changed secret keeps signing until its grace window ends.
// ---------------------------------------------------------------------------

/// The webhook secrets of this run: three different values, none a literal
/// (CodeQL).
fn rotation_secrets() -> &'static [String; 3] {
    static SECRETS: std::sync::OnceLock<[String; 3]> = std::sync::OnceLock::new();
    SECRETS.get_or_init(|| std::array::from_fn(|_| Uuid::new_v4().to_string()))
}

fn old_secret() -> &'static str {
    &rotation_secrets()[0]
}

fn new_secret() -> &'static str {
    &rotation_secrets()[1]
}

fn newest_secret() -> &'static str {
    &rotation_secrets()[2]
}

/// A loopback receiver that keeps every request it is sent.
async fn recording_receiver() -> axiam_test_support::MockServer {
    let server = axiam_test_support::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::any())
        .respond_with(wiremock::ResponseTemplate::new(200))
        .mount(&server)
        .await;
    server
}

/// The delivery service of [`test_app!`], allowed to reach the loopback.
fn loopback_delivery(
    db: &Surreal<TestDb>,
) -> WebhookDeliveryService<SurrealWebhookRepository<TestDb>> {
    WebhookDeliveryService::new(
        SurrealWebhookRepository::new(db.clone()),
        Some(TEST_WEBHOOK_ENC_KEY.into()),
    )
    .admitting_private_networks_for_tests()
}

/// A webhook signed with [`old_secret`], subscribed to `user.created`.
async fn stored_webhook(db: &Surreal<TestDb>, tenant_id: Uuid, url: &str) -> Uuid {
    let id = Uuid::new_v4();
    SurrealWebhookRepository::new(db.clone())
        .create(axiam_core::models::webhook::CreateWebhook {
            id: Some(id),
            tenant_id,
            url: url.into(),
            events: vec!["user.created".into()],
            secret: loopback_delivery(db)
                .encrypt_secret(tenant_id, id, old_secret())
                .expect("encrypt"),
            retry_policy: None,
        })
        .await
        .expect("create test webhook")
        .id
}

macro_rules! put_webhook {
    ($app:expr, $token:expr, $id:expr, $json:expr) => {{
        let req = test::TestRequest::put()
            .uri(&format!("/api/v1/webhooks/{}", $id))
            .insert_header(("Authorization", format!("Bearer {}", $token)))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .set_json($json)
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let body = test::read_body(resp).await;
        (
            status,
            serde_json::from_slice::<serde_json::Value>(&body).unwrap_or_default(),
        )
    }};
}

/// Deliver one `user.created` and return the request the receiver got.
async fn delivered(
    db: &Surreal<TestDb>,
    receiver: &axiam_test_support::MockServer,
    tenant_id: Uuid,
    webhook_id: Uuid,
    delivery_id: Uuid,
) -> wiremock::Request {
    let status = loopback_delivery(db)
        .deliver_once(
            tenant_id,
            webhook_id,
            delivery_id,
            "user.created",
            &serde_json::json!({"event": "user.created"}),
        )
        .await
        .expect("delivered");
    assert_eq!(status.as_u16(), 200);
    receiver
        .received_requests()
        .await
        .expect("recorded")
        .pop()
        .expect("a request")
}

fn header<'a>(req: &'a wiremock::Request, name: &str) -> &'a str {
    req.headers
        .get(name)
        .unwrap_or_else(|| panic!("no {name}"))
        .to_str()
        .expect("ascii")
}

/// The `X-Axiam-Signature` value `secrets` give for `req`, computed here from
/// the documented formula and not with the server's code.
fn expected_signature(req: &wiremock::Request, secrets: &[&str]) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    let ts = header(req, "X-Axiam-Timestamp");
    let mut v1_input = format!("{ts}.").into_bytes();
    v1_input.extend_from_slice(&req.body);
    let mut v2_input = format!(
        "axiam-webhook-v2\n{ts}\n{}\n{}\n",
        header(req, "X-Axiam-Delivery"),
        header(req, "X-Axiam-Event")
    )
    .into_bytes();
    v2_input.extend_from_slice(&req.body);

    let mut parts = vec![format!("t={ts}")];
    for secret in secrets {
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(&v1_input);
        parts.push(format!("v1={}", hex::encode(mac.finalize().into_bytes())));
    }
    for secret in secrets {
        let mut mac = Hmac::<sha2::Sha512>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(&v2_input);
        parts.push(format!("v2={}", hex::encode(mac.finalize().into_bytes())));
    }
    parts.join(",")
}

/// H-131: the delivery id and the event type are signed, and a retry keeps the
/// delivery id under a new timestamp and new signatures.
#[actix_rt::test]
async fn h131_a_delivery_carries_a_v2_signature_over_its_id_and_event() {
    let (db, _org_id, tenant_id) = setup_db().await;
    let receiver = recording_receiver().await;
    let id = stored_webhook(&db, tenant_id, &receiver.uri()).await;

    let delivery_id = Uuid::new_v4();
    let first = delivered(&db, &receiver, tenant_id, id, delivery_id).await;
    assert_eq!(
        header(&first, "X-Axiam-Signature"),
        expected_signature(&first, &[old_secret()])
    );
    assert_eq!(header(&first, "X-Axiam-Delivery"), delivery_id.to_string());

    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let retry = delivered(&db, &receiver, tenant_id, id, delivery_id).await;
    assert_eq!(header(&retry, "X-Axiam-Delivery"), delivery_id.to_string());
    assert_ne!(
        header(&retry, "X-Axiam-Timestamp"),
        header(&first, "X-Axiam-Timestamp")
    );
    assert_eq!(
        header(&retry, "X-Axiam-Signature"),
        expected_signature(&retry, &[old_secret()])
    );
}

/// CA-08: after a change the new and the previous secret sign, in that order,
/// for a day unless the request says otherwise; a second change keeps two, and
/// the answer never contains a secret.
#[actix_rt::test]
async fn ca08_a_changed_secret_keeps_signing_for_its_grace_window() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);
    let receiver = recording_receiver().await;
    let id = stored_webhook(&db, tenant_id, &receiver.uri()).await;

    let before = chrono::Utc::now();
    let (status, body) = put_webhook!(
        app,
        token,
        id,
        serde_json::json!({ "secret": new_secret() })
    );
    assert_eq!(status, 200, "{body}");
    assert!(!body.to_string().contains("secret\":"), "{body}");
    assert!(!body.to_string().contains(new_secret()), "{body}");
    let expires: chrono::DateTime<chrono::Utc> = body["previous_secret_expires_at"]
        .as_str()
        .expect("a previous secret is active")
        .parse()
        .expect("a timestamp");
    let grace = (expires - before).num_seconds();
    assert!((86_390..=86_410).contains(&grace), "a day: {grace}");

    let req = delivered(&db, &receiver, tenant_id, id, Uuid::new_v4()).await;
    assert_eq!(
        header(&req, "X-Axiam-Signature"),
        expected_signature(&req, &[new_secret(), old_secret()])
    );

    let (status, body) = put_webhook!(
        app,
        token,
        id,
        serde_json::json!({ "secret": newest_secret(), "secret_grace_secs": 604_800 })
    );
    assert_eq!(status, 200, "{body}");
    let req = delivered(&db, &receiver, tenant_id, id, Uuid::new_v4()).await;
    assert_eq!(
        header(&req, "X-Axiam-Signature"),
        expected_signature(&req, &[newest_secret(), new_secret()]),
        "the oldest secret is dropped"
    );
}

/// CA-08: with a grace of zero the previous secret stops at once, and so it
/// does when its window has ended, before any sweep.
#[actix_rt::test]
async fn ca08_no_grace_and_an_ended_window_leave_one_signature() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);
    let receiver = recording_receiver().await;
    let id = stored_webhook(&db, tenant_id, &receiver.uri()).await;

    // A window is open, and a change without one closes it.
    put_webhook!(
        app,
        token,
        id,
        serde_json::json!({ "secret": new_secret() })
    );
    let (status, body) = put_webhook!(
        app,
        token,
        id,
        serde_json::json!({ "secret": newest_secret(), "secret_grace_secs": 0 })
    );
    assert_eq!(status, 200, "{body}");
    assert!(
        body.as_object()
            .unwrap()
            .contains_key("previous_secret_expires_at")
    );
    assert!(body["previous_secret_expires_at"].is_null(), "{body}");
    let req = delivered(&db, &receiver, tenant_id, id, Uuid::new_v4()).await;
    assert_eq!(
        header(&req, "X-Axiam-Signature"),
        expected_signature(&req, &[newest_secret()])
    );

    let (_, body) = put_webhook!(
        app,
        token,
        id,
        serde_json::json!({ "secret": new_secret(), "secret_grace_secs": 1 })
    );
    assert!(body["previous_secret_expires_at"].is_string(), "{body}");
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let req = delivered(&db, &receiver, tenant_id, id, Uuid::new_v4()).await;
    assert_eq!(
        header(&req, "X-Axiam-Signature"),
        expected_signature(&req, &[new_secret()])
    );
    let (_, body) = put_webhook!(app, token, id, serde_json::json!({ "enabled": true }));
    assert!(
        body["previous_secret_expires_at"].is_null(),
        "an ended window is not reported as active: {body}"
    );
}

/// CA-08: writing the current secret again (a client's retry) changes nothing,
/// so it neither ends the window nor puts the current secret in both places.
/// With `secret_grace_secs: 0` it ends an open window, and rotates nothing (B4).
#[actix_rt::test]
async fn ca08_the_same_secret_again_changes_nothing() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);
    let receiver = recording_receiver().await;
    let id = stored_webhook(&db, tenant_id, &receiver.uri()).await;

    let (_, first) = put_webhook!(
        app,
        token,
        id,
        serde_json::json!({ "secret": new_secret() })
    );
    assert!(first["previous_secret_expires_at"].is_string(), "{first}");
    for again in [
        serde_json::json!({ "secret": new_secret(), "enabled": true }),
        serde_json::json!({ "secret": new_secret(), "secret_grace_secs": 60 }),
    ] {
        let (status, again) = put_webhook!(app, token, id, again);
        assert_eq!(status, 200, "{again}");
        assert_eq!(
            again["previous_secret_expires_at"],
            first["previous_secret_expires_at"]
        );
    }
    let req = delivered(&db, &receiver, tenant_id, id, Uuid::new_v4()).await;
    assert_eq!(
        header(&req, "X-Axiam-Signature"),
        expected_signature(&req, &[new_secret(), old_secret()])
    );

    // The second time there is no window left to end.
    for _ in 0..2 {
        let end = serde_json::json!({ "secret": new_secret(), "secret_grace_secs": 0 });
        let (status, ended) = put_webhook!(app, token, id, end);
        assert_eq!(status, 200, "{ended}");
        assert!(ended["previous_secret_expires_at"].is_null(), "{ended}");
        let req = delivered(&db, &receiver, tenant_id, id, Uuid::new_v4()).await;
        assert_eq!(
            header(&req, "X-Axiam-Signature"),
            expected_signature(&req, &[new_secret()])
        );
    }
    let mut stored = db
        .query("SELECT previous_secret, previous_secret_expires_at FROM webhook")
        .await
        .unwrap();
    let stored: Vec<serde_json::Value> = stored.take(0).unwrap();
    assert!(stored[0]["previous_secret"].is_null(), "{stored:?}");
    assert!(
        stored[0]["previous_secret_expires_at"].is_null(),
        "{stored:?}"
    );
}

/// #1105: a webhook of 1.8, while its key is being changed and the new form is
/// written. The secret is compared by what it opens to, both secrets sign, and
/// neither of them opens for another webhook.
#[actix_rt::test]
async fn a_rotation_works_across_a_key_change_and_the_new_form() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let receiver = recording_receiver().await;
    let id = stored_webhook(&db, tenant_id, &receiver.uri()).await;
    let other = stored_webhook(&db, tenant_id, &receiver.uri()).await;

    let mut key = [0u8; 32];
    getrandom::fill(&mut key).unwrap();
    let ring = AtRestKeyring::new(&key, Some(&TEST_WEBHOOK_ENC_KEY), AtRestFormat::Envelope);
    let app = test_app!(db, auth, Some(ring.clone()));
    let service = WebhookDeliveryService::new(
        SurrealWebhookRepository::new(db.clone()),
        Some(ring.clone()),
    )
    .admitting_private_networks_for_tests();
    let payload = serde_json::json!({"event": "user.created"});
    let deliver = |webhook| {
        service.deliver_once(tenant_id, webhook, Uuid::new_v4(), "user.created", &payload)
    };

    let (status, same) = put_webhook!(
        app,
        token,
        id,
        serde_json::json!({ "secret": old_secret() })
    );
    assert_eq!(status, 200, "{same}");
    assert!(same["previous_secret_expires_at"].is_null(), "{same}");

    // The first change leaves a 1.8 value as the previous secret, the second an
    // envelope: a copy of the current one.
    for (secret, signers) in [
        (new_secret(), [new_secret(), old_secret()]),
        (newest_secret(), [newest_secret(), new_secret()]),
    ] {
        let (status, body) = put_webhook!(app, token, id, serde_json::json!({ "secret": secret }));
        assert_eq!(status, 200, "{body}");
        deliver(id).await.expect("delivered");
        let req = receiver.received_requests().await.unwrap().pop().unwrap();
        assert!(header(&req, "X-Axiam-Signature") == expected_signature(&req, &signers));
    }

    let stored = SurrealWebhookRepository::new(db.clone())
        .get_by_id(tenant_id, id)
        .await
        .unwrap();
    assert!(ring.is_current(stored.secret.as_str()));
    db.query("UPDATE type::record('webhook', $id) SET secret = $secret")
        .bind(("id", other.to_string()))
        .bind(("secret", stored.secret))
        .await
        .unwrap()
        .check()
        .unwrap();
    assert!(deliver(other).await.is_err(), "it belongs to the first one");
}

/// CA-08: `secret_grace_secs` without a `secret`, or beyond seven days, is
/// refused and changes nothing.
#[actix_rt::test]
async fn ca08_a_grace_without_a_secret_or_beyond_a_week_is_refused() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);
    let receiver = recording_receiver().await;
    let id = stored_webhook(&db, tenant_id, &receiver.uri()).await;

    for body in [
        serde_json::json!({ "secret_grace_secs": 60 }),
        serde_json::json!({ "secret": new_secret(), "secret_grace_secs": 604_801 }),
        serde_json::json!({ "secret": new_secret(), "secret_grace_secs": -1 }),
    ] {
        let (status, answer) = put_webhook!(app, token, id, body.clone());
        assert_eq!(status, 400, "{body}: {answer}");
    }
    let req = delivered(&db, &receiver, tenant_id, id, Uuid::new_v4()).await;
    assert_eq!(
        header(&req, "X-Axiam-Signature"),
        expected_signature(&req, &[old_secret()])
    );
}

/// CA-08: whatever two concurrent changes do, the secret the receiver has now
/// signs the next delivery unless a later change replaced it. Two requests that
/// set the same secret (a client's retry) are one change; two that set
/// different ones happen one after the other.
#[actix_rt::test]
async fn ca08_concurrent_changes_never_lose_the_current_secret() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);
    let receiver = recording_receiver().await;

    for round in 0..20 {
        let id = stored_webhook(&db, tenant_id, &receiver.uri()).await;
        let change = |secret: &'static str| {
            let app = &app;
            let token = &token;
            async move { put_webhook!(app, token, id, serde_json::json!({ "secret": secret })) }
        };
        let (a, b) = futures::future::join(change(new_secret()), change(new_secret())).await;
        assert_eq!((a.0, b.0), (200, 200), "round {round}: {} {}", a.1, b.1);
        let req = delivered(&db, &receiver, tenant_id, id, Uuid::new_v4()).await;
        assert_eq!(
            header(&req, "X-Axiam-Signature"),
            expected_signature(&req, &[new_secret(), old_secret()]),
            "round {round}: the receiver still has the old secret"
        );

        let (a, b) = futures::future::join(change(newest_secret()), change(old_secret())).await;
        assert_eq!((a.0, b.0), (200, 200), "round {round}: {} {}", a.1, b.1);
        let req = delivered(&db, &receiver, tenant_id, id, Uuid::new_v4()).await;
        let got = header(&req, "X-Axiam-Signature");
        assert!(
            got == expected_signature(&req, &[newest_secret(), old_secret()])
                || got == expected_signature(&req, &[old_secret(), newest_secret()]),
            "round {round}: one change after the other"
        );
    }
}

/// CA-08: a previous secret that cannot be decrypted is left out; the delivery
/// goes on with the current one.
#[actix_rt::test]
async fn ca08_an_unreadable_previous_secret_does_not_stop_a_delivery() {
    let (db, _org_id, tenant_id) = setup_db().await;
    let receiver = recording_receiver().await;
    let id = stored_webhook(&db, tenant_id, &receiver.uri()).await;
    db.query(
        "UPDATE type::record('webhook', $id) SET previous_secret = 'not a ciphertext', \
         previous_secret_expires_at = time::now() + 1h",
    )
    .bind(("id", id.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();
    let req = delivered(&db, &receiver, tenant_id, id, Uuid::new_v4()).await;
    assert_eq!(
        header(&req, "X-Axiam-Signature"),
        expected_signature(&req, &[old_secret()])
    );
}

/// H-131: an event type that could not be signed without ambiguity is not sent
/// and not retried.
#[actix_rt::test]
async fn h131_an_event_type_that_cannot_be_signed_is_dead_lettered() {
    use axiam_core::outbound::{DeliveryOutcome, OutboundDeliverer, OutboundKind, OutboundMessage};

    let (db, _org_id, tenant_id) = setup_db().await;
    let receiver = recording_receiver().await;
    for event_type in ["user\ncreated", "user created", &"e".repeat(256)] {
        let id = Uuid::new_v4();
        SurrealWebhookRepository::new(db.clone())
            .create(axiam_core::models::webhook::CreateWebhook {
                id: Some(id),
                tenant_id,
                url: receiver.uri(),
                events: vec![event_type.to_owned()],
                secret: loopback_delivery(&db)
                    .encrypt_secret(tenant_id, id, old_secret())
                    .unwrap(),
                retry_policy: None,
            })
            .await
            .unwrap();
        let outcome = loopback_delivery(&db)
            .deliver_attempt(&OutboundMessage {
                kind: OutboundKind::Webhook,
                tenant_id,
                target_id: id,
                delivery_id: Uuid::new_v4(),
                event_type: event_type.to_owned(),
                payload: serde_json::json!({}),
                attempt: 0,
            })
            .await
            .unwrap();
        assert!(
            matches!(outcome, DeliveryOutcome::DeadLetter { .. }),
            "{event_type:?}: {outcome:?}"
        );
    }
    assert!(receiver.received_requests().await.unwrap().is_empty());
}

/// CA-08: the audit row of the update says that the secret was replaced, and
/// for how long the old one signs; an update that replaced none says neither.
#[actix_rt::test]
async fn ca08_the_audit_row_says_that_the_secret_was_replaced() {
    use axiam_core::repository::{AuditLogFilter, AuditLogRepository, Pagination};
    use axiam_db::repository::SurrealAuditLogRepository;

    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let authz: Arc<dyn AuthzChecker> = Arc::new(AllowAllAuthzChecker);
    let app = test::init_service(
        App::new()
            .wrap(axiam_audit::AuditMiddleware::spawn_with_sink(
                SurrealAuditLogRepository::new(db.clone()),
                None,
            ))
            .app_data(web::Data::new(auth.clone()))
            .app_data(web::Data::new({
                let mut state = AppState::for_test(db.clone(), auth.clone());
                state.events.webhook_delivery = loopback_delivery(&db);
                state
            }))
            .app_data(web::Data::new(authz))
            .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())),
    )
    .await;
    let id = stored_webhook(&db, tenant_id, "https://hooks.example.test/axiam").await;
    for (json, status) in [
        (
            serde_json::json!({ "secret": new_secret(), "secret_grace_secs": 3600 }),
            200,
        ),
        (serde_json::json!({ "secret": new_secret() }), 200),
        (serde_json::json!({ "secret_grace_secs": 3600 }), 400),
        (
            serde_json::json!({ "secret": new_secret(), "secret_grace_secs": 0 }),
            200,
        ),
        (
            serde_json::json!({ "secret": new_secret(), "secret_grace_secs": 0 }),
            200,
        ),
    ] {
        let (got, body) = put_webhook!(app, token, id, json);
        assert_eq!(got, status, "{body}");
    }

    let audit = SurrealAuditLogRepository::new(db.clone());
    let mut rows = Vec::new();
    for _ in 0..100 {
        rows = audit
            .list(
                tenant_id,
                AuditLogFilter {
                    action: Some(format!("PUT /api/v1/webhooks/{id}")),
                    ..Default::default()
                },
                Pagination {
                    offset: 0,
                    limit: 10,
                    search: None,
                },
            )
            .await
            .unwrap()
            .items;
        if rows.len() == 5 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(rows.len(), 5);
    let ended: Vec<_> = rows
        .iter()
        .filter_map(|r| r.metadata.get("previous_secret_ended"))
        .collect();
    assert_eq!(ended, [true], "B4: once, for the request that ended it");
    let (rotated, others): (Vec<_>, Vec<_>) = rows
        .iter()
        .partition(|r| r.metadata.get("secret_rotated").is_some());
    assert_eq!(rotated.len(), 1);
    assert_eq!(rotated[0].metadata["secret_rotated"], true);
    assert_eq!(rotated[0].metadata["grace_secs"], 3600);
    assert_eq!(rotated[0].metadata["http_status"], 200);
    for row in others {
        assert!(row.metadata.get("grace_secs").is_none(), "{row:?}");
    }
    assert!(!format!("{rows:?}").contains(new_secret()));
}
