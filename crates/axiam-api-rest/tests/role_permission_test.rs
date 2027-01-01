//! Integration tests for role, permission, and assignment endpoints.

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::issue_access_token;
use axiam_core::models::group::CreateGroup;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::CreateUser;
use axiam_core::repository::{
    GroupRepository, OrganizationRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealGroupRepository, SurrealOrganizationRepository, SurrealTenantRepository,
    SurrealUserRepository,
};
use std::sync::Arc;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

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
                .configure(|cfg| {
                    register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())
                }),
        )
        .await
    };
}

// -----------------------------------------------------------------------
// Role CRUD tests
// -----------------------------------------------------------------------

#[actix_rt::test]
async fn create_role_returns_201() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/roles")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "Admin",
            "description": "Full access",
            "is_global": true
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["name"], "Admin");
    assert_eq!(body["is_global"], true);
}

#[actix_rt::test]
async fn list_roles_returns_200() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    // Create a role
    let req = test::TestRequest::post()
        .uri("/api/v1/roles")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "Viewer",
            "description": "Read only",
            "is_global": true
        }))
        .to_request();
    test::call_service(&app, req).await;

    let req = test::TestRequest::get()
        .uri("/api/v1/roles")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["total"], 1);
}

#[actix_rt::test]
async fn get_role_returns_200() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/roles")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "Editor",
            "description": "Can edit",
            "is_global": false
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let created: serde_json::Value = test::read_body_json(resp).await;
    let role_id = created["id"].as_str().unwrap();

    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/roles/{role_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["name"], "Editor");
}

#[actix_rt::test]
async fn update_role_returns_200() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/roles")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "Old",
            "description": "Old desc",
            "is_global": false
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let created: serde_json::Value = test::read_body_json(resp).await;
    let role_id = created["id"].as_str().unwrap();

    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/roles/{role_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "name": "Updated" }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["name"], "Updated");
}

#[actix_rt::test]
async fn delete_role_returns_204() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/roles")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "ToDelete",
            "description": "Will be deleted",
            "is_global": false
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let created: serde_json::Value = test::read_body_json(resp).await;
    let role_id = created["id"].as_str().unwrap();

    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/roles/{role_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 204);
}

// -----------------------------------------------------------------------
// Permission CRUD tests
// -----------------------------------------------------------------------

#[actix_rt::test]
async fn create_permission_returns_201() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/permissions")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "action": "read",
            "description": "Read access"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["action"], "read");
}

#[actix_rt::test]
async fn list_permissions_returns_200() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/permissions")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "action": "write",
            "description": "Write access"
        }))
        .to_request();
    test::call_service(&app, req).await;

    let req = test::TestRequest::get()
        .uri("/api/v1/permissions")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["total"], 1);
}

// -----------------------------------------------------------------------
// Role-Permission grant tests
// -----------------------------------------------------------------------

#[actix_rt::test]
async fn grant_permission_to_role_returns_204() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    // Create role
    let req = test::TestRequest::post()
        .uri("/api/v1/roles")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "Admin",
            "description": "Admin role",
            "is_global": true
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let role: serde_json::Value = test::read_body_json(resp).await;
    let role_id = role["id"].as_str().unwrap();

    // Create permission
    let req = test::TestRequest::post()
        .uri("/api/v1/permissions")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "action": "read",
            "description": "Read access"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let perm: serde_json::Value = test::read_body_json(resp).await;
    let perm_id = perm["id"].as_str().unwrap();

    // Grant permission to role
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/roles/{role_id}/permissions"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "permission_id": perm_id }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 204);
}

#[actix_rt::test]
async fn list_role_permissions_returns_grants() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    // Create role + permission + grant
    let req = test::TestRequest::post()
        .uri("/api/v1/roles")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "Admin",
            "description": "Admin role",
            "is_global": true
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let role: serde_json::Value = test::read_body_json(resp).await;
    let role_id = role["id"].as_str().unwrap();

    let req = test::TestRequest::post()
        .uri("/api/v1/permissions")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "action": "delete",
            "description": "Delete access"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let perm: serde_json::Value = test::read_body_json(resp).await;
    let perm_id = perm["id"].as_str().unwrap();

    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/roles/{role_id}/permissions"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "permission_id": perm_id }))
        .to_request();
    test::call_service(&app, req).await;

    // List role permissions
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/roles/{role_id}/permissions"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(body.is_array());
    assert_eq!(body.as_array().unwrap().len(), 1);
    assert_eq!(body[0]["permission"]["action"], "delete");
}

#[actix_rt::test]
async fn revoke_permission_from_role_returns_204() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    // Create role + permission + grant
    let req = test::TestRequest::post()
        .uri("/api/v1/roles")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "Admin",
            "description": "Admin role",
            "is_global": true
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let role: serde_json::Value = test::read_body_json(resp).await;
    let role_id = role["id"].as_str().unwrap();

    let req = test::TestRequest::post()
        .uri("/api/v1/permissions")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "action": "write",
            "description": "Write access"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let perm: serde_json::Value = test::read_body_json(resp).await;
    let perm_id = perm["id"].as_str().unwrap();

    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/roles/{role_id}/permissions"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "permission_id": perm_id }))
        .to_request();
    test::call_service(&app, req).await;

    // Revoke
    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/roles/{role_id}/permissions/{perm_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 204);
}

// -----------------------------------------------------------------------
// Role assignment tests
// -----------------------------------------------------------------------

#[actix_rt::test]
async fn assign_role_to_user_returns_204() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    // Create role
    let req = test::TestRequest::post()
        .uri("/api/v1/roles")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "Admin",
            "description": "Admin role",
            "is_global": true
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let role: serde_json::Value = test::read_body_json(resp).await;
    let role_id = role["id"].as_str().unwrap();

    // Assign role to user
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/roles/{role_id}/users"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "user_id": user_id }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 204);
}

#[actix_rt::test]
async fn unassign_role_from_user_returns_204() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    // Create role + assign
    let req = test::TestRequest::post()
        .uri("/api/v1/roles")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "Admin",
            "description": "Admin role",
            "is_global": true
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let role: serde_json::Value = test::read_body_json(resp).await;
    let role_id = role["id"].as_str().unwrap();

    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/roles/{role_id}/users"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "user_id": user_id }))
        .to_request();
    test::call_service(&app, req).await;

    // Unassign
    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/roles/{role_id}/users/{user_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 204);
}

#[actix_rt::test]
async fn assign_role_to_group_returns_204() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);

    // Create a group directly via repo
    let group_repo = SurrealGroupRepository::new(db.clone());
    let group = group_repo
        .create(CreateGroup {
            tenant_id,
            name: "Engineering".into(),
            description: "Eng team".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let app = test_app!(db, auth);

    // Create role
    let req = test::TestRequest::post()
        .uri("/api/v1/roles")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "Editor",
            "description": "Can edit",
            "is_global": false
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let role: serde_json::Value = test::read_body_json(resp).await;
    let role_id = role["id"].as_str().unwrap();

    // Assign role to group
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/roles/{role_id}/groups"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "group_id": group.id }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 204);
}

// -----------------------------------------------------------------------
// H-128 / H-129: a resource id is looked up in the acting tenant
// -----------------------------------------------------------------------

/// `POST uri` as the admin, answering the status.
macro_rules! post_status {
    ($app:expr, $token:expr, $uri:expr, $body:expr) => {{
        let req = test::TestRequest::post()
            .uri($uri)
            .insert_header(("Authorization", format!("Bearer {}", $token)))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .set_json($body)
            .to_request();
        test::call_service(&$app, req).await.status().as_u16()
    }};
}

/// A resource in another tenant of the organization, and an id that names
/// nothing.
async fn resources_not_here(db: &Surreal<TestDb>, org_id: Uuid) -> [Uuid; 2] {
    use axiam_core::models::resource::CreateResource;
    use axiam_core::repository::ResourceRepository;

    let other = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org_id,
            kind: TenantKind::Standard,
            name: "Other Tenant".into(),
            slug: "other-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let foreign = axiam_db::repository::SurrealResourceRepository::new(db.clone())
        .create(CreateResource {
            tenant_id: other.id,
            name: "foreign".into(),
            resource_type: "site".into(),
            parent_id: None,
            metadata: None,
        })
        .await
        .unwrap();
    [foreign.id, Uuid::new_v4()]
}

#[actix_rt::test]
async fn an_assignment_to_a_resource_the_tenant_does_not_have_is_refused() {
    use axiam_core::repository::RoleRepository;

    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let group = SurrealGroupRepository::new(db.clone())
        .create(CreateGroup {
            tenant_id,
            name: "g".into(),
            description: "g".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let account = {
        use axiam_core::repository::ServiceAccountRepository;
        axiam_db::repository::SurrealServiceAccountRepository::new(db.clone())
            .create(axiam_core::models::service_account::CreateServiceAccount {
                tenant_id,
                name: "bot".into(),
                description: None,
            })
            .await
            .unwrap()
            .0
    };
    let role_repo = axiam_db::repository::SurrealRoleRepository::new(db.clone());
    let role = role_repo
        .create(axiam_core::models::role::CreateRole {
            tenant_id,
            name: "r".into(),
            description: "r".into(),
            is_global: false,
        })
        .await
        .unwrap();
    let app = test_app!(db, auth);

    for resource_id in resources_not_here(&db, org_id).await {
        for (collection, key, subject) in [
            ("users", "user_id", user_id),
            ("groups", "group_id", group.id),
            ("service-accounts", "service_account_id", account.id),
        ] {
            let status = post_status!(
                app,
                token,
                &format!("/api/v1/roles/{}/{collection}", role.id),
                serde_json::json!({ key: subject, "resource_id": resource_id })
            );
            assert_eq!(status, 404, "{collection}");
        }
    }
    assert!(
        role_repo
            .get_user_role_assignments(tenant_id, user_id)
            .await
            .unwrap()
            .is_empty(),
        "nothing was stored"
    );
}

#[actix_rt::test]
async fn a_scope_under_a_resource_the_tenant_does_not_have_is_refused() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_admin_user(&db, tenant_id).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    for resource_id in resources_not_here(&db, org_id).await {
        let status = post_status!(
            app,
            token,
            &format!("/api/v1/resources/{resource_id}/scopes"),
            serde_json::json!({ "name": "read", "description": "read" })
        );
        assert_eq!(status, 404);
    }
}
