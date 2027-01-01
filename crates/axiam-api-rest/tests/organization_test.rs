//! Integration tests for organization CRUD endpoints.

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::permissions::PERMISSION_REGISTRY;
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::issue_access_token;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::role::AssignmentScope;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::CreateUser;
use axiam_core::repository::{
    OrganizationRepository, Pagination, RoleRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealOrganizationRepository, SurrealRoleRepository, SurrealTenantRepository,
    SurrealUserRepository,
};
use axiam_db::{seed_default_roles, seed_permissions};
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
    // Test-only non-secret Ed25519 key pair used solely for JWT signing in unit tests.
    let private_key = [
        "-----BEGIN PRIVATE KEY-----\n", // nosemgrep: generic.secrets.security.detected-private-key
        "MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n",
        "-----END PRIVATE KEY-----",
    ]
    .concat();
    let public_key = [
        "-----BEGIN PUBLIC KEY-----\n",
        "MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n",
        "-----END PUBLIC KEY-----",
    ]
    .concat();
    (private_key, public_key)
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

/// Set up in-memory DB with org + tenant + seeded roles.
/// Returns (db, org_id, tenant_id).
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

    // Seed permissions and default roles so super-admin checks work.
    seed_permissions(&db, tenant.id, PERMISSION_REGISTRY)
        .await
        .unwrap();
    seed_default_roles(&db, tenant.id, PERMISSION_REGISTRY)
        .await
        .unwrap();

    (db, org.id, tenant.id)
}

/// Create (and seed) the organization's own reserved tenant, and return its id.
///
/// The five organization *lifecycle* tests below need one.
/// `handlers::org_scope::require_organization_principal` refuses an
/// organization-level action to any caller whose own record does not live in
/// this tenant — whatever permissions it holds — so a `super-admin` of an
/// ordinary tenant gets a `403` from `POST /organizations` and always should.
/// `setup_db` deliberately builds an ordinary tenant, because that is what
/// every other test in this file is about.
async fn organization_scope_tenant(db: &Surreal<TestDb>, org_id: Uuid) -> Uuid {
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant::organization_scope(org_id))
        .await
        .unwrap();
    seed_permissions(db, tenant.id, PERMISSION_REGISTRY)
        .await
        .unwrap();
    seed_default_roles(db, tenant.id, PERMISSION_REGISTRY)
        .await
        .unwrap();
    tenant.id
}

/// Create a user and optionally assign a named role. Returns user_id.
async fn create_user_with_role(
    db: &Surreal<TestDb>,
    tenant_id: Uuid,
    username: &str,
    email: &str,
    role_name: Option<&str>,
) -> Uuid {
    let user_repo = SurrealUserRepository::new(db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id,
            username: username.into(),
            email: email.into(),
            password: "password12345".into(),
            metadata: None,
        })
        .await
        .unwrap();

    if let Some(name) = role_name {
        let role_repo = SurrealRoleRepository::new(db.clone());
        let roles = role_repo
            .list(
                tenant_id,
                Pagination {
                    offset: 0,
                    limit: 1000,
                    search: None,
                },
            )
            .await
            .unwrap();
        let role = roles
            .items
            .into_iter()
            .find(|r| r.name == name)
            .unwrap_or_else(|| panic!("role `{name}` not seeded"));
        role_repo
            .assign_to_user(tenant_id, user.id, role.id, AssignmentScope::global())
            .await
            .unwrap();
    }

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
        test_app!($db, $auth, &[], AllowAllAuthzChecker)
    };
    // With these user IDs configured as deployment operators.
    ($db:expr, $auth:expr, $operators:expr) => {
        test_app!($db, $auth, $operators, AllowAllAuthzChecker)
    };
    ($db:expr, $auth:expr, $operators:expr, $authz:expr) => {{
        let operators: &[Uuid] = $operators;
        let mut state = AppState::for_test($db.clone(), $auth.clone());
        state.deployment_operators =
            serde_json::from_value(serde_json::json!(operators)).expect("user IDs");
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new(state))
                .app_data(web::Data::new(
                    Arc::new(SurrealTenantRepository::new($db.clone()))
                        as Arc<dyn axiam_api_rest::TenantScopeResolver>,
                ))
                .app_data(web::Data::new(Arc::new($authz) as Arc<dyn AuthzChecker>))
                .configure(|cfg| {
                    register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())
                }),
        )
        .await
    }};
}

// ---------------------------------------------------------------------------
// Existing positive-path tests (updated to use super-admin where needed)
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn create_organization_returns_201() {
    let (db, org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    // Organization *lifecycle* is an organization-level action: the caller must
    // live in the organization's own reserved tenant, not merely hold the
    // permission. See `handlers::org_scope`.
    let org_tenant = organization_scope_tenant(&db, org_id).await;
    // ...and be a deployment operator (H-105).
    let user_id = create_user_with_role(
        &db,
        org_tenant,
        "admin",
        "admin@example.com",
        Some("super-admin"),
    )
    .await;
    let token = mint_token(&auth, user_id, org_tenant, org_id);
    let app = test_app!(db, auth, &[user_id]);

    let req = test::TestRequest::post()
        .uri("/api/v1/organizations")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "New Org",
            "slug": "new-org"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["name"], "New Org");
    assert_eq!(body["slug"], "new-org");
    assert!(body["id"].is_string());
}

#[actix_rt::test]
async fn list_organizations_returns_200() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    // create/list requires super-admin
    let user_id = create_user_with_role(
        &db,
        tenant_id,
        "admin",
        "admin@example.com",
        Some("super-admin"),
    )
    .await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .uri("/api/v1/organizations")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["total"], 1); // setup_db created one
    assert!(body["items"].is_array());
}

/// The list has at most one organization, so every page after the first is
/// empty: a client that pages until it gets an empty page comes to an end.
/// `total` is the size of the whole set on every page.
#[actix_rt::test]
async fn list_organizations_honours_the_offset() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_user_with_role(
        &db,
        tenant_id,
        "admin",
        "admin@example.com",
        Some("super-admin"),
    )
    .await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    for (query, offset, items) in [
        ("offset=0&limit=1", 0, 1),
        ("offset=1&limit=1", 1, 0),
        ("offset=50", 50, 0),
    ] {
        let req = test::TestRequest::get()
            .uri(&format!("/api/v1/organizations?{query}"))
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status().as_u16(), 200, "{query}");
        let body: serde_json::Value = test::read_body_json(resp).await;
        assert_eq!(body["items"].as_array().unwrap().len(), items, "{query}");
        assert_eq!(body["total"], 1, "{query}");
        assert_eq!(body["offset"], offset, "{query}");
    }
}

#[actix_rt::test]
async fn get_organization_returns_200() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_user_with_role(&db, tenant_id, "admin", "admin@example.com", None).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/organizations/{org_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["name"], "Test Org");
}

#[actix_rt::test]
async fn get_nonexistent_organization_returns_404() {
    let (db, _org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    // Use a fake org_id that matches the JWT so ownership guard passes, but record doesn't exist.
    let user_id = create_user_with_role(&db, tenant_id, "admin", "admin@example.com", None).await;
    let fake_id = Uuid::new_v4();
    // Mint a token that claims org = fake_id so the ownership guard allows it.
    let token = mint_token(&auth, user_id, tenant_id, fake_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/organizations/{fake_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404);
}

#[actix_rt::test]
async fn update_organization_returns_200() {
    let (db, org_id, _tenant_id) = setup_db().await;
    // Organization *lifecycle* is an organization-level action: the caller must
    // live in the organization's own reserved tenant, not merely hold the
    // permission. See `handlers::org_scope`.
    let tenant_id = organization_scope_tenant(&db, org_id).await;
    let auth = test_auth_config();
    let user_id = create_user_with_role(&db, tenant_id, "admin", "admin@example.com", None).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/organizations/{org_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "name": "Updated Org" }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["name"], "Updated Org");
}

#[actix_rt::test]
async fn delete_organization_returns_204() {
    let (db, _org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();

    // The guard allows only the caller's own organization, and the token has to
    // name the organization the account belongs to (H-103): the caller lives in
    // the scope of the one that is deleted.
    let delete_id = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "To Delete".into(),
            slug: "to-delete".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let tenant_id = organization_scope_tenant(&db, delete_id).await;
    let user_id = create_user_with_role(&db, tenant_id, "admin", "admin@example.com", None).await;

    let delete_token = mint_token(&auth, user_id, tenant_id, delete_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/organizations/{delete_id}"))
        .insert_header(("Authorization", format!("Bearer {delete_token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 204);
}

/// CQ-B16: DELETE of a nonexistent organization id must return 404, not
/// silently 204.
#[actix_rt::test]
async fn delete_nonexistent_organization_returns_404() {
    let (db, _org_id, _tenant_id) = setup_db().await;
    let auth = test_auth_config();
    // The caller's organization vanished, its scope and the caller did not: the
    // ownership guard lets the delete through to the lookup, which must 404.
    let gone_id = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Gone".into(),
            slug: "gone".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let tenant_id = organization_scope_tenant(&db, gone_id).await;
    let user_id = create_user_with_role(&db, tenant_id, "admin", "admin@example.com", None).await;
    db.query("DELETE type::record('organization', $id)")
        .bind(("id", gone_id.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
    let token = mint_token(&auth, user_id, tenant_id, gone_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/organizations/{gone_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404);
}

// ---------------------------------------------------------------------------
// SEC-002: Cross-org 403 negative tests
// ---------------------------------------------------------------------------

/// A caller authenticated for org A gets 403 on GET /organizations/{org_B_id}.
/// Regression guard: same-org caller gets 200.
#[actix_rt::test]
async fn cross_org_get_organization_returns_403() {
    let (db, org_a_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_user_with_role(&db, tenant_id, "admin", "admin@example.com", None).await;

    // Create org B.
    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org_b = org_repo
        .create(CreateOrganization {
            name: "Org B".into(),
            slug: "org-b".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let org_b_id = org_b.id;

    // Token claims org A.
    let token = mint_token(&auth, user_id, tenant_id, org_a_id);
    let app = test_app!(db, auth);

    // Cross-org: should get 403.
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/organizations/{org_b_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 403, "cross-org GET must return 403");

    // Same-org regression guard: should get 200.
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/organizations/{org_a_id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200, "same-org GET must return 200");
}

/// A caller authenticated for org A gets 403 on PUT /organizations/{org_B_id}.
#[actix_rt::test]
async fn cross_org_update_organization_returns_403() {
    let (db, org_a_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_user_with_role(&db, tenant_id, "admin", "admin@example.com", None).await;

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org_b = org_repo
        .create(CreateOrganization {
            name: "Org B".into(),
            slug: "org-b-upd".into(),
            metadata: None,
        })
        .await
        .unwrap();

    // Token claims org A.
    let token = mint_token(&auth, user_id, tenant_id, org_a_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/organizations/{}", org_b.id))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "name": "Hacked" }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 403, "cross-org PUT must return 403");
}

/// A caller authenticated for org A gets 403 on DELETE /organizations/{org_B_id}.
#[actix_rt::test]
async fn cross_org_delete_organization_returns_403() {
    let (db, org_a_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_user_with_role(&db, tenant_id, "admin", "admin@example.com", None).await;

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org_b = org_repo
        .create(CreateOrganization {
            name: "Org B".into(),
            slug: "org-b-del".into(),
            metadata: None,
        })
        .await
        .unwrap();

    // Token claims org A.
    let token = mint_token(&auth, user_id, tenant_id, org_a_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/organizations/{}", org_b.id))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        403,
        "cross-org DELETE must return 403"
    );
}

// ---------------------------------------------------------------------------
// SEC-002: System-admin restriction on create/list
// ---------------------------------------------------------------------------

/// A non-super-admin caller gets 403 on POST /organizations.
#[actix_rt::test]
async fn non_super_admin_create_organization_returns_403() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    // Regular admin (not super-admin).
    let user_id =
        create_user_with_role(&db, tenant_id, "admin", "admin@example.com", Some("admin")).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri("/api/v1/organizations")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "Unauthorized Org",
            "slug": "unauth-org"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        403,
        "non-super-admin create must return 403"
    );
}

/// A non-super-admin caller gets 403 on GET /organizations.
#[actix_rt::test]
async fn non_super_admin_list_organizations_returns_403() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    // Regular admin (not super-admin).
    let user_id =
        create_user_with_role(&db, tenant_id, "admin", "admin@example.com", Some("admin")).await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .uri("/api/v1/organizations")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        403,
        "non-super-admin list must return 403"
    );
}

/// A super-admin that is a deployment operator gets 2xx on POST /organizations.
#[actix_rt::test]
async fn operator_create_organization_returns_2xx() {
    let (db, org_id, _tenant_id) = setup_db().await;
    // Organization *lifecycle* is an organization-level action: the caller must
    // live in the organization's own reserved tenant, not merely hold the
    // permission. See `handlers::org_scope`.
    let tenant_id = organization_scope_tenant(&db, org_id).await;
    let auth = test_auth_config();
    let user_id = create_user_with_role(
        &db,
        tenant_id,
        "admin",
        "admin@example.com",
        Some("super-admin"),
    )
    .await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth, &[user_id]);

    let req = test::TestRequest::post()
        .uri("/api/v1/organizations")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "Super Admin Org",
            "slug": "super-admin-org"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    assert!(
        (200..300).contains(&status),
        "an operator's create must return 2xx, got {status}"
    );
}

/// A super-admin caller gets 2xx on GET /organizations.
#[actix_rt::test]
async fn super_admin_list_organizations_returns_2xx() {
    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let user_id = create_user_with_role(
        &db,
        tenant_id,
        "admin",
        "admin@example.com",
        Some("super-admin"),
    )
    .await;
    let token = mint_token(&auth, user_id, tenant_id, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .uri("/api/v1/organizations")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    assert!(
        (200..300).contains(&status),
        "super-admin list must return 2xx, got {status}"
    );
}

// ---------------------------------------------------------------------------
// H-105: creating an organization is a deployment operator's act
// ---------------------------------------------------------------------------

/// `POST /organizations` as `token`, for a slug nobody has.
macro_rules! create_org {
    ($app:expr, $token:expr, $slug:expr) => {{
        let req = test::TestRequest::post()
            .uri("/api/v1/organizations")
            .insert_header(("Authorization", format!("Bearer {}", $token)))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .set_json(serde_json::json!({ "name": "New Org", "slug": $slug }))
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let body: serde_json::Value = test::read_body_json(resp).await;
        (status, body)
    }};
}

/// The defect: every organization's `super-admin`, in its own organization
/// scope and with the permission, could create organizations.
#[actix_rt::test]
async fn h105_an_organizations_super_admin_is_not_an_operator() {
    let (db, org_id, _tenant_id) = setup_db().await;
    let org_tenant = organization_scope_tenant(&db, org_id).await;
    let auth = test_auth_config();
    let user_id = create_user_with_role(
        &db,
        org_tenant,
        "admin",
        "admin@example.com",
        Some("super-admin"),
    )
    .await;
    let token = mint_token(&auth, user_id, org_tenant, org_id);
    let app = test_app!(db, auth);

    let (status, body) = create_org!(app, token, "h105-org");
    assert_eq!(status, 403, "{body}");
    assert!(
        SurrealOrganizationRepository::new(db.clone())
            .get_by_slug("h105-org")
            .await
            .is_err(),
        "nothing was created"
    );
    let said = body.to_string();
    assert!(said.contains("AXIAM__DEPLOYMENT_OPERATORS"), "{said}");
    assert!(said.contains(&user_id.to_string()), "{said}");
}

/// An organization-level account with the seeded role `role`, and its token.
async fn organization_account(
    db: &Surreal<TestDb>,
    auth: &AuthConfig,
    org_id: Uuid,
    org_tenant: Uuid,
    name: &str,
    role: &str,
) -> (Uuid, String) {
    let email = format!("{name}@example.com");
    let id = create_user_with_role(db, org_tenant, name, &email, Some(role)).await;
    (id, mint_token(auth, id, org_tenant, org_id))
}

/// `GET /api/v1/organizations{query}`: the status and the body.
macro_rules! list_orgs {
    ($app:expr, $token:expr, $query:expr) => {{
        let req = test::TestRequest::get()
            .uri(&format!("/api/v1/organizations{}", $query))
            .insert_header(("Authorization", format!("Bearer {}", $token)))
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let body: serde_json::Value = test::read_body_json(resp).await;
        (status, body)
    }};
}

fn slugs(body: &serde_json::Value) -> Vec<&str> {
    body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|o| o["slug"].as_str().expect("slug"))
        .collect()
}

/// Whose organization the operator belongs to does not matter; which one of its
/// tenants it has selected does not either.
#[actix_rt::test]
async fn h105_a_listed_operator_of_any_organization_may_create() {
    let (db, org_id, _) = setup_db().await;
    let auth = test_auth_config();
    let first = organization_scope_tenant(&db, org_id).await;
    let other = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Other Org".into(),
            slug: "other-org".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let other_scope = organization_scope_tenant(&db, other).await;
    let child = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: other,
            kind: TenantKind::Standard,
            name: "Child".into(),
            slug: "child".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let (operator, token) =
        organization_account(&db, &auth, other, other_scope, "op", "super-admin").await;
    let (_, stranger) =
        organization_account(&db, &auth, org_id, first, "stranger", "super-admin").await;
    let app = test_app!(db, auth, &[operator]);

    let (status, body) = create_org!(app, token, "by-operator");
    assert_eq!(status, 201, "{body}");
    assert_eq!(create_org!(app, stranger, "by-stranger").0, 403);

    // Acting on a child tenant changes neither answer: the account counts.
    let req = test::TestRequest::post()
        .uri("/api/v1/organizations")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header((axiam_api_rest::ACTIVE_TENANT_HEADER, child.to_string()))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "name": "From child", "slug": "from-child" }))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 201);

    // #1116: the operator is listed every organization, whichever it lives in;
    // the other super-admin its own.
    let (status, listed) = list_orgs!(app, token, "");
    assert_eq!(status, 200);
    assert_eq!(
        slugs(&listed),
        ["test-org", "other-org", "by-operator", "from-child"]
    );
    let (_, listed) = list_orgs!(app, stranger, "");
    assert_eq!(slugs(&listed), ["test-org"]);
}

/// A listed account that is shut out is no operator, even with a live token.
#[actix_rt::test]
async fn h105_a_shut_out_account_is_not_an_operator() {
    use axiam_core::models::user::{UpdateUser, UserStatus};

    let (db, org_id, _) = setup_db().await;
    let auth = test_auth_config();
    let org_tenant = organization_scope_tenant(&db, org_id).await;
    let (operator, token) =
        organization_account(&db, &auth, org_id, org_tenant, "op", "super-admin").await;
    let app = test_app!(db, auth, &[operator]);
    let users = SurrealUserRepository::new(db.clone());

    for (n, (status, expected)) in [
        (UserStatus::Inactive, 403),
        (UserStatus::Locked, 403),
        (UserStatus::Active, 201),
    ]
    .into_iter()
    .enumerate()
    {
        let set = UpdateUser {
            status: Some(status.clone()),
            ..Default::default()
        };
        users.update(org_tenant, operator, set).await.unwrap();
        let slug = format!("shut-out-{n}");
        assert_eq!(create_org!(app, token, slug).0, expected, "{status:?}");
    }
    users.delete(org_tenant, operator).await.unwrap();
    assert_eq!(create_org!(app, token, "deleted").0, 403);
}

/// Being listed replaces neither the permission nor the organization scope.
#[actix_rt::test]
async fn h105_an_operator_still_needs_the_permission_and_the_scope() {
    use axiam_db::repository::{
        SurrealGroupRepository, SurrealPermissionRepository, SurrealResourceRepository,
        SurrealScopeRepository,
    };

    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let org_tenant = organization_scope_tenant(&db, org_id).await;
    let (viewer, viewer_token) =
        organization_account(&db, &auth, org_id, org_tenant, "viewer", "viewer").await;
    let (allowed, allowed_token) =
        organization_account(&db, &auth, org_id, org_tenant, "allowed", "super-admin").await;
    let (local, local_token) =
        organization_account(&db, &auth, org_id, tenant_id, "local", "super-admin").await;
    let engine = axiam_authz::AuthorizationEngine::new(
        SurrealRoleRepository::new(db.clone()),
        SurrealPermissionRepository::new(db.clone()),
        SurrealResourceRepository::new(db.clone()),
        SurrealScopeRepository::new(db.clone()),
        SurrealGroupRepository::new(db.clone()),
    );
    let app = test_app!(db, auth, &[viewer, allowed, local], engine);
    assert_eq!(create_org!(app, viewer_token, "by-viewer").0, 403);
    assert_eq!(create_org!(app, local_token, "by-local").0, 403);
    assert_eq!(create_org!(app, allowed_token, "by-allowed").0, 201);

    // Permission aside, an ordinary tenant's account stays out.
    let app = test_app!(db, auth, &[local]);
    assert_eq!(create_org!(app, local_token, "by-local").0, 403);
}

/// A machine token is no account of a person, whatever ID it carries.
#[actix_rt::test]
async fn h105_a_machine_token_is_not_an_operator() {
    let (db, org_id, _) = setup_db().await;
    let auth = test_auth_config();
    let org_tenant = organization_scope_tenant(&db, org_id).await;
    let (operator, _) =
        organization_account(&db, &auth, org_id, org_tenant, "op", "super-admin").await;
    let machine = issue_access_token(
        operator,
        org_tenant,
        org_id,
        &[],
        &auth,
        Uuid::new_v4().to_string(),
        axiam_auth::token::AUD_M2M,
    )
    .unwrap();
    let app = test_app!(db, auth, &[operator]);
    assert_eq!(create_org!(app, machine, "by-machine").0, 401);
}

/// S4-AB9: creating an organization takes the session of a sign-in to AXIAM.
/// Every token of an operator that a grant produced is refused, whether or not
/// it names the operator's live session, and the sign-in's own is not.
#[actix_rt::test]
async fn only_an_operators_own_sign_in_creates_an_organization() {
    use axiam_auth::token::{
        AUD_M2M, AUD_USER, AccessTokenSpec, SubjectKind, exchanged_token_spec, issue_rpt,
    };
    use axiam_core::models::session::CreateSession;
    use axiam_core::repository::SessionRepository;

    let (db, org_id, _) = setup_db().await;
    let auth = test_auth_config();
    let scope = organization_scope_tenant(&db, org_id).await;
    let (operator, _) = organization_account(&db, &auth, org_id, scope, "op", "super-admin").await;
    let sessions = axiam_db::repository::SurrealSessionRepository::new(db.clone());
    let session = sessions
        .create(CreateSession {
            tenant_id: scope,
            user_id: operator,
            token_hash: Uuid::new_v4().to_string(),
            ip_address: None,
            user_agent: None,
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            authenticated_at: chrono::Utc::now(),
            amr: vec![],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap()
        .id;
    let mut state = AppState::for_test(db.clone(), auth.clone());
    state.deployment_operators =
        serde_json::from_value(serde_json::json!([operator])).expect("user IDs");
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(auth.clone()))
            .app_data(web::Data::new(state))
            .app_data(web::Data::new(
                Arc::new(sessions) as Arc<dyn axiam_api_rest::SessionValidator>
            ))
            .app_data(web::Data::new(
                Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
            ))
            .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())),
    )
    .await;

    let fresh = || Uuid::new_v4().to_string();
    // The code, refresh, CIBA and native sign-in grants mint this shape, and
    // the device grant without a session.
    let client = |session: Option<Uuid>| {
        AccessTokenSpec::user(operator, scope, org_id, fresh())
            .client_id(Some("oa_app"))
            .session(session)
            .issue(&auth)
            .unwrap()
    };
    let exchanged = |session: Option<Uuid>| {
        let expires = chrono::Utc::now().timestamp() + 300;
        exchanged_token_spec(
            &operator.to_string(),
            SubjectKind::User,
            scope,
            org_id,
            &[],
            fresh(),
            AUD_USER,
            expires,
            None,
            None,
            None,
            "oa_exchanger",
        )
        .session(session)
        .issue(&auth)
        .unwrap()
    };
    let rpt = |session: Option<Uuid>| {
        issue_rpt(operator, scope, org_id, vec![], 300, session, &auth, None).unwrap()
    };
    let service_account = AccessTokenSpec::service_account(operator, scope, org_id, fresh())
        .aud(AUD_M2M)
        .issue(&auth)
        .unwrap();

    let mut got = Vec::new();
    for (name, token, expected) in [
        ("client", client(Some(session)), 403),
        ("client without a session", client(None), 403),
        ("exchanged", exchanged(Some(session)), 403),
        ("exchanged without a session", exchanged(None), 403),
        ("rpt", rpt(Some(session)), 401),
        ("rpt without a session", rpt(None), 401),
        ("service account", service_account, 401),
    ] {
        let (status, body) = create_org!(app, token, format!("by-{}", name.replace(' ', "-")));
        if status != expected {
            got.push((name, status, body));
        } else if status == 403 {
            assert_eq!(body["error"], "authorization_denied", "{name}: {body}");
        }
    }
    assert!(got.is_empty(), "{got:?}");

    let sign_in = AccessTokenSpec::user(operator, scope, org_id, session.to_string())
        .issue(&auth)
        .unwrap();
    let (status, body) = create_org!(app, sign_in, "by-sign-in");
    assert_eq!(status, 201, "{body}");
}

// ---------------------------------------------------------------------------
// #1116: the list. A deployment operator, signed in as for `create`, sees every
// organization; everyone else sees their own. `search` narrows both.
// ---------------------------------------------------------------------------

async fn another_org(db: &Surreal<TestDb>, name: &str, slug: &str) -> Uuid {
    SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: name.into(),
            slug: slug.into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id
}

#[actix_rt::test]
async fn an_operator_lists_every_organization_with_search_and_paging() {
    let (db, org_id, _) = setup_db().await;
    let auth = test_auth_config();
    let scope = organization_scope_tenant(&db, org_id).await;
    another_org(&db, "Acme Holdings", "acme").await;
    another_org(&db, "Umbrella", "umbrella-corp").await;
    let (operator, token) =
        organization_account(&db, &auth, org_id, scope, "op", "super-admin").await;
    let app = test_app!(db, auth, &[operator]);

    let (status, body) = list_orgs!(app, token, "");
    assert_eq!(status, 200);
    assert_eq!(slugs(&body), ["test-org", "acme", "umbrella-corp"]);
    assert_eq!(body["total"], 3);

    // By name and by slug, either case; `total` counts the matches.
    for (query, expected) in [("holdings", "acme"), ("UMBRELLA-C", "umbrella-corp")] {
        let (_, body) = list_orgs!(app, token, format!("?search={query}"));
        assert_eq!(slugs(&body), [expected], "{query}");
        assert_eq!(body["total"], 1, "{query}");
    }

    let (_, body) = list_orgs!(app, token, "?offset=1&limit=1");
    assert_eq!(slugs(&body), ["acme"]);
    assert_eq!(body["total"], 3);
    let (_, body) = list_orgs!(app, token, "?search=org&offset=1");
    assert_eq!(body["items"].as_array().expect("items").len(), 0);
    assert_eq!(body["total"], 1);
}

/// Each caller that may not create an organization sees its own one only: one
/// that is no operator, one whose operator account lives in a tenant, and an
/// operator's token that was issued to an OAuth2 client.
#[actix_rt::test]
async fn whoever_may_not_create_an_organization_lists_only_their_own() {
    use axiam_auth::token::AccessTokenSpec;

    let (db, org_id, tenant_id) = setup_db().await;
    let auth = test_auth_config();
    let scope = organization_scope_tenant(&db, org_id).await;
    another_org(&db, "Acme Holdings", "acme").await;
    let (operator, _) = organization_account(&db, &auth, org_id, scope, "op", "super-admin").await;
    let (_, not_operator) =
        organization_account(&db, &auth, org_id, scope, "admin", "super-admin").await;
    let (in_tenant, in_tenant_token) =
        organization_account(&db, &auth, org_id, tenant_id, "tenant", "super-admin").await;
    let client_token = AccessTokenSpec::user(operator, scope, org_id, Uuid::new_v4().to_string())
        .client_id(Some("oa_app"))
        .issue(&auth)
        .unwrap();
    let app = test_app!(db, auth, &[operator, in_tenant]);

    for (name, token) in [
        ("not an operator", not_operator),
        ("tenant account", in_tenant_token),
        ("client token", client_token),
    ] {
        let (status, body) = list_orgs!(app, token, "");
        assert_eq!(status, 200, "{name}");
        assert_eq!(slugs(&body), ["test-org"], "{name}");
        assert_eq!(body["total"], 1, "{name}");

        // `search` narrows the own organization, and finds no other.
        for (query, total) in [("test", 1), ("acme", 0)] {
            let (_, body) = list_orgs!(app, token, format!("?search={query}"));
            assert_eq!(body["total"], total, "{name} {query}");
            assert_eq!(slugs(&body).len(), total as usize, "{name} {query}");
        }
    }
}

/// The wider list is a list only: a row of another organization cannot be
/// opened, changed or deleted.
#[actix_rt::test]
async fn an_operator_cannot_open_or_change_a_listed_foreign_organization() {
    let (db, org_id, _) = setup_db().await;
    let auth = test_auth_config();
    let scope = organization_scope_tenant(&db, org_id).await;
    let foreign = another_org(&db, "Acme Holdings", "acme").await;
    let (operator, token) =
        organization_account(&db, &auth, org_id, scope, "op", "super-admin").await;
    let app = test_app!(db, auth, &[operator]);

    for (method, suffix) in [
        (actix_web::http::Method::GET, ""),
        (actix_web::http::Method::PUT, ""),
        (actix_web::http::Method::DELETE, ""),
        (actix_web::http::Method::GET, "/tenants"),
    ] {
        let req = test::TestRequest::default()
            .method(method.clone())
            .uri(&format!("/api/v1/organizations/{foreign}{suffix}"))
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .set_json(serde_json::json!({ "name": "Taken over" }))
            .to_request();
        let status = test::call_service(&app, req).await.status().as_u16();
        assert_eq!(status, 403, "{method} {suffix}");
    }
}

/// When the operator status cannot be read, the answer is never the full list.
#[actix_rt::test]
async fn an_unreadable_operator_record_never_widens_the_list() {
    let (db, org_id, _) = setup_db().await;
    let auth = test_auth_config();
    let scope = organization_scope_tenant(&db, org_id).await;
    another_org(&db, "Acme Holdings", "acme").await;
    let (_, token) = organization_account(&db, &auth, org_id, scope, "admin", "super-admin").await;
    db.query("CREATE bootstrap_lock:global SET admin_user_id = 'not-a-uuid'")
        .await
        .unwrap()
        .check()
        .unwrap();
    let app = test_app!(db, auth);

    let (status, body) = list_orgs!(app, token, "");
    assert!(status == 500 || body["total"] == 1, "status {status}");
}
