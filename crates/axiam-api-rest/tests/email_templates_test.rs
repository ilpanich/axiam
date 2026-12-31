//! Integration tests for the mail-template routes of organizations and tenants
//! (#1110).
//!
//! Real RBAC, as `email_config_test.rs`: the refusals must come from the
//! authorization engine and the ownership checks.

use std::sync::Arc;

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::AuthzChecker;
use axiam_api_rest::permissions::PERMISSION_REGISTRY;
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::issue_access_token;
use axiam_authz::AuthorizationEngine;
use axiam_core::models::email_template::TemplateKind;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::role::AssignmentScope;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{OrganizationRepository, TenantRepository, UserRepository};
use axiam_db::repository::{
    SurrealGroupRepository, SurrealOrganizationRepository, SurrealPermissionRepository,
    SurrealResourceRepository, SurrealRoleRepository, SurrealScopeRepository,
    SurrealTenantRepository, SurrealUserRepository,
};
use axiam_db::{seed_default_roles, seed_permissions};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

/// Test-only placeholder password — not a real credential.
/// A per-process generated secret (never a literal: secret scanners flag one).
fn test_secret() -> String {
    axiam_test_support::test_password()
}

/// Arbitrary CSRF double-submit token (SEC-046).
const CSRF_TOKEN: &str = "test-csrf-token";

// -------------------------------------------------------------------------
// Key / config helpers (same Ed25519 keypair as rbac_test.rs)
// -------------------------------------------------------------------------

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

fn make_authz(db: &Surreal<TestDb>) -> Arc<dyn AuthzChecker> {
    Arc::new(AuthorizationEngine::new(
        SurrealRoleRepository::new(db.clone()),
        SurrealPermissionRepository::new(db.clone()),
        SurrealResourceRepository::new(db.clone()),
        SurrealScopeRepository::new(db.clone()),
        SurrealGroupRepository::new(db.clone()),
    ))
}

/// Fresh in-memory DB with an org + tenant + the default permission registry
/// and default roles seeded (email_config:read/write among them). Returns the IDs a test needs to mint tokens.
async fn setup_db() -> (Surreal<TestDb>, Uuid, Uuid) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org = org_repo
        .create(CreateOrganization {
            name: "Test Org".into(),
            slug: "email-template-org".into(),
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
            slug: "email-template-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();

    seed_permissions(&db, tenant.id, PERMISSION_REGISTRY)
        .await
        .unwrap();
    seed_default_roles(&db, tenant.id, PERMISSION_REGISTRY)
        .await
        .unwrap();

    (db, org.id, tenant.id)
}

/// The organization's own reserved tenant, seeded, and its id.
///
/// The organization-scope email config is an organization-level action:
/// `handlers::org_scope::require_organization_principal` refuses it to any
/// caller whose own record does not live in this tenant, whatever permissions
/// it holds (B-04). `setup_db` deliberately builds an ordinary tenant, because
/// that is what the *tenant*-scope cases in this file are about.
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

async fn create_admin(db: &Surreal<TestDb>, tenant_id: Uuid) -> Uuid {
    use axiam_core::repository::{Pagination, RoleRepository};

    let user_repo = SurrealUserRepository::new(db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id,
            username: "admin".into(),
            email: "admin@example.com".into(),
            password: test_secret(),
            metadata: None,
        })
        .await
        .unwrap();
    user_repo
        .update(
            tenant_id,
            user.id,
            UpdateUser {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .unwrap();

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
        .find(|r| r.name == "admin")
        .expect("default role `admin` not seeded");
    role_repo
        .assign_to_user(tenant_id, user.id, role.id, AssignmentScope::global())
        .await
        .unwrap();

    user.id
}

fn bearer_req(method: fn() -> test::TestRequest, uri: &str, token: &str) -> test::TestRequest {
    method()
        .uri(uri)
        .peer_addr("127.0.0.1:12345".parse().unwrap())
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
}

macro_rules! test_app {
    ($db:expr, $auth:expr, $authz:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new($authz.clone()))
                .app_data(web::Data::new(AppState::for_test(
                    $db.clone(),
                    $auth.clone(),
                )))
                .configure(|cfg| {
                    register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())
                }),
        )
        .await
    };
}

macro_rules! call {
    ($app:expr, $method:expr, $uri:expr, $token:expr) => {{
        let request = bearer_req($method, $uri, $token).to_request();
        let response = test::call_service(&$app, request).await;
        let status = response.status().as_u16();
        let body = test::read_body(response).await;
        (
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }};
    ($app:expr, $method:expr, $uri:expr, $token:expr, $json:expr) => {{
        let request = bearer_req($method, $uri, $token)
            .set_json($json)
            .to_request();
        let response = test::call_service(&$app, request).await;
        let status = response.status().as_u16();
        let body = test::read_body(response).await;
        let body: serde_json::Value =
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        (status, body)
    }};
}

fn texts(mark: &str) -> serde_json::Value {
    serde_json::json!({
        "subject": format!("{mark} {{{{tenant_name}}}}"),
        "html_body": format!("<p>{mark}</p><p><a href=\"{{{{action_url}}}}\">Open</a></p>"),
        "text_body": format!("{mark}\n{{{{action_url}}}}"),
    })
}

/// The two levels of one organization: an organization administrator, and an
/// administrator of one of its ordinary tenants.
struct Levels {
    db: Surreal<TestDb>,
    auth: AuthConfig,
    org_id: Uuid,
    tenant_id: Uuid,
    org_token: String,
    tenant_token: String,
}

async fn levels() -> Levels {
    let (db, org_id, tenant_id) = setup_db().await;
    let org_tenant = organization_scope_tenant(&db, org_id).await;
    let auth = test_auth_config();
    let org_admin = create_admin(&db, org_tenant).await;
    let tenant_admin = create_admin(&db, tenant_id).await;
    Levels {
        org_token: mint_token(&auth, org_admin, org_tenant, org_id),
        tenant_token: mint_token(&auth, tenant_admin, tenant_id, org_id),
        db,
        auth,
        org_id,
        tenant_id,
    }
}

fn org_url(org_id: Uuid) -> String {
    format!("/api/v1/organizations/{org_id}/email-templates")
}

fn tenant_url(tenant_id: Uuid) -> String {
    format!("/api/v1/tenants/{tenant_id}/email-templates")
}

#[actix_rt::test]
async fn every_kind_is_listed_saved_inherited_and_reset() {
    let l = levels().await;
    let authz = make_authz(&l.db);
    let app = test_app!(l.db, l.auth, authz);
    let (org, tenant) = (org_url(l.org_id), tenant_url(l.tenant_id));

    let (status, list) = call!(app, test::TestRequest::get, &tenant, &l.tenant_token);
    assert_eq!(status, 200);
    let list = list.as_array().unwrap().clone();
    assert_eq!(list.len(), TemplateKind::ALL.len());
    assert!(list.iter().all(|t| t["source"] == "builtin"));

    // Every built-in is accepted as a replacement, at both levels.
    for entry in &list {
        let kind = entry["kind"].as_str().unwrap();
        let body = serde_json::json!({
            "subject": entry["subject"],
            "html_body": entry["html_body"],
            "text_body": entry["text_body"],
        });
        for (url, token, source) in [
            (&org, &l.org_token, "organization"),
            (&tenant, &l.tenant_token, "tenant"),
        ] {
            let (status, saved) = call!(
                app,
                test::TestRequest::put,
                &format!("{url}/{kind}"),
                token,
                body.clone()
            );
            assert_eq!(status, 200, "{kind} at {source}: {}", saved["message"]);
            assert_eq!(saved["source"], source);
        }
    }

    // Tenant, then organization, then built-in.
    let kind = format!("{tenant}/password_reset");
    let org_kind = format!("{org}/password_reset");
    let put = test::TestRequest::put;
    let (status, _) = call!(
        app,
        put,
        &org_kind,
        &l.org_token,
        texts("from the organization")
    );
    assert_eq!(status, 200);
    let (status, _) = call!(app, put, &kind, &l.tenant_token, texts("from the tenant"));
    assert_eq!(status, 200);
    let (_, seen) = call!(app, test::TestRequest::get, &kind, &l.tenant_token);
    assert_eq!(seen["source"], "tenant");
    assert!(
        seen["subject"]
            .as_str()
            .unwrap()
            .starts_with("from the tenant")
    );
    assert_eq!(
        seen["required_placeholders"],
        serde_json::json!(["action_url"])
    );

    let (status, _) = call!(app, test::TestRequest::delete, &kind, &l.tenant_token);
    assert_eq!(status, 204);
    let (_, seen) = call!(app, test::TestRequest::get, &kind, &l.tenant_token);
    assert_eq!(seen["source"], "organization");

    let (status, _) = call!(app, test::TestRequest::delete, &org_kind, &l.org_token);
    assert_eq!(status, 204);
    let (_, seen) = call!(app, test::TestRequest::get, &kind, &l.tenant_token);
    assert_eq!(seen["source"], "builtin");
    assert!(seen.get("updated_at").is_none());
}

#[actix_rt::test]
async fn a_text_without_its_link_is_refused_without_echoing_it() {
    let l = levels().await;
    let authz = make_authz(&l.db);
    let app = test_app!(l.db, l.auth, authz);
    let url = format!("{}/password_reset", tenant_url(l.tenant_id));
    let mark = Uuid::new_v4().simple().to_string();

    for (field, body) in [
        (
            "html_body",
            serde_json::json!({"subject": "s", "html_body": format!("<p>{mark}</p>"),
                               "text_body": "{{action_url}}"}),
        ),
        (
            "text_body",
            serde_json::json!({"subject": "s",
                               "html_body": "<a href=\"{{action_url}}\">go</a>",
                               "text_body": mark}),
        ),
        (
            "html_body",
            serde_json::json!({"subject": "s",
                               "html_body": format!(
                                   "<a href=\"{{{{action_url}}}}\">go</a>\
                                    <img src=\"https://{mark}.test/?u={{{{action_url}}}}\">"),
                               "text_body": "{{action_url}}"}),
        ),
        (
            "subject",
            serde_json::json!({"subject": format!("{{{{{mark}}}}}"),
                               "html_body": "<a href=\"{{action_url}}\">go</a>",
                               "text_body": "{{action_url}}"}),
        ),
    ] {
        let (status, answer) = call!(app, test::TestRequest::put, &url, &l.tenant_token, body);
        let message = answer["message"].as_str().unwrap_or_default();
        assert_eq!(status, 400);
        assert!(message.contains(&format!("{field}: ")), "{message}");
        assert!(!message.contains(&mark), "the refusal repeats the text");
    }

    // A body serde cannot read says nothing about what was in it either.
    let (status, answer) = call!(
        app,
        test::TestRequest::put,
        &url,
        &l.tenant_token,
        serde_json::json!({"subject": mark, "html_body": 1})
    );
    assert_eq!(status, 400);
    assert!(!answer.to_string().contains(&mark));

    let (_, seen) = call!(app, test::TestRequest::get, &url, &l.tenant_token);
    assert_eq!(seen["source"], "builtin", "nothing was stored");
}

#[actix_rt::test]
async fn the_routes_are_guarded_as_the_mail_configuration_is() {
    let l = levels().await;
    let authz = make_authz(&l.db);
    let app = test_app!(l.db, l.auth, authz);
    let other = Uuid::new_v4();

    // Someone else's organization or tenant, and a tenant administrator on
    // the organization's routes.
    for (url, token) in [
        (org_url(other), &l.org_token),
        (tenant_url(other), &l.tenant_token),
        (org_url(l.org_id), &l.tenant_token),
    ] {
        let one = format!("{url}/password_reset");
        for (status, _) in [
            call!(app, test::TestRequest::get, &url, token),
            call!(app, test::TestRequest::get, &one, token),
            call!(app, test::TestRequest::put, &one, token, texts("x")),
            call!(app, test::TestRequest::delete, &one, token),
        ] {
            assert_eq!(status, 403, "{url}");
        }
    }

    // An account of the tenant with no role.
    let nobody = SurrealUserRepository::new(l.db.clone())
        .create(CreateUser {
            tenant_id: l.tenant_id,
            username: "nobody".into(),
            email: "nobody@example.com".into(),
            password: test_secret(),
            metadata: None,
        })
        .await
        .unwrap();
    let token = mint_token(&l.auth, nobody.id, l.tenant_id, l.org_id);
    let one = format!("{}/password_reset", tenant_url(l.tenant_id));
    let (status, _) = call!(app, test::TestRequest::get, &one, &token);
    assert_eq!(status, 403);
    let (status, _) = call!(app, test::TestRequest::put, &one, &token, texts("x"));
    assert_eq!(status, 403);

    // No such kind, as for any path value that cannot be read.
    let unknown = format!("{}/no_such_kind", tenant_url(l.tenant_id));
    let (status, _) = call!(app, test::TestRequest::get, &unknown, &l.tenant_token);
    assert_eq!(status, 404);
}
