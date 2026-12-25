//! SCIM-SEARCH: `externalId eq` searches every user and group of the tenant, and
//! nothing outside it.

use std::sync::Arc;

use actix_web::{App, test, web};
use axiam_api_rest::authz::AuthzChecker;
use axiam_api_rest::permissions::PERMISSION_REGISTRY;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_authz::AuthorizationEngine;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::role::AssignmentScope;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    OrganizationRepository, Pagination, RoleRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealGroupRepository, SurrealOrganizationRepository, SurrealPermissionRepository,
    SurrealResourceRepository, SurrealRoleRepository, SurrealScopeRepository,
    SurrealTenantRepository, SurrealUserRepository,
};
use axiam_db::{seed_default_roles, seed_permissions};
use serde_json::Value;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

fn generated_secret(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

fn test_auth_config() -> AuthConfig {
    let private_key = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM
-----END PRIVATE KEY-----";
    let public_key = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=
-----END PUBLIC KEY-----";
    AuthConfig {
        jwt_private_key_pem: private_key.into(),
        jwt_public_key_pem: public_key.into(),
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        ..AuthConfig::default()
    }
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
                .configure(axiam_scim::scim_routes::<TestDb>),
        )
        .await
    };
}

fn peer() -> std::net::SocketAddr {
    "203.0.113.9:5000".parse().expect("valid test peer address")
}

struct World {
    db: Surreal<TestDb>,
    org_id: Uuid,
    tenant_id: Uuid,
}

async fn setup_tenant() -> World {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "O-7c Org".into(),
            slug: format!("org-{}", Uuid::new_v4().simple()),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "O-7c Tenant".into(),
            slug: format!("tenant-{}", Uuid::new_v4().simple()),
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
    World {
        db,
        org_id: org.id,
        tenant_id: tenant.id,
    }
}

async fn user_with_role(w: &World, role_name: &str) -> Uuid {
    let user_repo = SurrealUserRepository::new(w.db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id: w.tenant_id,
            username: format!("u-{}", Uuid::new_v4().simple()),
            email: format!("u-{}@example.com", Uuid::new_v4().simple()),
            password: generated_secret("pw"),
            metadata: None,
        })
        .await
        .unwrap();
    user_repo
        .update(
            w.tenant_id,
            user.id,
            UpdateUser {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let role_repo = SurrealRoleRepository::new(w.db.clone());
    let role = role_repo
        .list(
            w.tenant_id,
            Pagination {
                offset: 0,
                limit: 1000,
                search: None,
            },
        )
        .await
        .unwrap()
        .items
        .into_iter()
        .find(|r| r.name == role_name)
        .unwrap_or_else(|| panic!("default role `{role_name}` not seeded"));
    role_repo
        .assign_to_user(w.tenant_id, user.id, role.id, AssignmentScope::global())
        .await
        .unwrap();
    user.id
}

fn mint_token(auth: &AuthConfig, w: &World, user_id: Uuid) -> String {
    issue_access_token(
        user_id,
        w.tenant_id,
        w.org_id,
        &[],
        auth,
        Uuid::new_v4().to_string(),
        AUD_USER,
    )
    .unwrap()
}

async fn provisioner(w: &World, auth: &AuthConfig) -> String {
    let user = user_with_role(w, "admin").await;
    mint_token(auth, w, user)
}

async fn send(w: &World, req: test::TestRequest) -> (u16, Value) {
    let auth = test_auth_config();
    let authz = make_authz(&w.db);
    let app = test_app!(w.db, auth, authz);
    let token = provisioner(w, &auth).await;
    let resp = test::call_service(
        &app,
        req.peer_addr(peer())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request(),
    )
    .await;
    let status = resp.status().as_u16();
    let bytes = test::read_body(resp).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// `n` active users and `n` groups of `tenant`, oldest first, whose `externalId`
/// is `<prefix>-<number>`, written directly: one at a time through the
/// repository would take minutes.
async fn seed(w: &World, tenant: Uuid, prefix: &str, n: usize) {
    w.db.query(
        "FOR $i IN 0..$n { \
             LET $key = $prefix + '-' + <string>$i; \
             CREATE type::record('user', <string>rand::uuid()) SET tenant_id = $tenant, \
                 username = $key, email = $key + '@example.com', password_hash = 'x', \
                 status = 'Active', metadata = { scim: { externalId: $key } }, \
                 created_at = time::now() + duration::from_millis($i); \
             CREATE type::record('group', <string>rand::uuid()) SET tenant_id = $tenant, \
                 name = $key, description = '', metadata = { scim: { externalId: $key } }, \
                 created_at = time::now() + duration::from_millis($i); \
         };",
    )
    .bind(("n", n as i64))
    .bind(("prefix", prefix.to_owned()))
    .bind(("tenant", tenant.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();
}

async fn search(w: &World, resource: &str, external_id: &str, paging: &str) -> Value {
    let filter = format!("externalId eq \"{external_id}\"");
    let filter: String = filter.bytes().map(|b| format!("%{b:02X}")).collect();
    let (status, body) = send(
        w,
        test::TestRequest::get().uri(&format!("/scim/v2/{resource}?filter={filter}{paging}")),
    )
    .await;
    assert_eq!(status, 200, "body: {body}");
    body
}

/// The names of the entries in a list answer.
fn names(body: &Value) -> Vec<&str> {
    body["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            r["userName"]
                .as_str()
                .or(r["displayName"].as_str())
                .unwrap()
        })
        .collect()
}

#[actix_rt::test]
async fn an_entry_past_the_first_thousand_is_found() {
    let w = setup_tenant().await;
    seed(&w, w.tenant_id, "e", 1_100).await;
    for resource in ["Users", "Groups"] {
        let body = search(&w, resource, "e-1099", "").await;
        assert_eq!(body["totalResults"], 1, "{resource}");
        assert_eq!(names(&body), ["e-1099"], "{resource}");
        assert_eq!(body["Resources"][0]["externalId"], "e-1099");
        // Exact, whole and as text.
        for absent in ["e-10990", "E-1099", "e-1100", "", "' OR true"] {
            let body = search(&w, resource, absent, "").await;
            assert_eq!(body["totalResults"], 0, "{resource} {absent}");
            assert!(names(&body).is_empty());
        }
    }
}

/// Another tenant's entries and deleted accounts are not found, and an entry
/// is found by what its `externalId` is now.
#[actix_rt::test]
async fn only_the_tenants_present_entries_are_found() {
    let w = setup_tenant().await;
    seed(&w, Uuid::new_v4(), "e", 3).await;
    for resource in ["Users", "Groups"] {
        assert_eq!(search(&w, resource, "e-1", "").await["totalResults"], 0);
    }
    seed(&w, w.tenant_id, "e", 3).await;
    w.db.query(
        "UPDATE user SET status = 'Deleted' WHERE tenant_id = $tenant AND username = 'e-1'; \
         UPDATE user SET metadata.scim.externalId = 'moved' \
             WHERE tenant_id = $tenant AND username = 'e-2'; \
         UPDATE user SET metadata.scim.externalId = 0 \
             WHERE tenant_id = $tenant AND username = 'e-0'; \
         UPDATE group SET metadata = {} WHERE tenant_id = $tenant AND name = 'e-1';",
    )
    .bind(("tenant", w.tenant_id.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();
    for (resource, external_id, found) in [
        ("Users", "e-1", 0),
        ("Users", "e-2", 0),
        ("Users", "moved", 1),
        ("Users", "0", 0),
        ("Groups", "e-1", 0),
        ("Groups", "e-2", 1),
    ] {
        let body = search(&w, resource, external_id, "").await;
        assert_eq!(body["totalResults"], found, "{resource} {external_id}");
    }
}

/// Nothing keeps an `externalId` unique, so old data can hold one twice: every
/// match is counted and paged, in the order the unfiltered list has.
#[actix_rt::test]
async fn an_external_id_held_twice_is_counted_and_paged() {
    let w = setup_tenant().await;
    seed(&w, w.tenant_id, "e", 5).await;
    w.db.query(
        "UPDATE user SET metadata.scim.externalId = 'twice' \
             WHERE tenant_id = $tenant AND username IN ['e-1', 'e-3', 'e-4']; \
         UPDATE group SET metadata.scim.externalId = 'twice' \
             WHERE tenant_id = $tenant AND name IN ['e-1', 'e-3', 'e-4'];",
    )
    .bind(("tenant", w.tenant_id.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();
    for resource in ["Users", "Groups"] {
        for (paging, expected) in [
            ("", vec!["e-1", "e-3", "e-4"]),
            ("&startIndex=1&count=2", vec!["e-1", "e-3"]),
            ("&startIndex=3&count=2", vec!["e-4"]),
            ("&startIndex=9", vec![]),
            ("&count=0", vec![]),
        ] {
            let body = search(&w, resource, "twice", paging).await;
            assert_eq!(body["totalResults"], 3, "{resource} {paging}");
            assert_eq!(names(&body), expected, "{resource} {paging}");
            assert_eq!(body["itemsPerPage"], expected.len());
        }
    }
}
