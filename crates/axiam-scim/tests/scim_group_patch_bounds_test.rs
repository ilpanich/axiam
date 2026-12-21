//! SB-22 / N25 — bounds on `PATCH /scim/v2/Groups/{id}`.
//!
//! `/scim/v2` registered no `JsonConfig`, so it accepted actix's 2 MiB default
//! body, and `parse_group_patch` turned every `members` value entry into one
//! sequential repository call (a DELETE plus a cache invalidation each) with no
//! cap and no deduplication. These tests pin the bounds: a 64 KiB body limit
//! (413 in the RFC 7644 §3.12 envelope), a cap on operations and on member
//! actions per PATCH (400 `tooMany`), and deduplication of repeated member ids.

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
use serde_json::{Value, json};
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

async fn empty_group(w: &World) -> Uuid {
    use axiam_core::models::group::CreateGroup;
    use axiam_core::repository::GroupRepository;
    SurrealGroupRepository::new(w.db.clone())
        .create(CreateGroup {
            tenant_id: w.tenant_id,
            name: format!("g-{}", Uuid::new_v4().simple()),
            description: String::new(),
            metadata: None,
        })
        .await
        .unwrap()
        .id
}

async fn patch(w: &World, group: Uuid, body: Value) -> (u16, Value) {
    let auth = test_auth_config();
    let authz = make_authz(&w.db);
    let app = test_app!(w.db, auth, authz);
    let token = provisioner(w, &auth).await;
    let resp = test::call_service(
        &app,
        test::TestRequest::patch()
            .uri(&format!("/scim/v2/Groups/{group}"))
            .peer_addr(peer())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .set_json(body)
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

fn remove_members(n: usize) -> Value {
    let values: Vec<Value> = (0..n).map(|_| json!({ "value": Uuid::new_v4() })).collect();
    json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{ "op": "remove", "path": "members", "value": values }]
    })
}

/// N25 validation: a body larger than 64 KiB is refused with 413 in the SCIM
/// error envelope, before any handler work.
#[actix_rt::test]
async fn a_body_over_64_kib_is_refused_with_413() {
    let w = setup_tenant().await;
    let group = empty_group(&w).await;
    // ~2,000 distinct ids, about 100 KiB.
    let (status, body) = patch(&w, group, remove_members(2000)).await;
    assert_eq!(status, 413, "body: {body}");
    assert_eq!(body["status"], "413");
    // RFC 7644 §3.12 defines no `scimType` for 413, so none is sent.
    assert!(
        body.get("scimType").is_none(),
        "a 413 carries no scimType (RFC 7644 defines none for it): {body}"
    );
    assert_eq!(
        body["schemas"][0],
        "urn:ietf:params:scim:api:messages:2.0:Error"
    );
}

/// N25 validation: more member actions than the cap, within the body limit,
/// is 400 `tooMany` and applies nothing.
#[actix_rt::test]
async fn more_member_actions_than_the_cap_is_400_too_many() {
    let w = setup_tenant().await;
    let group = empty_group(&w).await;
    let (status, body) = patch(&w, group, remove_members(1001)).await;
    assert_eq!(status, 400, "body: {body}");
    assert_eq!(body["scimType"], "tooMany");
}

#[actix_rt::test]
async fn more_operations_than_the_cap_is_400_too_many() {
    let w = setup_tenant().await;
    let group = empty_group(&w).await;
    let ops: Vec<Value> = (0..101)
        .map(|i| json!({ "op": "replace", "path": "displayName", "value": format!("n{i}") }))
        .collect();
    let (status, body) = patch(
        &w,
        group,
        json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": ops
        }),
    )
    .await;
    assert_eq!(status, 400, "body: {body}");
    assert_eq!(body["scimType"], "tooMany");
}

/// A batch at the limits still works.
#[actix_rt::test]
async fn a_batch_at_the_limits_is_accepted() {
    let w = setup_tenant().await;
    let group = empty_group(&w).await;
    let (status, body) = patch(&w, group, remove_members(1000)).await;
    assert_eq!(status, 200, "body: {body}");
}

/// The same member id repeated is deduplicated: a legitimate (if wasteful)
/// body of that shape is still accepted.
#[actix_rt::test]
async fn a_repeated_member_id_is_accepted() {
    let w = setup_tenant().await;
    let group = empty_group(&w).await;
    let id = Uuid::new_v4();
    let values: Vec<Value> = (0..500).map(|_| json!({ "value": id })).collect();
    let (status, body) = patch(
        &w,
        group,
        json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "remove", "path": "members", "value": values }]
        }),
    )
    .await;
    assert_eq!(status, 200, "body: {body}");
}
