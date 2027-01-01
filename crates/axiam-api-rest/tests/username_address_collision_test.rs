//! TA-64 (R-09): nobody's username is another account's address, and nobody's
//! address another account's username, at every REST door that writes either.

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
use axiam_core::models::session::CreateSession;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, User, UserStatus};
use axiam_core::repository::{
    OrganizationRepository, Pagination, RoleRepository, SessionRepository, TenantRepository,
    UserRepository,
};
use axiam_db::repository::{
    SurrealGroupRepository, SurrealOrganizationRepository, SurrealPermissionRepository,
    SurrealResourceRepository, SurrealRoleRepository, SurrealScopeRepository,
    SurrealSessionRepository, SurrealTenantRepository, SurrealUserRepository,
};
use axiam_db::{seed_default_roles, seed_permissions};
use serde_json::{Value, json};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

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
            name: "TA-64 Org".into(),
            slug: format!("org-{}", Uuid::new_v4().simple()),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "TA-64 Tenant".into(),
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

async fn account(w: &World, name: &str, email: &str, role: &str) -> Uuid {
    let users = SurrealUserRepository::new(w.db.clone());
    let user = users
        .create(CreateUser {
            tenant_id: w.tenant_id,
            username: name.into(),
            email: email.into(),
            password: axiam_test_support::test_password(),
            metadata: None,
        })
        .await
        .unwrap();
    users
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
    let roles = SurrealRoleRepository::new(w.db.clone());
    let found = roles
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
        .find(|r| r.name == role)
        .expect("default role");
    roles
        .assign_to_user(w.tenant_id, user.id, found.id, AssignmentScope::global())
        .await
        .unwrap();
    user.id
}

async fn token(w: &World, auth: &AuthConfig, user_id: Uuid) -> String {
    let session = SurrealSessionRepository::new(w.db.clone())
        .create(CreateSession {
            tenant_id: w.tenant_id,
            user_id,
            token_hash: Uuid::new_v4().to_string(),
            ip_address: None,
            user_agent: None,
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            authenticated_at: chrono::Utc::now(),
            lineage_id: None,
            amr: vec![],
            browser_token_hash: None,
        })
        .await
        .unwrap();
    issue_access_token(
        user_id,
        w.tenant_id,
        w.org_id,
        &[],
        auth,
        session.id.to_string(),
        AUD_USER,
    )
    .unwrap()
}

async fn stored(w: &World, id: Uuid) -> User {
    SurrealUserRepository::new(w.db.clone())
        .get_by_id(w.tenant_id, id)
        .await
        .unwrap()
}

macro_rules! app {
    ($w:expr, $auth:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new(make_authz(&$w.db)))
                .app_data(web::Data::new(AppState::for_test(
                    $w.db.clone(),
                    $auth.clone(),
                )))
                .route(
                    "/api/v1/users",
                    web::post().to(axiam_api_rest::handlers::users::create::<TestDb>),
                )
                .route(
                    "/api/v1/users/{user_id}",
                    web::put().to(axiam_api_rest::handlers::users::update::<TestDb>),
                ),
        )
        .await
    };
}

macro_rules! call {
    ($app:expr, $req:expr, $token:expr) => {{
        let mut req = $req.peer_addr(peer());
        if let Some(token) = $token {
            req = req.insert_header(("Authorization", format!("Bearer {token}")));
        }
        let resp = test::call_service(&$app, req.to_request()).await;
        let status = resp.status().as_u16();
        let bytes = test::read_body(resp).await;
        (
            status,
            serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
        )
    }};
}

fn put(id: Uuid, body: Value) -> test::TestRequest {
    test::TestRequest::put()
        .uri(&format!("/api/v1/users/{id}"))
        .set_json(body)
}

fn post(name: &str, email: &str) -> test::TestRequest {
    test::TestRequest::post()
        .uri("/api/v1/users")
        .set_json(json!({
            "username": name,
            "email": email,
            "password": axiam_test_support::test_password(),
        }))
}

struct Case {
    w: World,
    auth: AuthConfig,
    admin: String,
    mallory: Uuid,
    own: String,
}

/// Alice's address is the one nobody else may take as a name; `bob@corp.test`
/// is a username the other way round.
async fn case() -> Case {
    let w = setup_tenant().await;
    let auth = test_auth_config();
    account(&w, "alice", "alice@corp.test", "viewer").await;
    account(&w, "Bob@corp.test", "bob.b@corp.test", "viewer").await;
    let admin = account(&w, "root", "root@corp.test", "admin").await;
    let mallory = account(&w, "mallory", "mallory@corp.test", "viewer").await;
    Case {
        admin: token(&w, &auth, admin).await,
        own: token(&w, &auth, mallory).await,
        w,
        auth,
        mallory,
    }
}

#[actix_rt::test]
async fn ta_64_a_self_rename_to_anothers_address_is_refused() {
    let c = case().await;
    let app = app!(c.w, c.auth);
    for name in ["alice@corp.test", "ALICE@Corp.Test"] {
        let (status, body) = call!(
            app,
            put(c.mallory, json!({ "username": name })),
            Some(&c.own)
        );
        assert_eq!(status, 409, "{name}: {body}");
    }
    assert_eq!(stored(&c.w, c.mallory).await.username, "mallory");
    // One's own address is a usual username.
    let (status, body) = call!(
        app,
        put(c.mallory, json!({ "username": "mallory@corp.test" })),
        Some(&c.own)
    );
    assert_eq!(status, 200, "{body}");
}

#[actix_rt::test]
async fn ta_64_an_administrator_rename_to_anothers_address_is_refused() {
    let c = case().await;
    let app = app!(c.w, c.auth);
    let (status, body) = call!(
        app,
        put(c.mallory, json!({ "username": "Alice@corp.test" })),
        Some(&c.admin)
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(stored(&c.w, c.mallory).await.username, "mallory");
}

#[actix_rt::test]
async fn ta_64_a_new_account_is_not_named_by_anothers_address() {
    let c = case().await;
    let app = app!(c.w, c.auth);
    let (status, body) = call!(
        app,
        post("Alice@corp.test", "eve@corp.test"),
        Some(&c.admin)
    );
    assert_eq!(status, 409, "{body}");
}

#[actix_rt::test]
async fn ta_64_a_new_account_does_not_get_anothers_name_as_address() {
    let c = case().await;
    let app = app!(c.w, c.auth);
    let (status, body) = call!(app, post("bob", "bob@CORP.test"), Some(&c.admin));
    assert_eq!(status, 409, "{body}");
}

#[actix_rt::test]
async fn ta_64_an_address_that_is_anothers_name_is_not_written() {
    let c = case().await;
    let app = app!(c.w, c.auth);
    let (status, body) = call!(
        app,
        put(c.mallory, json!({ "email": "bob@corp.test" })),
        Some(&c.admin)
    );
    assert_eq!(status, 409, "{body}");
    let (status, body) = call!(
        app,
        put(
            c.mallory,
            json!({
                "email": "bob@corp.test",
                "current_password": axiam_test_support::test_password(),
            })
        ),
        Some(&c.own)
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(stored(&c.w, c.mallory).await.email, "mallory@corp.test");
}

/// A collision from before the rule stays, and the account keeps working.
#[actix_rt::test]
async fn ta_64_an_account_that_already_collides_can_still_be_changed() {
    let c = case().await;
    let squatter = account(&c.w, "alice@corp.test", "old@corp.test", "viewer").await;
    let own = token(&c.w, &c.auth, squatter).await;
    let app = app!(c.w, c.auth);
    for (body, by) in [
        (json!({ "metadata": { "theme": "dark" } }), &own),
        // A client that sends back what it read, in another letter case too.
        (
            json!({ "username": "alice@corp.test", "email": "old@corp.test" }),
            &c.admin,
        ),
        (json!({ "username": "Alice@corp.test" }), &c.admin),
        (json!({ "status": "Inactive" }), &c.admin),
    ] {
        let (status, answer) = call!(app, put(squatter, body.clone()), Some(by));
        assert_eq!(status, 200, "{body}: {answer}");
    }
    // And the person whose address it is can be edited as well.
    let alice = SurrealUserRepository::new(c.w.db.clone())
        .get_by_email(c.w.tenant_id, "alice@corp.test")
        .await
        .unwrap();
    let (status, body) = call!(
        app,
        put(
            alice.id,
            json!({ "email": "alice@corp.test", "metadata": { "a": 1 } })
        ),
        Some(&c.admin)
    );
    assert_eq!(status, 200, "{body}");
}

/// There is no anonymous account creation: whoever is not signed in is told the
/// same, whether the name and the address are taken or not.
#[actix_rt::test]
async fn ta_64_an_anonymous_caller_learns_nothing_about_taken_names() {
    let c = case().await;
    let app = app!(c.w, c.auth);
    let free = call!(app, post("nobody", "nobody@corp.test"), None::<&String>);
    assert_eq!(free.0, 401, "{}", free.1);
    for (name, email) in [
        ("alice", "alice@corp.test"),
        ("alice@corp.test", "x@corp.test"),
        ("x", "bob@corp.test"),
    ] {
        let taken = call!(app, post(name, email), None::<&String>);
        assert_eq!(taken, free, "{name} {email}");
    }
}
