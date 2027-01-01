//! TA-02 (V-07) — the attributes SCIM matches on are the identity provider's:
//! a person cannot preset them on the own account, no writer of `metadata`
//! erases another's keys, and `userName` is one name in every letter case.

use std::sync::Arc;

use actix_web::{App, test, web};
use axiam_api_rest::authz::AuthzChecker;
use axiam_api_rest::permissions::PERMISSION_REGISTRY;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_authz::AuthorizationEngine;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::reactor::{ReactorGate, ReactorOutcome};
use axiam_core::models::role::AssignmentScope;
use axiam_core::models::scim_token::CreateScimToken;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    OrganizationRepository, Pagination, RoleRepository, ScimTokenRepository, TenantRepository,
    UserRepository,
};
use axiam_db::repository::{
    SurrealGroupRepository, SurrealOrganizationRepository, SurrealPermissionRepository,
    SurrealResourceRepository, SurrealRoleRepository, SurrealScimTokenRepository,
    SurrealScopeRepository, SurrealTenantRepository, SurrealUserRepository,
};
use axiam_db::{seed_default_roles, seed_permissions};
use serde_json::Value;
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
            name: "TA-02 Org".into(),
            slug: format!("org-{}", Uuid::new_v4().simple()),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "TA-02 Tenant".into(),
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
            password: axiam_test_support::test_password(),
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

/// The tenant is provisioned over SCIM: an identity provider holds a token.
async fn connect_scim(w: &World) {
    let admin = user_with_role(w, "admin").await;
    SurrealScimTokenRepository::new(w.db.clone())
        .create(CreateScimToken {
            tenant_id: w.tenant_id,
            user_id: admin,
            name: "idp".into(),
            token_hash: Uuid::new_v4().to_string(),
            created_by: admin,
            expires_at: chrono::Utc::now() + chrono::Duration::days(30),
        })
        .await
        .unwrap();
}

macro_rules! app {
    ($w:expr, $auth:expr, $state:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new(make_authz(&$w.db)))
                .app_data(web::Data::new($state))
                .route(
                    "/api/v1/users/{user_id}",
                    web::put().to(axiam_api_rest::handlers::users::update::<TestDb>),
                )
                .configure(axiam_scim::scim_routes::<TestDb>),
        )
        .await
    };
}

macro_rules! call {
    ($app:expr, $req:expr, $token:expr) => {{
        let resp = test::call_service(
            &$app,
            $req.peer_addr(peer())
                .insert_header(("Authorization", format!("Bearer {}", $token)))
                .to_request(),
        )
        .await;
        let status = resp.status().as_u16();
        let bytes = test::read_body(resp).await;
        (
            status,
            serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
        )
    }};
}

fn put_user(id: Uuid, body: Value) -> test::TestRequest {
    test::TestRequest::put()
        .uri(&format!("/api/v1/users/{id}"))
        .set_json(body)
}

fn find(filter: &str) -> test::TestRequest {
    let enc: String = filter.bytes().map(|b| format!("%{b:02X}")).collect();
    test::TestRequest::get().uri(&format!("/scim/v2/Users?filter={enc}"))
}

fn scim_user(name: &str, email: &str, external_id: Option<&str>) -> Value {
    let mut user = serde_json::json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": name,
        "active": true,
        "emails": [{ "value": email, "primary": true }],
        "name": { "givenName": "New", "familyName": "Hire" },
    });
    if let Some(id) = external_id {
        user["externalId"] = id.into();
    }
    user
}

fn rename_patch(name: &str) -> Value {
    serde_json::json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{ "op": "replace", "path": "userName", "value": name }]
    })
}

async fn provisioned(w: &World, name: &str, email: &str, external_id: &str) -> Uuid {
    let auth = test_auth_config();
    let app = app!(w, auth, AppState::for_test(w.db.clone(), auth.clone()));
    let token = provisioner(w, &auth).await;
    let (status, body) = call!(
        app,
        test::TestRequest::post()
            .uri("/scim/v2/Users")
            .set_json(scim_user(name, email, Some(external_id))),
        token
    );
    assert_eq!(status, 201, "{body}");
    body["id"].as_str().unwrap().parse().unwrap()
}

async fn stored(w: &World, id: Uuid) -> axiam_core::models::user::User {
    SurrealUserRepository::new(w.db.clone())
        .get_by_id(w.tenant_id, id)
        .await
        .unwrap()
}

#[actix_rt::test]
async fn ta_02_a_self_update_cannot_preset_the_scim_match_keys() {
    let w = setup_tenant().await;
    connect_scim(&w).await;
    let auth = test_auth_config();
    let app = app!(w, auth, AppState::for_test(w.db.clone(), auth.clone()));
    let attacker = user_with_role(&w, "viewer").await;
    let own = mint_token(&auth, &w, attacker);
    let admin = provisioner(&w, &auth).await;

    let (status, body) = call!(
        app,
        put_user(
            attacker,
            serde_json::json!({ "metadata": {
                "scim": { "externalId": "hr-42" },
                "oidc": { "name": "New Hire" },
                "provisioned_by": "saml_federation",
                "display_name": "Mallory",
            } })
        ),
        own
    );
    assert_eq!(status, 200, "{body}");
    let user = stored(&w, attacker).await;
    assert_eq!(
        user.metadata,
        serde_json::json!({ "display_name": "Mallory" }),
        "a self update wrote a provisioned key"
    );
    let (_, body) = call!(app, find("externalId eq \"hr-42\""), admin);
    assert_eq!(body["totalResults"], 0, "{body}");
}

#[actix_rt::test]
async fn ta_02_a_self_rename_is_refused_once_the_tenant_is_provisioned() {
    let w = setup_tenant().await;
    let auth = test_auth_config();
    let app = app!(w, auth, AppState::for_test(w.db.clone(), auth.clone()));
    let user = user_with_role(&w, "viewer").await;
    let own = mint_token(&auth, &w, user);

    // Neither SCIM nor a directory: the name is the person's to choose.
    let (status, body) = call!(
        app,
        put_user(user, serde_json::json!({ "username": "me" })),
        own
    );
    assert_eq!(status, 200, "{body}");

    connect_scim(&w).await;
    let (status, body) = call!(
        app,
        put_user(user, serde_json::json!({ "username": "new.hire" })),
        own
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(stored(&w, user).await.username, "me");

    // A client that sends the object it read back changes nothing.
    let (status, body) = call!(
        app,
        put_user(user, serde_json::json!({ "username": "me" })),
        own
    );
    assert_eq!(status, 200, "{body}");
}

#[actix_rt::test]
async fn ta_02_an_account_provisioned_by_scim_makes_the_tenant_provisioned() {
    let w = setup_tenant().await;
    provisioned(&w, "new.hire", "new.hire@corp.test", "hr-42").await;
    let auth = test_auth_config();
    let app = app!(w, auth, AppState::for_test(w.db.clone(), auth.clone()));
    let user = user_with_role(&w, "viewer").await;
    let (status, body) = call!(
        app,
        put_user(user, serde_json::json!({ "username": "somebody.else" })),
        mint_token(&auth, &w, user)
    );
    assert_eq!(status, 400, "{body}");
}

#[actix_rt::test]
async fn ta_02_an_administrator_edit_keeps_the_keys_it_does_not_send() {
    let w = setup_tenant().await;
    let id = provisioned(&w, "new.hire", "new.hire@corp.test", "hr-42").await;
    let auth = test_auth_config();
    let app = app!(w, auth, AppState::for_test(w.db.clone(), auth.clone()));
    let admin = provisioner(&w, &auth).await;

    let (status, body) = call!(
        app,
        put_user(
            id,
            serde_json::json!({ "metadata": { "display_name": "N. Hire" } })
        ),
        admin
    );
    assert_eq!(status, 200, "{body}");
    let metadata = stored(&w, id).await.metadata;
    assert_eq!(metadata["scim"]["externalId"], "hr-42", "{metadata}");
    assert_eq!(metadata["scim"]["givenName"], "New", "{metadata}");
    assert_eq!(metadata["display_name"], "N. Hire");
    let (_, body) = call!(app, find("externalId eq \"hr-42\""), admin);
    assert_eq!(body["totalResults"], 1, "{body}");

    // An explicit `null` removes a key, at any depth; its siblings stay.
    let (status, body) = call!(
        app,
        put_user(
            id,
            serde_json::json!({ "metadata": {
                "display_name": null, "scim": { "familyName": null }
            } })
        ),
        admin
    );
    assert_eq!(status, 200, "{body}");
    let metadata = stored(&w, id).await.metadata;
    assert!(metadata.get("display_name").is_none(), "{metadata}");
    assert!(metadata["scim"].get("familyName").is_none(), "{metadata}");
    assert_eq!(metadata["scim"]["externalId"], "hr-42", "{metadata}");
    assert_eq!(body["metadata"], metadata, "the answer is what is stored");

    let (status, body) = call!(
        app,
        put_user(id, serde_json::json!({ "metadata": "x" })),
        admin
    );
    assert_eq!(status, 400, "{body}");
}

#[actix_rt::test]
async fn ta_02_concurrent_writers_keep_each_others_keys() {
    let w = setup_tenant().await;
    let id = user_with_role(&w, "viewer").await;
    let repo = SurrealUserRepository::new(w.db.clone());
    let write = |metadata: Value| {
        let repo = repo.clone();
        let tenant = w.tenant_id;
        async move {
            let input = UpdateUser {
                metadata: Some(metadata),
                ..Default::default()
            };
            repo.update(tenant, id, input).await.unwrap();
        }
    };
    tokio::join!(
        write(serde_json::json!({ "scim": { "externalId": "hr-1" } })),
        write(serde_json::json!({ "scim": { "givenName": "New" } })),
        write(serde_json::json!({ "oidc": { "name": "New Hire" } })),
        write(serde_json::json!({ "cost.center": "42" })),
    );
    assert_eq!(
        stored(&w, id).await.metadata,
        serde_json::json!({
            "scim": { "externalId": "hr-1", "givenName": "New" },
            "oidc": { "name": "New Hire" },
            "cost.center": "42",
        })
    );
}

/// A reactor that adds one metadata key to every profile update.
struct AddsAKey;

impl ReactorGate for AddsAKey {
    async fn intercept(&self, _: Uuid, _: &'static str, _: Value) -> ReactorOutcome {
        ReactorOutcome::Mutate {
            patch: [("metadata.source".to_string(), "hr-sync".to_string())].into(),
        }
    }
}

#[actix_rt::test]
async fn ta_02_a_reactor_patch_is_merged_into_the_stored_metadata() {
    let w = setup_tenant().await;
    let id = provisioned(&w, "new.hire", "new.hire@corp.test", "hr-42").await;
    let auth = test_auth_config();
    let mut state = AppState::for_test(w.db.clone(), auth.clone());
    state.events.reactor_gate = Arc::new(AddsAKey);
    let app = app!(w, auth, state);
    let (status, body) = call!(
        app,
        put_user(id, serde_json::json!({ "status": "Active" })),
        provisioner(&w, &auth).await
    );
    assert_eq!(status, 200, "{body}");
    let metadata = stored(&w, id).await.metadata;
    assert_eq!(metadata["source"], "hr-sync", "{metadata}");
    assert_eq!(metadata["scim"]["externalId"], "hr-42", "{metadata}");
}

#[actix_rt::test]
async fn ta_02_scim_writes_only_its_own_attributes() {
    let w = setup_tenant().await;
    let id = provisioned(&w, "new.hire", "new.hire@corp.test", "hr-42").await;
    let auth = test_auth_config();
    let app = app!(w, auth, AppState::for_test(w.db.clone(), auth.clone()));
    let admin = provisioner(&w, &auth).await;
    let (status, body) = call!(
        app,
        put_user(
            id,
            serde_json::json!({ "metadata": { "scim": { "locale": "it-IT" }, "note": "x" } })
        ),
        admin
    );
    assert_eq!(status, 200, "{body}");

    // A PUT replaces the `scim` object: what it does not give is removed. The
    // other keys of `metadata` are not SCIM's.
    let (status, body) = call!(
        app,
        test::TestRequest::put()
            .uri(&format!("/scim/v2/Users/{id}"))
            .set_json(scim_user("new.hire", "new.hire@corp.test", None)),
        admin
    );
    assert_eq!(status, 200, "{body}");
    let metadata = stored(&w, id).await.metadata;
    assert!(metadata["scim"].get("externalId").is_none(), "{metadata}");
    assert_eq!(metadata["scim"]["givenName"], "New", "{metadata}");
    assert!(metadata["scim"].get("locale").is_none(), "{metadata}");
    assert_eq!(metadata["note"], "x", "{metadata}");
}

#[actix_rt::test]
async fn ta_02_user_name_is_one_name_in_every_letter_case() {
    let w = setup_tenant().await;
    let id = provisioned(&w, "New.Hire", "new.hire@corp.test", "hr-42").await;
    let auth = test_auth_config();
    let app = app!(w, auth, AppState::for_test(w.db.clone(), auth.clone()));
    let admin = provisioner(&w, &auth).await;

    let (status, body) = call!(app, find("userName eq \"new.hire\""), admin);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["totalResults"], 1, "{body}");
    assert_eq!(body["Resources"][0]["id"], id.to_string());

    let (status, body) = call!(
        app,
        test::TestRequest::post()
            .uri("/scim/v2/Users")
            .set_json(scim_user("NEW.HIRE", "other@corp.test", None)),
        admin
    );
    assert_eq!(status, 409, "{body}");

    // A rename onto it is refused too; one's own name may change its case.
    let other = provisioned(&w, "other", "other@corp.test", "hr-43").await;
    let (status, body) = call!(
        app,
        test::TestRequest::patch()
            .uri(&format!("/scim/v2/Users/{other}"))
            .set_json(rename_patch("new.HIRE")),
        admin
    );
    assert_eq!(status, 409, "{body}");
    let (status, body) = call!(
        app,
        test::TestRequest::patch()
            .uri(&format!("/scim/v2/Users/{id}"))
            .set_json(rename_patch("new.hire")),
        admin
    );
    assert_eq!(status, 200, "{body}");
}

#[actix_rt::test]
async fn ta_02_a_provisioned_user_name_is_not_another_accounts_address() {
    let w = setup_tenant().await;
    provisioned(&w, "alice", "alice@corp.test", "hr-1").await;
    let other = provisioned(&w, "other", "other@corp.test", "hr-2").await;
    let auth = test_auth_config();
    let app = app!(w, auth, AppState::for_test(w.db.clone(), auth.clone()));
    let admin = provisioner(&w, &auth).await;
    for req in [
        test::TestRequest::post()
            .uri("/scim/v2/Users")
            .set_json(scim_user("Alice@corp.test", "mallory@corp.test", None)),
        test::TestRequest::put()
            .uri(&format!("/scim/v2/Users/{other}"))
            .set_json(scim_user("alice@corp.test", "other@corp.test", None)),
        test::TestRequest::patch()
            .uri(&format!("/scim/v2/Users/{other}"))
            .set_json(rename_patch("alice@corp.test")),
    ] {
        let (status, body) = call!(app, req, admin);
        assert_eq!(status, 409, "{body}");
    }
    // One's own address is a usual user name.
    let (status, body) = call!(
        app,
        test::TestRequest::patch()
            .uri(&format!("/scim/v2/Users/{other}"))
            .set_json(rename_patch("other@corp.test")),
        admin
    );
    assert_eq!(status, 200, "{body}");
}

/// TA-64: the same the other way round, where SCIM writes an address.
#[actix_rt::test]
async fn ta_64_a_provisioned_address_is_not_another_accounts_user_name() {
    let w = setup_tenant().await;
    provisioned(&w, "bob@corp.test", "bob.b@corp.test", "hr-1").await;
    let other = provisioned(&w, "other", "other@corp.test", "hr-2").await;
    let auth = test_auth_config();
    let app = app!(w, auth, AppState::for_test(w.db.clone(), auth.clone()));
    let admin = provisioner(&w, &auth).await;
    let address_patch = serde_json::json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{ "op": "replace", "path": "emails",
                         "value": [{ "value": "Bob@corp.test", "primary": true }] }]
    });
    for req in [
        test::TestRequest::post()
            .uri("/scim/v2/Users")
            .set_json(scim_user("bob", "bob@corp.test", None)),
        test::TestRequest::put()
            .uri(&format!("/scim/v2/Users/{other}"))
            .set_json(scim_user("other", "bob@corp.test", None)),
        test::TestRequest::patch()
            .uri(&format!("/scim/v2/Users/{other}"))
            .set_json(address_patch),
    ] {
        let (status, body) = call!(app, req, admin);
        assert_eq!(status, 409, "{body}");
    }
    assert_eq!(stored(&w, other).await.email, "other@corp.test");
}
