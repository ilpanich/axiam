//! A membership written with a provisioning token reaches the tenant's
//! notification rules (TA-13, F-14).
//!
//! The token is no access token, so the request row named no tenant, and no
//! rule is looked up for a row without one.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use actix_web::{App, test, web};
use axiam_api_rest::authz::AuthzChecker;
use axiam_api_rest::extractors::scim_token::{ScimTokenPrincipal, ScimTokenResolver};
use axiam_api_rest::permissions::PERMISSION_REGISTRY;
use axiam_api_rest::state::AppState;
use axiam_audit::AuditMiddleware;
use axiam_audit::middleware::{AuditEvent, AuditEventSink};
use axiam_auth::config::AuthConfig;
use axiam_authz::AuthorizationEngine;
use axiam_core::models::notification_rule::NotificationEventType as Event;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::role::AssignmentScope;
use axiam_core::models::scim_token::SCIM_TOKEN_PREFIX;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    OrganizationRepository, Pagination, RoleRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealAuditLogRepository, SurrealGroupRepository, SurrealOrganizationRepository,
    SurrealPermissionRepository, SurrealResourceRepository, SurrealRoleRepository,
    SurrealScopeRepository, SurrealTenantRepository, SurrealUserRepository,
};
use axiam_db::{seed_default_roles, seed_permissions};
use serde_json::json;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

fn generated(prefix: &str) -> String {
    format!("{prefix}{}", Uuid::new_v4().simple())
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

#[derive(Default)]
struct Sink(Mutex<Vec<(Uuid, String, Vec<Event>)>>);

impl AuditEventSink for Sink {
    fn on_event<'a>(
        &'a self,
        event: &'a AuditEvent,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        self.0.lock().unwrap().push((
            event.entry.tenant_id,
            event.entry.action.clone(),
            event.notification_events(),
        ));
        Box::pin(async {})
    }
}

/// A resolver that accepts exactly one handle, bound to `principal`.
struct StubResolver {
    handle: String,
    principal: ScimTokenPrincipal,
}

impl ScimTokenResolver for StubResolver {
    fn resolve<'a>(
        &'a self,
        raw_token: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<ScimTokenPrincipal>> + Send + 'a>>
    {
        let hit = raw_token == self.handle;
        let principal = self.principal;
        Box::pin(async move { hit.then_some(principal) })
    }

    fn touch<'a>(
        &'a self,
        _tenant_id: Uuid,
        _token_id: Uuid,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }
}

struct Fixture {
    db: Surreal<TestDb>,
    auth: AuthConfig,
    tenant_id: Uuid,
    /// The provisioning token's user, holding `scim:provision`.
    provisioner: Uuid,
    handle: String,
}

impl Fixture {
    async fn new() -> Self {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        let org = SurrealOrganizationRepository::new(db.clone())
            .create(CreateOrganization {
                name: "TA-13 Org".into(),
                slug: generated("org-"),
                metadata: None,
            })
            .await
            .unwrap();
        let tenant = SurrealTenantRepository::new(db.clone())
            .create(CreateTenant {
                organization_id: org.id,
                kind: TenantKind::Standard,
                name: "TA-13 Tenant".into(),
                slug: generated("tenant-"),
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
        let provisioner = user_with_role(&db, tenant.id, "admin").await;
        Self {
            db,
            auth: test_auth_config(),
            tenant_id: tenant.id,
            provisioner,
            handle: generated(SCIM_TOKEN_PREFIX),
        }
    }
}

async fn user_with_role(db: &Surreal<TestDb>, tenant_id: Uuid, role_name: &str) -> Uuid {
    let users = SurrealUserRepository::new(db.clone());
    let user = users
        .create(CreateUser {
            tenant_id,
            username: generated("u-"),
            email: format!("{}@example.com", generated("u-")),
            password: generated("pw-"),
            metadata: None,
        })
        .await
        .unwrap();
    users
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
    let roles = SurrealRoleRepository::new(db.clone());
    let role = roles
        .list(
            tenant_id,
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
        .expect("the role is seeded");
    roles
        .assign_to_user(tenant_id, user.id, role.id, AssignmentScope::global())
        .await
        .unwrap();
    user.id
}

#[actix_web::test]
async fn a_provisioning_token_membership_write_raises_its_event() {
    use actix_web::http::Method;

    let f = Fixture::new().await;
    let member = user_with_role(&f.db, f.tenant_id, "viewer").await;
    let resolver: Arc<dyn ScimTokenResolver> = Arc::new(StubResolver {
        handle: f.handle.clone(),
        principal: ScimTokenPrincipal {
            token_id: Uuid::new_v4(),
            user_id: f.provisioner,
            tenant_id: f.tenant_id,
        },
    });
    let authz: Arc<dyn AuthzChecker> = Arc::new(AuthorizationEngine::new(
        SurrealRoleRepository::new(f.db.clone()),
        SurrealPermissionRepository::new(f.db.clone()),
        SurrealResourceRepository::new(f.db.clone()),
        SurrealScopeRepository::new(f.db.clone()),
        SurrealGroupRepository::new(f.db.clone()),
    ));
    let sink = Arc::new(Sink::default());
    let audit = AuditMiddleware::spawn_with_sink(
        SurrealAuditLogRepository::new(f.db.clone()),
        Some(sink.clone() as Arc<dyn AuditEventSink>),
    );
    let app = test::init_service(
        App::new()
            .wrap(audit.clone())
            .app_data(web::Data::new(f.auth.clone()))
            .app_data(web::Data::new(authz))
            .app_data(web::Data::new(resolver))
            .app_data(web::Data::new(AppState::for_test(
                f.db.clone(),
                f.auth.clone(),
            )))
            .configure(axiam_scim::scim_routes::<TestDb>),
    )
    .await;

    macro_rules! scim {
        ($method:expr, $uri:expr, $body:expr) => {{
            let resp = test::call_service(
                &app,
                test::TestRequest::default()
                    .method($method)
                    .uri($uri)
                    .peer_addr("203.0.113.9:5000".parse().unwrap())
                    .insert_header(("Authorization", format!("Bearer {}", f.handle)))
                    .set_json($body)
                    .to_request(),
            )
            .await;
            assert!(resp.status().is_success(), "{} {}", $uri, resp.status());
            resp
        }};
    }
    let patch = |op: serde_json::Value| {
        json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [op] })
    };
    let schema = "urn:ietf:params:scim:schemas:core:2.0:Group";

    let resp = scim!(
        Method::POST,
        "/scim/v2/Groups",
        json!({ "schemas": [schema], "displayName": "g", "members": [{ "value": member }] })
    );
    let group: serde_json::Value = test::read_body_json(resp).await;
    let uri = format!("/scim/v2/Groups/{}", group["id"].as_str().unwrap());
    scim!(
        Method::PATCH,
        &uri,
        patch(json!({ "op": "remove", "path": format!("members[value eq \"{member}\"]") }))
    );
    scim!(
        Method::PATCH,
        &uri,
        patch(json!({ "op": "add", "path": "members", "value": [{ "value": member }] }))
    );
    scim!(
        Method::PUT,
        &uri,
        json!({ "schemas": [schema], "displayName": "g", "members": [] })
    );
    // A write that changes no membership raises nothing.
    scim!(
        Method::PATCH,
        &uri,
        patch(json!({ "op": "replace", "path": "displayName", "value": "h" }))
    );

    assert!(audit.drain(Duration::from_secs(10)).await);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let rows = sink.0.lock().unwrap().clone();
    assert_eq!(rows.len(), 5, "{rows:?}");
    let expected = [
        Event::RoleAssigned,
        Event::RoleUnassigned,
        Event::RoleAssigned,
        Event::RoleUnassigned,
    ];
    for (i, (tenant, action, events)) in rows.iter().enumerate() {
        assert_eq!(*tenant, f.tenant_id, "{action}");
        assert_eq!(
            *events,
            expected.get(i).copied().into_iter().collect::<Vec<_>>(),
            "{action}"
        );
    }
}

/// TA-66 (R-11): a user created, deactivated or deleted over SCIM raises the
/// event the REST door raises for the same act.
#[actix_web::test]
async fn a_scim_user_write_raises_its_event() {
    use actix_web::http::Method;

    let f = Fixture::new().await;
    let resolver: Arc<dyn ScimTokenResolver> = Arc::new(StubResolver {
        handle: f.handle.clone(),
        principal: ScimTokenPrincipal {
            token_id: Uuid::new_v4(),
            user_id: f.provisioner,
            tenant_id: f.tenant_id,
        },
    });
    let authz: Arc<dyn AuthzChecker> = Arc::new(AuthorizationEngine::new(
        SurrealRoleRepository::new(f.db.clone()),
        SurrealPermissionRepository::new(f.db.clone()),
        SurrealResourceRepository::new(f.db.clone()),
        SurrealScopeRepository::new(f.db.clone()),
        SurrealGroupRepository::new(f.db.clone()),
    ));
    let sink = Arc::new(Sink::default());
    let audit = AuditMiddleware::spawn_with_sink(
        SurrealAuditLogRepository::new(f.db.clone()),
        Some(sink.clone() as Arc<dyn AuditEventSink>),
    );
    let app = test::init_service(
        App::new()
            .wrap(audit.clone())
            .app_data(web::Data::new(f.auth.clone()))
            .app_data(web::Data::new(authz))
            .app_data(web::Data::new(resolver))
            .app_data(web::Data::new(AppState::for_test(
                f.db.clone(),
                f.auth.clone(),
            )))
            .configure(axiam_scim::scim_routes::<TestDb>),
    )
    .await;

    macro_rules! scim {
        ($method:expr, $uri:expr, $body:expr) => {{
            let resp = test::call_service(
                &app,
                test::TestRequest::default()
                    .method($method)
                    .uri($uri)
                    .peer_addr("203.0.113.9:5000".parse().unwrap())
                    .insert_header(("Authorization", format!("Bearer {}", f.handle)))
                    .set_json($body)
                    .to_request(),
            )
            .await;
            assert!(resp.status().is_success(), "{} {}", $uri, resp.status());
            resp
        }};
    }
    let user = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": "sam", "emails": [{ "value": "sam@example.com" }], "active": true,
    });
    let resp = scim!(Method::POST, "/scim/v2/Users", user.clone());
    let created: serde_json::Value = test::read_body_json(resp).await;
    let uri = format!("/scim/v2/Users/{}", created["id"].as_str().unwrap());
    scim!(
        Method::PATCH,
        &uri,
        json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{ "op": "replace", "path": "active", "value": false }] })
    );
    scim!(Method::PUT, &uri, user);
    scim!(Method::DELETE, &uri, json!({}));

    assert!(audit.drain(Duration::from_secs(10)).await);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let rows = sink.0.lock().unwrap().clone();
    let seen: Vec<(Uuid, Vec<Event>)> = rows
        .iter()
        .map(|(tenant, _, events)| (*tenant, events.clone()))
        .collect();
    let expected = [
        Event::UserCreated,
        Event::UserUpdated,
        Event::UserUpdated,
        Event::UserDeleted,
    ]
    .map(|event| (f.tenant_id, vec![event]));
    assert_eq!(seen, expected, "{rows:?}");
}
