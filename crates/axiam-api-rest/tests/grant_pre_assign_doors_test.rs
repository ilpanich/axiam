//! TA-03 (F-04, M-4, N-001, N-002) — every REST door that widens what somebody
//! may do asks `grant.pre_assign` first: once, before anything is written, and
//! a refusal is a `403` that leaves the datastore as it was.

use std::sync::Arc;

use actix_web::{App, test, web};
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::state::AppState;
use axiam_api_rest::{RateLimitConfig, register_api_v1_routes};
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_authz::AuthorizationEngine;
use axiam_authz::types::{AccessRequest, SubjectScope};
use axiam_core::models::group::CreateGroup;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::permission::{CreatePermission, PermissionEffect, UpdatePermission};
use axiam_core::models::reactor::{SharedReactorGate, noop_reactor_gate};
use axiam_core::models::resource::{CreateResource, UpdateResource};
use axiam_core::models::role::{AssignmentScope, CreateRole, UpdateRole};
use axiam_core::models::scope::{CreateScope, UpdateScope};
use axiam_core::models::service_account::CreateServiceAccount;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    GroupRepository, OrganizationRepository, PermissionRepository, ResourceRepository,
    RoleRepository, ScopeRepository, ServiceAccountRepository, TenantRepository, UserRepository,
};
use axiam_db::{
    SurrealGroupRepository, SurrealOrganizationRepository, SurrealPermissionRepository,
    SurrealResourceRepository, SurrealRoleRepository, SurrealScopeRepository,
    SurrealServiceAccountRepository, SurrealTenantRepository, SurrealUserRepository,
};
use serde_json::{Value, json};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

#[path = "support/event_gate.rs"]
mod event_gate;

const GRANT: &str = "grant.pre_assign";
const CSRF: &str = "test-csrf-token";

fn auth_config() -> AuthConfig {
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

/// A tenant with an administrator, somebody else, a machine, a group that holds
/// `plain` (one allow grant) and `deny` (one deny grant, held by all three).
struct World {
    db: Surreal<Db>,
    org: Uuid,
    tenant: Uuid,
    admin: Uuid,
    user: Uuid,
    machine: Uuid,
    group: Uuid,
    plain: Uuid,
    deny: Uuid,
    /// Granted by `plain`.
    allowed: Uuid,
    /// Denied by `deny`.
    denied: Uuid,
    /// In no grant.
    unused: Uuid,
    /// A root resource holding the scope `view`.
    top: Uuid,
    /// A child of `top`.
    leaf: Uuid,
    /// Another root resource.
    other: Uuid,
    scope: Uuid,
    /// Denies `viewed` for the scope `view` of `leaf`, and nothing else.
    blind: Uuid,
    viewed: Uuid,
    leaf_scope: Uuid,
}

impl World {
    async fn new() -> Self {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        let org = SurrealOrganizationRepository::new(db.clone())
            .create(CreateOrganization {
                name: "TA-03".into(),
                slug: "ta-03".into(),
                metadata: None,
            })
            .await
            .unwrap()
            .id;
        let tenant = SurrealTenantRepository::new(db.clone())
            .create(CreateTenant {
                organization_id: org,
                kind: TenantKind::Standard,
                name: "TA-03".into(),
                slug: "ta-03".into(),
                metadata: None,
            })
            .await
            .unwrap()
            .id;
        let users = SurrealUserRepository::new(db.clone());
        let mut people = Vec::new();
        for name in ["admin", "user"] {
            let id = users
                .create(CreateUser {
                    tenant_id: tenant,
                    username: name.into(),
                    email: format!("{name}@example.com"),
                    password: format!("pw-{}", Uuid::new_v4()),
                    metadata: None,
                })
                .await
                .unwrap()
                .id;
            let active = UpdateUser {
                status: Some(UserStatus::Active),
                ..Default::default()
            };
            users.update(tenant, id, active).await.unwrap();
            people.push(id);
        }
        let (machine, _) = SurrealServiceAccountRepository::new(db.clone())
            .create(CreateServiceAccount {
                tenant_id: tenant,
                name: "machine".into(),
                description: None,
            })
            .await
            .unwrap();

        let permissions = SurrealPermissionRepository::new(db.clone());
        let mut actions = Vec::new();
        for action in ["reports:read", "reports:purge", "reports:sign"] {
            let input = CreatePermission {
                tenant_id: tenant,
                action: action.into(),
                description: String::new(),
            };
            actions.push(permissions.create(input).await.unwrap().id);
        }
        let roles = SurrealRoleRepository::new(db.clone());
        let mut held = Vec::new();
        for (name, permission, effect) in [
            ("plain", actions[0], PermissionEffect::Allow),
            ("deny", actions[1], PermissionEffect::Deny),
        ] {
            let role = roles
                .create(CreateRole {
                    tenant_id: tenant,
                    name: name.into(),
                    description: String::new(),
                    is_global: false,
                })
                .await
                .unwrap()
                .id;
            permissions
                .grant_to_role_with_effect(tenant, role, permission, vec![], effect)
                .await
                .unwrap();
            held.push(role);
        }
        let world = Self {
            org,
            tenant,
            admin: people[0],
            user: people[1],
            machine: machine.id,
            group: Self::group(&db, tenant, "held").await,
            plain: held[0],
            deny: held[1],
            allowed: actions[0],
            denied: actions[1],
            unused: actions[2],
            top: Self::resource(&db, tenant, "top", None).await,
            leaf: Uuid::nil(),
            other: Self::resource(&db, tenant, "other", None).await,
            scope: Uuid::nil(),
            blind: Uuid::nil(),
            viewed: Uuid::nil(),
            leaf_scope: Uuid::nil(),
            db,
        };
        let mut world = world;
        world.leaf = Self::resource(&world.db, tenant, "leaf", Some(world.top)).await;
        world.scope = Self::scope(&world.db, tenant, world.top, "view").await;
        world.leaf_scope = Self::scope(&world.db, tenant, world.leaf, "view").await;
        world.viewed = permissions
            .create(CreatePermission {
                tenant_id: tenant,
                action: "reports:view".into(),
                description: String::new(),
            })
            .await
            .unwrap()
            .id;
        world.blind = roles
            .create(CreateRole {
                tenant_id: tenant,
                name: "blind".into(),
                description: String::new(),
                is_global: false,
            })
            .await
            .unwrap()
            .id;
        world.deny_scope(&world.db, world.leaf_scope).await;
        let everywhere = AssignmentScope::global;
        for role in [world.plain, world.deny] {
            roles
                .assign_to_group(tenant, world.group, role, everywhere())
                .await
                .unwrap();
        }
        roles
            .assign_to_user(tenant, world.user, world.deny, everywhere())
            .await
            .unwrap();
        roles
            .assign_to_service_account(tenant, world.machine, world.deny, everywhere())
            .await
            .unwrap();
        world
    }

    /// Deny `viewed` for `scope` in the role `blind`.
    async fn deny_scope(&self, db: &Surreal<Db>, scope: Uuid) {
        SurrealPermissionRepository::new(db.clone())
            .grant_to_role_with_effect(
                self.tenant,
                self.blind,
                self.viewed,
                vec![scope],
                PermissionEffect::Deny,
            )
            .await
            .unwrap();
    }

    async fn scope(db: &Surreal<Db>, tenant: Uuid, resource: Uuid, name: &str) -> Uuid {
        SurrealScopeRepository::new(db.clone())
            .create(CreateScope {
                tenant_id: tenant,
                resource_id: resource,
                name: name.into(),
                description: String::new(),
            })
            .await
            .unwrap()
            .id
    }

    async fn resource(db: &Surreal<Db>, tenant: Uuid, name: &str, parent: Option<Uuid>) -> Uuid {
        SurrealResourceRepository::new(db.clone())
            .create(CreateResource {
                tenant_id: tenant,
                name: name.into(),
                resource_type: "project".into(),
                parent_id: parent,
                metadata: None,
            })
            .await
            .unwrap()
            .id
    }

    async fn group(db: &Surreal<Db>, tenant: Uuid, name: &str) -> Uuid {
        SurrealGroupRepository::new(db.clone())
            .create(CreateGroup {
                tenant_id: tenant,
                name: name.into(),
                description: String::new(),
                metadata: None,
            })
            .await
            .unwrap()
            .id
    }

    fn roles(&self) -> SurrealRoleRepository<Db> {
        SurrealRoleRepository::new(self.db.clone())
    }

    /// Everything that says who may do what.
    async fn graph(&self) -> Vec<Value> {
        let mut read = self
            .db
            .query(
                "SELECT type::string(in) AS i, type::string(out) AS o, resource_id \
                     FROM has_role ORDER BY i, o; \
                 SELECT type::string(in) AS i, type::string(out) AS o, effect \
                     FROM grants ORDER BY i, o; \
                 SELECT type::string(in) AS i, type::string(out) AS o \
                     FROM member_of ORDER BY i, o; \
                 SELECT type::string(id) AS i, name, is_global FROM role ORDER BY i; \
                 SELECT type::string(id) AS i, action FROM permission ORDER BY i; \
                 SELECT type::string(id) AS i, parent_id FROM resource ORDER BY i; \
                 SELECT type::string(in) AS i, type::string(out) AS o \
                     FROM child_of ORDER BY i, o; \
                 SELECT type::string(id) AS i, name FROM scope ORDER BY i;",
            )
            .await
            .unwrap();
        (0..8)
            .flat_map(|statement| read.take::<Vec<Value>>(statement).unwrap())
            .collect()
    }

    /// One request as the administrator, with `gate` in place.
    async fn send(
        &self,
        gate: &SharedReactorGate,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (u16, String) {
        let auth = auth_config();
        let mut state = AppState::for_test(self.db.clone(), auth.clone());
        state.events.reactor_gate = gate.clone();
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(auth.clone()))
                .app_data(web::Data::new(state))
                .app_data(web::Data::new(
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                ))
                .configure(|cfg| register_api_v1_routes::<Db>(cfg, &RateLimitConfig::default())),
        )
        .await;
        let token = issue_access_token(
            self.admin,
            self.tenant,
            self.org,
            &[],
            &auth,
            Uuid::new_v4().to_string(),
            AUD_USER,
        )
        .unwrap();
        let mut request = test::TestRequest::default()
            .method(method.parse().unwrap())
            .uri(&format!("/api/v1{path}"))
            .peer_addr("203.0.113.7:52001".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .cookie_0_18(actix_web::cookie_0_18::Cookie::new("axiam_csrf", CSRF))
            .insert_header(("X-CSRF-Token", CSRF));
        if let Some(body) = body {
            request = request.set_json(body);
        }
        let response = test::call_service(&app, request.to_request()).await;
        let status = response.status().as_u16();
        let body = test::read_body(response).await;
        (status, String::from_utf8_lossy(&body).into_owned())
    }
}

/// `(name, method, path, body, what the payload must say)`.
type Door = (&'static str, &'static str, String, Option<Value>, Value);

/// Each REST request that widens access, other than the three role assignments
/// (`reactor_dispatch_e2e_test`).
fn doors(w: &World) -> Vec<Door> {
    vec![
        (
            "a permission grant",
            "POST",
            format!("/roles/{}/permissions", w.plain),
            Some(json!({ "permission_id": w.unused })),
            json!({
                "grantee_kind": "role", "role_id": w.plain, "permission_id": w.unused,
                "scope_ids": [], "effect": "allow",
            }),
        ),
        (
            "a user's membership",
            "POST",
            format!("/groups/{}/members", w.group),
            Some(json!({ "user_id": w.user })),
            json!({
                "grantee_kind": "group_members", "group_id": w.group, "member_kind": "user",
                "member_ids": [w.user], "door": "rest",
            }),
        ),
        (
            "a service account's membership",
            "POST",
            format!("/groups/{}/service-accounts", w.group),
            Some(json!({ "service_account_id": w.machine })),
            json!({
                "grantee_kind": "group_members", "group_id": w.group,
                "member_kind": "service_account", "member_ids": [w.machine], "door": "rest",
            }),
        ),
        (
            "a role made global",
            "PUT",
            format!("/roles/{}", w.plain),
            Some(json!({ "is_global": true })),
            json!({ "grantee_kind": "role_scope", "role_id": w.plain, "is_global": true }),
        ),
        (
            "a deny grant revoked",
            "DELETE",
            format!("/roles/{}/permissions/{}", w.deny, w.denied),
            None,
            json!({
                "grantee_kind": "deny_removal", "removed": "grant", "role_id": w.deny,
                "permission_ids": [w.denied],
            }),
        ),
        (
            "a deny role taken from a user",
            "DELETE",
            format!("/roles/{}/users/{}", w.deny, w.user),
            None,
            json!({
                "grantee_kind": "deny_removal", "removed": "assignment", "role_id": w.deny,
                "permission_ids": [w.denied], "holder_kind": "user", "holder_id": w.user,
                "resource_id": null,
            }),
        ),
        (
            "a deny role taken from a service account",
            "DELETE",
            format!("/roles/{}/service-accounts/{}", w.deny, w.machine),
            None,
            json!({
                "grantee_kind": "deny_removal", "removed": "assignment", "role_id": w.deny,
                "holder_kind": "service_account", "holder_id": w.machine,
            }),
        ),
        (
            "a deny role taken from a group",
            "DELETE",
            format!("/roles/{}/groups/{}", w.deny, w.group),
            None,
            json!({
                "grantee_kind": "deny_removal", "removed": "assignment", "role_id": w.deny,
                "holder_kind": "group", "holder_id": w.group,
            }),
        ),
        (
            "a deny role deleted",
            "DELETE",
            format!("/roles/{}", w.deny),
            None,
            json!({
                "grantee_kind": "deny_removal", "removed": "role", "role_id": w.deny,
                "permission_ids": [w.denied],
            }),
        ),
        (
            "a denied permission deleted",
            "DELETE",
            format!("/permissions/{}", w.denied),
            None,
            json!({
                "grantee_kind": "deny_removal", "removed": "permission", "role_ids": [w.deny],
                "permission_ids": [w.denied],
            }),
        ),
        (
            "a permission's action renamed",
            "PUT",
            format!("/permissions/{}", w.allowed),
            Some(json!({ "action": "reports:export" })),
            json!({
                "grantee_kind": "permission_action", "permission_id": w.allowed,
                "old_action": "reports:read", "new_action": "reports:export",
            }),
        ),
        (
            "a resource moved",
            "PUT",
            format!("/resources/{}", w.leaf),
            Some(json!({ "parent_id": w.other })),
            json!({
                "grantee_kind": "resource_parent", "resource_id": w.leaf,
                "old_parent_id": w.top, "new_parent_id": w.other,
            }),
        ),
        (
            "a scope renamed",
            "PUT",
            format!("/resources/{}/scopes/{}", w.top, w.scope),
            Some(json!({ "name": "purge" })),
            json!({
                "grantee_kind": "scope_name", "scope_id": w.scope, "resource_id": w.top,
                "old_name": "view", "new_name": "purge",
            }),
        ),
        (
            "a denied scope deleted",
            "DELETE",
            format!("/resources/{}/scopes/{}", w.leaf, w.leaf_scope),
            None,
            json!({
                "grantee_kind": "deny_removal", "removed": "scope", "resource_id": w.leaf,
                "scope_ids": [w.leaf_scope], "role_ids": [w.blind], "permission_ids": [w.viewed],
            }),
        ),
        (
            "a resource with a denied scope deleted",
            "DELETE",
            format!("/resources/{}", w.leaf),
            None,
            json!({
                "grantee_kind": "deny_removal", "removed": "scope", "resource_id": w.leaf,
                "scope_ids": [w.leaf_scope], "role_ids": [w.blind], "permission_ids": [w.viewed],
            }),
        ),
    ]
}

/// The one question `seen` holds says `expected`, and who asks.
fn asked_once(w: &World, name: &str, seen: &event_gate::GateLog, expected: &Value) {
    assert_eq!(event_gate::events(seen), [GRANT], "{name}: asked once");
    let payload = &event_gate::calls(seen, GRANT)[0];
    for (key, value) in expected.as_object().unwrap() {
        assert_eq!(&payload[key], value, "{name}: {key}");
    }
    assert_eq!(payload["tenant_id"], json!(w.tenant), "{name}");
    assert_eq!(payload["actor_id"], json!(w.admin), "{name}");
    assert_eq!(payload["actor_type"], "user", "{name}");
    // A reactor that knows only the three assignment shapes must not take one
    // of these for an assignment.
    assert!(
        !["user", "service_account", "group"].contains(&payload["grantee_kind"].as_str().unwrap())
    );
}

#[actix_web::test]
async fn a_refusing_reactor_stops_each_door_and_nothing_is_written() {
    let w = World::new().await;
    let before = w.graph().await;
    let mut open = Vec::new();
    for (name, method, path, body, expected) in doors(&w) {
        let (gate, seen) = event_gate::denying(&[GRANT]);
        let (status, text) = w.send(&gate, method, &path, body).await;
        if status != 403 || event_gate::events(&seen).is_empty() {
            open.push(format!("{name}: {status}"));
            continue;
        }
        assert!(
            text.contains("refused by the SB-18 test reactor"),
            "{name}: {text}"
        );
        asked_once(&w, name, &seen, &expected);
        assert_eq!(w.graph().await, before, "{name}: something was written");
    }
    assert!(
        open.is_empty(),
        "doors without the four-eyes question: {open:#?}"
    );
}

#[actix_web::test]
async fn an_answer_the_event_does_not_have_refuses_too() {
    let w = World::new().await;
    let before = w.graph().await;
    for (name, method, path, body, _) in doors(&w) {
        let (gate, _) = event_gate::requiring_mfa(&[GRANT]);
        let (status, _) = w.send(&gate, method, &path, body).await;
        assert_eq!(status, 403, "{name}");
    }
    assert_eq!(w.graph().await, before);
}

#[actix_web::test]
async fn an_approved_change_is_written() {
    for door in 0..15 {
        let w = World::new().await;
        let before = w.graph().await;
        let (name, method, path, body, expected) = doors(&w).swap_remove(door);
        let (gate, seen) = event_gate::allowing();
        let (status, text) = w.send(&gate, method, &path, body).await;
        assert!((200..300).contains(&status), "{name}: {status} {text}");
        asked_once(&w, name, &seen, &expected);
        assert_ne!(w.graph().await, before, "{name}");
    }
}

/// Nobody is asked about a change that gives nobody anything, and taking
/// something away is never held up.
#[actix_web::test]
async fn what_widens_nothing_is_not_asked() {
    let w = World::new().await;
    let idle = World::group(&w.db, w.tenant, "idle").await;
    let groups = SurrealGroupRepository::new(w.db.clone());
    groups.add_member(w.tenant, w.admin, w.group).await.unwrap();
    w.roles()
        .assign_to_user(w.tenant, w.user, w.plain, AssignmentScope::global())
        .await
        .unwrap();
    SurrealPermissionRepository::new(w.db.clone())
        .grant_to_role_with_scopes(w.tenant, w.plain, w.viewed, vec![w.scope])
        .await
        .unwrap();
    let (group, plain, deny) = (w.group, w.plain, w.deny);
    let steps = [
        (
            "a group without a role",
            "POST",
            format!("/groups/{idle}/members"),
            Some(json!({ "user_id": w.user })),
            204,
        ),
        (
            "somebody who is in already",
            "POST",
            format!("/groups/{group}/members"),
            Some(json!({ "user_id": w.admin })),
            409,
        ),
        (
            "a member removed",
            "DELETE",
            format!("/groups/{group}/members/{}", w.admin),
            None,
            204,
        ),
        (
            "a rename",
            "PUT",
            format!("/roles/{deny}"),
            Some(json!({ "name": "no" })),
            200,
        ),
        (
            "is_global as it was",
            "PUT",
            format!("/roles/{deny}"),
            Some(json!({ "is_global": false })),
            200,
        ),
        (
            "an allow role taken away",
            "DELETE",
            format!("/roles/{plain}/users/{}", w.user),
            None,
            204,
        ),
        (
            "a permission's description",
            "PUT",
            format!("/permissions/{}", w.allowed),
            Some(json!({ "description": "d" })),
            200,
        ),
        (
            "a permission's action as it was",
            "PUT",
            format!("/permissions/{}", w.allowed),
            Some(json!({ "action": "reports:read" })),
            200,
        ),
        (
            "a resource's name, type and metadata",
            "PUT",
            format!("/resources/{}", w.leaf),
            Some(json!({ "name": "n", "resource_type": "t", "metadata": { "a": 1 } })),
            200,
        ),
        (
            "a resource's parent as it was",
            "PUT",
            format!("/resources/{}", w.leaf),
            Some(json!({ "parent_id": w.top })),
            200,
        ),
        (
            "a move under its own child",
            "PUT",
            format!("/resources/{}", w.top),
            Some(json!({ "parent_id": w.leaf })),
            400,
        ),
        (
            "a move under nothing that exists",
            "PUT",
            format!("/resources/{}", w.leaf),
            Some(json!({ "parent_id": Uuid::new_v4() })),
            404,
        ),
        (
            "a scope's description",
            "PUT",
            format!("/resources/{}/scopes/{}", w.top, w.scope),
            Some(json!({ "description": "d" })),
            200,
        ),
        (
            "a scope only an allow names, or nobody",
            "DELETE",
            format!("/resources/{}/scopes/{}", w.top, w.scope),
            None,
            204,
        ),
        (
            "a resource without a denied scope",
            "DELETE",
            format!("/resources/{}", w.other),
            None,
            204,
        ),
        (
            "an unused permission deleted",
            "DELETE",
            format!("/permissions/{}", w.unused),
            None,
            204,
        ),
        (
            "an allow grant revoked",
            "DELETE",
            format!("/roles/{plain}/permissions/{}", w.allowed),
            None,
            204,
        ),
        (
            "a role without a deny deleted",
            "DELETE",
            format!("/roles/{plain}"),
            None,
            204,
        ),
    ];
    for (name, method, path, body, expected) in steps {
        let (gate, seen) = event_gate::denying(&[GRANT]);
        let (status, text) = w.send(&gate, method, &path, body).await;
        assert_eq!(status, expected, "{name}: {text}");
        assert!(event_gate::events(&seen).is_empty(), "{name} was asked");
    }
}

/// What was approved is what is written: a role that changed while the approver
/// was deciding is read and asked about again, not written over.
#[actix_web::test]
async fn a_role_that_changed_during_the_question_is_not_made_global() {
    let w = World::new().await;
    let (roles, tenant, plain) = (w.roles(), w.tenant, w.plain);
    let (gate, _) = event_gate::meanwhile(GRANT, move || {
        let roles = roles.clone();
        async move {
            let input = UpdateRole {
                is_global: Some(false),
                ..Default::default()
            };
            roles.update(tenant, plain, input).await.unwrap();
        }
    });
    let body = json!({ "is_global": true });
    let (status, text) = w
        .send(&gate, "PUT", &format!("/roles/{plain}"), Some(body))
        .await;
    assert_eq!(status, 409, "{text}");
    assert!(!w.roles().get_by_id(tenant, plain).await.unwrap().is_global);
}

/// A role narrowed to its resources denies less; one that denies nothing only
/// allows less.
#[actix_web::test]
async fn a_narrowed_role_is_asked_about_if_it_denies_something() {
    let w = World::new().await;
    let (gate, seen) = event_gate::allowing();
    for role in [w.plain, w.deny] {
        for is_global in [true, false] {
            let body = json!({ "is_global": is_global });
            let (status, text) = w
                .send(&gate, "PUT", &format!("/roles/{role}"), Some(body))
                .await;
            assert_eq!(status, 200, "{text}");
        }
    }
    let asked: Vec<_> = event_gate::calls(&seen, GRANT)
        .iter()
        .map(|call| (call["role_id"].clone(), call["is_global"].clone()))
        .collect();
    assert_eq!(
        asked,
        [
            (json!(w.plain), json!(true)),
            (json!(w.deny), json!(true)),
            (json!(w.deny), json!(false)),
        ]
    );
}

/// Without a reactor on the event the same writes go through.
#[actix_web::test]
async fn without_a_reactor_a_change_of_meaning_is_written() {
    let w = World::new().await;
    let gate = noop_reactor_gate();
    for (name, method, path, body, _) in doors(&w).split_off(10) {
        let before = w.graph().await;
        let (status, text) = w.send(&gate, method, &path, body).await;
        assert!((200..300).contains(&status), "{name}: {status} {text}");
        assert_ne!(w.graph().await, before, "{name}");
    }
}

/// An old value that changed while the approver was deciding is not written
/// over.
#[actix_web::test]
async fn a_meaning_that_changed_during_the_question_is_not_written() {
    for door in 10..13 {
        let w = World::new().await;
        let (name, method, path, body, _) = doors(&w).swap_remove(door);
        let db = w.db.clone();
        let (tenant, permission, leaf, scope) = (w.tenant, w.allowed, w.leaf, w.scope);
        let (gate, _) = event_gate::meanwhile(GRANT, move || {
            let db = db.clone();
            async move {
                match door {
                    10 => {
                        let input = UpdatePermission {
                            action: Some("reports:other".into()),
                            description: None,
                        };
                        let repo = SurrealPermissionRepository::new(db);
                        repo.update(tenant, permission, input).await.unwrap();
                    }
                    11 => {
                        let input = UpdateResource {
                            parent_id: Some(None),
                            ..Default::default()
                        };
                        let repo = SurrealResourceRepository::new(db);
                        repo.update(tenant, leaf, input).await.unwrap();
                    }
                    _ => {
                        let input = UpdateScope {
                            name: Some("other".into()),
                            description: None,
                        };
                        let repo = SurrealScopeRepository::new(db);
                        repo.update(tenant, scope, input).await.unwrap();
                    }
                }
            }
        });
        let (status, text) = w.send(&gate, method, &path, body).await;
        assert_eq!(status, 409, "{name}: {text}");
        let graph = serde_json::to_string(&w.graph().await).unwrap();
        for unwanted in ["reports:export", r#""name":"purge""#] {
            assert!(!graph.contains(unwanted), "{name}: written over: {graph}");
        }
        let resources = SurrealResourceRepository::new(w.db.clone());
        let parent = resources.get_by_id(tenant, leaf).await.unwrap().parent_id;
        assert_ne!(parent, Some(w.other), "{name}");
    }
}

/// A resource at the root has no parent to compare with, and is moved too.
#[actix_web::test]
async fn an_approved_move_of_a_root_resource_is_written() {
    let w = World::new().await;
    let (gate, seen) = event_gate::allowing();
    let body = json!({ "parent_id": w.top });
    let (status, text) = w
        .send(&gate, "PUT", &format!("/resources/{}", w.other), Some(body))
        .await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(
        event_gate::calls(&seen, GRANT)[0]["old_parent_id"],
        Value::Null
    );
    let resources = SurrealResourceRepository::new(w.db.clone());
    let moved = resources.get_by_id(w.tenant, w.other).await.unwrap();
    assert_eq!(moved.parent_id, Some(w.top));
}

/// TA-71 (R-16). Somebody is denied the scope of a resource and allowed the
/// permission everywhere. Without the scope the same request finds the scope of
/// that name further up, which the deny does not name, and the resources below
/// lose the deny they inherited.
#[actix_web::test]
async fn deleting_a_denied_scope_lifts_the_deny_only_with_consent() {
    let w = World::new().await;
    let below = World::resource(&w.db, w.tenant, "below", Some(w.leaf)).await;
    World::scope(&w.db, w.tenant, below, "edit").await;
    SurrealPermissionRepository::new(w.db.clone())
        .grant_to_role(w.tenant, w.plain, w.viewed)
        .await
        .unwrap();
    for role in [w.plain, w.blind] {
        w.roles()
            .assign_to_user(w.tenant, w.user, role, AssignmentScope::resource(w.top))
            .await
            .unwrap();
    }
    let allowed = async |resource_id: Uuid, scope: &str| {
        AuthorizationEngine::new(
            SurrealRoleRepository::new(w.db.clone()),
            SurrealPermissionRepository::new(w.db.clone()),
            SurrealResourceRepository::new(w.db.clone()),
            SurrealScopeRepository::new(w.db.clone()),
            SurrealGroupRepository::new(w.db.clone()),
        )
        .check_access(&AccessRequest {
            tenant_id: w.tenant,
            subject_scope: SubjectScope::Tenant,
            subject_id: w.user,
            action: "reports:view".into(),
            resource_id,
            scope: Some(scope.into()),
        })
        .await
        .unwrap()
        .is_allowed()
    };
    assert!(allowed(w.top, "view").await);
    assert!(!allowed(w.leaf, "view").await);
    assert!(!allowed(below, "edit").await);

    let path = format!("/resources/{}/scopes/{}", w.leaf, w.leaf_scope);
    let (gate, _) = event_gate::denying(&[GRANT]);
    let (status, _) = w.send(&gate, "DELETE", &path, None).await;
    assert!(!allowed(w.leaf, "view").await, "allowed after {status}");
    assert!(!allowed(below, "edit").await, "allowed after {status}");
    assert_eq!(status, 403);

    let (gate, _) = event_gate::allowing();
    assert_eq!(w.send(&gate, "DELETE", &path, None).await.0, 204);
    assert!(allowed(w.leaf, "view").await, "the deny is gone");
    assert!(allowed(below, "edit").await, "the deny is gone");
}
