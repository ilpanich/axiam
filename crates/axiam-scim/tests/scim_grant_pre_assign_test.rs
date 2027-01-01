//! TA-03 (F-04, M-4) — SCIM group membership asks `grant.pre_assign`, once per
//! request, about the members the request really adds and only when the group
//! holds a role. A refusal is a `403` and nothing of the request is written.

use std::collections::BTreeSet;
use std::sync::Arc;

use actix_web::{App, test, web};
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_core::models::group::CreateGroup;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::reactor::{SharedReactorGate, noop_reactor_gate};
use axiam_core::models::role::{AssignmentScope, CreateRole};
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    GroupRepository, OrganizationRepository, RoleRepository, TenantRepository, UserRepository,
};
use axiam_db::{
    SurrealGroupRepository, SurrealOrganizationRepository, SurrealRoleRepository,
    SurrealTenantRepository, SurrealUserRepository,
};
use serde_json::{Value, json};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

#[path = "../../axiam-api-rest/tests/support/event_gate.rs"]
mod event_gate;

const GRANT: &str = "grant.pre_assign";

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

/// A group `held` with the members `a` and `b`, which holds a role; `c` and `d`
/// are in no group.
struct World {
    db: Surreal<Db>,
    org: Uuid,
    tenant: Uuid,
    provisioner: Uuid,
    people: [Uuid; 4],
    role: Uuid,
    held: Uuid,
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
        let mut ids = Vec::new();
        for name in ["provisioner", "a", "b", "c", "d"] {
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
            ids.push(id);
        }
        let roles = SurrealRoleRepository::new(db.clone());
        let role = roles
            .create(CreateRole {
                tenant_id: tenant,
                name: "payroll".into(),
                description: String::new(),
                is_global: true,
            })
            .await
            .unwrap()
            .id;
        let groups = SurrealGroupRepository::new(db.clone());
        let held = groups
            .create(CreateGroup {
                tenant_id: tenant,
                name: "held".into(),
                description: String::new(),
                metadata: None,
            })
            .await
            .unwrap()
            .id;
        roles
            .assign_to_group(tenant, held, role, AssignmentScope::global())
            .await
            .unwrap();
        for member in &ids[1..3] {
            groups.add_member(tenant, *member, held).await.unwrap();
        }
        Self {
            db,
            org,
            tenant,
            provisioner: ids[0],
            people: [ids[1], ids[2], ids[3], ids[4]],
            role,
            held,
        }
    }

    fn groups(&self) -> SurrealGroupRepository<Db> {
        SurrealGroupRepository::new(self.db.clone())
    }

    /// The name of `held` and its members.
    async fn held(&self) -> (String, BTreeSet<Uuid>) {
        let groups = self.groups();
        let name = groups.get_by_id(self.tenant, self.held).await.unwrap().name;
        let members = groups.get_member_ids(self.tenant, self.held).await.unwrap();
        (name, members.into_iter().collect())
    }

    async fn send(
        &self,
        gate: &SharedReactorGate,
        method: &str,
        path: &str,
        body: Value,
    ) -> (u16, Value) {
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
                .configure(axiam_scim::scim_routes::<Db>),
        )
        .await;
        let token = issue_access_token(
            self.provisioner,
            self.tenant,
            self.org,
            &[],
            &auth,
            Uuid::new_v4().to_string(),
            AUD_USER,
        )
        .unwrap();
        let request = test::TestRequest::default()
            .method(method.parse().unwrap())
            .uri(&format!("/scim/v2/Groups{path}"))
            .peer_addr("203.0.113.9:5000".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .set_json(body)
            .to_request();
        let response = test::call_service(&app, request).await;
        let status = response.status().as_u16();
        let body = test::read_body(response).await;
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }
}

fn members(ids: &[Uuid]) -> Value {
    ids.iter().map(|id| json!({ "value": id })).collect()
}

fn group(name: &str, ids: &[Uuid]) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
        "displayName": name,
        "members": members(ids),
    })
}

fn patch(operations: Value) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": operations,
    })
}

/// `PUT` and `PATCH` in the shapes identity providers send, each of which adds
/// `c` and `d` to a group that has `a` and `b`.
fn additions(w: &World) -> Vec<(&'static str, &'static str, Value)> {
    let [a, _, c, d] = w.people;
    vec![
        ("replace", "PUT", group("renamed", &[a, c, d])),
        (
            "patch add",
            "PATCH",
            patch(json!([
                { "op": "replace", "path": "displayName", "value": "renamed" },
                { "op": "add", "path": "members", "value": members(&[c]) },
                { "op": "add", "path": "members", "value": members(&[d]) },
            ])),
        ),
        (
            "patch replace",
            "PATCH",
            patch(json!([{ "op": "replace", "path": "members", "value": members(&[a, c, d]) }])),
        ),
    ]
}

#[actix_rt::test]
async fn a_refusing_reactor_stops_each_membership_write_and_nothing_is_written() {
    let w = World::new().await;
    let before = w.held().await;
    let mut open = Vec::new();
    for (name, method, body) in additions(&w) {
        let (gate, seen) = event_gate::denying(&[GRANT]);
        let (status, answer) = w.send(&gate, method, &format!("/{}", w.held), body).await;
        if status != 403 || event_gate::events(&seen) != [GRANT] {
            open.push(format!("{name}: {status}, {:?}", event_gate::events(&seen)));
            continue;
        }
        assert_eq!(answer["status"], "403", "{name}: {answer}");
        let payload = &event_gate::calls(&seen, GRANT)[0];
        assert_eq!(payload["grantee_kind"], "group_members", "{name}");
        assert_eq!(payload["group_id"], json!(w.held), "{name}");
        assert_eq!(payload["member_kind"], "user", "{name}");
        assert_eq!(payload["role_ids"], json!([w.role]), "{name}");
        assert_eq!(payload["door"], "scim", "{name}");
        assert_eq!(payload["actor_id"], json!(w.provisioner), "{name}");
        // The new ones, whole, and nobody who was in already.
        let mut added = vec![w.people[2], w.people[3]];
        added.sort();
        assert_eq!(payload["member_ids"], json!(added), "{name}");
        assert_eq!(w.held().await, before, "{name}: something was written");
    }
    assert!(
        open.is_empty(),
        "doors without the four-eyes question: {open:#?}"
    );
}

#[actix_rt::test]
async fn an_approved_membership_is_written_as_it_was_asked() {
    for index in 0..3 {
        let w = World::new().await;
        let (name, method, body) = additions(&w).swap_remove(index);
        let (gate, seen) = event_gate::allowing();
        let (status, answer) = w.send(&gate, method, &format!("/{}", w.held), body).await;
        assert_eq!(status, 200, "{name}: {answer}");
        assert_eq!(event_gate::events(&seen), [GRANT], "{name}");
        let (_, now) = w.held().await;
        assert!(
            now.contains(&w.people[2]) && now.contains(&w.people[3]),
            "{name}"
        );
    }
}

/// Removals, members who are in already, a group without a role, and a new
/// group, which holds none.
#[actix_rt::test]
async fn what_gives_nobody_a_role_is_not_asked() {
    let w = World::new().await;
    let [a, b, c, _] = w.people;
    let held = format!("/{}", w.held);
    let idle = w
        .groups()
        .create(CreateGroup {
            tenant_id: w.tenant,
            name: "idle".into(),
            description: String::new(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    for (name, method, path, body, expected) in [
        ("a create", "POST", "", group("new", &[a, c]), 201),
        (
            "a group without a role",
            "PUT",
            &*format!("/{idle}"),
            group("idle", &[a, c]),
            200,
        ),
        (
            "the same members",
            "PUT",
            &*held,
            group("held", &[b, a]),
            200,
        ),
        (
            "the same members, patched",
            "PATCH",
            &*held,
            patch(json!([{ "op": "replace", "path": "members", "value": members(&[a, b]) }])),
            200,
        ),
        (
            "a removal",
            "PATCH",
            &*held,
            patch(json!([{ "op": "remove", "path": format!("members[value eq \"{b}\"]") }])),
            200,
        ),
        ("everybody removed", "PUT", &*held, group("held", &[]), 200),
    ] {
        let (gate, seen) = event_gate::denying(&[GRANT]);
        let (status, answer) = w.send(&gate, method, path, body).await;
        assert_eq!(status, expected, "{name}: {answer}");
        assert!(event_gate::events(&seen).is_empty(), "{name} was asked");
    }
    assert!(w.held().await.1.is_empty());
}

/// Somebody who was a member when the question was asked and is not when it is
/// answered was not in it, so the request is refused rather than add them.
#[actix_rt::test]
async fn a_member_who_left_during_the_question_is_not_added_unasked() {
    for index in [0, 2] {
        let w = World::new().await;
        let (groups, tenant, held, a) = (w.groups(), w.tenant, w.held, w.people[0]);
        let (gate, _) = event_gate::meanwhile(GRANT, move || {
            let groups = groups.clone();
            async move { groups.remove_member(tenant, a, held).await.unwrap() }
        });
        let (name, method, body) = additions(&w).swap_remove(index);
        let (status, _) = w.send(&gate, method, &format!("/{held}"), body).await;
        assert_eq!(status, 409, "{name}");
        let only_b = BTreeSet::from([w.people[1]]);
        assert_eq!(w.held().await, ("held".into(), only_b), "{name}");
    }
}

#[actix_rt::test]
async fn without_a_reactor_every_shape_works_as_before() {
    for index in 0..3 {
        let w = World::new().await;
        let (name, method, body) = additions(&w).swap_remove(index);
        let held = format!("/{}", w.held);
        let (status, _) = w.send(&noop_reactor_gate(), method, &held, body).await;
        assert_eq!(status, 200, "{name}");
        assert!(w.held().await.1.contains(&w.people[3]), "{name}");
    }
}
