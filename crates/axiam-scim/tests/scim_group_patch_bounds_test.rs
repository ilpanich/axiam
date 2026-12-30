//! SB-22 / N25 — bounds on `PATCH /scim/v2/Groups/{id}`.
//!
//! `/scim/v2` registered no `JsonConfig`, so it accepted actix's 2 MiB default
//! body, and `parse_group_patch` turned every `members` value entry into one
//! sequential repository call (a DELETE plus a cache invalidation each) with no
//! cap and no deduplication. These tests pin the bounds: a 256 KiB body limit
//! (413 in the RFC 7644 §3.12 envelope), a cap on operations and on the members
//! of one whole request (400 `tooMany`), and deduplication of repeated member
//! ids. H-145 raised the body limit and the operation cap to what Okta sends;
//! the member cap stayed.
//!
//! SCIM-1000 — a `PUT` and "remove all members" remove every member that should
//! go, whatever the size of the group.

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

async fn patch(w: &World, group: Uuid, body: Value) -> (u16, Value) {
    send(
        w,
        test::TestRequest::patch()
            .uri(&format!("/scim/v2/Groups/{group}"))
            .set_json(body),
    )
    .await
}

/// `n` active users of the tenant, all members of `group`, written directly:
/// one at a time through the repository would take minutes.
async fn seed_members(w: &World, group: Uuid, n: usize) -> Vec<Uuid> {
    let ids: Vec<Uuid> = (0..n).map(|_| Uuid::new_v4()).collect();
    w.db.query(
        "FOR $id IN $ids { \
             LET $user = type::record('user', $id); \
             CREATE $user SET tenant_id = $tenant, username = $id, \
                 email = $id + '@example.com', password_hash = 'x', status = 'Active'; \
             LET $group = type::record('group', $group_id); \
             RELATE $user->member_of->$group; \
         };",
    )
    .bind(("ids", ids.iter().map(Uuid::to_string).collect::<Vec<_>>()))
    .bind(("tenant", w.tenant_id.to_string()))
    .bind(("group_id", group.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();
    assert_eq!(member_count(w, group).await, n);
    ids
}

/// Every membership of `group`, service accounts included, counted directly.
async fn member_count(w: &World, group: Uuid) -> usize {
    let mut rows =
        w.db.query(
            "SELECT VALUE meta::id(in) FROM member_of \
             WHERE out = type::record('group', $group_id)",
        )
        .bind(("group_id", group.to_string()))
        .await
        .unwrap();
    let rows: Vec<String> = rows.take(0).unwrap();
    rows.len()
}

fn remove_members(n: usize) -> Value {
    let values: Vec<Value> = (0..n).map(|_| json!({ "value": Uuid::new_v4() })).collect();
    json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{ "op": "remove", "path": "members", "value": values }]
    })
}

/// N25 / H-145: a body larger than 256 KiB is refused with 413 in the SCIM
/// error envelope, before any handler work.
#[actix_rt::test]
async fn a_body_over_256_kib_is_refused_with_413() {
    let w = setup_tenant().await;
    let group = empty_group(&w).await;
    // ~6,000 distinct ids, about 290 KiB.
    let (status, body) = patch(&w, group, remove_members(6000)).await;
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

/// A body held back is refused after the read limit, in the SCIM envelope too.
#[actix_rt::test]
async fn a_body_held_back_is_refused_with_408() {
    let w = setup_tenant().await;
    let auth = test_auth_config();
    let authz = make_authz(&w.db);
    let app = test_app!(w.db, auth, authz);
    let token = provisioner(&w, &auth).await;
    let (_sender, payload) = actix_http::h1::Payload::create(false);
    let request = test::TestRequest::post()
        .uri("/scim/v2/Groups")
        .peer_addr(peer())
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Content-Type", "application/scim+json"))
        .to_request()
        .replace_payload(actix_http::Payload::H1 { payload })
        .0;
    // From here the clock runs ahead whenever nothing else is to be done.
    tokio::time::pause();
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(90),
        test::call_service(&app, request),
    )
    .await
    .expect("the read of the body has a limit");
    assert_eq!(resp.status().as_u16(), 408);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["status"], "408");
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

fn patch_ops(ops: Vec<Value>) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": ops
    })
}

fn rename_ops(n: usize) -> Value {
    patch_ops(
        (0..n)
            .map(|i| json!({ "op": "replace", "path": "displayName", "value": format!("n{i}") }))
            .collect(),
    )
}

#[actix_rt::test]
async fn more_operations_than_the_cap_is_400_too_many() {
    let w = setup_tenant().await;
    let group = empty_group(&w).await;
    let (status, body) = patch(&w, group, rename_ops(1001)).await;
    assert_eq!(status, 400, "body: {body}");
    assert_eq!(body["scimType"], "tooMany");

    let (status, body) = patch(&w, group, rename_ops(1000)).await;
    assert_eq!(status, 200, "body: {body}");
    assert_eq!(body["displayName"], "n999");
}

/// H-145: the operation cap of a user `PATCH` is the same one.
#[actix_rt::test]
async fn a_user_patch_has_the_same_operation_cap() {
    let w = setup_tenant().await;
    let user = user_with_role(&w, "viewer").await;
    for (n, expected) in [(1001, 400), (1000, 200)] {
        let ops = (0..n)
            .map(|_| json!({ "op": "replace", "path": "externalId", "value": "x" }))
            .collect();
        let (status, body) = send(
            &w,
            test::TestRequest::patch()
                .uri(&format!("/scim/v2/Users/{user}"))
                .set_json(patch_ops(ops)),
        )
        .await;
        assert_eq!(status, expected, "{n} operations: {body}");
    }
}

/// H-145: what one Okta push of 1,000 members with display names weighs.
#[actix_rt::test]
async fn a_thousand_members_with_display_names_fit() {
    let w = setup_tenant().await;
    let group = empty_group(&w).await;
    let values: Vec<Value> = (0..1000)
        .map(|i| {
            json!({
                "value": Uuid::new_v4(),
                "display": format!("a.person.with.a.long.name.{i}@subsidiary.example.com")
            })
        })
        .collect();
    let body = patch_ops(vec![
        json!({ "op": "remove", "path": "members", "value": values }),
    ]);
    assert!(body.to_string().len() > 65_536);
    let (status, body) = patch(&w, group, body).await;
    assert_eq!(status, 200, "body: {body}");
}

/// H-145: the 1,000 members are those of the whole request. Spread over many
/// operations, each well below the cap, they are refused all the same and
/// nothing is applied.
#[actix_rt::test]
async fn the_member_cap_is_over_all_operations_of_a_request() {
    let w = setup_tenant().await;
    let group = empty_group(&w).await;
    let member = seed_members(&w, group, 1).await[0];
    let mut ops =
        vec![json!({ "op": "remove", "path": "members", "value": [{ "value": member }] })];
    ops.extend((0..100).map(|_| {
        let values: Vec<Value> = (0..10)
            .map(|_| json!({ "value": Uuid::new_v4() }))
            .collect();
        json!({ "op": "add", "path": "members", "value": values })
    }));
    let (status, body) = patch(&w, group, patch_ops(ops)).await;
    assert_eq!(status, 400, "body: {body}");
    assert_eq!(body["scimType"], "tooMany");
    assert_eq!(member_count(&w, group).await, 1, "nothing was applied");
}

/// H-145: a create and a full replace name members too, one repository call
/// each, so the raised body limit must not raise what they may cost.
#[actix_rt::test]
async fn a_create_or_replace_has_the_same_member_cap() {
    let w = setup_tenant().await;
    let group = empty_group(&w).await;
    seed_members(&w, group, 1).await;
    let members: Vec<Value> = (0..1001)
        .map(|_| json!({ "value": Uuid::new_v4() }))
        .collect();
    let body = json!({ "displayName": "too-many", "members": members });
    for req in [
        test::TestRequest::post().uri("/scim/v2/Groups"),
        test::TestRequest::put().uri(&format!("/scim/v2/Groups/{group}")),
    ] {
        let (status, answer) = send(&w, req.set_json(&body)).await;
        assert_eq!(status, 400, "body: {answer}");
        assert_eq!(answer["scimType"], "tooMany");
    }
    assert_eq!(member_count(&w, group).await, 1, "nothing was applied");
    let mut named =
        w.db.query("SELECT VALUE name FROM group WHERE name = 'too-many'")
            .await
            .unwrap();
    let named: Vec<String> = named.take(0).unwrap();
    assert!(named.is_empty(), "no group was created or renamed");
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

fn put_members(group: Uuid, members: &[Uuid]) -> test::TestRequest {
    let members: Vec<Value> = members.iter().map(|id| json!({ "value": id })).collect();
    test::TestRequest::put()
        .uri(&format!("/scim/v2/Groups/{group}"))
        .set_json(json!({ "displayName": "replaced", "members": members }))
}

fn clear_members() -> Value {
    patch_ops(vec![json!({ "op": "remove", "path": "members" })])
}

/// SCIM-1000: the group's members were read with a limit of 1,000, so the rest
/// kept their membership although the answer was `200`; and a member past them
/// that should stay was taken for a new one and refused as a duplicate.
#[actix_rt::test]
async fn a_replace_removes_every_member_of_a_large_group() {
    let w = setup_tenant().await;
    let group = empty_group(&w).await;
    let other = empty_group(&w).await;
    seed_members(&w, other, 2).await;
    let members = seed_members(&w, group, 2_300).await;
    // One that stays and one that is new.
    let kept = members[1_700];
    let added = user_with_role(&w, "viewer").await;

    let (status, body) = send(&w, put_members(group, &[kept, added])).await;
    assert_eq!(status, 200, "body: {body}");
    let mut left: Vec<&str> = body["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["value"].as_str().unwrap())
        .collect();
    left.sort_unstable();
    let mut expected = [kept.to_string(), added.to_string()];
    expected.sort_unstable();
    assert_eq!(left, expected);
    assert_eq!(member_count(&w, group).await, 2);
    assert_eq!(
        member_count(&w, other).await,
        2,
        "another group is untouched"
    );
}

/// SCIM-1000: "remove all members", bare and as the first half of a `replace`.
#[actix_rt::test]
async fn removing_all_members_empties_a_large_group() {
    let w = setup_tenant().await;
    for replace in [false, true] {
        let group = empty_group(&w).await;
        let members = seed_members(&w, group, 2_300).await;
        let body = if replace {
            patch_ops(vec![json!({
                "op": "replace", "path": "members", "value": [{ "value": members[2_000] }]
            })])
        } else {
            clear_members()
        };
        let (status, body) = patch(&w, group, body).await;
        assert_eq!(status, 200, "body: {body}");
        assert_eq!(member_count(&w, group).await, usize::from(replace));
    }
}

/// SCIM-1000: a removal that fails half way is not answered as a success, and
/// the same request again finishes it. A service account in the group is no
/// SCIM member and stays.
#[actix_rt::test]
async fn a_removal_that_fails_half_way_is_an_error_and_can_be_repeated() {
    let w = setup_tenant().await;
    for put in [false, true] {
        let group = empty_group(&w).await;
        let members = seed_members(&w, group, 1_200).await;
        w.db.query(
            "UPSERT service_account:keeper SET tenant_id = $tenant, name = 'keeper', \
                 client_id = 'keeper', client_secret_hash = 'x', status = 'Active'; \
             LET $group = type::record('group', $group_id); \
             RELATE service_account:keeper->member_of->$group;",
        )
        .bind(("tenant", w.tenant_id.to_string()))
        .bind(("group_id", group.to_string()))
        .await
        .unwrap();
        w.db.query(format!(
            "DEFINE EVENT OVERWRITE stuck ON TABLE member_of \
                 WHEN $event = 'DELETE' AND meta::id($before.in) = '{}' \
                 THEN {{ THROW 'stuck' }};",
            members[1_150]
        ))
        .await
        .unwrap()
        .check()
        .unwrap();
        let request = || {
            if put {
                put_members(group, &[])
            } else {
                test::TestRequest::patch()
                    .uri(&format!("/scim/v2/Groups/{group}"))
                    .set_json(clear_members())
            }
        };

        let (status, body) = send(&w, request()).await;
        assert!(status >= 500, "put={put}: {status} {body}");
        assert!(member_count(&w, group).await > 1);

        w.db.query("REMOVE EVENT stuck ON TABLE member_of")
            .await
            .unwrap()
            .check()
            .unwrap();
        let (status, body) = send(&w, request()).await;
        assert_eq!(status, 200, "put={put}: {body}");
        assert_eq!(
            member_count(&w, group).await,
            1,
            "the service account stays"
        );
    }
}
