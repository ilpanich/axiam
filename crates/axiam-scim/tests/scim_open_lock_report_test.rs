//! O-7c — SCIM must not reactivate an account that has an open
//! account-lock report.
//!
//! O-7b made the legacy `POST /users/{id}/unlock` and `PUT /users/{id}` with
//! `status: active` answer 409 while a report is open; only the reviewed unlock
//! may reactivate. SCIM was the residual: `PUT /Users/{id}` with `active: true`
//! and a PATCH on `active` wrote `Active` over the lock. Each refusal below is
//! `409` in the RFC 7644 §3.12 error envelope, applies nothing (status and every
//! other attribute in the same request stay as they were), and leaves the
//! report open.

use std::sync::Arc;

use actix_web::{App, test, web};
use axiam_api_rest::authz::AuthzChecker;
use axiam_api_rest::permissions::PERMISSION_REGISTRY;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_authz::AuthorizationEngine;
use axiam_core::models::account_lock_report::{CreateEmailChangeNotice, UnlockOutcome};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::role::AssignmentScope;
use axiam_core::models::session::CreateSession;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    AccountLockReportRepository, OrganizationRepository, Pagination, RoleRepository,
    SessionRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealAccountLockReportRepository, SurrealGroupRepository, SurrealOrganizationRepository,
    SurrealPermissionRepository, SurrealResourceRepository, SurrealRoleRepository,
    SurrealScopeRepository, SurrealSessionRepository, SurrealTenantRepository,
    SurrealUserRepository,
};
use axiam_db::{seed_default_roles, seed_permissions};
use serde_json::{Value, json};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

fn generated_secret(prefix: &str) -> String {
    format!("{prefix}-Aa1-{}", Uuid::new_v4().simple())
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

/// File a report for `user_id` through the repository's own path: a notice,
/// then its redemption, which locks the account and opens the report.
async fn file_report(w: &World, user_id: Uuid) -> Uuid {
    let repo = SurrealAccountLockReportRepository::new(w.db.clone());
    let user = SurrealUserRepository::new(w.db.clone())
        .get_by_id(w.tenant_id, user_id)
        .await
        .unwrap();
    // The column demands a 64-character digest.
    let hash = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let notice = repo
        .create_notice(CreateEmailChangeNotice {
            tenant_id: w.tenant_id,
            user_id,
            old_email: format!("old-{}@example.com", Uuid::new_v4().simple()),
            new_email: user.email.clone(),
            token_hash: hash.clone(),
            expires_at: chrono::Utc::now() + chrono::Duration::days(7),
        })
        .await
        .unwrap();
    repo.redeem_notice(w.tenant_id, notice.id, &hash)
        .await
        .unwrap();
    assert!(repo.has_open_report(w.tenant_id, user_id).await.unwrap());
    repo.list_reports(w.tenant_id, None, Pagination::default())
        .await
        .unwrap()
        .items
        .into_iter()
        .find(|r| r.user_id == user_id)
        .expect("report filed")
        .id
}

async fn set_status(w: &World, user_id: Uuid, status: UserStatus) {
    SurrealUserRepository::new(w.db.clone())
        .update(
            w.tenant_id,
            user_id,
            UpdateUser {
                status: Some(status),
                ..Default::default()
            },
        )
        .await
        .unwrap();
}

async fn status_of(w: &World, user_id: Uuid) -> UserStatus {
    SurrealUserRepository::new(w.db.clone())
        .get_by_id(w.tenant_id, user_id)
        .await
        .unwrap()
        .status
}

fn put_body(user_name: &str, email: &str, active: bool, display: &str) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": user_name,
        "active": active,
        "name": { "givenName": display },
        "emails": [{ "value": email, "primary": true }],
    })
}

fn patch_body(ops: Value) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": ops,
    })
}

async fn put_user(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    token: &str,
    id: Uuid,
    body: Value,
) -> (u16, Value) {
    let req = test::TestRequest::put()
        .peer_addr(peer())
        .uri(&format!("/scim/v2/Users/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .set_json(body)
        .to_request();
    let resp = test::call_service(app, req).await;
    let status = resp.status().as_u16();
    let body = test::read_body(resp).await;
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn patch_user(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    token: &str,
    id: Uuid,
    body: Value,
) -> (u16, Value) {
    let req = test::TestRequest::patch()
        .peer_addr(peer())
        .uri(&format!("/scim/v2/Users/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .set_json(body)
        .to_request();
    let resp = test::call_service(app, req).await;
    let status = resp.status().as_u16();
    let body = test::read_body(resp).await;
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn assert_scim_conflict(status: u16, body: &Value) {
    assert_eq!(status, 409, "expected 409, body: {body}");
    assert_eq!(
        body["schemas"],
        json!(["urn:ietf:params:scim:api:messages:2.0:Error"]),
        "RFC 7644 §3.12 error envelope"
    );
    assert_eq!(body["status"], "409");
    assert!(body["detail"].as_str().is_some_and(|d| !d.is_empty()));
}

/// A tenant with a provisioner, a Locked target holding an open report.
async fn locked_target() -> (World, AuthConfig, Arc<dyn AuthzChecker>, String, Uuid, Uuid) {
    let w = setup_tenant().await;
    let auth = test_auth_config();
    let authz = make_authz(&w.db);
    let provisioner = user_with_role(&w, "admin").await;
    let token = mint_token(&auth, &w, provisioner);
    let target = user_with_role(&w, "viewer").await;
    let report = file_report(&w, target).await;
    assert_eq!(status_of(&w, target).await, UserStatus::Locked);
    (w, auth, authz, token, target, report)
}

async fn target_identity(w: &World, id: Uuid) -> (String, String) {
    let u = SurrealUserRepository::new(w.db.clone())
        .get_by_id(w.tenant_id, id)
        .await
        .unwrap();
    (u.username, u.email)
}

#[actix_rt::test]
async fn put_active_true_is_refused_while_a_report_is_open() {
    let (w, auth, authz, token, target, _) = locked_target().await;
    let app = test_app!(w.db, auth, authz);
    let (name, email) = target_identity(&w, target).await;

    let (status, body) =
        put_user(&app, &token, target, put_body(&name, &email, true, "Evil")).await;
    assert_scim_conflict(status, &body);
    assert_eq!(status_of(&w, target).await, UserStatus::Locked);
    let u = SurrealUserRepository::new(w.db.clone())
        .get_by_id(w.tenant_id, target)
        .await
        .unwrap();
    assert!(
        u.metadata.get("scim").is_none(),
        "nothing of the refused PUT may be applied"
    );
    assert!(
        SurrealAccountLockReportRepository::new(w.db.clone())
            .has_open_report(w.tenant_id, target)
            .await
            .unwrap()
    );
}

#[actix_rt::test]
async fn patch_replace_active_true_is_refused_while_a_report_is_open() {
    let (w, auth, authz, token, target, _) = locked_target().await;
    let app = test_app!(w.db, auth, authz);

    for ops in [
        json!([{ "op": "replace", "path": "active", "value": true }]),
        json!([{ "op": "add", "path": "active", "value": true }]),
        json!([{ "op": "replace", "value": { "active": true } }]),
        // The refusal rejects the whole request: the name change rides along
        // with the reactivation and must not be applied.
        json!([
            { "op": "replace", "path": "name.givenName", "value": "Evil" },
            { "op": "replace", "path": "active", "value": true }
        ]),
    ] {
        let (status, body) = patch_user(&app, &token, target, patch_body(ops.clone())).await;
        assert_scim_conflict(status, &body);
        assert_eq!(
            status_of(&w, target).await,
            UserStatus::Locked,
            "ops: {ops}"
        );
    }
    let u = SurrealUserRepository::new(w.db.clone())
        .get_by_id(w.tenant_id, target)
        .await
        .unwrap();
    assert!(
        u.metadata.get("scim").is_none(),
        "nothing of a refused PATCH may be applied"
    );
}

#[actix_rt::test]
async fn active_false_and_writes_not_touching_active_still_work_with_an_open_report() {
    let (w, auth, authz, token, target, _) = locked_target().await;
    let app = test_app!(w.db, auth, authz);

    // A write that does not mention `active` leaves the account Locked.
    let (status, body) = patch_user(
        &app,
        &token,
        target,
        patch_body(json!([{ "op": "replace", "path": "name.givenName", "value": "Ada" }])),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(status_of(&w, target).await, UserStatus::Locked);

    // `active: false` succeeds and keeps the lock (S2-R2): `Inactive` over it
    // would leave a deactivated account that `active: true` brings back.
    let (status, body) = patch_user(
        &app,
        &token,
        target,
        patch_body(json!([{ "op": "replace", "path": "active", "value": false }])),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["active"], false);
    assert_eq!(status_of(&w, target).await, UserStatus::Locked);

    let (name, email) = target_identity(&w, target).await;
    let (status, body) = put_user(&app, &token, target, put_body(&name, &email, false, "B")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["active"], false);
    assert_eq!(status_of(&w, target).await, UserStatus::Locked);

    // The report holds an account that is `Inactive` for another reason too:
    // active:true is refused from there.
    set_status(&w, target, UserStatus::Inactive).await;
    let (status, body) = put_user(&app, &token, target, put_body(&name, &email, true, "C")).await;
    assert_scim_conflict(status, &body);
    assert_eq!(status_of(&w, target).await, UserStatus::Inactive);
}

#[actix_rt::test]
async fn a_user_with_no_report_is_reactivated_as_before() {
    let w = setup_tenant().await;
    let auth = test_auth_config();
    let authz = make_authz(&w.db);
    let app = test_app!(w.db, auth, authz);
    let provisioner = user_with_role(&w, "admin").await;
    let token = mint_token(&auth, &w, provisioner);
    let target = user_with_role(&w, "viewer").await;
    SurrealUserRepository::new(w.db.clone())
        .update(
            w.tenant_id,
            target,
            UpdateUser {
                status: Some(UserStatus::Inactive),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let (status, body) = patch_user(
        &app,
        &token,
        target,
        patch_body(json!([{ "op": "replace", "path": "active", "value": true }])),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(status_of(&w, target).await, UserStatus::Active);

    SurrealUserRepository::new(w.db.clone())
        .update(
            w.tenant_id,
            target,
            UpdateUser {
                status: Some(UserStatus::Inactive),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let (name, email) = target_identity(&w, target).await;
    let (status, body) = put_user(&app, &token, target, put_body(&name, &email, true, "D")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(status_of(&w, target).await, UserStatus::Active);
}

#[actix_rt::test]
async fn a_resolved_report_leaves_the_lock_to_an_administrator() {
    let (w, auth, authz, token, target, report) = locked_target().await;
    let app = test_app!(w.db, auth, authz);
    SurrealAccountLockReportRepository::new(w.db.clone())
        .resolve_report(
            w.tenant_id,
            report,
            target,
            None,
            UnlockOutcome::RejectReport,
        )
        .await
        .unwrap()
        .expect("resolved");
    assert_eq!(status_of(&w, target).await, UserStatus::Locked);

    // A rejected report leaves the account locked, and only an administrator
    // unlocks it (S2-R2).
    let activate = patch_body(json!([{ "op": "replace", "path": "active", "value": true }]));
    let (status, body) = patch_user(&app, &token, target, activate.clone()).await;
    assert_scim_conflict(status, &body);
    assert_eq!(status_of(&w, target).await, UserStatus::Locked);

    // Unlocked and deactivated by the administrator: the provider's again.
    set_status(&w, target, UserStatus::Inactive).await;
    let (status, body) = patch_user(&app, &token, target, activate).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(status_of(&w, target).await, UserStatus::Active);
}

#[actix_rt::test]
async fn bulk_is_still_not_implemented() {
    // There is no SCIM bulk path to guard: /Bulk is a 501. Pin it so that
    // adding one forces a decision about open reports.
    let (w, auth, authz, token, _, _) = locked_target().await;
    let app = test_app!(w.db, auth, authz);
    let req = test::TestRequest::post()
        .peer_addr(peer())
        .uri("/scim/v2/Bulk")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .set_json(json!({}))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 501);
}

/// Wave-4 review of O-7c (L4): the refusal no longer trusts the account's
/// status as the handler read it. Here the account reads `Active` while its
/// report is open (the read raced the lock); `active: true` is still refused,
/// and the in-transaction guard of `update()` would refuse it even had the
/// pre-check passed.
#[actix_rt::test]
async fn l4_active_true_is_refused_with_an_open_report_whatever_the_status_read() {
    let (w, auth, authz, token, target, _) = locked_target().await;
    w.db.query("UPDATE type::record('user', $id) SET status = 'Active'")
        .bind(("id", target.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
    let app = test_app!(w.db, auth, authz);
    let (name, email) = target_identity(&w, target).await;

    let (status, body) =
        put_user(&app, &token, target, put_body(&name, &email, true, "Raced")).await;
    eprintln!("l4 observed: PUT active:true over an Active row with an open report: {status}");
    assert_scim_conflict(status, &body);
    let u = SurrealUserRepository::new(w.db.clone())
        .get_by_id(w.tenant_id, target)
        .await
        .unwrap();
    assert!(
        u.metadata.get("scim").is_none(),
        "nothing of the refused PUT may be applied"
    );
}

/// H-144 follow-up: who a locked account belongs to is settled by a person.
/// The provider may not rename it or move its address, whether its holder's
/// report or an administrator locked it; everything else it may still write.
#[actix_rt::test]
async fn h144_the_identity_of_a_locked_account_is_not_written() {
    for reported in [true, false] {
        let (w, auth, authz, token, target, _) = locked_target().await;
        let target = if reported {
            target
        } else {
            let other = user_with_role(&w, "viewer").await;
            SurrealUserRepository::new(w.db.clone())
                .update(
                    w.tenant_id,
                    other,
                    UpdateUser {
                        status: Some(UserStatus::Locked),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            other
        };
        let app = test_app!(w.db, auth, authz);
        let before = target_identity(&w, target).await;
        let (name, email) = before.clone();
        let evil = "thief@example.net";

        for ops in [
            json!([{ "op": "replace", "path": "userName", "value": "renamed" }]),
            json!([{ "op": "replace", "path": "emails", "value": [{ "value": evil, "primary": true }] }]),
            json!([
                { "op": "replace", "path": "name.givenName", "value": "Evil" },
                { "op": "replace", "path": "userName", "value": "renamed" }
            ]),
        ] {
            let (status, body) = patch_user(&app, &token, target, patch_body(ops.clone())).await;
            assert_eq!(
                target_identity(&w, target).await,
                before,
                "reported: {reported}, PATCH {ops} was written ({status})"
            );
            assert_scim_conflict(status, &body);
        }
        for body in [
            put_body("renamed", &email, false, "Evil"),
            put_body(&name, evil, false, "Evil"),
            put_body(&name, evil, true, "Evil"),
        ] {
            let (status, answer) = put_user(&app, &token, target, body.clone()).await;
            assert_eq!(
                target_identity(&w, target).await,
                before,
                "reported: {reported}, PUT {body} was written ({status})"
            );
            assert_scim_conflict(status, &answer);
        }
        let row = SurrealUserRepository::new(w.db.clone())
            .get_by_id(w.tenant_id, target)
            .await
            .unwrap();
        assert!(
            row.metadata.get("scim").is_none(),
            "a refused write applied"
        );
        assert_eq!(row.status, UserStatus::Locked);

        // The provider repeats the identity it knows: no change, no refusal.
        // `active: false` succeeds and keeps the lock; `active: true` is an
        // administrator's to say, whether or not a report is open.
        let (status, body) =
            put_user(&app, &token, target, put_body(&name, &email, false, "Ada")).await;
        assert_eq!(status, 200, "reported: {reported}: {body}");
        assert_eq!(status_of(&w, target).await, UserStatus::Locked);
        let (status, body) =
            put_user(&app, &token, target, put_body(&name, &email, true, "Ada")).await;
        assert_scim_conflict(status, &body);
        assert_eq!(status_of(&w, target).await, UserStatus::Locked);
    }
}

/// H-144 follow-up: a deactivated account (no lock) may come back under a new
/// name in one request.
#[actix_rt::test]
async fn h144_activation_and_a_rename_of_a_deactivated_account_still_work() {
    let w = setup_tenant().await;
    let auth = test_auth_config();
    let authz = make_authz(&w.db);
    let provisioner = user_with_role(&w, "admin").await;
    let token = mint_token(&auth, &w, provisioner);
    let app = test_app!(w.db, auth, authz);
    for rename in [false, true] {
        let target = user_with_role(&w, "viewer").await;
        set_status(&w, target, UserStatus::Inactive).await;
        let (mut name, email) = target_identity(&w, target).await;
        if rename {
            name = "a-new-name".into();
        }
        let (status, body) =
            put_user(&app, &token, target, put_body(&name, &email, true, "Ada")).await;
        assert_eq!(status, 200, "rename: {rename}: {body}");
        assert_eq!(status_of(&w, target).await, UserStatus::Active);
        assert_eq!(target_identity(&w, target).await, (name, email));
    }
}

/// S2-R2: a lock with no report behind it is an administrator's, and a routine
/// sync does not lift it: neither at once nor by way of `active: false`.
#[actix_rt::test]
async fn s2r2_only_an_administrator_unlocks() {
    let w = setup_tenant().await;
    let auth = test_auth_config();
    let authz = make_authz(&w.db);
    let provisioner = user_with_role(&w, "admin").await;
    let token = mint_token(&auth, &w, provisioner);
    let app = test_app!(w.db, auth, authz);
    let target = user_with_role(&w, "viewer").await;
    let (name, email) = target_identity(&w, target).await;
    set_status(&w, target, UserStatus::Locked).await;

    let patch =
        |active: bool| patch_body(json!([{ "op": "replace", "path": "active", "value": active }]));
    for _ in 0..2 {
        let (status, body) =
            put_user(&app, &token, target, put_body(&name, &email, true, "Ada")).await;
        assert_scim_conflict(status, &body);
        let (status, body) = patch_user(&app, &token, target, patch(true)).await;
        assert_scim_conflict(status, &body);
        assert_eq!(status_of(&w, target).await, UserStatus::Locked);

        let (status, body) = patch_user(&app, &token, target, patch(false)).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["active"], false);
        assert_eq!(status_of(&w, target).await, UserStatus::Locked);
    }

    // `active: false` on a locked account still ends what is alive.
    SurrealSessionRepository::new(w.db.clone())
        .create(CreateSession {
            tenant_id: w.tenant_id,
            user_id: target,
            token_hash: generated_secret("hash"),
            ip_address: None,
            user_agent: None,
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            authenticated_at: chrono::Utc::now(),
            amr: vec![],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap();
    let (status, body) =
        put_user(&app, &token, target, put_body(&name, &email, false, "Ada")).await;
    assert_eq!(status, 200, "{body}");
    let mut left =
        w.db.query("SELECT VALUE meta::id(id) FROM session WHERE user_id = $user")
            .bind(("user", target.to_string()))
            .await
            .unwrap();
    assert!(left.take::<Vec<String>>(0).unwrap().is_empty());

    set_status(&w, target, UserStatus::Active).await;
    let (status, body) = put_user(&app, &token, target, put_body(&name, &email, true, "Ada")).await;
    assert_eq!(status, 200, "unlocked: {body}");
}

/// S2-R2 (B L3): no password is written while the account is held, with or
/// without a report; nothing else of the request is applied either.
#[actix_rt::test]
async fn s2r2_no_password_is_written_on_a_held_account() {
    let (w, auth, authz, token, reported, _) = locked_target().await;
    let app = test_app!(w.db, auth, authz);
    let locked = user_with_role(&w, "viewer").await;
    set_status(&w, locked, UserStatus::Locked).await;
    // A report holds the account whatever its status reads.
    let raced = user_with_role(&w, "viewer").await;
    file_report(&w, raced).await;
    w.db.query("UPDATE type::record('user', $id) SET status = 'Active'")
        .bind(("id", raced.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
    let users = SurrealUserRepository::new(w.db.clone());

    for target in [reported, locked, raced] {
        let before = users.get_by_id(w.tenant_id, target).await.unwrap();
        let (status, body) = patch_user(
            &app,
            &token,
            target,
            patch_body(json!([
                { "op": "replace", "path": "name.givenName", "value": "Ada" },
                { "op": "replace", "path": "password", "value": generated_secret("pw") }
            ])),
        )
        .await;
        assert_scim_conflict(status, &body);
        let after = users.get_by_id(w.tenant_id, target).await.unwrap();
        assert_eq!(after.password_hash, before.password_hash);
        assert_eq!(after.metadata, before.metadata);
        assert_eq!(after.updated_at, before.updated_at);
    }
}

/// S2-R2: an erasure request parks its account as `Inactive` and keeps what it
/// was. A lock that waits there is as little the provider's to lift, and a
/// deactivation does not replace it: a cancelled request restores the lock.
#[actix_rt::test]
async fn s2r2_a_lock_behind_a_pending_erasure_is_kept() {
    let w = setup_tenant().await;
    let auth = test_auth_config();
    let authz = make_authz(&w.db);
    let provisioner = user_with_role(&w, "admin").await;
    let token = mint_token(&auth, &w, provisioner);
    let app = test_app!(w.db, auth, authz);
    let target = user_with_role(&w, "viewer").await;
    set_status(&w, target, UserStatus::Inactive).await;
    w.db.query(
        "CREATE account_deletion SET tenant_id = $tenant, user_id = $user, \
         status = 'pending', prior_status = 'Locked', \
         scheduled_purge_at = time::now() + 30d, \
         cancel_token_hash = $hash",
    )
    .bind(("tenant", w.tenant_id.to_string()))
    .bind(("user", target.to_string()))
    .bind(("hash", generated_secret("hash")))
    .await
    .unwrap()
    .check()
    .unwrap();

    let (status, body) = patch_user(
        &app,
        &token,
        target,
        patch_body(json!([{ "op": "replace", "path": "active", "value": true }])),
    )
    .await;
    assert_scim_conflict(status, &body);
    let (status, body) = patch_user(
        &app,
        &token,
        target,
        patch_body(json!([{ "op": "replace", "path": "active", "value": false }])),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(status_of(&w, target).await, UserStatus::Inactive);
    let mut prior =
        w.db.query("SELECT VALUE prior_status FROM account_deletion")
            .await
            .unwrap();
    assert_eq!(prior.take::<Vec<String>>(0).unwrap(), ["Locked"]);
}

/// S2-R1: an account created without a `password` has none of its own (the
/// server stores the hash of a random value), so wrong guesses are not counted
/// for it and lock nobody out of the external sign-in it was created for. One
/// created with a password, or given one since, is counted like any other.
#[actix_rt::test]
async fn s2r1_an_account_created_without_a_password_is_not_locked_by_guesses() {
    let w = setup_tenant().await;
    let auth = test_auth_config();
    let authz = make_authz(&w.db);
    let provisioner = user_with_role(&w, "admin").await;
    let token = mint_token(&auth, &w, provisioner);
    let app = test_app!(w.db, auth, authz);
    let users = SurrealUserRepository::new(w.db.clone());
    let guess = async |id: Uuid| {
        for _ in 0..3 {
            users
                .increment_failed_logins(w.tenant_id, id, 3, 900, 2.0, 3600)
                .await
                .unwrap();
        }
        let row = users.get_by_id(w.tenant_id, id).await.unwrap();
        axiam_auth::lockout::is_locked_out(&row)
    };

    let mut created = Vec::new();
    for (name, password) in [("none", None), ("own", Some(generated_secret("Pw1!")))] {
        let mut body = put_body(name, &format!("{name}@example.com"), true, "Ada");
        if let Some(password) = password {
            body["password"] = json!(password);
        }
        let req = test::TestRequest::post()
            .peer_addr(peer())
            .uri("/scim/v2/Users")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .set_json(body)
            .to_request();
        let resp = test::call_service(&app, req).await;
        let status = resp.status().as_u16();
        let body: Value = serde_json::from_slice(&test::read_body(resp).await).unwrap();
        assert_eq!(status, 201, "{body}");
        created.push(Uuid::parse_str(body["id"].as_str().unwrap()).unwrap());
    }
    let (none, own) = (created[0], created[1]);
    assert!(guess(own).await, "a password of its own is counted");
    assert!(!guess(none).await, "no password of its own is not");

    let (status, body) = patch_user(
        &app,
        &token,
        none,
        patch_body(json!([
            { "op": "replace", "path": "password", "value": generated_secret("Pw1!") }
        ])),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(guess(none).await, "counted once it has one");
}
