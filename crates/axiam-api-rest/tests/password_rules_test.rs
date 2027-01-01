//! TA-31 — the password rules for a new password (M-14, N-046) and who may
//! lift a lock (N-049).
//!
//! * Without enforced MFA a new password has at least 15 characters, on every
//!   path that writes one; a password set earlier keeps signing in.
//! * An administrator's creation applies the tenant's policy.
//! * `PUT /api/v1/users/{id}` lifts `Locked` only with `users:admin`.

use std::net::SocketAddr;
use std::sync::Arc;

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_core::error::AxiamResult;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::settings::system_defaults;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    OrganizationRepository, SettingsRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealOrganizationRepository, SurrealSessionRepository, SurrealSettingsRepository,
    SurrealTenantRepository, SurrealUserRepository,
};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

const TEST_PEER: &str = "127.0.0.1:12345";
/// Test-only placeholder — not a real credential. gitleaks:allow
/// Set before the minimum was raised: 12 characters.
const INITIAL_PASSWORD: &str = "Old-Passw0rd";
/// Meets every rule of the default policy but the new minimum of 15.
const FOURTEEN: &str = "Fourteen-Char1";
const FIFTEEN: &str = "Fifteen-Chars1x";

type TestDb = surrealdb::engine::local::Db;

// Test-only Ed25519 keypair with no real-world value. nosemgrep
fn test_auth_config() -> AuthConfig {
    AuthConfig {
        jwt_private_key_pem: concat!(
            "-----BEGIN PRIVATE KEY-----\n",
            "MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n",
            "-----END PRIVATE KEY-----"
        )
        .into(),
        jwt_public_key_pem: concat!(
            "-----BEGIN PUBLIC KEY-----\n",
            "MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n",
            "-----END PUBLIC KEY-----"
        )
        .into(),
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        ..AuthConfig::default()
    }
}

async fn setup_db() -> (Surreal<TestDb>, Uuid, Uuid, Uuid) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org = org_repo
        .create(CreateOrganization {
            name: "Test Org".into(),
            slug: "pw-change-org".into(),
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
            slug: "pw-change-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();

    // Seed effective settings so the password policy resolves.
    let settings_repo = SurrealSettingsRepository::new(db.clone());
    settings_repo
        .set_org_settings(org.id, system_defaults())
        .await
        .unwrap();

    let user_repo = SurrealUserRepository::new(db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "alice".into(),
            email: "alice@example.com".into(),
            password: INITIAL_PASSWORD.into(),
            metadata: None,
        })
        .await
        .unwrap();
    user_repo
        .update(
            tenant.id,
            user.id,
            UpdateUser {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    (db, org.id, tenant.id, user.id)
}

macro_rules! test_app {
    ($db:expr, $auth:expr) => {
        test_app!(
            $db,
            $auth,
            web::Data::new(AppState::for_test($db.clone(), $auth.clone()))
        )
    };
    ($db:expr, $auth:expr, $state:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new(
                    Arc::new(SurrealSessionRepository::new($db.clone()))
                        as Arc<dyn axiam_api_rest::SessionValidator>,
                ))
                .app_data($state.clone())
                .app_data(web::Data::new(
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                ))
                .configure(|cfg| {
                    register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())
                }),
        )
        .await
    };
}

/// Log in as alice and return (access_cookie, csrf_cookie), or None on failure.
async fn login(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    org_id: Uuid,
    tenant_id: Uuid,
    password: &str,
) -> Option<(String, String)> {
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/login")
        .set_json(serde_json::json!({
            "tenant_id": tenant_id,
            "org_id": org_id,
            "username_or_email": "alice",
            "password": password,
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    if resp.status().as_u16() != 200 {
        return None;
    }
    let access = resp
        .response()
        .cookies_0_18()
        .find(|c| c.name() == "axiam_access")
        .map(|c| c.value().to_owned())?;
    let csrf = resp
        .response()
        .cookies_0_18()
        .find(|c| c.name() == "axiam_csrf")
        .map(|c| c.value().to_owned())?;
    Some((access, csrf))
}

/// Every action but `users:admin`.
struct NoUsersAdmin;

impl AuthzChecker for NoUsersAdmin {
    fn check_access<'a>(
        &'a self,
        request: &'a axiam_authz::AccessRequest,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = AxiamResult<axiam_authz::AccessDecision>> + Send + 'a>,
    > {
        Box::pin(async move {
            Ok(if request.action == "users:admin" {
                axiam_authz::AccessDecision::Deny("no users:admin".into())
            } else {
                axiam_authz::AccessDecision::Allow
            })
        })
    }
}

macro_rules! send {
    ($app:expr, $session:expr, $method:ident, $uri:expr, $body:expr) => {{
        let (access, csrf) = &$session;
        let req = test::TestRequest::$method()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri($uri)
            .insert_header((
                "Cookie",
                format!("axiam_access={access}; axiam_csrf={csrf}"),
            ))
            .insert_header(("X-CSRF-Token", csrf.to_owned()))
            .set_json($body)
            .to_request();
        test::call_service(&$app, req).await.status().as_u16()
    }};
}

#[actix_rt::test]
async fn a_password_change_asks_for_15_characters_and_old_ones_keep_signing_in() {
    let (db, org_id, tenant_id, _uid) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let session = login(&app, org_id, tenant_id, INITIAL_PASSWORD)
        .await
        .expect("a password of 12 characters, set earlier, signs in");
    let change = |new: &str| serde_json::json!({ "current_password": INITIAL_PASSWORD, "new_password": new });
    let refused = send!(
        app,
        session,
        post,
        "/api/v1/auth/password/change",
        change(FOURTEEN)
    );
    assert_eq!(refused, 422, "14 characters without enforced MFA");
    let accepted = send!(
        app,
        session,
        post,
        "/api/v1/auth/password/change",
        change(FIFTEEN)
    );
    assert_eq!(accepted, 204);
}

#[actix_rt::test]
async fn an_administrators_creation_applies_the_tenants_policy() {
    let (db, org_id, tenant_id, _uid) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let session = login(&app, org_id, tenant_id, INITIAL_PASSWORD)
        .await
        .unwrap();

    let create = |name: &str, password: &str| {
        serde_json::json!({
            "username": name,
            "email": format!("{name}@example.com"),
            "password": password,
        })
    };
    for (name, password) in [("short", FOURTEEN), ("plain", "all lower case and long")] {
        let status = send!(app, session, post, "/api/v1/users", create(name, password));
        assert_eq!(status, 422, "{name}");
    }
    let status = send!(app, session, post, "/api/v1/users", create("fine", FIFTEEN));
    assert_eq!(status, 201);
}

#[actix_rt::test]
async fn only_users_admin_lifts_a_lock() {
    let (db, org_id, tenant_id, _uid) = setup_db().await;
    let auth = test_auth_config();
    let users = SurrealUserRepository::new(db.clone());
    let locked = users
        .create(CreateUser {
            tenant_id,
            username: "bob".into(),
            email: "bob@example.com".into(),
            password: FIFTEEN.into(),
            metadata: None,
        })
        .await
        .unwrap();
    let status_of = |status| UpdateUser {
        status: Some(status),
        ..Default::default()
    };
    users
        .update(tenant_id, locked.id, status_of(UserStatus::Locked))
        .await
        .unwrap();

    let without = test::init_service(
        App::new()
            .app_data(web::Data::new(auth.clone()))
            .app_data(web::Data::new(
                Arc::new(SurrealSessionRepository::new(db.clone()))
                    as Arc<dyn axiam_api_rest::SessionValidator>,
            ))
            .app_data(web::Data::new(AppState::for_test(db.clone(), auth.clone())))
            .app_data(web::Data::new(
                Arc::new(NoUsersAdmin) as Arc<dyn AuthzChecker>
            ))
            .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())),
    )
    .await;
    let session = login(&without, org_id, tenant_id, INITIAL_PASSWORD)
        .await
        .unwrap();
    let uri = format!("/api/v1/users/{}", locked.id);
    for target in ["Active", "Inactive", "PendingVerification"] {
        let status = send!(
            without,
            session,
            put,
            &uri,
            serde_json::json!({ "status": target })
        );
        assert_eq!(status, 403, "Locked to {target}");
    }
    let after = users.get_by_id(tenant_id, locked.id).await.unwrap();
    assert_eq!(after.status, UserStatus::Locked);
    // A write that leaves the lock is `users:update`.
    let status = send!(
        without,
        session,
        put,
        &uri,
        serde_json::json!({ "status": "Locked", "metadata": { "note": "x" } })
    );
    assert_eq!(status, 200);

    let with = test_app!(db, auth);
    let session = login(&with, org_id, tenant_id, INITIAL_PASSWORD)
        .await
        .unwrap();
    let status = send!(
        with,
        session,
        put,
        &uri,
        serde_json::json!({ "status": "Active" })
    );
    assert_eq!(status, 200);
}

/// An administrator's unlock, and the operator's statement in
/// `docs/admin/README.md`, accept a password again that 100 failures disabled.
#[actix_rt::test]
async fn an_unlock_reenables_a_password_disabled_by_failures() {
    let (db, org_id, tenant_id, uid) = setup_db().await;
    let auth = test_auth_config();
    let users = SurrealUserRepository::new(db.clone());
    let app = test_app!(db, auth);
    let session = login(&app, org_id, tenant_id, INITIAL_PASSWORD)
        .await
        .unwrap();
    let disable = async || {
        for _ in 0..100 {
            users
                .increment_failed_password_logins(tenant_id, uid, 1000, 1, 1.0, 1)
                .await
                .unwrap();
        }
        let refused = login(&app, org_id, tenant_id, INITIAL_PASSWORD).await;
        assert!(refused.is_none());
    };

    disable().await;
    let uri = format!("/api/v1/users/{uid}/unlock");
    let status = send!(app, session, post, &uri, serde_json::json!({}));
    assert_eq!(status, 200);
    let user = users.get_by_id(tenant_id, uid).await.unwrap();
    assert_eq!(user.password_failures, 0);
    let again = login(&app, org_id, tenant_id, INITIAL_PASSWORD).await;
    assert!(again.is_some());

    disable().await;
    db.query(
        "UPDATE type::record('user', $id) \
             SET password_failures = 0, failed_login_attempts = 0, locked_until = NONE",
    )
    .bind(("id", uid.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();
    let again = login(&app, org_id, tenant_id, INITIAL_PASSWORD).await;
    assert!(again.is_some());
}
