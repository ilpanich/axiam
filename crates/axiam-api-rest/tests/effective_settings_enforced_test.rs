//! #1166 (TA-23): an organization's or tenant's lifetime and email verification
//! settings are enforced, never above the deployment's value.

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::service_account::CreateServiceAccount;
use axiam_core::models::settings::{SetOrgSettings, system_defaults};
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    OrganizationRepository, ServiceAccountRepository, SettingsRepository, TenantRepository,
    UserRepository,
};
use axiam_db::repository::{
    SurrealOrganizationRepository, SurrealServiceAccountRepository, SurrealSessionRepository,
    SurrealSettingsRepository, SurrealTenantRepository, SurrealUserRepository,
};
use base64::Engine;
use serde_json::{Value, json};
use std::sync::Arc;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

const PEER: &str = "127.0.0.1:12345";
const PASSWORD: &str = "test-only-placeholder-password"; // gitleaks:allow
const CSRF: &str = "test-csrf-token";

fn auth_config() -> AuthConfig {
    // Test-only, non-secret Ed25519 key pair.
    let pem = "-----BEGIN PRIVATE KEY-----"; // nosemgrep: generic.secrets.security.detected-private-key
    AuthConfig {
        jwt_private_key_pem: format!(
            "{pem}\nMC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n\
             -----END PRIVATE KEY-----"
        ),
        jwt_public_key_pem: "-----BEGIN PUBLIC KEY-----\n\
             MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n\
             -----END PUBLIC KEY-----"
            .into(),
        jwt_issuer: "axiam-test".into(),
        mfa_encryption_key: Some([42u8; 32]), // gitleaks:allow
        ..AuthConfig::default()
    }
}

struct World {
    db: Surreal<TestDb>,
    org: Uuid,
    tenant: Uuid,
}

impl World {
    async fn new() -> Self {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        let org = SurrealOrganizationRepository::new(db.clone())
            .create(CreateOrganization {
                name: "Org".into(),
                slug: "org".into(),
                metadata: None,
            })
            .await
            .unwrap();
        let tenant = SurrealTenantRepository::new(db.clone())
            .create(CreateTenant {
                organization_id: org.id,
                kind: TenantKind::Standard,
                name: "T".into(),
                slug: "t".into(),
                metadata: None,
            })
            .await
            .unwrap();
        Self {
            db,
            org: org.id,
            tenant: tenant.id,
        }
    }

    /// The organization baseline: the system defaults, edited.
    async fn settings(&self, edit: impl FnOnce(&mut SetOrgSettings)) {
        let mut input = system_defaults();
        edit(&mut input);
        SurrealSettingsRepository::new(self.db.clone())
            .set_org_settings(self.org, input)
            .await
            .unwrap();
    }

    /// A user created `age_hours` ago: active, or still pending verification.
    async fn user(&self, name: &str, active: bool, age_hours: u32) -> Uuid {
        let repo = SurrealUserRepository::new(self.db.clone());
        let user = repo
            .create(CreateUser {
                tenant_id: self.tenant,
                username: name.into(),
                email: format!("{name}@example.com"),
                password: PASSWORD.into(),
                metadata: None,
            })
            .await
            .unwrap();
        if active {
            repo.update(
                self.tenant,
                user.id,
                UpdateUser {
                    status: Some(UserStatus::Active),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        }
        self.db
            .query("UPDATE type::record('user', $id) SET created_at = time::now() - <duration>$age")
            .bind(("id", user.id.to_string()))
            .bind(("age", format!("{age_hours}h")))
            .await
            .unwrap()
            .check()
            .unwrap();
        user.id
    }

    /// Seconds from now until the newest session of `user` expires.
    async fn session_ttl(&self, user: Uuid) -> i64 {
        let mut result = self
            .db
            .query(
                "SELECT VALUE duration::secs(expires_at - time::now()) FROM session \
                 WHERE user_id = $user",
            )
            .bind(("user", user.to_string()))
            .await
            .unwrap();
        let ttls: Vec<i64> = result.take(0).unwrap();
        ttls.into_iter().max().expect("a session row")
    }
}

macro_rules! app {
    ($world:expr, $auth:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new(
                    Arc::new(SurrealSessionRepository::new($world.db.clone()))
                        as Arc<dyn axiam_api_rest::SessionValidator>,
                ))
                .app_data(web::Data::new(AppState::for_test(
                    $world.db.clone(),
                    $auth.clone(),
                )))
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

struct Answer {
    status: u16,
    cookies: Vec<String>,
    body: Value,
}

impl Answer {
    fn cookie(&self, name: &str) -> &str {
        self.cookies
            .iter()
            .find(|c| c.starts_with(&format!("{name}=")))
            .unwrap_or_else(|| panic!("no {name} cookie in {:?}", self.cookies))
    }

    fn max_age(&self, name: &str) -> u64 {
        self.cookie(name)
            .split(';')
            .find_map(|part| part.trim().strip_prefix("Max-Age="))
            .expect("Max-Age")
            .parse()
            .unwrap()
    }

    fn value(&self, name: &str) -> String {
        let pair = self.cookie(name).split(';').next().unwrap();
        pair.split_once('=').unwrap().1.to_owned()
    }
}

/// `exp - iat` of a JWT.
fn lifetime(jwt: &str) -> i64 {
    let payload = jwt.split('.').nth(1).expect("a JWT");
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap(),
    )
    .unwrap();
    claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap()
}

macro_rules! send {
    ($app:expr, $req:expr) => {{
        let resp = test::call_service(&$app, $req.to_request()).await;
        let status = resp.status().as_u16();
        let cookies = resp
            .headers()
            .get_all(actix_web::http::header::SET_COOKIE)
            .map(|v| v.to_str().unwrap().to_owned())
            .collect();
        let bytes = test::read_body(resp).await;
        Answer {
            status,
            cookies,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }};
}

macro_rules! login {
    ($app:expr, $world:expr, $name:expr) => {
        send!(
            $app,
            test::TestRequest::post()
                .peer_addr(PEER.parse().unwrap())
                .uri("/api/v1/auth/login")
                .set_json(json!({
                    "tenant_id": $world.tenant,
                    "org_id": $world.org,
                    "username_or_email": $name,
                    "password": PASSWORD,
                }))
        )
    };
}

/// (configured, deployment, enforced)
const ACCESS_CASES: [(u64, u64, u64); 3] = [
    // shorter: the setting
    (300, 900, 300),
    // longer: the deployment's
    (3600, 900, 900),
    // the system default above a shorter deployment
    (900, 600, 600),
];

#[actix_rt::test]
async fn access_token_lifetime_is_enforced_and_bounded() {
    for (setting, deployment, expected) in ACCESS_CASES {
        let world = World::new().await;
        world
            .settings(|s| s.access_token_lifetime_secs = setting)
            .await;
        world.user("alice", true, 0).await;
        let auth = AuthConfig {
            access_token_lifetime_secs: deployment,
            ..auth_config()
        };
        let app = app!(world, auth);

        let signed_in = login!(app, world, "alice");
        assert_eq!(signed_in.status, 200, "{}", signed_in.body);
        assert_eq!(
            signed_in.body["expires_in"], expected,
            "{setting}/{deployment}"
        );
        assert_eq!(signed_in.max_age("axiam_access"), expected);
        assert_eq!(lifetime(&signed_in.value("axiam_access")), expected as i64);

        let csrf = signed_in.value("axiam_csrf");
        let refreshed = send!(
            app,
            test::TestRequest::post()
                .peer_addr(PEER.parse().unwrap())
                .uri("/api/v1/auth/refresh")
                .insert_header((
                    "Cookie",
                    format!(
                        "axiam_refresh={}; axiam_csrf={csrf}",
                        signed_in.value("axiam_refresh")
                    )
                ))
                .insert_header(("X-CSRF-Token", csrf.clone()))
                .set_json(json!({ "tenant_id": world.tenant, "org_id": world.org }))
        );
        assert_eq!(refreshed.status, 200, "{}", refreshed.body);
        assert_eq!(refreshed.body["expires_in"], expected);
        assert_eq!(refreshed.max_age("axiam_access"), expected);
        assert_eq!(lifetime(&refreshed.value("axiam_access")), expected as i64);
    }
}

#[actix_rt::test]
async fn refresh_token_lifetime_is_enforced_on_the_row_and_every_cookie() {
    for (setting, expected) in [(3600, 3600), (5_000_000, 2_592_000)] {
        let world = World::new().await;
        world
            .settings(|s| s.refresh_token_lifetime_secs = setting)
            .await;
        let alice = world.user("alice", true, 0).await;
        let app = app!(world, auth_config());

        let signed_in = login!(app, world, "alice");
        assert_eq!(signed_in.status, 200, "{}", signed_in.body);
        for cookie in ["axiam_refresh", "axiam_csrf", "axiam_op_session"] {
            assert_eq!(signed_in.max_age(cookie), expected, "{cookie}");
        }
        let ttl = world.session_ttl(alice).await;
        assert!(
            (expected as i64 - 30..=expected as i64).contains(&ttl),
            "the session row lives {ttl}s, not {expected}s"
        );
    }
}

#[actix_rt::test]
async fn mfa_challenge_and_setup_tokens_follow_the_challenge_lifetime() {
    for (setting, expected) in [(120, 120), (3600, 300)] {
        let world = World::new().await;
        world
            .settings(|s| s.mfa_challenge_lifetime_secs = setting)
            .await;
        let bob = world.user("bob", true, 0).await;
        world.user("carol", true, 0).await;
        world
            .db
            .query("UPDATE type::record('user', $id) SET mfa_enabled = true")
            .bind(("id", bob.to_string()))
            .await
            .unwrap()
            .check()
            .unwrap();
        let app = app!(world, auth_config());

        let challenged = login!(app, world, "bob");
        let token = challenged.body["challenge_token"]
            .as_str()
            .unwrap_or_else(|| panic!("{}", challenged.body));
        assert_eq!(lifetime(token), expected, "challenge, setting {setting}");

        world
            .settings(|s| {
                s.mfa_enforced = true;
                s.mfa_challenge_lifetime_secs = setting;
            })
            .await;
        let held = login!(app, world, "carol");
        let token = held.body["setup_token"]
            .as_str()
            .unwrap_or_else(|| panic!("{}", held.body));
        assert_eq!(lifetime(token), expected, "setup, setting {setting}");
    }
}

#[actix_rt::test]
async fn oauth2_client_credentials_follow_the_access_lifetime() {
    let world = World::new().await;
    world.settings(|s| s.access_token_lifetime_secs = 300).await;
    world.user("admin", true, 0).await;
    let app = app!(world, auth_config());
    let admin = login!(app, world, "admin");
    let jwt = admin.value("axiam_access");

    let created = send!(
        app,
        test::TestRequest::post()
            .peer_addr(PEER.parse().unwrap())
            .uri("/api/v1/oauth2-clients")
            .insert_header(("Authorization", format!("Bearer {jwt}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF}")))
            .insert_header(("X-CSRF-Token", CSRF))
            .set_json(json!({
                "name": "M2M",
                "redirect_uris": ["https://app.example.com/callback"],
                "grant_types": ["client_credentials"],
                "scopes": ["read:data"],
            }))
    );
    assert_eq!(created.status, 201, "{}", created.body);
    let (sa, sa_secret) = SurrealServiceAccountRepository::new(world.db.clone())
        .create(CreateServiceAccount {
            tenant_id: world.tenant,
            name: "robot".into(),
            description: None,
        })
        .await
        .unwrap();

    for (id, secret) in [
        (
            created.body["client_id"].as_str().unwrap().to_owned(),
            created.body["client_secret"].as_str().unwrap().to_owned(),
        ),
        (sa.client_id, sa_secret),
    ] {
        let token = send!(
            app,
            test::TestRequest::post()
                .peer_addr(PEER.parse().unwrap())
                .uri(&format!("/oauth2/token?tenant_id={}", world.tenant))
                .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
                .set_payload(format!(
                    "grant_type=client_credentials&client_id={id}&client_secret={secret}"
                ))
        );
        assert_eq!(token.status, 200, "{}", token.body);
        assert_eq!(token.body["expires_in"], 300, "{id}");
        assert_eq!(lifetime(token.body["access_token"].as_str().unwrap()), 300);
    }
}

#[actix_rt::test]
async fn email_verification_required_decides_whether_a_pending_account_signs_in() {
    let world = World::new().await;
    world.user("pending", false, 48).await;
    let app = app!(world, auth_config());

    // The default: required, with the deployment's 24 hours of grace.
    assert_eq!(login!(app, world, "pending").status, 401);

    world
        .settings(|s| s.email_verification_required = false)
        .await;
    let answer = login!(app, world, "pending");
    assert_eq!(answer.status, 200, "{}", answer.body);
}

#[actix_rt::test]
async fn the_grace_period_is_enforced_and_bounded() {
    let world = World::new().await;
    world.user("recent", false, 2).await;
    world.user("old", false, 48).await;
    let app = app!(world, auth_config());

    // Longer than the deployment's 24 hours: the deployment's applies.
    world
        .settings(|s| s.email_verification_grace_period_hours = 1000)
        .await;
    assert_eq!(login!(app, world, "old").status, 401, "never longer");
    assert_eq!(login!(app, world, "recent").status, 200);

    world
        .settings(|s| s.email_verification_grace_period_hours = 1)
        .await;
    assert_eq!(login!(app, world, "recent").status, 401, "shorter applies");
}

/// A deployment that raised every value above the built-in defaults (TA-67).
fn raised_auth_config() -> AuthConfig {
    AuthConfig {
        access_token_lifetime_secs: 3600,
        refresh_token_lifetime_secs: 5_184_000,
        mfa_challenge_lifetime_secs: 900,
        email_verification_grace_period_hours: 72,
        ..auth_config()
    }
}

#[actix_rt::test]
async fn without_a_saved_row_the_deployments_values_apply_and_are_shown() {
    let world = World::new().await;
    world.user("alice", true, 0).await;
    world.user("pending", false, 48).await;
    let auth = raised_auth_config();
    let app = app!(world, auth);

    let signed_in = login!(app, world, "alice");
    assert_eq!(signed_in.status, 200, "{}", signed_in.body);
    assert_eq!(signed_in.body["expires_in"], 3600, "access");
    assert_eq!(lifetime(&signed_in.value("axiam_access")), 3600);
    assert_eq!(signed_in.max_age("axiam_refresh"), 5_184_000, "refresh");
    assert_eq!(login!(app, world, "pending").status, 200, "grace");

    let jwt = signed_in.value("axiam_access");
    let shown = send!(
        app,
        test::TestRequest::get()
            .peer_addr(PEER.parse().unwrap())
            .uri("/api/v1/settings")
            .insert_header(("Authorization", format!("Bearer {jwt}")))
    );
    assert_eq!(shown.status, 200, "{}", shown.body);
    assert_eq!(shown.body["token"]["access_token_lifetime_secs"], 3600);
    assert_eq!(
        shown.body["token"]["refresh_token_lifetime_secs"],
        5_184_000
    );
    assert_eq!(shown.body["mfa"]["mfa_challenge_lifetime_secs"], 900);
    assert_eq!(
        shown.body["email"]["email_verification_grace_period_hours"],
        72
    );

    // A tenant override is held against those values: 45 days is tighter than
    // the deployment's 60, although looser than the built-in 30.
    let saved = send!(
        app,
        test::TestRequest::put()
            .peer_addr(PEER.parse().unwrap())
            .uri("/api/v1/settings")
            .insert_header(("Authorization", format!("Bearer {jwt}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF}")))
            .insert_header(("X-CSRF-Token", CSRF))
            .set_json(json!({ "refresh_token_lifetime_secs": 3_888_000 }))
    );
    assert_eq!(saved.status, 200, "{}", saved.body);
    assert_eq!(
        login!(app, world, "alice").max_age("axiam_refresh"),
        3_888_000
    );
}

#[actix_rt::test]
async fn a_saved_row_still_shortens_a_raised_deployment() {
    let world = World::new().await;
    world.user("alice", true, 0).await;
    world.user("pending", false, 48).await;
    world
        .settings(|s| {
            s.access_token_lifetime_secs = 300;
            s.refresh_token_lifetime_secs = 3600;
            s.email_verification_grace_period_hours = 24;
        })
        .await;
    let auth = raised_auth_config();
    let app = app!(world, auth);

    let signed_in = login!(app, world, "alice");
    assert_eq!(signed_in.body["expires_in"], 300, "{}", signed_in.body);
    assert_eq!(signed_in.max_age("axiam_refresh"), 3600);
    assert_eq!(login!(app, world, "pending").status, 401);
}
