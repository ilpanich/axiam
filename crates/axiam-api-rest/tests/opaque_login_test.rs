//! End-to-end tests for the OPAQUE login path.
//!
//! These exercise the whole exchange over the real HTTP surface — enrol a
//! record through `POST /api/v1/auth/password/change`, then authenticate with
//! `/auth/opaque/login/start` + `/auth/opaque/login/finish` — using
//! [`axiam_opaque`], which is the same code every SDK compiles or binds.
//!
//! The properties worth asserting here are not the happy path (covered by the
//! unit tests in `axiam-auth`) but the ones that only exist once the endpoints
//! are wired into the rest of the system: that a failed exchange accrues toward
//! lockout, that an unknown identity is indistinguishable from a known one,
//! that `opaque_mode = required` refuses password login for everybody, and that
//! the OPAQUE path and the password path issue the same cookies.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_audit::AccountLockoutAudit;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{generate_refresh_token, hash_refresh_token};
use axiam_core::models::account_lockout::{
    AUDIT_LOGIN_ACCOUNT_LOCKED_OUT, AccountLockout, AccountLockoutSink,
};
use axiam_core::models::opaque::{OpaqueKsf, OpaqueMode, OpaqueSuite};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::password_reset::CreatePasswordResetToken;
use axiam_core::models::settings::system_defaults;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    AuditLogFilter, AuditLogRepository, OpaqueCredentialRepository, OrganizationRepository,
    Pagination, PasswordResetTokenRepository, SettingsRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealAuditLogRepository, SurrealOpaqueCredentialRepository, SurrealOrganizationRepository,
    SurrealPasswordResetTokenRepository, SurrealSessionRepository, SurrealSettingsRepository,
    SurrealTenantRepository, SurrealUserRepository,
};
use axiam_opaque::{AxiamKsf, ClientLoginState, ClientRegistrationState};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

const TEST_PEER: &str = "127.0.0.1:12345";
const USERNAME: &str = "alice";

/// Keys for the two things OPAQUE seals, minted per process rather than written
/// as literals.
///
/// CodeQL's `rust/hardcoded-cryptographic-value` flags a literal that reaches a
/// cipher, and that rule is right about shipping code. Nothing here depends on
/// the values, only on the two being *distinct* — which is what would catch the
/// engine ever confusing them.
fn keys() -> (&'static [u8; 32], &'static [u8; 32]) {
    static KEYS: OnceLock<([u8; 32], [u8; 32])> = OnceLock::new();
    let (session, setup) = KEYS.get_or_init(|| {
        let mut session = [0u8; 32];
        let mut setup = [0u8; 32];
        getrandom::fill(&mut session).expect("a CSPRNG");
        getrandom::fill(&mut setup).expect("a CSPRNG");
        (session, setup)
    });
    (session, setup)
}

/// The account's password, minted per test run rather than written as a literal.
///
/// CodeQL's `rust/hardcoded-cryptographic-value` flags a literal that reaches a
/// KDF as a password, and that rule is right about shipping code. Nothing here
/// depends on the value — every assertion is about what the server does with
/// it — so the only requirement is that it satisfies the password policy, which
/// the uppercase/lowercase/digit shape below guarantees.
fn password() -> &'static str {
    static VALUE: OnceLock<String> = OnceLock::new();
    VALUE.get_or_init(|| format!("Ax{}1", Uuid::new_v4().simple()))
}

fn new_password() -> &'static str {
    static VALUE: OnceLock<String> = OnceLock::new();
    VALUE.get_or_init(|| format!("Bx{}2", Uuid::new_v4().simple()))
}

fn reset_password() -> &'static str {
    static VALUE: OnceLock<String> = OnceLock::new();
    VALUE.get_or_init(|| format!("Dx{}4", Uuid::new_v4().simple()))
}

fn wrong_password() -> &'static str {
    static VALUE: OnceLock<String> = OnceLock::new();
    VALUE.get_or_init(|| format!("Cx{}3", Uuid::new_v4().simple()))
}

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
        opaque_session_key: Some(*keys().0),
        opaque_setup_key: Some(*keys().1),
        ..AuthConfig::default()
    }
}

/// Rebuild the client-side stretching function from what the server named.
///
/// A client MUST take these from the response rather than from its own
/// configuration: a credential enrolled under one cost keeps working after a
/// tenant raises its policy, and a client that guessed would derive a different
/// randomized password and fail against a record that is perfectly good.
fn ksf_from_response(v: &serde_json::Value) -> AxiamKsf {
    match v["ksf"].as_str().unwrap() {
        "argon2id" => AxiamKsf::argon2id(
            v["memory_kib"].as_u64().unwrap() as u32,
            v["iterations"].as_u64().unwrap() as u32,
            v["parallelism"].as_u64().unwrap() as u32,
        )
        .unwrap(),
        "scrypt" => AxiamKsf::scrypt(
            v["log_n"].as_u64().unwrap() as u8,
            v["r"].as_u64().unwrap() as u32,
            v["p"].as_u64().unwrap() as u32,
        )
        .unwrap(),
        other => panic!("unknown ksf {other}"),
    }
}

async fn setup_db(slug: &str) -> (Surreal<TestDb>, Uuid, Uuid, Uuid) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "OPAQUE Org".into(),
            slug: format!("{slug}-org"),
            metadata: None,
        })
        .await
        .unwrap();

    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "OPAQUE Tenant".into(),
            slug: format!("{slug}-tenant"),
            metadata: None,
        })
        .await
        .unwrap();

    let user_repo = SurrealUserRepository::new(db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id: tenant.id,
            username: USERNAME.into(),
            email: "alice@example.com".into(),
            password: password().into(),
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

/// Set the org-level OPAQUE mode.
///
/// The KSF is pinned to the cheapest Argon2id the domain model accepts, because
/// these tests run the real stretching function and the production default
/// (19456 KiB, two passes) would dominate their runtime for no added coverage —
/// nothing asserted here depends on the cost, only on client and server
/// agreeing about it.
async fn set_opaque_mode(db: &Surreal<TestDb>, org_id: Uuid, mode: OpaqueMode) {
    let mut defaults = system_defaults();
    defaults.opaque_mode = mode;
    defaults.opaque_suite = OpaqueSuite::Ristretto255Sha512;
    defaults.opaque_ksf = OpaqueKsf::Argon2id;
    SurrealSettingsRepository::new(db.clone())
        .set_org_settings(org_id, defaults)
        .await
        .unwrap();
}

macro_rules! test_app {
    ($db:expr, $auth:expr) => {
        test_app!($db, $auth, AppState::for_test($db.clone(), $auth.clone()))
    };
    ($db:expr, $auth:expr, $state:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new(
                    Arc::new(SurrealSessionRepository::new($db.clone()))
                        as Arc<dyn axiam_api_rest::SessionValidator>,
                ))
                .app_data(web::Data::new($state))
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

/// Log in with a password, returning `(access_cookie, csrf_token)`.
async fn password_login(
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
            "org_id": org_id,
            "tenant_id": tenant_id,
            "username_or_email": USERNAME,
            "password": password,
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    if !resp.status().is_success() {
        return None;
    }
    let mut access = None;
    let mut csrf = None;
    for cookie in resp.response().cookies_0_18() {
        match cookie.name() {
            "axiam_access" => access = Some(cookie.value().to_string()),
            "axiam_csrf" => csrf = Some(cookie.value().to_string()),
            _ => {}
        }
    }
    Some((access?, csrf?))
}

/// Run the two-message registration and return the `opaque` object to embed in
/// a password-setting request.
async fn build_enrollment(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    org_id: Uuid,
    tenant_id: Uuid,
    password: &str,
) -> Option<serde_json::Value> {
    let (state, request) = ClientRegistrationState::start(password).unwrap();

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/opaque/register/start")
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "registration_request": request,
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    if !resp.status().is_success() {
        return None;
    }
    let started: serde_json::Value = test::read_body_json(resp).await;

    let ksf = ksf_from_response(&started);
    let outcome = state
        .finish(
            password,
            started["registration_response"].as_str().unwrap(),
            &ksf,
        )
        .unwrap();

    Some(serde_json::json!({
        "opaque_session": started["opaque_session"].as_str().unwrap(),
        "registration_record": outcome.record,
    }))
}

/// Enrol a record for `new_password` via change-password, one of the four
/// routes by which one can legitimately come into existence.
async fn enroll_via_password_change(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    org_id: Uuid,
    tenant_id: Uuid,
    access: &str,
    csrf: &str,
    current: &str,
    new_password: &str,
) -> u16 {
    let enrollment = build_enrollment(app, org_id, tenant_id, new_password).await;

    let mut body = serde_json::json!({
        "current_password": current,
        "new_password": new_password,
    });
    if let Some(e) = enrollment {
        body["opaque"] = e;
    }

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/password/change")
        .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
            "axiam_access",
            access.to_string(),
        ))
        .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
            "axiam_csrf",
            csrf.to_string(),
        ))
        .insert_header(("X-CSRF-Token", csrf.to_string()))
        .set_json(body)
        .to_request();
    test::call_service(app, req).await.status().as_u16()
}

/// One full OPAQUE login. Returns `(login_start_body, finish_status,
/// finish_body, cookies)`.
async fn opaque_login(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    org_id: Uuid,
    tenant_id: Uuid,
    identity_typed: &str,
    password: &str,
) -> (
    u16,
    serde_json::Value,
    u16,
    serde_json::Value,
    Vec<actix_web::cookie_0_18::Cookie<'static>>,
) {
    let (state, ke1) = ClientLoginState::start(password).unwrap();

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/opaque/login/start")
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "username_or_email": identity_typed,
            "ke1": ke1,
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    let start_status = resp.status().as_u16();
    let started: serde_json::Value = test::read_body_json(resp).await;
    if start_status != 200 {
        return (
            start_status,
            started,
            0,
            serde_json::Value::Null,
            Vec::new(),
        );
    }

    let ksf = ksf_from_response(&started);
    // A wrong password, or an identity that does not exist, fails here — the
    // client cannot open the envelope. The server is still poked with a junk
    // KE3 so that its own refusal path is what the test observes.
    let ke3 = match state.finish(password, started["ke2"].as_str().unwrap(), &ksf) {
        Ok(finished) => finished.ke3,
        Err(_) => hex::encode([0u8; 64]),
    };

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/opaque/login/finish")
        .set_json(serde_json::json!({
            "opaque_session": started["opaque_session"].as_str().unwrap(),
            "ke3": ke3,
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    let status = resp.status().as_u16();
    let cookies: Vec<actix_web::cookie_0_18::Cookie<'static>> = resp
        .response()
        .cookies_0_18()
        .map(actix_web::cookie_0_18::Cookie::into_owned)
        .collect();
    let body: serde_json::Value = test::read_body_json(resp).await;
    (start_status, started, status, body, cookies)
}

/// Enrol the account and return the app-independent handle the tests reuse.
macro_rules! enrolled_app {
    ($slug:expr) => {
        enrolled_app!($slug, test_auth_config())
    };
    ($slug:expr, $auth:expr) => {{
        let (db, org_id, tenant_id, user_id) = setup_db($slug).await;
        set_opaque_mode(&db, org_id, OpaqueMode::Optional).await;
        let auth = $auth;
        let app = test_app!(db, auth);

        let (access, csrf) = password_login(&app, org_id, tenant_id, password())
            .await
            .expect("password login must work under optional");
        let status = enroll_via_password_change(
            &app,
            org_id,
            tenant_id,
            &access,
            &csrf,
            password(),
            new_password(),
        )
        .await;
        assert_eq!(status, 204, "enrolment should succeed");
        (db, org_id, tenant_id, user_id, app)
    }};
}

// -----------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------

#[actix_web::test]
async fn a_full_opaque_exchange_issues_the_same_cookies_as_a_password_login() {
    let (_db, org_id, tenant_id, _user_id, app) = enrolled_app!("full");

    let (_, _, status, _body, cookies) =
        opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;
    assert_eq!(status, 200, "a correct password must authenticate");

    let names: Vec<&str> = cookies.iter().map(|c| c.name()).collect();
    for expected in ["axiam_access", "axiam_refresh", "axiam_csrf"] {
        assert!(
            names.contains(&expected),
            "OPAQUE login must set {expected} exactly as the password path does; got {names:?}"
        );
    }
}

/// **T23.1.8 / D-11.** An OPAQUE sign-in on a deployment serving per-tenant
/// issuers sets the OP cookie at the bare path and at the session's own tenant
/// path, the two identical but for `Path` — it goes through the password path's
/// response builder, and this pins that it keeps doing so.
#[actix_web::test]
async fn d11_an_opaque_sign_in_sets_the_bare_and_the_tenant_op_cookie() {
    let auth = AuthConfig {
        tenant_issuer_paths: true,
        oauth2_issuer_url: "https://iam.example.com".into(),
        ..test_auth_config()
    };
    let lifetime = auth.refresh_token_lifetime_secs;
    let (_db, org_id, tenant_id, _user_id, app) = enrolled_app!("d11", auth);

    let (_, _, status, _body, cookies) =
        opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;
    assert_eq!(status, 200, "a correct password must authenticate");

    let ops: Vec<_> = cookies
        .iter()
        .filter(|c| c.name() == "axiam_op_session")
        .collect();
    let paths: Vec<&str> = ops.iter().filter_map(|c| c.path()).collect();
    let tenant_path = format!("/t/{tenant_id}/oauth2/authorize");
    let saml_path = format!("/saml/v2/{tenant_id}/sso");
    assert_eq!(
        paths,
        vec![
            "/oauth2/authorize",
            tenant_path.as_str(),
            saml_path.as_str()
        ]
    );
    for c in &ops {
        assert!(c.value() == ops[0].value(), "one value names one session");
        assert!(!c.value().is_empty());
        assert!(c.http_only().unwrap_or(false));
        assert!(c.secure().unwrap_or(false));
        assert_eq!(c.same_site(), Some(actix_web::cookie_0_18::SameSite::Lax));
        assert_eq!(
            c.max_age(),
            Some(actix_web::cookie_0_18::time::Duration::seconds(
                lifetime as i64
            ))
        );
    }
}

#[actix_web::test]
async fn the_login_response_carries_no_server_proof_because_the_ake_replaces_it() {
    // Under SRP the client had to verify `M2` from this body or it kept only
    // half the protocol. RFC 9807's AKE authenticates the server during the
    // handshake, so there is nothing here to check and no way for an SDK to
    // forget to.
    let (_db, org_id, tenant_id, _user_id, app) = enrolled_app!("noproof");

    let (_, _, status, body, _) =
        opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;
    assert_eq!(status, 200);
    assert!(
        body.get("server_proof").is_none(),
        "the response must not carry a server proof: {body}"
    );
}

#[actix_web::test]
async fn a_user_may_authenticate_by_email() {
    let (_db, org_id, tenant_id, _user_id, app) = enrolled_app!("byemail");

    let (_, _, status, _, _) =
        opaque_login(&app, org_id, tenant_id, "alice@example.com", new_password()).await;
    assert_eq!(
        status, 200,
        "the record is bound to a server-chosen identifier, so either login name works"
    );
}

#[actix_web::test]
async fn a_wrong_password_is_refused_and_moves_the_lockout_counter() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("wrongpw");

    let (_, _, status, _, _) =
        opaque_login(&app, org_id, tenant_id, USERNAME, wrong_password()).await;
    assert_eq!(status, 401);

    // The counter is the whole reason `OpaqueRejection` distinguishes an
    // attributable failure from an unusable session. Without it, turning
    // OPAQUE on would silently remove brute-force protection.
    let user = SurrealUserRepository::new(db.clone())
        .get_by_id(tenant_id, user_id)
        .await
        .unwrap();
    assert!(
        user.failed_login_attempts >= 1,
        "a failed OPAQUE exchange must accrue toward lockout like a failed \
         password verify does; got {}",
        user.failed_login_attempts
    );
}

#[actix_web::test]
async fn an_unknown_identity_is_indistinguishable_from_a_known_one() {
    let (_db, org_id, tenant_id, _user_id, app) = enrolled_app!("unknown");

    let (known_status, known, _, _, _) =
        opaque_login(&app, org_id, tenant_id, USERNAME, wrong_password()).await;
    let (unknown_status, unknown, _, _, _) =
        opaque_login(&app, org_id, tenant_id, "nobody-at-all", wrong_password()).await;

    assert_eq!(known_status, 200);
    assert_eq!(unknown_status, 200);
    assert_eq!(
        known["ke2"].as_str().unwrap().len(),
        unknown["ke2"].as_str().unwrap().len(),
        "a KE2 length difference is a free account-enumeration oracle"
    );
    assert_eq!(known["suite"], unknown["suite"]);
    assert_eq!(known["ksf"], unknown["ksf"]);
    assert_eq!(known["memory_kib"], unknown["memory_kib"]);
    assert_eq!(known["iterations"], unknown["iterations"]);
    assert_eq!(known["parallelism"], unknown["parallelism"]);
    assert_eq!(
        known.as_object().unwrap().keys().collect::<Vec<_>>(),
        unknown.as_object().unwrap().keys().collect::<Vec<_>>(),
        "the two responses must have the same field set"
    );
}

/// A complete `login/start` answer: status, headers, body size and body.
struct StartAnswer {
    status: u16,
    headers: Vec<(String, String)>,
    size: usize,
    body: serde_json::Value,
}

/// OPAQUE-LEN: the whole answer is the same for every account and for none,
/// but for the random bytes of `ke2` and `opaque_session`, whose lengths are.
#[actix_web::test]
async fn opaque_len_every_start_answer_is_the_same_but_for_its_random_bytes() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("opaquelen");
    let users = SurrealUserRepository::new(db.clone());
    for name in ["bob", "dora"] {
        let id = users
            .create(CreateUser {
                tenant_id,
                username: name.into(),
                email: format!("{name}@example.com"),
                password: password().into(),
                metadata: None,
            })
            .await
            .unwrap()
            .id;
        db.query("UPDATE type::record('user', $id) SET status = 'Active'")
            .bind(("id", id.to_string()))
            .await
            .unwrap()
            .check()
            .unwrap();
        if name == "dora" {
            users
                .mark_directory_account(tenant_id, id, "entry-1")
                .await
                .unwrap();
        }
    }
    // A second tenant, with a long slug.
    let other_slug = format!("t{}", "x".repeat(60));
    SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org_id,
            kind: TenantKind::Standard,
            name: "n".repeat(200),
            slug: other_slug.clone(),
            metadata: None,
        })
        .await
        .unwrap();

    let state_of = |sql: &'static str| {
        let db = db.clone();
        async move {
            db.query(format!("UPDATE type::record('user', $id) SET {sql}"))
                .bind(("id", user_id.to_string()))
                .await
                .unwrap()
                .check()
                .unwrap();
        }
    };
    const FRESH: &str = "failed_login_attempts = 0, locked_until = NONE, credential_version = 1";
    let long = "l".repeat(5_000);
    let own = serde_json::json!({ "org_id": org_id, "tenant_id": tenant_id });
    let by_slug = serde_json::json!({ "org_id": org_id, "tenant_slug": "opaquelen-tenant" });
    let other = serde_json::json!({ "org_id": org_id, "tenant_slug": other_slug });
    let cases = [
        ("a record", FRESH, USERNAME, &own),
        ("a record, by email", FRESH, "alice@example.com", &own),
        ("a record, tenant by slug", FRESH, USERNAME, &by_slug),
        (
            "a record, large counters",
            "failed_login_attempts = 4000000000, locked_until = NONE, \
             credential_version = 9000000000000000000",
            USERNAME,
            &own,
        ),
        (
            "locked",
            "failed_login_attempts = 9, locked_until = time::now() + 1h",
            USERNAME,
            &own,
        ),
        (
            "inactive",
            "status = 'Inactive', failed_login_attempts = 0, locked_until = NONE",
            USERNAME,
            &own,
        ),
        ("no record", FRESH, "bob", &own),
        ("no record, by email", FRESH, "bob@example.com", &own),
        ("a directory account", FRESH, "dora", &own),
        ("unknown", FRESH, "nobody-at-all", &own),
        ("unknown, one letter", FRESH, "x", &own),
        ("unknown, 5,000 letters", FRESH, long.as_str(), &own),
        ("another tenant", FRESH, USERNAME, &other),
    ];

    let mut answers = Vec::new();
    for (n, (case, sql, identity, workspace)) in cases.into_iter().enumerate() {
        state_of(sql).await;
        let (_, ke1) = ClientLoginState::start(wrong_password()).unwrap();
        let mut body = workspace.clone();
        body["username_or_email"] = identity.into();
        body["ke1"] = ke1.into();
        let resp = test::call_service(
            &app,
            test::TestRequest::post()
                .peer_addr(peer(700 + n as u32))
                .uri("/api/v1/auth/opaque/login/start")
                .set_json(body)
                .to_request(),
        )
        .await;
        let status = resp.status().as_u16();
        let mut headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_owned()))
            .collect();
        headers.sort();
        let bytes = test::read_body(resp).await;
        let mut body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        for random in ["ke2", "opaque_session"] {
            let len = body[random].as_str().unwrap().len();
            body[random] = len.into();
        }
        answers.push((
            case,
            StartAnswer {
                status,
                headers,
                size: bytes.len(),
                body,
            },
        ));
    }

    let (_, reference) = &answers[0];
    assert_eq!(reference.status, 200);
    for (case, answer) in &answers {
        assert_eq!(answer.status, reference.status, "{case}");
        assert_eq!(answer.body, reference.body, "{case}");
        assert_eq!(answer.size, reference.size, "{case}");
        assert_eq!(answer.headers, reference.headers, "{case}");
    }
}

#[actix_web::test]
async fn a_probe_for_an_unknown_identity_is_stable_across_attempts() {
    // An unstable decoy announces non-existence as loudly as a 404 would: two
    // different answers for the same name is itself the signal.
    let (_db, org_id, tenant_id, _user_id, app) = enrolled_app!("stable");

    let (_, first, _, _, _) =
        opaque_login(&app, org_id, tenant_id, "ghost", wrong_password()).await;
    let (_, second, _, _, _) =
        opaque_login(&app, org_id, tenant_id, "ghost", wrong_password()).await;

    // KE2 itself is randomized per exchange by design, so what must match is
    // the shape and the advertised parameters, not the bytes.
    assert_eq!(
        first["ke2"].as_str().unwrap().len(),
        second["ke2"].as_str().unwrap().len()
    );
    assert_eq!(first["ksf"], second["ksf"]);
    assert_eq!(first["memory_kib"], second["memory_kib"]);
    assert_eq!(first["suite"], second["suite"]);
}

#[actix_web::test]
async fn opaque_disabled_hides_the_endpoints_entirely() {
    let (db, org_id, tenant_id, _user_id) = setup_db("disabled").await;
    set_opaque_mode(&db, org_id, OpaqueMode::Disabled).await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let (status, _, _, _, _) = opaque_login(&app, org_id, tenant_id, USERNAME, password()).await;
    assert_eq!(
        status, 404,
        "disabled is a property of the tenant, not of any user, so revealing it \
         leaks nothing"
    );

    let (state, request) = ClientRegistrationState::start(password()).unwrap();
    let _ = state;
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/opaque/register/start")
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "registration_request": request,
        }))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 404);
}

#[actix_web::test]
async fn opaque_required_refuses_password_login_for_everyone_with_a_distinct_code() {
    let (db, org_id, tenant_id, _user_id) = setup_db("required").await;
    set_opaque_mode(&db, org_id, OpaqueMode::Required).await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/login")
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "username_or_email": USERNAME,
            "password": password(),
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 403);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(
        body["error"], "opaque_required",
        "a distinct code is what lets an SDK switch to /auth/opaque/* rather \
         than tell the user their correct password is wrong: {body}"
    );

    // And for a name that does not exist, so the refusal cannot be used to
    // enumerate.
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/login")
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "username_or_email": "nobody-at-all",
            "password": password(),
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        403,
        "the refusal must be uniform across the tenant, before any credential \
         is examined"
    );
}

/// LINK-AT-SIGN-IN: an OPAQUE sign-in made after a link offer proves the
/// account's owner as a password sign-in does, also where the tenant accepts
/// no other.
#[actix_web::test]
async fn an_opaque_sign_in_after_a_link_offer_links_the_provider() {
    use axiam_core::repository::{
        FederationLinkOffer, FederationLinkOfferRepository, FederationLinkRepository,
    };
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("offer");
    let config_id = Uuid::new_v4();
    db.query(
        "CREATE type::record('federation_config', $id) SET \
         tenant_id = $tenant_id, provider = 'MockIdP', protocol = 'OidcConnect', \
         metadata_url = 'https://idp.example.com', client_id = 'c', client_secret = '', \
         attribute_map = {}, enabled = true, allowed_algorithms = ['RS256'], \
         created_at = time::now(), updated_at = time::now()",
    )
    .bind(("id", config_id.to_string()))
    .bind(("tenant_id", tenant_id.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();
    let sha256 = |v: &str| hex::encode(<sha2::Sha256 as sha2::Digest>::digest(v.as_bytes()));
    let browser = "A".repeat(43);
    let links = axiam_db::repository::SurrealFederationLinkRepository::new(db.clone());

    for (n, mode) in [OpaqueMode::Optional, OpaqueMode::Required]
        .into_iter()
        .enumerate()
    {
        set_opaque_mode(&db, org_id, mode).await;
        let token = format!("offer-{n}");
        let now = chrono::Utc::now();
        axiam_db::SurrealFederationLinkOfferRepository::new(db.clone())
            .replace(FederationLinkOffer {
                id: Uuid::new_v4(),
                token_hash: sha256(&token),
                tenant_id,
                target_user_id: user_id,
                federation_config_id: config_id,
                external_subject: format!("subject-{n}"),
                external_email: "alice@example.com".into(),
                external_name: None,
                browser_binding_hash: sha256(&browser),
                created_at: now,
                expires_at: now + chrono::Duration::minutes(15),
            })
            .await
            .unwrap();
        let (_, _, status, body, cookies) =
            opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;
        assert_eq!(status, 200, "{mode:?}: {body}");
        let csrf = cookies.iter().find(|c| c.name() == "axiam_csrf").unwrap();
        let mut request = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/users/me/federation-links/offer/complete")
            .insert_header(("X-CSRF-Token", csrf.value().to_owned()))
            .set_json(serde_json::json!({ "offer": token }));
        for name in ["axiam_fed_bind", "__Host-axiam_fed_bind"] {
            request =
                request.cookie_0_18(actix_web::cookie_0_18::Cookie::new(name, browser.clone()));
        }
        for cookie in &cookies {
            request = request.cookie_0_18(actix_web::cookie_0_18::Cookie::new(
                cookie.name().to_owned(),
                cookie.value().to_owned(),
            ));
        }
        let response = test::call_service(&app, request.to_request()).await;
        let status = response.status().as_u16();
        let body: serde_json::Value = test::read_body_json(response).await;
        assert_eq!(status, 200, "{mode:?}: {body}");
        assert_eq!(body["already_linked"], false, "{mode:?}");
        let linked = links
            .get_by_external_subject(tenant_id, config_id, &format!("subject-{n}"))
            .await
            .unwrap();
        assert_eq!(linked.user_id, user_id, "{mode:?}");
    }
}

#[actix_web::test]
async fn a_record_is_refused_when_the_tenant_has_opaque_disabled() {
    let (db, org_id, tenant_id, _user_id) = setup_db("refused").await;
    // Enrol under `optional` so a well-formed session exists...
    set_opaque_mode(&db, org_id, OpaqueMode::Optional).await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let enrollment = build_enrollment(&app, org_id, tenant_id, new_password())
        .await
        .expect("register/start should work under optional");

    // ...then turn it off and try to redeem it.
    set_opaque_mode(&db, org_id, OpaqueMode::Disabled).await;
    let (access, csrf) = password_login(&app, org_id, tenant_id, password())
        .await
        .unwrap();

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/password/change")
        .cookie_0_18(actix_web::cookie_0_18::Cookie::new("axiam_access", access))
        .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
            "axiam_csrf",
            csrf.clone(),
        ))
        .insert_header(("X-CSRF-Token", csrf))
        .set_json(serde_json::json!({
            "current_password": password(),
            "new_password": new_password(),
            "opaque": enrollment,
        }))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status().as_u16(),
        400,
        "storing it would be dead weight, and discarding it silently would let \
         a client believe OPAQUE is active"
    );
}

#[actix_web::test]
async fn renaming_a_user_leaves_the_credential_working() {
    // The SRP equivalent of this test asserted the opposite: `x` was derived
    // over `username ":" password`, so a rename produced a verifier no client
    // could satisfy and the handler had to delete it. OPAQUE binds to a
    // server-chosen identifier, so a rename is a no-op for the credential.
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("rename");

    SurrealUserRepository::new(db.clone())
        .update(
            tenant_id,
            user_id,
            UpdateUser {
                username: Some("alice-renamed".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let (_, _, status, _, _) =
        opaque_login(&app, org_id, tenant_id, "alice-renamed", new_password()).await;
    assert_eq!(
        status, 200,
        "a rename must not invalidate an OPAQUE credential"
    );
}

#[actix_web::test]
async fn a_malformed_ke1_is_refused_over_http() {
    let (_db, org_id, tenant_id, _user_id, app) = enrolled_app!("badke1");

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/opaque/login/start")
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "username_or_email": USERNAME,
            "ke1": "not-hex",
        }))
        .to_request();
    let status = test::call_service(&app, req).await.status().as_u16();
    assert!(
        (400..500).contains(&status),
        "a malformed KE1 is a client error, not a 500; got {status}"
    );
}

#[actix_web::test]
async fn a_session_cannot_be_replayed_against_a_different_exchange() {
    let (_db, org_id, tenant_id, _user_id, app) = enrolled_app!("replay");

    // Two independent starts; finish the second with the first's session.
    let (_, first, _, _, _) = opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;

    let (state, ke1) = ClientLoginState::start(new_password()).unwrap();
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/opaque/login/start")
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "username_or_email": USERNAME,
            "ke1": ke1,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let second: serde_json::Value = test::read_body_json(resp).await;
    let ksf = ksf_from_response(&second);
    let ke3 = state
        .finish(new_password(), second["ke2"].as_str().unwrap(), &ksf)
        .unwrap()
        .ke3;

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/opaque/login/finish")
        .set_json(serde_json::json!({
            // First exchange's sealed state, second exchange's KE3.
            "opaque_session": first["opaque_session"].as_str().unwrap(),
            "ke3": ke3,
        }))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status().as_u16(),
        401,
        "a KE3 is bound to the exchange that produced its KE2"
    );
}

#[actix_web::test]
async fn a_registration_session_is_refused_at_the_login_finish_endpoint() {
    let (_db, org_id, tenant_id, _user_id, app) = enrolled_app!("kindmix");

    let enrollment = build_enrollment(&app, org_id, tenant_id, new_password())
        .await
        .unwrap();

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/opaque/login/finish")
        .set_json(serde_json::json!({
            "opaque_session": enrollment["opaque_session"].as_str().unwrap(),
            "ke3": hex::encode([0u8; 64]),
        }))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status().as_u16(),
        401,
        "both exchanges seal under the same key; only the kind tag stops one \
         token being fed to the other"
    );
}

#[actix_web::test]
async fn the_endpoints_answer_503_when_the_keys_are_missing() {
    // A configured policy with no keys is a misconfiguration and must look like
    // one. Falling back to password login would let an operator believe a
    // control is on while every client quietly bypasses it.
    let (db, org_id, tenant_id, _user_id) = setup_db("nokeys").await;
    set_opaque_mode(&db, org_id, OpaqueMode::Optional).await;
    let auth = AuthConfig {
        opaque_session_key: None,
        opaque_setup_key: None,
        ..test_auth_config()
    };
    let app = test_app!(db, auth);

    let (status, _, _, _, _) = opaque_login(&app, org_id, tenant_id, USERNAME, password()).await;
    assert_eq!(status, 500, "misconfiguration must not degrade silently");
}

#[actix_web::test]
async fn half_configured_keys_are_treated_as_no_keys_at_all() {
    // One key without the other can either seal an exchange it cannot key, or
    // key a tenant it cannot seal a session for. Neither half is useful alone.
    let (db, org_id, tenant_id, _user_id) = setup_db("halfkeys").await;
    set_opaque_mode(&db, org_id, OpaqueMode::Optional).await;
    let auth = AuthConfig {
        opaque_session_key: Some(*keys().0),
        opaque_setup_key: None,
        ..test_auth_config()
    };
    let app = test_app!(db, auth);

    let (status, _, _, _, _) = opaque_login(&app, org_id, tenant_id, USERNAME, password()).await;
    assert_eq!(status, 500);
}

// -----------------------------------------------------------------------
// The tenant's mode travels with the KE2
// -----------------------------------------------------------------------
//
// A client that has no record — which is every client of a tenant the moment
// an operator turns OPAQUE on — cannot open the envelope, and the server
// deliberately makes that indistinguishable from a wrong password so this
// endpoint cannot enumerate who is enrolled. Under `optional` the password
// endpoint is still live and is the right next thing to try; under `required`
// it is not, and an honest client must send no plaintext at all. `mode` is
// what tells the two apart.

#[actix_web::test]
async fn login_start_reports_the_tenants_mode() {
    let (db, org_id, tenant_id, _user_id, app) = enrolled_app!("modeopt");

    let (status, body, _, _, _) =
        opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;
    assert_eq!(status, 200);
    assert_eq!(body["mode"], "optional");

    set_opaque_mode(&db, org_id, OpaqueMode::Required).await;
    let (status, body, _, _, _) =
        opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;
    assert_eq!(status, 200);
    assert_eq!(body["mode"], "required");
}

#[actix_web::test]
async fn the_reported_mode_is_the_same_for_an_unknown_identity() {
    // It is a property of the tenant, not of whether this identity has a
    // record. A `mode` that differed between the real and decoy branches would
    // be the enumeration oracle the decoy exists to prevent.
    let (_db, org_id, tenant_id, _user_id, app) = enrolled_app!("modedecoy");

    let (_, known, _, _, _) =
        opaque_login(&app, org_id, tenant_id, USERNAME, wrong_password()).await;
    let (_, unknown, _, _, _) =
        opaque_login(&app, org_id, tenant_id, "nobody-at-all", wrong_password()).await;

    assert_eq!(known["mode"], unknown["mode"]);
    assert_eq!(known["mode"], "optional");
}

// ---------------------------------------------------------------------------
// Signing in by slug, the way a browser does
// ---------------------------------------------------------------------------
//
// Every test above names the workspace with raw UUIDs, which no human ever
// types. The login form collects slugs, and the two login paths must resolve
// them identically — `/auth/opaque/login/start` failing on a workspace that
// `/auth/login` accepts is invisible to a UUID-driven test and fatal to a
// browser, because the probe then answers `401` instead of the `404` the
// client falls back from.

/// A tenant user signs in by naming the organization and the tenant, through
/// the whole probe-then-fall-back sequence the login page performs.
#[actix_rt::test]
async fn a_tenant_user_signs_in_by_slug_under_both_modes() {
    let (db, org_id, tenant_id, _user_id) = setup_db("slugin").await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let peer: SocketAddr = TEST_PEER.parse().unwrap();

    // --- `disabled`: the probe must report the policy, not fail on the
    // workspace, or the password login that follows it never happens.
    let (_state, ke1) = ClientLoginState::start(password()).unwrap();
    let req = test::TestRequest::post()
        .peer_addr(peer)
        .uri("/api/v1/auth/opaque/login/start")
        .set_json(serde_json::json!({
            "org_slug": "slugin-org",
            "tenant_slug": "slugin-tenant",
            "username_or_email": USERNAME,
            "ke1": ke1,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        404,
        "OPAQUE disabled must read as disabled when the workspace is named by slug"
    );

    let req = test::TestRequest::post()
        .peer_addr(peer)
        .uri("/api/v1/auth/login")
        .set_json(serde_json::json!({
            "org_slug": "slugin-org",
            "tenant_slug": "slugin-tenant",
            "username_or_email": USERNAME,
            "password": password(),
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "a tenant user must sign in with password after the probe falls back"
    );

    // --- `required`: the same slugs must carry a full exchange.
    set_opaque_mode(&db, org_id, OpaqueMode::Optional).await;
    let (access, csrf) = password_login(&app, org_id, tenant_id, password())
        .await
        .expect("password login while enrolling");
    assert_eq!(
        enroll_via_password_change(
            &app,
            org_id,
            tenant_id,
            &access,
            &csrf,
            password(),
            new_password(),
        )
        .await,
        204,
        "enrolment must succeed"
    );
    set_opaque_mode(&db, org_id, OpaqueMode::Required).await;

    let (state, ke1) = ClientLoginState::start(new_password()).unwrap();
    let req = test::TestRequest::post()
        .peer_addr(peer)
        .uri("/api/v1/auth/opaque/login/start")
        .set_json(serde_json::json!({
            "org_slug": "slugin-org",
            "tenant_slug": "slugin-tenant",
            "username_or_email": USERNAME,
            "ke1": ke1,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let start_status = resp.status().as_u16();
    let started: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(start_status, 200, "started = {started}");

    let ksf = ksf_from_response(&started);
    let finished = state
        .finish(new_password(), started["ke2"].as_str().unwrap(), &ksf)
        .expect("the record enrolled by slug must open by slug");

    let req = test::TestRequest::post()
        .peer_addr(peer)
        .uri("/api/v1/auth/opaque/login/finish")
        .set_json(serde_json::json!({
            "opaque_session": started["opaque_session"].as_str().unwrap(),
            "ke3": finished.ke3,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "a tenant user must authenticate through OPAQUE naming slugs"
    );
}

/// A tenant user who omits the tenant is refused, and refused the same way on
/// both paths.
///
/// Omitting it means "sign in at organization level", and this organization has
/// no organization scope at all — but even where one exists, a tenant user is
/// simply not in it. Either way the answer must be the ordinary
/// enumeration-safe `401`, identical to a wrong password: a tenant user must
/// name their tenant, and learns nothing by failing to.
#[actix_rt::test]
async fn a_tenant_user_omitting_the_tenant_is_refused_identically_on_both_paths() {
    let (db, org_id, _tenant_id, _user_id) = setup_db("notenant").await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let peer: SocketAddr = TEST_PEER.parse().unwrap();
    set_opaque_mode(&db, org_id, OpaqueMode::Required).await;

    let (_state, ke1) = ClientLoginState::start(password()).unwrap();
    let req = test::TestRequest::post()
        .peer_addr(peer)
        .uri("/api/v1/auth/opaque/login/start")
        .set_json(serde_json::json!({
            "org_slug": "notenant-org",
            "username_or_email": USERNAME,
            "ke1": ke1,
        }))
        .to_request();
    let opaque_status = test::call_service(&app, req).await.status().as_u16();

    let req = test::TestRequest::post()
        .peer_addr(peer)
        .uri("/api/v1/auth/login")
        .set_json(serde_json::json!({
            "org_slug": "notenant-org",
            "username_or_email": USERNAME,
            "password": password(),
        }))
        .to_request();
    let password_status = test::call_service(&app, req).await.status().as_u16();

    assert_eq!(opaque_status, 401);
    assert_eq!(
        opaque_status, password_status,
        "the two login paths must refuse an unreachable workspace alike"
    );
}

// -----------------------------------------------------------------------
// N7 / SA-06: a password write retires the record that verifies the old one
// -----------------------------------------------------------------------

/// Mint a reset token directly (mail delivery is not wired in tests) and
/// redeem it at `POST /auth/reset/confirm`, optionally with an `opaque` record.
async fn confirm_reset(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    db: &Surreal<TestDb>,
    tenant_id: Uuid,
    user_id: Uuid,
    new_password: &str,
    opaque: Option<serde_json::Value>,
) -> u16 {
    let raw = generate_refresh_token();
    SurrealPasswordResetTokenRepository::new(db.clone())
        .create(CreatePasswordResetToken {
            tenant_id,
            user_id,
            token_hash: hash_refresh_token(&raw),
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
        })
        .await
        .unwrap();
    let mut body = serde_json::json!({
        "tenant_id": tenant_id,
        "token": raw,
        "new_password": new_password,
    });
    if let Some(o) = opaque {
        body["opaque"] = o;
    }
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/reset/confirm")
        .set_json(body)
        .to_request();
    test::call_service(app, req).await.status().as_u16()
}

async fn record_exists(db: &Surreal<TestDb>, tenant_id: Uuid, user_id: Uuid) -> bool {
    SurrealOpaqueCredentialRepository::new(db.clone())
        .get_by_user(tenant_id, user_id)
        .await
        .is_ok()
}

#[actix_web::test]
async fn n7_a_reset_without_a_record_retires_the_old_opaque_record() {
    // `enrolled_app!` leaves the account on `new_password()` with a record.
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("n7-reset");
    assert!(record_exists(&db, tenant_id, user_id).await);

    let status = confirm_reset(&app, &db, tenant_id, user_id, reset_password(), None).await;
    assert_eq!(status, 200, "optional mode accepts a reset with no record");

    // The OPAQUE endpoint must no longer answer to the pre-reset password.
    let (_, _, finish, _, cookies) =
        opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;
    assert_ne!(
        finish, 200,
        "the pre-reset password must not sign in over OPAQUE"
    );
    assert!(
        !cookies.iter().any(|c| c.name() == "axiam_access"),
        "no session may be issued for the pre-reset password"
    );
    assert!(
        !record_exists(&db, tenant_id, user_id).await,
        "the stale record must be gone"
    );

    // Controls: the password path agrees.
    assert!(
        password_login(&app, org_id, tenant_id, new_password())
            .await
            .is_none(),
        "the old password must not work over the password endpoint"
    );
    assert!(
        password_login(&app, org_id, tenant_id, reset_password())
            .await
            .is_some(),
        "the new password works over the password endpoint"
    );
}

/// `login/start` for `password`, then the client's `KE3`, held back: the
/// attacker's "login always in flight" (S-1). Returns the pieces `finish_held`
/// sends.
async fn start_and_hold(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    org_id: Uuid,
    tenant_id: Uuid,
    password: &str,
) -> (String, String) {
    let (state, ke1) = ClientLoginState::start(password).unwrap();
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/opaque/login/start")
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "username_or_email": USERNAME,
            "ke1": ke1,
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert_eq!(resp.status().as_u16(), 200, "login/start");
    let started: serde_json::Value = test::read_body_json(resp).await;
    let ksf = ksf_from_response(&started);
    let finished = state
        .finish(password, started["ke2"].as_str().unwrap(), &ksf)
        .expect("the client opens KE2 with the right password");
    (
        started["opaque_session"].as_str().unwrap().to_string(),
        finished.ke3,
    )
}

async fn finish_held(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    held: &(String, String),
) -> (u16, bool) {
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/opaque/login/finish")
        .set_json(serde_json::json!({ "opaque_session": held.0, "ke3": held.1 }))
        .to_request();
    let resp = test::call_service(app, req).await;
    let status = resp.status().as_u16();
    let session = resp
        .response()
        .cookies_0_18()
        .any(|c| c.name() == "axiam_access");
    (status, session)
}

/// S-1 (SA-06 / N7): a login started before a reset must not finish after it.
#[actix_web::test]
async fn s1_a_login_in_flight_across_a_reset_is_refused() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("s1-inflight");

    // Control: a login that is not interrupted finishes.
    let held = start_and_hold(&app, org_id, tenant_id, new_password()).await;
    assert_eq!(finish_held(&app, &held).await, (200, true), "control");

    // The attacker, holding the old password, has an exchange in flight...
    let held = start_and_hold(&app, org_id, tenant_id, new_password()).await;
    // ...the victim resets (with no new record, so the old one is retired)...
    let status = confirm_reset(&app, &db, tenant_id, user_id, reset_password(), None).await;
    assert_eq!(status, 200);
    // ...and the pending exchange must not mint a session the reset never saw.
    let (finish, session) = finish_held(&app, &held).await;
    assert_eq!(
        finish, 401,
        "the in-flight login must be refused after a reset"
    );
    assert!(!session, "no session cookie may be issued");

    // A login started after the reset is unaffected (password path agrees).
    assert!(
        password_login(&app, org_id, tenant_id, reset_password())
            .await
            .is_some()
    );
}

/// SR3-1: an exchange built from the record a reset then replaces must not
/// finish, even when the epoch the reset stamped is *older* than the exchange's
/// issue time — the state the race between the record read and the reset's
/// commit leaves behind, which the timestamp comparison alone accepts. The
/// credential version sealed into the exchange is what refuses it.
#[actix_web::test]
async fn sr3_1_an_exchange_built_from_the_replaced_record_is_refused() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("sr3-1-inflight");

    let held = start_and_hold(&app, org_id, tenant_id, new_password()).await;
    let status = confirm_reset(&app, &db, tenant_id, user_id, reset_password(), None).await;
    assert_eq!(status, 200);
    // Put the epoch before the exchange's issue time.
    db.query("UPDATE type::record('user', $id) SET credential_changed_at = time::now() - 1h")
        .bind(("id", user_id.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();

    let (finish, session) = finish_held(&app, &held).await;
    assert_eq!(
        finish, 401,
        "an exchange built from the replaced record must be refused"
    );
    assert!(!session, "no session cookie may be issued");
}

/// #873: a login of the current credential version is judged by the version
/// alone. With the epoch moved an hour ahead of the sealed `issued_at` (a
/// replica whose clock trails the datastore's) and the version NOT bumped, the
/// old `||` rule refused it; the shared rule accepts it.
#[actix_web::test]
async fn qr22_2_a_current_version_login_is_accepted_when_the_epoch_is_ahead_of_issued_at() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("qr22-2-skew");

    let held = start_and_hold(&app, org_id, tenant_id, new_password()).await;
    db.query("UPDATE type::record('user', $id) SET credential_changed_at = time::now() + 1h")
        .bind(("id", user_id.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();

    let (finish, session) = finish_held(&app, &held).await;
    assert_eq!(
        finish, 200,
        "a sealed login of the current version is not refused for its timestamp"
    );
    assert!(session, "the session cookie is issued");
}

/// S-1 control: enrolment wrote a record and so stamped the credential epoch;
/// a login started after it is not refused.
#[actix_web::test]
async fn s1_a_login_started_after_the_last_credential_write_finishes() {
    let (_db, org_id, tenant_id, _user_id, app) = enrolled_app!("s1-fresh");
    let held = start_and_hold(&app, org_id, tenant_id, new_password()).await;
    assert_eq!(finish_held(&app, &held).await, (200, true));
}

#[actix_web::test]
async fn n7_a_change_without_a_record_retires_the_old_opaque_record() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("n7-change");
    assert!(record_exists(&db, tenant_id, user_id).await);

    // Self-service change to a new password, sending no `opaque` field.
    let (access, csrf) = password_login(&app, org_id, tenant_id, new_password())
        .await
        .expect("password login with the current password");
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/password/change")
        .cookie_0_18(actix_web::cookie_0_18::Cookie::new("axiam_access", access))
        .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
            "axiam_csrf",
            csrf.clone(),
        ))
        .insert_header(("X-CSRF-Token", csrf))
        .set_json(serde_json::json!({
            "current_password": new_password(),
            "new_password": reset_password(),
        }))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 204);

    let (_, _, finish, _, cookies) =
        opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;
    assert_ne!(
        finish, 200,
        "the pre-change password must not sign in over OPAQUE"
    );
    assert!(!cookies.iter().any(|c| c.name() == "axiam_access"));
    assert!(
        !record_exists(&db, tenant_id, user_id).await,
        "the stale record must be gone"
    );
    assert!(
        password_login(&app, org_id, tenant_id, reset_password())
            .await
            .is_some(),
        "the new password works over the password endpoint"
    );
}

#[actix_web::test]
async fn n7_control_a_reset_with_a_new_record_keeps_it() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("n7-reset-ctl");
    let enrollment = build_enrollment(&app, org_id, tenant_id, reset_password())
        .await
        .expect("register/start");

    let status = confirm_reset(
        &app,
        &db,
        tenant_id,
        user_id,
        reset_password(),
        Some(enrollment),
    )
    .await;
    assert_eq!(status, 200);

    assert!(record_exists(&db, tenant_id, user_id).await);
    let (_, _, finish, _, _) =
        opaque_login(&app, org_id, tenant_id, USERNAME, reset_password()).await;
    assert_eq!(finish, 200, "OPAQUE login with the new password works");
    let (_, _, old_finish, _, _) =
        opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;
    assert_ne!(
        old_finish, 200,
        "the old password no longer works over OPAQUE"
    );
    assert!(
        password_login(&app, org_id, tenant_id, reset_password())
            .await
            .is_some()
    );
}

/// H-134: with OPAQUE `required`, a first password by reset mail writes the
/// record and the hash together, or neither: a link to an OpenID Connect
/// provider stops the redemption before both.
#[actix_web::test]
async fn h134_a_first_password_under_required_writes_record_and_hash_or_neither() {
    for (protocol, qualifies) in [("OAuth2", true), ("OidcConnect", false)] {
        let slug = if qualifies {
            "h134-oauth2"
        } else {
            "h134-oidc"
        };
        let (db, org_id, tenant_id, user_id) = setup_db(slug).await;
        set_opaque_mode(&db, org_id, OpaqueMode::Required).await;
        let app = test_app!(db, test_auth_config());
        db.query(
            "CREATE type::record('federation_config', $config) CONTENT {
                 tenant_id: $tenant, provider: 'P', protocol: $protocol,
                 client_id: 'c', client_secret: '', enabled: true };
             CREATE federation_link CONTENT {
                 tenant_id: $tenant, user_id: $user, federation_config_id: $config,
                 external_subject: 's' };
             UPDATE type::record('user', $user) SET email_verified_at = time::now()",
        )
        .bind(("config", Uuid::new_v4().to_string()))
        .bind(("tenant", tenant_id.to_string()))
        .bind(("user", user_id.to_string()))
        .bind(("protocol", protocol))
        .await
        .unwrap()
        .check()
        .unwrap();
        let hash = || async {
            SurrealUserRepository::new(db.clone())
                .get_by_id(tenant_id, user_id)
                .await
                .unwrap()
                .password_hash
        };
        let before = hash().await;
        let enrollment = build_enrollment(&app, org_id, tenant_id, reset_password())
            .await
            .expect("register/start");

        let status = confirm_reset(
            &app,
            &db,
            tenant_id,
            user_id,
            reset_password(),
            Some(enrollment),
        )
        .await;

        assert_eq!(status, if qualifies { 200 } else { 400 }, "{protocol}");
        assert_eq!(record_exists(&db, tenant_id, user_id).await, qualifies);
        assert_eq!(hash().await != before, qualifies);
    }
}

#[actix_web::test]
async fn n7_control_a_change_with_a_new_record_keeps_it() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("n7-change-ctl");
    let (access, csrf) = password_login(&app, org_id, tenant_id, new_password())
        .await
        .unwrap();
    let status = enroll_via_password_change(
        &app,
        org_id,
        tenant_id,
        &access,
        &csrf,
        new_password(),
        reset_password(),
    )
    .await;
    assert_eq!(status, 204);

    assert!(record_exists(&db, tenant_id, user_id).await);
    let (_, _, finish, _, _) =
        opaque_login(&app, org_id, tenant_id, USERNAME, reset_password()).await;
    assert_eq!(finish, 200);
    assert!(
        password_login(&app, org_id, tenant_id, reset_password())
            .await
            .is_some()
    );
}

/// The mail queue: records what is published.
#[derive(Clone, Default)]
struct RecordingMail(Arc<std::sync::Mutex<Vec<axiam_core::models::mail::OutboundMailMessage>>>);

impl axiam_core::repository::MailPublisher for RecordingMail {
    async fn publish(
        &self,
        msg: axiam_core::models::mail::OutboundMailMessage,
    ) -> axiam_core::error::AxiamResult<()> {
        self.0.lock().unwrap().push(msg);
        Ok(())
    }
}

/// PWD-NOTICE: a change that writes the hash and the OPAQUE record is one
/// change, and its owner gets one mail.
#[actix_web::test]
async fn a_change_with_a_record_is_mailed_once() {
    let (db, org_id, tenant_id, user_id) = setup_db("pwd-notice").await;
    set_opaque_mode(&db, org_id, OpaqueMode::Optional).await;
    SurrealUserRepository::new(db.clone())
        .update(
            tenant_id,
            user_id,
            UpdateUser {
                email_verified_at: Some(Some(chrono::Utc::now())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let auth = test_auth_config();
    let mail = RecordingMail::default();
    let mut state = AppState::for_test(db.clone(), auth.clone());
    state.mail.mail_outbound_publisher = Arc::new(mail.clone());
    let app = test_app!(db, auth, state);
    let (access, csrf) = password_login(&app, org_id, tenant_id, password())
        .await
        .unwrap();
    let status = enroll_via_password_change(
        &app,
        org_id,
        tenant_id,
        &access,
        &csrf,
        password(),
        new_password(),
    )
    .await;
    assert_eq!(status, 204);
    assert!(record_exists(&db, tenant_id, user_id).await);

    let sent = mail.0.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].mail_type,
        axiam_core::models::mail::MailType::PasswordChanged
    );
}

/// SA-13 (N16, D-3): an OPAQUE sign-in to a suspended tenant issues no session,
/// whatever the exchange proves, and the refusal carries `tenant_suspended`.
/// Un-suspending restores it.
#[actix_web::test]
async fn an_opaque_sign_in_to_a_suspended_tenant_is_refused() {
    use axiam_core::models::tenant::{TenantStatus, UpdateTenant};

    let (db, org_id, tenant_id, _user_id, app) = enrolled_app!("suspended");
    let tenants = SurrealTenantRepository::new(db.clone());
    let set_status = |status| UpdateTenant {
        status: Some(status),
        ..Default::default()
    };
    tenants
        .update(tenant_id, set_status(TenantStatus::Suspended))
        .await
        .unwrap();

    let (start_status, started, finish_status, finished, cookies) =
        opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;
    assert!(
        !cookies.iter().any(|c| c.name() == "axiam_access"),
        "no session for a suspended tenant: start {start_status} {started}, \
         finish {finish_status} {finished}"
    );
    let refusal = if start_status == 200 {
        (finish_status, finished)
    } else {
        (start_status, started)
    };
    assert_eq!(refusal.0, 403, "refusal: {}", refusal.1);
    assert_eq!(
        refusal.1["error"], "tenant_suspended",
        "refusal: {}",
        refusal.1
    );

    tenants
        .update(tenant_id, set_status(TenantStatus::Active))
        .await
        .unwrap();
    let (_, _, status, _, _) =
        opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;
    assert_eq!(status, 200, "un-suspending restores OPAQUE sign-in");
}

// -----------------------------------------------------------------------
// N5 (SB-10): `login/start` is the guess, so it is what lockout meters
// -----------------------------------------------------------------------
//
// In OPAQUE the client learns whether a password is right from `KE2` alone:
// the envelope opens only under the right one. A guesser therefore never needs
// `login/finish`, and accounting that lives only on the `KE3` path meters
// nothing it does. These tests play that guesser: `login/start`, open (or fail
// to open) the envelope client-side, never send `KE3`. Each request comes from
// a different address, as a guesser spreading over addresses would, so the
// per-IP limiter is not what is being observed.

/// Lower the organization's lockout threshold to `threshold`, keeping OPAQUE
/// `optional` and the cheap KSF of [`set_opaque_mode`].
async fn set_lockout_threshold(db: &Surreal<TestDb>, org_id: Uuid, threshold: u32) {
    let mut defaults = system_defaults();
    defaults.opaque_mode = OpaqueMode::Optional;
    defaults.opaque_suite = OpaqueSuite::Ristretto255Sha512;
    defaults.opaque_ksf = OpaqueKsf::Argon2id;
    defaults.max_failed_login_attempts = threshold;
    SurrealSettingsRepository::new(db.clone())
        .set_org_settings(org_id, defaults)
        .await
        .unwrap();
}

/// A distinct client address per call, so no per-IP budget is shared.
fn peer(n: u32) -> SocketAddr {
    SocketAddr::from(([10, 77, (n >> 8) as u8, n as u8], 40_000))
}

/// `login/start` for `identity` with `password`, then the client's own check
/// of `KE2`. Never sends `KE3`. Returns the start body and whether the
/// envelope opened — that is, whether the guess was confirmed.
async fn guess_at_start(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    org_id: Uuid,
    tenant_id: Uuid,
    identity: &str,
    password: &str,
    from: SocketAddr,
) -> (serde_json::Value, bool) {
    let (state, ke1) = ClientLoginState::start(password).unwrap();
    let req = test::TestRequest::post()
        .peer_addr(from)
        .uri("/api/v1/auth/opaque/login/start")
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "username_or_email": identity,
            "ke1": ke1,
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "login/start answers every name"
    );
    let started: serde_json::Value = test::read_body_json(resp).await;
    let ksf = ksf_from_response(&started);
    let opened = state
        .finish(password, started["ke2"].as_str().unwrap(), &ksf)
        .is_ok();
    (started, opened)
}

async fn load_user(
    db: &Surreal<TestDb>,
    tenant_id: Uuid,
    user_id: Uuid,
) -> axiam_core::models::user::User {
    SurrealUserRepository::new(db.clone())
        .get_by_id(tenant_id, user_id)
        .await
        .unwrap()
}

/// The report's local validation: a loop of abandoned `login/start` guesses
/// must accrue toward lockout and lock the account at the threshold.
#[actix_web::test]
async fn n5_abandoned_login_starts_accrue_toward_lockout() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("n5-loop");
    set_lockout_threshold(&db, org_id, 3).await;

    for n in 0..10 {
        let (_, opened) =
            guess_at_start(&app, org_id, tenant_id, USERNAME, wrong_password(), peer(n)).await;
        assert!(!opened, "a wrong password never opens the envelope");
    }

    let user = load_user(&db, tenant_id, user_id).await;
    assert!(
        user.failed_login_attempts >= 3,
        "every login/start against a real record is a password guess the \
         client decides from KE2 alone; ten of them must count, got \
         failed_login_attempts = {}",
        user.failed_login_attempts
    );
    assert!(
        axiam_auth::lockout::is_locked_out(&user),
        "the account must be locked after the threshold of guesses; \
         locked_until = {:?}",
        user.locked_until
    );
}

/// S2 review N3: an account marked as having no password of its own that signs
/// in with one, over OPAQUE as over the password endpoint, is counted from then
/// on.
#[actix_web::test]
async fn an_opaque_sign_in_ends_the_no_own_password_mark() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("n3-marked");
    set_lockout_threshold(&db, org_id, 3).await;
    db.query(
        "UPDATE type::record('user', $id) SET federation_provisioned_at = time::now(), \
         credential_changed_at = NONE",
    )
    .bind(("id", user_id.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();
    let guess = async |from: u32| {
        for n in from..from + 4 {
            guess_at_start(&app, org_id, tenant_id, USERNAME, wrong_password(), peer(n)).await;
        }
        axiam_auth::lockout::is_locked_out(&load_user(&db, tenant_id, user_id).await)
    };
    assert!(!guess(0).await, "marked: not counted");

    let (_, _, status, _, _) =
        opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;
    assert_eq!(status, 200);
    assert!(guess(10).await, "counted since the password signed in");
}

/// The report's second half: a locked account must not be served the record
/// that lets the right password be recognised, and what it is served must look
/// like what an unknown name is served (RFC 9807 §10.9).
#[actix_web::test]
async fn n5_a_locked_account_is_served_an_indistinguishable_fake_record() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("n5-locked");
    set_lockout_threshold(&db, org_id, 3).await;

    // Lock the account the way the code before N5 already metered: three full
    // exchanges with a wrong password and a junk KE3.
    for _ in 0..3 {
        let (_, _, status, _, _) =
            opaque_login(&app, org_id, tenant_id, USERNAME, wrong_password()).await;
        assert_eq!(status, 401);
    }
    assert!(
        axiam_auth::lockout::is_locked_out(&load_user(&db, tenant_id, user_id).await),
        "precondition: three failures at threshold three lock the account"
    );
    let attempts_when_locked = load_user(&db, tenant_id, user_id)
        .await
        .failed_login_attempts;

    // The right password, against the locked account.
    let (locked, opened) =
        guess_at_start(&app, org_id, tenant_id, USERNAME, new_password(), peer(500)).await;
    assert!(
        !opened,
        "a locked account must not be served its real record: the right \
         password opened KE2, so lockout is no brake on guessing"
    );

    // Same shape as the decoy an unknown name gets.
    let (unknown, _) = guess_at_start(
        &app,
        org_id,
        tenant_id,
        "nobody-at-all",
        new_password(),
        peer(501),
    )
    .await;
    assert_eq!(
        locked.as_object().unwrap().keys().collect::<Vec<_>>(),
        unknown.as_object().unwrap().keys().collect::<Vec<_>>()
    );
    assert_eq!(
        locked["ke2"].as_str().unwrap().len(),
        unknown["ke2"].as_str().unwrap().len()
    );
    for field in [
        "suite",
        "ksf",
        "memory_kib",
        "iterations",
        "parallelism",
        "mode",
    ] {
        assert_eq!(locked[field], unknown[field], "{field}");
    }

    // A start against a locked account is answered, not counted: it is not a
    // guess anybody can evaluate, and counting it would let anyone extend a
    // lock forever by asking.
    assert_eq!(
        load_user(&db, tenant_id, user_id)
            .await
            .failed_login_attempts,
        attempts_when_locked,
        "a start served the fake record must not move the counter"
    );
}

/// One exchange is one guess: charged at the start, not charged again by the
/// junk `KE3` that follows it.
#[actix_web::test]
async fn n5_one_failed_exchange_is_one_attempt() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("n5-once");

    let (_, _, status, _, _) =
        opaque_login(&app, org_id, tenant_id, USERNAME, wrong_password()).await;
    assert_eq!(status, 401);
    assert_eq!(
        load_user(&db, tenant_id, user_id)
            .await
            .failed_login_attempts,
        1,
        "a wrong-password exchange costs exactly one attempt"
    );
}

/// The right password costs nothing — including on the attempt that reaches
/// the threshold, which `/auth/login` also lets through.
#[actix_web::test]
async fn n5_a_right_password_at_the_threshold_still_signs_in() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("n5-threshold");
    set_lockout_threshold(&db, org_id, 3).await;

    for n in 0..2 {
        let (_, opened) =
            guess_at_start(&app, org_id, tenant_id, USERNAME, wrong_password(), peer(n)).await;
        assert!(!opened);
    }
    assert_eq!(
        load_user(&db, tenant_id, user_id)
            .await
            .failed_login_attempts,
        2
    );

    let (_, _, status, body, _) =
        opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;
    assert_eq!(
        status, 200,
        "the third attempt is the right password: {body}"
    );
    let user = load_user(&db, tenant_id, user_id).await;
    assert_eq!(
        user.failed_login_attempts, 0,
        "a sign-in clears the counter"
    );
    assert!(!axiam_auth::lockout::is_locked_out(&user));
}

/// The lockouts a repository reports.
#[derive(Default)]
struct Lockouts(Mutex<Vec<AccountLockout>>);

impl AccountLockoutSink for Lockouts {
    fn locked_out(&self, lockout: AccountLockout) {
        self.0.lock().unwrap().push(lockout);
    }
}

/// The audit rows that `reported` leads to, once the exchange can no longer be
/// finished.
async fn recorded_lockouts(
    db: &Surreal<TestDb>,
    tenant_id: Uuid,
    reported: AccountLockout,
) -> usize {
    let audit = SurrealAuditLogRepository::new(db.clone());
    AccountLockoutAudit::new(
        audit.clone(),
        SurrealUserRepository::new(db.clone()),
        Duration::ZERO,
    )
    .locked_out(reported);
    tokio::time::sleep(Duration::from_millis(500)).await;
    audit
        .list(
            tenant_id,
            AuditLogFilter {
                action: Some(AUDIT_LOGIN_ACCOUNT_LOCKED_OUT.into()),
                ..Default::default()
            },
            Pagination::default(),
        )
        .await
        .unwrap()
        .items
        .len()
}

/// Guesses that never send `KE3` lock the account, and the lockout is recorded
/// once. The right password on the attempt that reaches the threshold sets the
/// same lock for a moment and takes it back: that one is not recorded.
#[actix_web::test]
async fn an_opaque_lockout_is_recorded_once_and_a_lock_taken_back_is_not() {
    for right_password_follows in [false, true] {
        let (db, org_id, tenant_id, user_id, _) = enrolled_app!("opaque-lockout");
        set_lockout_threshold(&db, org_id, 3).await;
        let lockouts = Arc::new(Lockouts::default());
        let auth = test_auth_config();
        let mut state = AppState::for_test(db.clone(), auth.clone());
        state.user_repo = state.user_repo.clone().with_lockout_sink(lockouts.clone());
        let app = test_app!(db, auth, state);

        for n in 0..2 {
            guess_at_start(&app, org_id, tenant_id, USERNAME, wrong_password(), peer(n)).await;
        }
        assert!(lockouts.0.lock().unwrap().is_empty());
        if right_password_follows {
            let (_, _, status, _, _) =
                opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;
            assert_eq!(status, 200);
        } else {
            for n in 2..6 {
                guess_at_start(&app, org_id, tenant_id, USERNAME, wrong_password(), peer(n)).await;
            }
        }
        let reported = lockouts.0.lock().unwrap().clone();
        assert_eq!(reported.len(), 1, "the lock was set once");
        assert_eq!(reported[0].user_id, user_id);
        assert!(reported[0].charged_in_advance);
        assert_eq!(
            recorded_lockouts(&db, tenant_id, reported[0].clone()).await,
            usize::from(!right_password_follows),
            "right password follows: {right_password_follows}"
        );
    }
}

/// A lock that has run out does not turn into a permanent one: the next
/// exchange is charged (re-locking, with backoff, as `/auth/login` does), and
/// the right password still signs in.
#[actix_web::test]
async fn n5_after_a_lock_expires_the_right_password_signs_in() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("n5-expired");
    set_lockout_threshold(&db, org_id, 3).await;

    for n in 0..3 {
        guess_at_start(&app, org_id, tenant_id, USERNAME, wrong_password(), peer(n)).await;
    }
    assert!(axiam_auth::lockout::is_locked_out(
        &load_user(&db, tenant_id, user_id).await
    ));

    // Let the lock run out.
    SurrealUserRepository::new(db.clone())
        .update(
            tenant_id,
            user_id,
            UpdateUser {
                locked_until: Some(Some(chrono::Utc::now() - chrono::Duration::seconds(1))),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let (_, _, status, body, _) =
        opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        load_user(&db, tenant_id, user_id)
            .await
            .failed_login_attempts,
        0
    );
}

/// SA-43: for an account with MFA on, the password does not clear the counter
/// — the second factor does. The refund must restore the counter to what it
/// was before the exchange, neither leaving this exchange's charge on it nor
/// zeroing earlier failures.
#[actix_web::test]
async fn n5_a_right_password_with_mfa_on_leaves_the_counter_as_it_was() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("n5-mfa");
    set_lockout_threshold(&db, org_id, 5).await;
    SurrealUserRepository::new(db.clone())
        .update(
            tenant_id,
            user_id,
            UpdateUser {
                mfa_enabled: Some(true),
                failed_login_attempts: Some(2),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let (_, _, status, body, _) =
        opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;
    assert_eq!(status, 202, "an MFA challenge: {body}");
    assert_eq!(
        load_user(&db, tenant_id, user_id)
            .await
            .failed_login_attempts,
        2,
        "the exchange's own charge is refunded; earlier failures stand"
    );
}

/// Guesses sent together at threshold − 1 collect at most one real record:
/// the start whose charge trips the lock is evaluated, every other one sees
/// somebody else's lock and is served the fake.
#[actix_web::test]
async fn n5_a_burst_at_the_threshold_gets_at_most_one_real_record() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("n5-burst");
    set_lockout_threshold(&db, org_id, 3).await;
    for n in 0..2 {
        guess_at_start(&app, org_id, tenant_id, USERNAME, wrong_password(), peer(n)).await;
    }

    let burst = (0..6).map(|n| {
        guess_at_start(
            &app,
            org_id,
            tenant_id,
            USERNAME,
            new_password(),
            peer(100 + n),
        )
    });
    let opened = futures::future::join_all(burst)
        .await
        .into_iter()
        .filter(|(_, opened)| *opened)
        .count();
    assert!(
        opened <= 1,
        "{opened} real records served past the threshold in one burst"
    );
    assert!(axiam_auth::lockout::is_locked_out(
        &load_user(&db, tenant_id, user_id).await
    ));
}

// -----------------------------------------------------------------------
// H-148: what an exchange may take back, and what a password attempt after it
// costs
// -----------------------------------------------------------------------

async fn set_mfa_and_failures(db: &Surreal<TestDb>, tenant_id: Uuid, user_id: Uuid, failed: u32) {
    SurrealUserRepository::new(db.clone())
        .update(
            tenant_id,
            user_id,
            UpdateUser {
                mfa_enabled: Some(true),
                failed_login_attempts: Some(failed),
                locked_until: Some(None),
                ..Default::default()
            },
        )
        .await
        .unwrap();
}

/// One failed attempt from somewhere else: a wrong second factor, or somebody
/// guessing on another path.
async fn fail_elsewhere(db: &Surreal<TestDb>, tenant_id: Uuid, user_id: Uuid) {
    SurrealUserRepository::new(db.clone())
        .increment_failed_logins(tenant_id, user_id, 3, 300, 2.0, 3600)
        .await
        .unwrap();
}

/// H-148: a finished exchange takes its own charge back once. Sent again after
/// a wrong second factor, it used to take that failure back too and lift the
/// lock it had set, so whoever knew the password could guess the second factor
/// without ever being locked out.
#[actix_web::test]
async fn h148_a_repeated_finish_takes_back_no_later_failure() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("h148-replay");
    set_lockout_threshold(&db, org_id, 3).await;
    set_mfa_and_failures(&db, tenant_id, user_id, 2).await;

    let held = start_and_hold(&app, org_id, tenant_id, new_password()).await;
    assert_eq!(finish_held(&app, &held).await.0, 202, "the MFA challenge");
    assert_eq!(
        load_user(&db, tenant_id, user_id)
            .await
            .failed_login_attempts,
        2
    );

    fail_elsewhere(&db, tenant_id, user_id).await;
    assert_eq!(finish_held(&app, &held).await.0, 401);
    let user = load_user(&db, tenant_id, user_id).await;
    assert_eq!(user.failed_login_attempts, 3, "the later failure stands");
    assert!(axiam_auth::lockout::is_locked_out(&user), "and so its lock");
}

/// H-148: the counter reads what the charge left, but the charge is no longer
/// in it: it was cleared, and the failure that stands there is another one.
#[actix_web::test]
async fn h148_a_charge_that_was_cleared_takes_back_nothing() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("h148-cleared");
    set_lockout_threshold(&db, org_id, 3).await;
    set_mfa_and_failures(&db, tenant_id, user_id, 0).await;

    let held = start_and_hold(&app, org_id, tenant_id, new_password()).await;
    set_mfa_and_failures(&db, tenant_id, user_id, 0).await;
    fail_elsewhere(&db, tenant_id, user_id).await;

    assert_eq!(finish_held(&app, &held).await.0, 202);
    assert_eq!(
        load_user(&db, tenant_id, user_id)
            .await
            .failed_login_attempts,
        1,
        "the failure since the reset is not this exchange's"
    );
}

/// `POST /auth/login` as `identity` with a wrong password.
async fn wrong_password_login(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    org_id: Uuid,
    tenant_id: Uuid,
    identity: &str,
    password: &str,
    from: SocketAddr,
) {
    let req = test::TestRequest::post()
        .peer_addr(from)
        .uri("/api/v1/auth/login")
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "username_or_email": identity,
            "password": password,
        }))
        .to_request();
    assert_eq!(test::call_service(app, req).await.status().as_u16(), 401);
}

/// H-148: an exchange and a password sent after it are two guesses, and cost
/// two. The server cannot see whether they were the same password (KE1 is
/// blinded), so if the exchange excused the password attempt, every charge
/// would buy a second, different guess. It costs a person who mistyped two
/// attempts as well; only the client can prove that the two are one.
#[actix_web::test]
async fn h148_an_exchange_does_not_pay_for_a_password_attempt() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("h148-pair");
    set_lockout_threshold(&db, org_id, 4).await;
    for pair in 0..2u32 {
        let first = format!("{}-{pair}", wrong_password());
        let second = format!("{}-{pair}", reset_password());
        let (_, opened) =
            guess_at_start(&app, org_id, tenant_id, USERNAME, &first, peer(pair)).await;
        assert!(!opened);
        let from = peer(50 + pair);
        wrong_password_login(&app, org_id, tenant_id, USERNAME, &second, from).await;
        assert_eq!(
            load_user(&db, tenant_id, user_id)
                .await
                .failed_login_attempts,
            2 * (pair + 1),
            "four different guesses are four attempts"
        );
    }
    assert!(axiam_auth::lockout::is_locked_out(
        &load_user(&db, tenant_id, user_id).await
    ));
}

/// H-148: the same under parallel requests, and one account's exchange does
/// not pay for another's attempt.
#[actix_web::test]
async fn h148_parallel_attempts_and_other_accounts_all_count() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("h148-parallel");
    set_lockout_threshold(&db, org_id, 50).await;
    let other = SurrealUserRepository::new(db.clone())
        .create(CreateUser {
            tenant_id,
            username: "bob".into(),
            email: "bob@example.com".into(),
            password: new_password().into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;

    let (app, db) = (&app, &db);
    let starts = (0..2).map(|n| async move {
        guess_at_start(app, org_id, tenant_id, USERNAME, wrong_password(), peer(n)).await;
    });
    futures::future::join_all(starts).await;
    let logins = (0..6u32).map(|n| async move {
        let name = if n % 2 == 0 { USERNAME } else { "bob" };
        wrong_password_login(app, org_id, tenant_id, name, wrong_password(), peer(60 + n)).await;
    });
    futures::future::join_all(logins).await;

    let failures = async |id| load_user(db, tenant_id, id).await.failed_login_attempts;
    assert_eq!(failures(user_id).await, 5, "two exchanges, three passwords");
    assert_eq!(failures(other).await, 3);
}

// -----------------------------------------------------------------------
// N12 (SB-14): an administrator's delete retires the OPAQUE record, and the
// tombstone cannot be written back to life
// -----------------------------------------------------------------------

/// A second, active account in the same tenant, signed in by password:
/// `(access_cookie, csrf_token)`. `AllowAllAuthzChecker` grants it the
/// administrative permissions the routes below ask for.
async fn administrator(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    db: &Surreal<TestDb>,
    org_id: Uuid,
    tenant_id: Uuid,
) -> (String, String) {
    let users = SurrealUserRepository::new(db.clone());
    let admin = users
        .create(CreateUser {
            tenant_id,
            username: "n12-admin".into(),
            email: "n12-admin@example.com".into(),
            password: password().into(),
            metadata: None,
        })
        .await
        .unwrap();
    users
        .update(
            tenant_id,
            admin.id,
            UpdateUser {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/login")
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "username_or_email": "n12-admin",
            "password": password(),
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(resp.status().is_success(), "the administrator signs in");
    let mut access = None;
    let mut csrf = None;
    for cookie in resp.response().cookies_0_18() {
        match cookie.name() {
            "axiam_access" => access = Some(cookie.value().to_string()),
            "axiam_csrf" => csrf = Some(cookie.value().to_string()),
            _ => {}
        }
    }
    (access.unwrap(), csrf.unwrap())
}

/// An authenticated administrative request with the session's cookies and the
/// double-submit header; returns the status.
async fn admin_call(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    request: test::TestRequest,
    (access, csrf): &(String, String),
) -> u16 {
    let req = request
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
            "axiam_access",
            access.clone(),
        ))
        .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
            "axiam_csrf",
            csrf.clone(),
        ))
        .insert_header(("X-CSRF-Token", csrf.clone()))
        .to_request();
    test::call_service(app, req).await.status().as_u16()
}

/// N12 — `DELETE /api/v1/users/{id}` removes the account's OPAQUE record (a
/// password equivalent), and neither `POST /users/{id}/unlock` nor
/// `PUT /users/{id}` with `status: Active` turns the tombstone back into an
/// account that signs in with the deleted person's password.
///
/// Every part is observed before anything is asserted, so a run on the
/// unfixed code reports all of them at once.
#[actix_web::test]
async fn n12_an_admin_delete_retires_the_opaque_record_and_the_tombstone_stays_dead() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("n12-delete");
    assert!(record_exists(&db, tenant_id, user_id).await, "enrolled");
    let admin = administrator(&app, &db, org_id, tenant_id).await;

    let deleted = admin_call(
        &app,
        test::TestRequest::delete().uri(&format!("/api/v1/users/{user_id}")),
        &admin,
    )
    .await;
    assert_eq!(deleted, 204, "the administrator deletes the account");
    let record_after_delete = record_exists(&db, tenant_id, user_id).await;

    let unlock = admin_call(
        &app,
        test::TestRequest::post().uri(&format!("/api/v1/users/{user_id}/unlock")),
        &admin,
    )
    .await;
    let put_active = admin_call(
        &app,
        test::TestRequest::put()
            .uri(&format!("/api/v1/users/{user_id}"))
            .set_json(serde_json::json!({ "status": "Active" })),
        &admin,
    )
    .await;
    let status_after = SurrealUserRepository::new(db.clone())
        .get_by_id(tenant_id, user_id)
        .await
        .unwrap()
        .status;

    let tombstone = format!("deleted-{user_id}");
    let (_, _, finish, _, cookies) =
        opaque_login(&app, org_id, tenant_id, &tombstone, new_password()).await;
    let signed_in = cookies.iter().any(|c| c.name() == "axiam_access");

    let observed = (
        record_after_delete,
        unlock,
        put_active,
        status_after.clone(),
        finish,
        signed_in,
    );
    eprintln!("n12 observed (record, unlock, put, status, opaque finish, session): {observed:?}");
    assert!(
        !record_after_delete,
        "the OPAQUE record must go with the account"
    );
    assert_eq!(
        unlock, 409,
        "an unlock must not reactivate a deleted account"
    );
    assert_eq!(
        put_active, 409,
        "a status write must not reactivate a deleted account"
    );
    assert_eq!(
        status_after,
        UserStatus::Deleted,
        "the tombstone stays deleted"
    );
    assert_ne!(
        finish, 200,
        "the deleted person's password must not sign in"
    );
    assert!(!signed_in, "no session for a deleted account");
}

/// Wave-4 review of SB-14 (M2 a, b): after `DELETE /api/v1/users/{id}`,
/// neither an administrator's `PUT` that sends no status nor an Art. 17
/// erasure request filed by an administrator (`POST /api/v1/account/delete`,
/// which parks the account `Inactive`) writes the tombstone: both `409`, and a
/// later `PUT status=Active` cannot hop it back through `Inactive`.
#[actix_web::test]
async fn m2_no_admin_write_reaches_a_deleted_account() {
    let (db, org_id, tenant_id, user_id, app) = enrolled_app!("m2-tombstone");
    let admin = administrator(&app, &db, org_id, tenant_id).await;
    let deleted = admin_call(
        &app,
        test::TestRequest::delete().uri(&format!("/api/v1/users/{user_id}")),
        &admin,
    )
    .await;
    assert_eq!(deleted, 204);

    let put_name = admin_call(
        &app,
        test::TestRequest::put()
            .uri(&format!("/api/v1/users/{user_id}"))
            .set_json(serde_json::json!({ "username": "revived" })),
        &admin,
    )
    .await;
    let erasure = admin_call(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/account/delete")
            .set_json(serde_json::json!({ "user_id": user_id })),
        &admin,
    )
    .await;
    let put_active = admin_call(
        &app,
        test::TestRequest::put()
            .uri(&format!("/api/v1/users/{user_id}"))
            .set_json(serde_json::json!({ "status": "Active" })),
        &admin,
    )
    .await;
    let after = SurrealUserRepository::new(db.clone())
        .get_by_id(tenant_id, user_id)
        .await
        .unwrap();
    eprintln!(
        "m2 observed (put name, erasure request, put active, status, username): \
         {put_name}, {erasure}, {put_active}, {:?}, {}",
        after.status, after.username
    );
    assert_eq!(put_name, 409, "a PUT without status onto a tombstone");
    assert_eq!(erasure, 409, "an erasure request for a tombstone");
    assert_eq!(put_active, 409);
    assert_eq!(after.status, UserStatus::Deleted);
    assert_eq!(after.username, format!("deleted-{user_id}"));
}

// -----------------------------------------------------------------------
// U-5: a refused account status answers as a wrong password does
// -----------------------------------------------------------------------

/// An OPAQUE exchange that completes for an account whose status refuses the
/// sign-in is answered exactly as a wrong password's finish is: the same status
/// and body. Anything else is "this password is valid" on the wire.
#[actix_web::test]
async fn u5_an_opaque_sign_in_to_a_refused_status_answers_as_a_wrong_password() {
    // The wrong-password finish: start succeeds, the client cannot open the
    // envelope, a junk KE3 is sent.
    let (wrong_status, wrong_body) = {
        let (_db, org_id, tenant_id, _user_id, app) = enrolled_app!("u5-baseline");
        let (_, _, status, body, cookies) =
            opaque_login(&app, org_id, tenant_id, USERNAME, wrong_password()).await;
        assert_eq!(status, 401, "{body}");
        assert!(cookies.iter().all(|c| c.name() != "axiam_access"));
        (status, body)
    };

    // A fresh account per status: `Deleted` and `Anonymized` cannot be left.
    for (n, status) in [
        UserStatus::Locked,
        UserStatus::Inactive,
        UserStatus::PendingVerification,
        UserStatus::Anonymized,
        UserStatus::Deleted,
    ]
    .into_iter()
    .enumerate()
    {
        let slug = format!("u5-status-{n}");
        // No grace period, so a pending account is refused at once.
        let auth = AuthConfig {
            email_verification_grace_period_hours: 0,
            ..test_auth_config()
        };
        let (db, org_id, tenant_id, user_id, app) = enrolled_app!(slug.as_str(), auth);
        SurrealUserRepository::new(db.clone())
            .update(
                tenant_id,
                user_id,
                UpdateUser {
                    status: Some(status.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let (start_status, started, finish_status, finish_body, cookies) =
            opaque_login(&app, org_id, tenant_id, USERNAME, new_password()).await;
        assert!(
            cookies.iter().all(|c| c.name() != "axiam_access"),
            "{status:?}: no session"
        );
        assert_eq!(
            (finish_status, &finish_body),
            (wrong_status, &wrong_body),
            "{status:?}: the finish of a right password on a refused account must read as a \
             wrong password's (start {start_status}: {started})"
        );
    }
}
