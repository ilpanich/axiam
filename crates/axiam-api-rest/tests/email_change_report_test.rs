//! O-7 (wave-3 review L2 of SB-08 / audit lead N1): when an account's email
//! changes, the OLD address is told, and given a single-use link that locks the
//! account and files a report for its administrators.
//!
//! Pre-fix validation, recorded before the implementation: after a self email
//! change no mail at all reached the old address (0 where 1 was expected) and
//! `POST /api/v1/auth/email-change/report` was refused 403 (no such public
//! route) where a uniform 200 was expected.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_core::error::AxiamResult;
use axiam_core::models::account_lock_report::AccountLockReportStatus;
use axiam_core::models::mail::{MailType, OutboundMailMessage};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::settings::system_defaults;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    AccountLockReportRepository, AuditLogFilter, AuditLogRepository, MailPublisher,
    OrganizationRepository, Pagination, SettingsRepository, TenantRepository, UserRepository,
};
use axiam_db::SurrealAccountLockReportRepository;
use axiam_db::repository::{
    SurrealAuditLogRepository, SurrealOrganizationRepository, SurrealSessionRepository,
    SurrealSettingsRepository, SurrealTenantRepository, SurrealUserRepository,
};
use serde_json::{Value, json};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

const TEST_PEER: &str = "127.0.0.1:12345";
const VICTIM_PASSWORD: &str = "Victim-Initial-Passw0rd-42"; // gitleaks:allow
const ATTACKER_PASSWORD: &str = "Attacker-Chosen-Passw0rd-77"; // gitleaks:allow
const VICTIM_EMAIL: &str = "victim@example.test";
const ATTACKER_EMAIL: &str = "attacker@example.test";

fn test_auth_config() -> AuthConfig {
    let kp =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("ed25519 keypair generation");
    AuthConfig {
        jwt_private_key_pem: kp.serialize_pem(),
        jwt_public_key_pem: kp.public_key_pem(),
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        mfa_encryption_key: Some([42u8; 32]),
        opaque_session_key: None,
        opaque_setup_key: None,
        totp_issuer: "AXIAM-Test".into(),
        webauthn_rp_id: "localhost".into(),
        webauthn_rp_origin: "http://localhost:8090".into(),
        webauthn_rp_name: "AXIAM-Test".into(),
        ..AuthConfig::default()
    }
}

#[derive(Clone, Default)]
struct RecordingPublisher {
    sent: Arc<Mutex<Vec<OutboundMailMessage>>>,
}

impl MailPublisher for RecordingPublisher {
    async fn publish(&self, msg: OutboundMailMessage) -> AxiamResult<()> {
        self.sent.lock().unwrap().push(msg);
        Ok(())
    }
}

struct Fixture {
    db: Surreal<TestDb>,
    org_id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
}

/// One organization, one tenant, one `Active` user whose address is verified
/// unless `verified` is false.
async fn setup(verified: bool) -> Fixture {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Step-up Org".into(),
            slug: "step-up-org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Step-up Tenant".into(),
            slug: "step-up-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();
    SurrealSettingsRepository::new(db.clone())
        .set_org_settings(org.id, system_defaults())
        .await
        .unwrap();

    let user_repo = SurrealUserRepository::new(db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "victim".into(),
            email: VICTIM_EMAIL.into(),
            password: VICTIM_PASSWORD.into(),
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
                email_verified_at: if verified {
                    Some(Some(chrono::Utc::now()))
                } else {
                    None
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();

    Fixture {
        db,
        org_id: org.id,
        tenant_id: tenant.id,
        user_id: user.id,
    }
}

macro_rules! test_app {
    ($db:expr, $auth:expr, $recorder:expr) => {{
        let mut state = AppState::for_test($db.clone(), $auth.clone());
        state.mail.mail_outbound_publisher = Arc::new($recorder.clone());
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new(
                    Arc::new(SurrealSessionRepository::new($db.clone()))
                        as Arc<dyn axiam_api_rest::SessionValidator>,
                ))
                .app_data(web::Data::new(state))
                .app_data(web::Data::new(
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                ))
                .configure(|cfg| {
                    register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())
                }),
        )
        .await
    }};
}

fn peer() -> SocketAddr {
    TEST_PEER.parse().unwrap()
}

fn cookie_value<B>(resp: &actix_web::dev::ServiceResponse<B>, name: &str) -> Option<String> {
    resp.response()
        .cookies_0_18()
        .find(|c: &actix_web::cookie_0_18::Cookie| c.name() == name)
        .map(|c| c.value().to_owned())
}

/// A console session: the access cookie and the CSRF pair.
#[derive(Clone)]
struct Session {
    access: String,
    csrf: String,
}

impl Session {
    fn from_response<B>(resp: &actix_web::dev::ServiceResponse<B>) -> Self {
        Self {
            access: cookie_value(resp, "axiam_access").expect("access cookie"),
            csrf: cookie_value(resp, "axiam_csrf").expect("csrf cookie"),
        }
    }

    fn request(&self, req: test::TestRequest) -> test::TestRequest {
        req.peer_addr(peer())
            .insert_header((
                "Cookie",
                format!("axiam_access={}; axiam_csrf={}", self.access, self.csrf),
            ))
            .insert_header(("X-CSRF-Token", self.csrf.clone()))
    }
}

async fn login<S>(app: &S, f: &Fixture, password: &str) -> actix_web::dev::ServiceResponse
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let req = test::TestRequest::post()
        .peer_addr(peer())
        .uri("/api/v1/auth/login")
        .set_json(json!({
            "tenant_id": f.tenant_id,
            "org_id": f.org_id,
            "username_or_email": "victim",
            "password": password,
        }))
        .to_request();
    test::call_service(app, req).await
}

type Sent = Arc<Mutex<Vec<OutboundMailMessage>>>;

/// The link of the one email-change notice sent so far: (tenant, change, token).
fn notice_link(sent: &Sent) -> (String, String, String) {
    let sent = sent.lock().unwrap();
    let notices: Vec<&OutboundMailMessage> = sent
        .iter()
        .filter(|m| m.mail_type == MailType::EmailChangeNotice)
        .collect();
    assert_eq!(notices.len(), 1, "exactly one email-change notice");
    let url = notices[0].template_context["action_url"].as_str().unwrap();
    let query = url.split_once('?').unwrap().1;
    let param = |name: &str| {
        query
            .split('&')
            .find_map(|kv| kv.strip_prefix(&format!("{name}=")))
            .unwrap()
            .to_owned()
    };
    (param("tenant_id"), param("change_id"), param("token"))
}

fn report_request(tenant_id: &str, change_id: &str, token: &str) -> actix_http::Request {
    test::TestRequest::post()
        .peer_addr(peer())
        .uri("/api/v1/auth/email-change/report")
        .set_json(json!({ "tenant_id": tenant_id, "change_id": change_id, "token": token }))
        .to_request()
}

/// The victim signs in and changes their own address to the attacker's (as a
/// thief holding the session and the password would). Returns the session.
async fn change_own_email<S>(app: &S, f: &Fixture) -> Session
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let resp = login(app, f, VICTIM_PASSWORD).await;
    assert_eq!(resp.status().as_u16(), 200);
    let session = Session::from_response(&resp);
    let resp = test::call_service(
        app,
        session
            .request(test::TestRequest::put().uri(&format!("/api/v1/users/{}", f.user_id)))
            .set_json(json!({ "email": ATTACKER_EMAIL, "current_password": VICTIM_PASSWORD }))
            .to_request(),
    )
    .await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "the email change itself succeeds"
    );
    session
}

async fn audit_count(db: &Surreal<TestDb>, tenant_id: Uuid, action: &str) -> usize {
    SurrealAuditLogRepository::new(db.clone())
        .list(
            tenant_id,
            AuditLogFilter {
                action: Some(action.into()),
                ..Default::default()
            },
            Pagination::default(),
        )
        .await
        .unwrap()
        .items
        .len()
}

fn page() -> Pagination {
    Pagination {
        offset: 0,
        limit: 50,
        search: None,
    }
}

// ---------------------------------------------------------------------------
// The notice
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn the_notice_goes_to_the_old_address_only() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    change_own_email(&app, &f).await;

    let sent = recorder.sent.lock().unwrap().clone();
    let notices: Vec<&OutboundMailMessage> = sent
        .iter()
        .filter(|m| m.mail_type == MailType::EmailChangeNotice)
        .collect();
    assert_eq!(notices.len(), 1, "one notice");
    assert_eq!(notices[0].to_address, VICTIM_EMAIL, "to the OLD address");
    assert_eq!(notices[0].user_id, f.user_id);
    assert_eq!(notices[0].template_context["new_email"], ATTACKER_EMAIL);
    assert!(
        sent.iter()
            .filter(|m| m.to_address == VICTIM_EMAIL)
            .all(|m| m.mail_type == MailType::EmailChangeNotice),
        "the old address receives the notice and nothing else"
    );
    assert!(
        !sent
            .iter()
            .any(|m| m.to_address == ATTACKER_EMAIL && m.mail_type == MailType::EmailChangeNotice),
        "the new address is not sent the notice"
    );
    let (_, change_id, token) = notice_link(&recorder.sent);
    assert_eq!(token.len(), 64, "256-bit link secret");
    let stored = SurrealAccountLockReportRepository::new(f.db.clone())
        .get_notice(f.tenant_id, change_id.parse().unwrap())
        .await
        .unwrap()
        .expect("the change is recorded");
    assert_ne!(stored.token_hash, token, "only the hash is stored");
    assert_eq!(stored.old_email, VICTIM_EMAIL);
    assert_eq!(stored.new_email, ATTACKER_EMAIL);
    let validity = stored.expires_at - stored.created_at;
    assert!(
        validity > chrono::Duration::days(7) - chrono::Duration::minutes(1)
            && validity <= chrono::Duration::days(7),
        "valid for seven days: {validity}"
    );
    assert_eq!(
        audit_count(&f.db, f.tenant_id, "account.email_change_notice_sent").await,
        1
    );
}

#[actix_rt::test]
async fn an_administrators_change_notifies_the_old_address_too() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let admin_session = admin_session(&app, &f).await;

    let resp = test::call_service(
        &app,
        admin_session
            .request(test::TestRequest::put().uri(&format!("/api/v1/users/{}", f.user_id)))
            .set_json(json!({ "email": "set-by-admin@example.test" }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let sent = recorder.sent.lock().unwrap().clone();
    let notice = sent
        .iter()
        .find(|m| m.mail_type == MailType::EmailChangeNotice)
        .expect("an administrator's change is notified as well");
    assert_eq!(notice.to_address, VICTIM_EMAIL);
}

#[actix_rt::test]
async fn an_unverified_previous_address_is_not_given_the_link() {
    // A → B (unverified) → C: B never proved control, so it must not be handed
    // a link that would put the account back on B.
    let f = setup(false).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let admin_session = admin_session(&app, &f).await;
    let resp = test::call_service(
        &app,
        admin_session
            .request(test::TestRequest::put().uri(&format!("/api/v1/users/{}", f.user_id)))
            .set_json(json!({ "email": "elsewhere@example.test" }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    assert!(
        !recorder
            .sent
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.mail_type == MailType::EmailChangeNotice),
        "no notice to an address that was never verified"
    );
}

// ---------------------------------------------------------------------------
// The link
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn get_does_not_lock_and_post_locks_reverts_revokes_and_files_a_report() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let session = change_own_email(&app, &f).await;
    let (tenant, change, token) = notice_link(&recorder.sent);
    let users = SurrealUserRepository::new(f.db.clone());

    // A scanner that fetches the endpoint (or the link) with GET changes
    // nothing: the endpoint acts on POST only.
    let resp = test::call_service(
        &app,
        test::TestRequest::get()
            .peer_addr(peer())
            .uri(&format!(
                "/api/v1/auth/email-change/report?tenant_id={tenant}&change_id={change}&token={token}"
            ))
            .to_request(),
    )
    .await;
    assert_ne!(resp.status().as_u16(), 200, "GET is not an action");
    let still = users.get_by_id(f.tenant_id, f.user_id).await.unwrap();
    assert_eq!(still.status, UserStatus::Active, "GET did not lock");
    assert_eq!(still.email, ATTACKER_EMAIL);

    // The session works before the report.
    let me = |s: &Session| {
        s.request(test::TestRequest::get().uri(&format!("/api/v1/users/{}", f.user_id)))
            .to_request()
    };
    assert_eq!(
        test::call_service(&app, me(&session))
            .await
            .status()
            .as_u16(),
        200
    );

    // An OAuth2 refresh token the thief may hold for the account.
    f.db.query(
        "CREATE oauth2_refresh_token CONTENT { tenant_id: $t, token_hash: 'thief-refresh', \
         client_id: 'some-client', user_id: $u, scopes: [], expires_at: time::now() + 1d }",
    )
    .bind(("t", f.tenant_id.to_string()))
    .bind(("u", f.user_id.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();
    let live_refresh_tokens = || async {
        let rows: Vec<Value> =
            f.db.query("SELECT * FROM oauth2_refresh_token WHERE user_id = $u AND revoked = false")
                .bind(("u", f.user_id.to_string()))
                .await
                .unwrap()
                .take(0)
                .unwrap();
        rows.len()
    };
    assert_eq!(live_refresh_tokens().await, 1);

    let resp = test::call_service(&app, report_request(&tenant, &change, &token)).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body, json!({ "received": true }));

    let locked = users.get_by_id(f.tenant_id, f.user_id).await.unwrap();
    assert_eq!(locked.status, UserStatus::Locked, "the account is locked");
    assert_eq!(locked.email, VICTIM_EMAIL, "the old address is back");
    assert!(locked.email_verified_at.is_some(), "and verified");

    assert_eq!(
        test::call_service(&app, me(&session))
            .await
            .status()
            .as_u16(),
        401,
        "the session (and its access token) is dead"
    );
    let live: Vec<Value> =
        f.db.query("SELECT * FROM session WHERE user_id = $u")
            .bind(("u", f.user_id.to_string()))
            .await
            .unwrap()
            .take(0)
            .unwrap();
    assert!(live.is_empty(), "no session row is left");
    assert_eq!(
        live_refresh_tokens().await,
        0,
        "no OAuth2 refresh token is live"
    );

    let reports = SurrealAccountLockReportRepository::new(f.db.clone())
        .list_reports(f.tenant_id, None, page())
        .await
        .unwrap();
    assert_eq!(reports.total, 1, "a report is filed");
    let report = &reports.items[0];
    assert_eq!(report.user_id, f.user_id);
    assert_eq!(report.change_id.to_string(), change);
    assert_eq!(report.old_email, VICTIM_EMAIL);
    assert_eq!(report.new_email, ATTACKER_EMAIL);
    assert_eq!(report.status, AccountLockReportStatus::Open);

    for action in ["account.email_change_reported", "account.locked"] {
        assert_eq!(audit_count(&f.db, f.tenant_id, action).await, 1, "{action}");
    }
}

#[actix_rt::test]
async fn reuse_expiry_a_wrong_token_and_another_tenant_are_uniform_no_ops() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    change_own_email(&app, &f).await;
    let (tenant, change, token) = notice_link(&recorder.sent);
    let users = SurrealUserRepository::new(f.db.clone());
    let reports = SurrealAccountLockReportRepository::new(f.db.clone());

    let answer = |resp: actix_web::dev::ServiceResponse| async move {
        let status = resp.status().as_u16();
        let body: Value = test::read_body_json(resp).await;
        (status, body)
    };
    let uniform = (200, json!({ "received": true }));

    // A wrong token, an unknown change, another tenant, garbage.
    let wrong = "0".repeat(64);
    let other_tenant = Uuid::new_v4().to_string();
    let unknown_change = Uuid::new_v4().to_string();
    for (t, c, k) in [
        (tenant.as_str(), change.as_str(), wrong.as_str()),
        (tenant.as_str(), unknown_change.as_str(), token.as_str()),
        (other_tenant.as_str(), change.as_str(), token.as_str()),
        (tenant.as_str(), change.as_str(), "x"),
    ] {
        let got = answer(test::call_service(&app, report_request(t, c, k)).await).await;
        assert_eq!(got, uniform);
    }
    assert_eq!(
        users
            .get_by_id(f.tenant_id, f.user_id)
            .await
            .unwrap()
            .status,
        UserStatus::Active,
        "none of those locked anything"
    );
    assert_eq!(
        reports
            .list_reports(f.tenant_id, None, page())
            .await
            .unwrap()
            .total,
        0
    );

    // Expired: the link is past its seven days.
    f.db.query("UPDATE type::record('email_change_notice', $id) SET expires_at = time::now() - 1s")
        .bind(("id", change.clone()))
        .await
        .unwrap()
        .check()
        .unwrap();
    let got =
        answer(test::call_service(&app, report_request(&tenant, &change, &token)).await).await;
    assert_eq!(got, uniform);
    assert_eq!(
        users
            .get_by_id(f.tenant_id, f.user_id)
            .await
            .unwrap()
            .status,
        UserStatus::Active,
        "an expired link locks nothing"
    );

    // Live again, used once, then reused.
    f.db.query("UPDATE type::record('email_change_notice', $id) SET expires_at = time::now() + 1h")
        .bind(("id", change.clone()))
        .await
        .unwrap()
        .check()
        .unwrap();
    let got =
        answer(test::call_service(&app, report_request(&tenant, &change, &token)).await).await;
    assert_eq!(got, uniform);
    assert_eq!(
        users
            .get_by_id(f.tenant_id, f.user_id)
            .await
            .unwrap()
            .status,
        UserStatus::Locked
    );
    let got =
        answer(test::call_service(&app, report_request(&tenant, &change, &token)).await).await;
    assert_eq!(got, uniform, "a second use answers the same");
    assert_eq!(
        reports
            .list_reports(f.tenant_id, None, page())
            .await
            .unwrap()
            .total,
        1,
        "and files nothing more"
    );
}

#[actix_rt::test]
async fn a_locked_user_cannot_sign_in_or_unlock_through_a_password_reset() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    change_own_email(&app, &f).await;
    let (tenant, change, token) = notice_link(&recorder.sent);
    test::call_service(&app, report_request(&tenant, &change, &token)).await;

    let resp = login(&app, &f, VICTIM_PASSWORD).await;
    assert_ne!(
        resp.status().as_u16(),
        200,
        "a locked account cannot sign in"
    );

    // Self-service reset: even when the mail arrives and the reset completes,
    // the account stays locked.
    recorder.sent.lock().unwrap().clear();
    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .peer_addr(peer())
            .uri("/api/v1/auth/reset")
            .set_json(json!({ "tenant_id": f.tenant_id, "email": VICTIM_EMAIL }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let tokens = reset_tokens(&recorder.sent);
    let reset = tokens
        .first()
        .expect("a locked account is still sent a reset mail");
    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .peer_addr(peer())
            .uri("/api/v1/auth/reset/confirm")
            .set_json(json!({
                "tenant_id": f.tenant_id,
                "token": reset,
                "new_password": ATTACKER_PASSWORD,
            }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200, "the reset itself completes");
    let after = SurrealUserRepository::new(f.db.clone())
        .get_by_id(f.tenant_id, f.user_id)
        .await
        .unwrap();
    assert_eq!(after.status, UserStatus::Locked, "a reset does not unlock");
    let resp = login(&app, &f, ATTACKER_PASSWORD).await;
    assert_ne!(
        resp.status().as_u16(),
        200,
        "nor does the new password sign in"
    );
}

fn reset_tokens(sent: &Sent) -> Vec<String> {
    sent.lock()
        .unwrap()
        .iter()
        .filter(|m| m.mail_type == MailType::PasswordReset)
        .map(|m| m.template_context["token"].as_str().unwrap().to_owned())
        .collect()
}

/// A second, active user of the tenant signs in; the AllowAll checker makes
/// them an administrator.
async fn admin_session<S>(app: &S, f: &Fixture) -> Session
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let user_repo = SurrealUserRepository::new(f.db.clone());
    let admin = user_repo
        .create(CreateUser {
            tenant_id: f.tenant_id,
            username: "admin".into(),
            email: "admin@example.test".into(),
            password: VICTIM_PASSWORD.into(),
            metadata: None,
        })
        .await
        .unwrap();
    user_repo
        .update(
            f.tenant_id,
            admin.id,
            UpdateUser {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let resp = test::call_service(
        app,
        test::TestRequest::post()
            .peer_addr(peer())
            .uri("/api/v1/auth/login")
            .set_json(json!({
                "tenant_id": f.tenant_id,
                "org_id": f.org_id,
                "username_or_email": "admin",
                "password": VICTIM_PASSWORD,
            }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    Session::from_response(&resp)
}

// ---------------------------------------------------------------------------
// The reviewer's unlock
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn unlock_resolves_the_report_and_the_user_gets_in_after_the_reset() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    change_own_email(&app, &f).await;
    let (tenant, change, token) = notice_link(&recorder.sent);
    test::call_service(&app, report_request(&tenant, &change, &token)).await;
    let admin = admin_session(&app, &f).await;

    let resp = test::call_service(
        &app,
        admin
            .request(test::TestRequest::get().uri("/api/v1/account-lock-reports?status=open"))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let listed: Value = test::read_body_json(resp).await;
    assert_eq!(listed["total"], 1);
    let report_id = listed["items"][0]["id"].as_str().unwrap().to_owned();
    let resp = test::call_service(
        &app,
        admin
            .request(
                test::TestRequest::get().uri(&format!("/api/v1/account-lock-reports/{report_id}")),
            )
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let detail: Value = test::read_body_json(resp).await;
    assert_eq!(detail["old_email"], VICTIM_EMAIL);
    assert_eq!(detail["new_email"], ATTACKER_EMAIL);
    assert_eq!(detail["status"], "open");

    recorder.sent.lock().unwrap().clear();
    let unlock = || {
        admin
            .request(
                test::TestRequest::post()
                    .uri(&format!("/api/v1/account-lock-reports/{report_id}/unlock")),
            )
            .set_json(json!({ "resolution_note": "confirmed by phone with the owner" }))
            .to_request()
    };
    let resp = test::call_service(&app, unlock()).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["report"]["status"], "resolved");
    assert_eq!(
        body["report"]["resolution_note"],
        "confirmed by phone with the owner"
    );
    assert_eq!(body["account_status"], "Active");
    assert_eq!(body["password_reset_sent"], true);

    let users = SurrealUserRepository::new(f.db.clone());
    assert_eq!(
        users
            .get_by_id(f.tenant_id, f.user_id)
            .await
            .unwrap()
            .status,
        UserStatus::Active
    );
    let resp = login(&app, &f, VICTIM_PASSWORD).await;
    assert_ne!(
        resp.status().as_u16(),
        200,
        "the password the thief may know no longer works"
    );

    // The reset mail goes to the restored, old address.
    let sent = recorder.sent.lock().unwrap().clone();
    let reset = sent
        .iter()
        .find(|m| m.mail_type == MailType::PasswordReset)
        .expect("a reset mail is enqueued");
    assert_eq!(reset.to_address, VICTIM_EMAIL);
    let reset_token = reset.template_context["token"].as_str().unwrap().to_owned();
    let new_password = "Owner-Recovered-Passw0rd-19"; // gitleaks:allow
    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .peer_addr(peer())
            .uri("/api/v1/auth/reset/confirm")
            .set_json(json!({
                "tenant_id": f.tenant_id,
                "token": reset_token,
                "new_password": new_password,
            }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let resp = login(&app, &f, new_password).await;
    assert_eq!(resp.status().as_u16(), 200, "the owner is back in");

    let resp = test::call_service(&app, unlock()).await;
    assert_eq!(
        resp.status().as_u16(),
        409,
        "a resolved report is not resolved again"
    );

    for action in ["account.lock_report_resolved", "account.unlocked"] {
        assert_eq!(audit_count(&f.db, f.tenant_id, action).await, 1, "{action}");
    }
}

// ---------------------------------------------------------------------------
// The reviewer permission, with the real authorization engine
// ---------------------------------------------------------------------------

mod permission {
    use super::*;
    use axiam_api_rest::permissions::PERMISSION_REGISTRY;
    use axiam_auth::token::issue_access_token;
    use axiam_authz::AuthorizationEngine;
    use axiam_core::models::account_lock_report::{CreateEmailChangeNotice, NoticeRedemption};
    use axiam_core::models::role::AssignmentScope;
    use axiam_core::repository::RoleRepository;
    use axiam_db::repository::{
        SurrealGroupRepository, SurrealPermissionRepository, SurrealResourceRepository,
        SurrealRoleRepository, SurrealScopeRepository,
    };
    use axiam_db::{seed_default_roles, seed_permissions};

    const HASH: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    async fn tenant(db: &Surreal<TestDb>, org_id: Uuid, slug: &str) -> Uuid {
        let t = SurrealTenantRepository::new(db.clone())
            .create(CreateTenant {
                organization_id: org_id,
                kind: TenantKind::Standard,
                name: slug.into(),
                slug: slug.into(),
                metadata: None,
            })
            .await
            .unwrap();
        seed_permissions(db, t.id, PERMISSION_REGISTRY)
            .await
            .unwrap();
        seed_default_roles(db, t.id, PERMISSION_REGISTRY)
            .await
            .unwrap();
        t.id
    }

    async fn user_with_role(db: &Surreal<TestDb>, tenant_id: Uuid, name: &str, role: &str) -> Uuid {
        let users = SurrealUserRepository::new(db.clone());
        let u = users
            .create(CreateUser {
                tenant_id,
                username: name.into(),
                email: format!("{name}@example.test"),
                password: VICTIM_PASSWORD.into(),
                metadata: None,
            })
            .await
            .unwrap();
        let roles = SurrealRoleRepository::new(db.clone());
        let r = roles
            .list(
                tenant_id,
                Pagination {
                    offset: 0,
                    limit: 100,
                    search: None,
                },
            )
            .await
            .unwrap()
            .items
            .into_iter()
            .find(|r| r.name == role)
            .unwrap();
        roles
            .assign_to_user(tenant_id, u.id, r.id, AssignmentScope::global())
            .await
            .unwrap();
        u.id
    }

    async fn filed_report(db: &Surreal<TestDb>, tenant_id: Uuid, user_id: Uuid) -> Uuid {
        let repo = SurrealAccountLockReportRepository::new(db.clone());
        let n = repo
            .create_notice(CreateEmailChangeNotice {
                tenant_id,
                user_id,
                old_email: "old@example.test".into(),
                new_email: "new@example.test".into(),
                token_hash: HASH.into(),
                expires_at: chrono::Utc::now() + chrono::Duration::days(7),
            })
            .await
            .unwrap();
        match repo.redeem_notice(tenant_id, n.id, HASH).await.unwrap() {
            NoticeRedemption::Filed { report, .. } => report.id,
            NoticeRedemption::NotRedeemed => panic!("filed"),
        }
    }

    #[actix_rt::test]
    async fn the_reviewer_permission_is_enforced_within_and_across_tenants() {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        let org = SurrealOrganizationRepository::new(db.clone())
            .create(CreateOrganization {
                name: "Perm Org".into(),
                slug: "perm-org".into(),
                metadata: None,
            })
            .await
            .unwrap();
        let a = tenant(&db, org.id, "tenant-a").await;
        let b = tenant(&db, org.id, "tenant-b").await;
        let admin_a = user_with_role(&db, a, "admin-a", "admin").await;
        let viewer_a = user_with_role(&db, a, "viewer-a", "viewer").await;
        let admin_b = user_with_role(&db, b, "admin-b", "admin").await;
        let victim = user_with_role(&db, a, "victim-a", "viewer").await;
        let report = filed_report(&db, a, victim).await;

        let auth = test_auth_config();
        let authz: Arc<dyn AuthzChecker> = Arc::new(AuthorizationEngine::new(
            SurrealRoleRepository::new(db.clone()),
            SurrealPermissionRepository::new(db.clone()),
            SurrealResourceRepository::new(db.clone()),
            SurrealScopeRepository::new(db.clone()),
            SurrealGroupRepository::new(db.clone()),
        ));
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(auth.clone()))
                .app_data(web::Data::new(authz))
                .app_data(web::Data::new(AppState::for_test(db.clone(), auth.clone())))
                .configure(|cfg| {
                    register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())
                }),
        )
        .await;
        let token = |user: Uuid, tenant: Uuid| {
            issue_access_token(
                user,
                tenant,
                org.id,
                &[],
                &auth,
                Uuid::new_v4().to_string(),
                axiam_auth::token::AUD_USER,
            )
            .unwrap()
        };
        let call = |method: &str, uri: String, bearer: String| {
            let req = match method {
                "GET" => test::TestRequest::get(),
                _ => test::TestRequest::post().set_json(json!({})),
            };
            req.uri(&uri)
                .peer_addr(peer())
                .insert_header(("Authorization", format!("Bearer {bearer}")))
                .to_request()
        };
        let list = "/api/v1/account-lock-reports".to_owned();
        let one = format!("/api/v1/account-lock-reports/{report}");
        let unlock = format!("/api/v1/account-lock-reports/{report}/unlock");

        // A viewer of the same tenant: refused everywhere.
        let v = token(viewer_a, a);
        for (m, u) in [("GET", &list), ("GET", &one), ("POST", &unlock)] {
            let resp = test::call_service(&app, call(m, u.clone(), v.clone())).await;
            assert_eq!(resp.status().as_u16(), 403, "viewer {m} {u}");
        }

        // The other tenant's administrator holds the permission in THEIR
        // tenant: they see none of tenant A's reports, and cannot reach one.
        let ob = token(admin_b, b);
        let resp = test::call_service(&app, call("GET", list.clone(), ob.clone())).await;
        assert_eq!(resp.status().as_u16(), 200);
        let body: Value = test::read_body_json(resp).await;
        assert_eq!(
            body["total"], 0,
            "tenant B lists none of tenant A's reports"
        );
        for (m, u) in [("GET", &one), ("POST", &unlock)] {
            let resp = test::call_service(&app, call(m, u.clone(), ob.clone())).await;
            assert_eq!(resp.status().as_u16(), 404, "tenant B {m} {u}");
        }

        // Tenant A's administrator: the seeded `admin` role holds it.
        let oa = token(admin_a, a);
        let resp = test::call_service(&app, call("GET", list.clone(), oa.clone())).await;
        assert_eq!(resp.status().as_u16(), 200);
        let body: Value = test::read_body_json(resp).await;
        assert_eq!(body["total"], 1);
        let resp = test::call_service(&app, call("POST", unlock.clone(), oa)).await;
        assert_eq!(
            resp.status().as_u16(),
            200,
            "the tenant's administrator unlocks"
        );
    }
}
