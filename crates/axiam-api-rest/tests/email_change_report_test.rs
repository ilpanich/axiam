//! O-7 (wave-3 review L2 of SB-08 / audit lead N1): when an account's email
//! changes, the OLD address is told, and given a single-use link that locks the
//! account and files a report for its administrators.
//!
//! Pre-fix validation, recorded before the implementation: after a self email
//! change no mail at all reached the old address (0 where 1 was expected) and
//! `POST /api/v1/auth/email-change/report` was refused 403 (no such public
//! route) where a uniform 200 was expected.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_authz::types::{AccessDecision, AccessRequest};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::account_lock_report::AccountLockReportStatus;
use axiam_core::models::email_address::EmailSource;
use axiam_core::models::mail::{MailType, OutboundMailMessage};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::settings::system_defaults;
use axiam_core::models::ssf::{
    NewSsfStream, SsfDeliveryMethod, SsfEventType, SsfFuture, SsfOutbox, SsfOutboxError,
    SsfPendingEvent, SsfStream, SsfStreamStatus, SsfSubjectFormat,
};
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    AccountLockReportRepository, AuditLogFilter, AuditLogRepository, MailPublisher,
    OrganizationRepository, Pagination, SettingsRepository, SsfStreamRepository, TenantRepository,
    UserRepository,
};
use axiam_db::SurrealAccountLockReportRepository;
use axiam_db::repository::{
    SurrealAuditLogRepository, SurrealOrganizationRepository, SurrealSessionRepository,
    SurrealSettingsRepository, SurrealSsfStreamRepository, SurrealTenantRepository,
    SurrealUserRepository,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

#[path = "support/event_gate.rs"]
mod event_gate;

#[path = "support/after_answer.rs"]
mod after_answer;
use after_answer::settle;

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

/// The URIs of the events submitted to a receiver, in order.
#[derive(Default)]
struct RecordingOutbox {
    submitted: Mutex<Vec<String>>,
}

impl SsfOutbox for RecordingOutbox {
    fn submit<'a>(
        &'a self,
        _stream: &'a SsfStream,
        event: &'a SsfPendingEvent,
    ) -> SsfFuture<'a, Result<(), SsfOutboxError>> {
        self.submitted.lock().unwrap().push(event.event_uri.clone());
        Box::pin(async { Ok(()) })
    }
}

/// A receiver that hears of every account disabled and enabled.
async fn account_event_receiver(f: &Fixture) {
    let mut settings = system_defaults();
    settings.ssf_enabled = true;
    SurrealSettingsRepository::new(f.db.clone())
        .set_org_settings(f.org_id, settings)
        .await
        .unwrap();
    let events = vec![SsfEventType::AccountDisabled, SsfEventType::AccountEnabled];
    SurrealSsfStreamRepository::new(f.db.clone(), None)
        .create(NewSsfStream {
            tenant_id: f.tenant_id,
            receiver_client_id: "receiver".into(),
            audience: "https://rp.example.test/ssf".into(),
            description: None,
            delivery_method: SsfDeliveryMethod::Poll,
            endpoint_url: None,
            authorization_header: None,
            events_allowed: events.clone(),
            events_requested: events,
            subject_format: SsfSubjectFormat::IssSub,
            status: SsfStreamStatus::Enabled,
            status_reason: None,
        })
        .await
        .unwrap();
}

/// The person follows the link of the erasure mail that carries `token`.
fn cancel_erasure(token: &str) -> actix_http::Request {
    test::TestRequest::get()
        .peer_addr(peer())
        .uri(&format!("/api/v1/auth/account/delete/cancel?token={token}"))
        .to_request()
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
    ($db:expr, $auth:expr, $recorder:expr) => {
        test_app!(
            $db,
            $auth,
            $recorder,
            axiam_core::models::reactor::noop_reactor_gate()
        )
    };
    ($db:expr, $auth:expr, $recorder:expr, $gate:expr) => {
        test_app!(
            $db,
            $auth,
            $recorder,
            $gate,
            Arc::new(RecordingOutbox::default())
        )
    };
    ($db:expr, $auth:expr, $recorder:expr, $gate:expr, $outbox:expr) => {
        test_app!(
            $db,
            $auth,
            $recorder,
            $gate,
            $outbox,
            Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
        )
    };
    ($db:expr, $auth:expr, $recorder:expr, $gate:expr, $outbox:expr, $authz:expr $(, $permits:ident)?) => {{
        let mut state = AppState::for_test($db.clone(), $auth.clone());
        $($permits = state.crypto_semaphore.clone();)?
        state.ssf.bind_outbox($outbox.clone() as Arc<dyn SsfOutbox>);
        state.auth_service = state.auth_service.clone().with_reactor_gate($gate);
        state.mail.mail_outbound_publisher = Arc::new($recorder.clone());
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new(
                    Arc::new(SurrealSessionRepository::new($db.clone()))
                        as Arc<dyn axiam_api_rest::SessionValidator>,
                ))
                .app_data(web::Data::new(state))
                .app_data(web::Data::new($authz))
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

/// The recipient and the "how" of every password-changed notice sent so far.
fn password_notices(sent: &Sent) -> Vec<(String, String)> {
    let how =
        |m: &OutboundMailMessage| m.template_context["changed_by"].as_str().map(str::to_owned);
    sent.lock()
        .unwrap()
        .iter()
        .filter(|m| m.mail_type == MailType::PasswordChanged)
        .map(|m| (m.to_address.clone(), how(m).unwrap()))
        .collect()
}

/// The link of the one email-change notice sent so far: (tenant, change, token).
fn notice_link(sent: &Sent) -> (String, String, String) {
    let links = notice_links(sent);
    assert_eq!(links.len(), 1, "exactly one email-change notice");
    links.into_iter().next().unwrap()
}

/// The links of every email-change notice sent so far, in the order sent:
/// (tenant, change, token). The token is read from the fragment (`#token=`,
/// O-7b) or, for a link in the earlier shape, from the query.
fn notice_links(sent: &Sent) -> Vec<(String, String, String)> {
    sent.lock()
        .unwrap()
        .iter()
        .filter(|m| m.mail_type == MailType::EmailChangeNotice)
        .map(|m| {
            let url = m.template_context["action_url"].as_str().unwrap();
            let rest = url.split_once('?').unwrap().1;
            let (query, fragment) = rest.split_once('#').unwrap_or((rest, ""));
            let param = |name: &str| {
                query
                    .split('&')
                    .chain(fragment.split('&'))
                    .find_map(|kv| kv.strip_prefix(&format!("{name}=")))
                    .unwrap_or_else(|| panic!("{name} in {url}"))
                    .to_owned()
            };
            (param("tenant_id"), param("change_id"), param("token"))
        })
        .collect()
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
    let vouched = locked.email_provenance.expect("TA-01: with its source");
    assert_eq!(vouched.source, EmailSource::Verification);
    assert_eq!(vouched.address, VICTIM_EMAIL);
    // PWD-NOTICE: the lock replaced the password; its owner is told once.
    assert_eq!(
        password_notices(&recorder.sent),
        [(
            VICTIM_EMAIL.to_owned(),
            "through a link sent by email, such as a password reset link".to_owned()
        )]
    );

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

    // Self-service reset: no mail is sent (S1 gate E), and the answer is the one
    // an unknown address gets. A link stored all the same is refused on a
    // locked account (H-147), as an invalid one is.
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
    settle().await;
    assert!(
        reset_tokens(&recorder.sent).is_empty(),
        "a locked account is sent no reset mail"
    );
    let reset = generated_link(&f).await;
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
    assert_eq!(resp.status().as_u16(), 400, "the reset is refused");
    let after = SurrealUserRepository::new(f.db.clone())
        .get_by_id(f.tenant_id, f.user_id)
        .await
        .unwrap();
    assert_eq!(after.status, UserStatus::Locked, "a reset does not unlock");
    let resp = login(&app, &f, VICTIM_PASSWORD).await;
    assert_ne!(resp.status().as_u16(), 200, "and the account stays locked");
    let resp = login(&app, &f, ATTACKER_PASSWORD).await;
    assert_ne!(
        resp.status().as_u16(),
        200,
        "nor does the new password sign in"
    );
}

/// A live reset link of the fixture's user, stored without the request path.
async fn generated_link(f: &Fixture) -> String {
    use axiam_core::repository::PasswordResetTokenRepository;

    let raw = axiam_auth::token::generate_refresh_token();
    axiam_db::SurrealPasswordResetTokenRepository::new(f.db.clone())
        .create(
            axiam_core::models::password_reset::CreatePasswordResetToken {
                tenant_id: f.tenant_id,
                user_id: f.user_id,
                token_hash: axiam_auth::token::hash_refresh_token(&raw),
                expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            },
        )
        .await
        .unwrap();
    raw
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

/// #1102: the report lists every recorded change of the address of the seven
/// days before it, oldest first, so a reviewer sees an earlier step of a chain
/// and not only the change the followed link was sent for.
#[actix_rt::test]
async fn a_report_lists_the_address_changes_of_the_last_seven_days() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let admin = admin_session(&app, &f).await;

    // A change from eight days ago, outside the window.
    let repo = SurrealAccountLockReportRepository::new(f.db.clone());
    let stale = repo
        .create_notice(
            axiam_core::models::account_lock_report::CreateEmailChangeNotice {
                tenant_id: f.tenant_id,
                user_id: f.user_id,
                old_email: "ancient@example.test".into(),
                new_email: VICTIM_EMAIL.into(),
                token_hash: "e".repeat(64),
                expires_at: chrono::Utc::now(),
            },
        )
        .await
        .unwrap();
    f.db.query("UPDATE type::record('email_change_notice', $id) SET created_at = time::now() - 8d")
        .bind(("id", stale.id.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();

    // A -> B, then B -> C.
    change_own_email(&app, &f).await;
    let (tenant, change, token) = notice_link(&recorder.sent);
    verify_current_address(&f).await;
    let third = "third@example.test";
    assert_eq!(
        admin_put(&app, &admin, &f, json!({ "email": third })).await,
        200
    );

    test::call_service(&app, report_request(&tenant, &change, &token)).await;
    let listed = the_report(&app, &admin).await;
    let history = listed["address_history"]
        .as_array()
        .expect("the report carries the address history");
    let pairs: Vec<(&str, &str)> = history
        .iter()
        .map(|h| {
            (
                h["old_email"].as_str().unwrap(),
                h["new_email"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        pairs,
        [(VICTIM_EMAIL, ATTACKER_EMAIL), (ATTACKER_EMAIL, third)]
    );
    let times: Vec<chrono::DateTime<chrono::Utc>> = history
        .iter()
        .map(|h| h["changed_at"].as_str().unwrap().parse().unwrap())
        .collect();
    assert!(times[0] < times[1], "oldest first");

    // A report filed before the history was recorded reads as having none.
    f.db.query("UPDATE account_lock_report SET address_history = NONE")
        .await
        .unwrap()
        .check()
        .unwrap();
    let listed = the_report(&app, &admin).await;
    assert_eq!(listed["address_history"], json!([]));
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
            .set_json(json!({
                "resolution_note": "confirmed by phone with the owner",
                "outcome": "restore_previous",
            }))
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
    // PWD-NOTICE: the unlock replaced the password again.
    assert_eq!(
        password_notices(&recorder.sent),
        [(
            VICTIM_EMAIL.to_owned(),
            "by an administrator or a connected system".to_owned()
        )]
    );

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

/// S1 gate E: an account an administrator disabled meanwhile stays disabled
/// through the unlock, and no reset link waits for its reactivation.
#[actix_rt::test]
async fn unlocking_a_disabled_account_sends_no_reset_mail() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    change_own_email(&app, &f).await;
    let (tenant, change, token) = notice_link(&recorder.sent);
    test::call_service(&app, report_request(&tenant, &change, &token)).await;
    SurrealUserRepository::new(f.db.clone())
        .update(
            f.tenant_id,
            f.user_id,
            UpdateUser {
                status: Some(UserStatus::Inactive),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let admin = admin_session(&app, &f).await;
    let report = the_report(&app, &admin).await;
    let report_id = report["id"].as_str().unwrap();

    recorder.sent.lock().unwrap().clear();
    let resp = test::call_service(
        &app,
        admin
            .request(
                test::TestRequest::post()
                    .uri(&format!("/api/v1/account-lock-reports/{report_id}/unlock")),
            )
            .set_json(json!({
                "resolution_note": "confirmed by phone with the owner",
                "outcome": "restore_previous",
            }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["account_status"], "Inactive");
    assert_eq!(body["password_reset_sent"], false);
    assert!(reset_tokens(&recorder.sent).is_empty());
}

/// F2: the report records the status the account had, and the unlock returns to
/// it: an account an administrator had deactivated or locked is not opened by
/// it. A report without the status, filed by an earlier release, is resolved as
/// before.
#[actix_rt::test]
async fn an_unlock_returns_to_the_status_before_the_report() {
    use UserStatus::{Active, Inactive, Locked, PendingVerification};
    for (before, recorded, erasing, after) in [
        (Active, true, false, Active),
        (Inactive, true, false, Inactive),
        (Locked, true, false, Locked),
        // Its address was verified by the reviewer.
        (PendingVerification, true, false, Active),
        (Inactive, false, false, Active),
        // S5g-L2: a pending erasure request keeps the account `Inactive`, with
        // the status its cancel restores.
        (Active, true, true, Inactive),
        (PendingVerification, true, true, Inactive),
        (Active, false, true, Inactive),
        (Inactive, true, true, Inactive),
    ] {
        let f = setup(true).await;
        let auth = test_auth_config();
        let recorder = RecordingPublisher::default();
        let outbox = Arc::new(RecordingOutbox::default());
        account_event_receiver(&f).await;
        let gate = axiam_core::models::reactor::noop_reactor_gate();
        let app = test_app!(f.db, auth, recorder, gate, outbox);
        let announced = || std::mem::take(&mut *outbox.submitted.lock().unwrap());
        change_own_email(&app, &f).await;
        let (tenant, change, token) = notice_link(&recorder.sent);
        let users = SurrealUserRepository::new(f.db.clone());
        let status = UpdateUser {
            status: Some(before.clone()),
            ..Default::default()
        };
        users.update(f.tenant_id, f.user_id, status).await.unwrap();
        let cancel_token = Uuid::new_v4().to_string();
        if erasing {
            axiam_db::SurrealAccountDeletionRepository::new(f.db.clone())
                .create_with_pending_flag(
                    f.tenant_id,
                    f.user_id,
                    chrono::Utc::now() + chrono::Duration::days(30),
                    hex::encode(Sha256::digest(&cancel_token)),
                )
                .await
                .unwrap();
        }
        test::call_service(&app, report_request(&tenant, &change, &token)).await;
        let locked = users.get_by_id(f.tenant_id, f.user_id).await.unwrap();
        assert_eq!(locked.status, Locked);

        assert_eq!(announced(), [SsfEventType::AccountDisabled.uri()]);

        let admin = admin_session(&app, &f).await;
        if !recorded {
            f.db.query("UPDATE account_lock_report SET previous_status = NONE")
                .await
                .unwrap()
                .check()
                .unwrap();
        }
        let report = the_report(&app, &admin).await;
        let shown = recorded.then(|| format!("{before:?}"));
        assert_eq!(report["previous_status"].as_str(), shown.as_deref());

        recorder.sent.lock().unwrap().clear();
        let resp = unlock_with(
            &app,
            &admin,
            report["id"].as_str().unwrap(),
            json!({ "outcome": "restore_previous" }),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 200);
        let body: Value = test::read_body_json(resp).await;
        let name = format!("{before:?}, recorded: {recorded}, erasing: {erasing}");
        assert_eq!(body["account_status"], format!("{after:?}"), "{name}");
        assert_eq!(body["password_reset_sent"], after == Active, "{name}");
        let stored = users.get_by_id(f.tenant_id, f.user_id).await.unwrap();
        assert_eq!(stored.status, after, "{name}");
        let resp = login(&app, &f, VICTIM_PASSWORD).await;
        assert_ne!(resp.status().as_u16(), 200, "{name}");
        if erasing {
            assert!(stored.deletion_pending, "{name}");
            assert!(announced().is_empty(), "{name}: not enabled yet");
            let resp = test::call_service(&app, cancel_erasure(&cancel_token)).await;
            assert_eq!(resp.status().as_u16(), 200, "{name}");
            let restored = users
                .get_by_id(f.tenant_id, f.user_id)
                .await
                .unwrap()
                .status;
            let expected = if before == Inactive { Inactive } else { Active };
            assert_eq!(restored, expected, "{name}");
        }
        // S5g2-R1: who heard that the account was disabled hears, once, that it
        // is enabled: at the unlock, or at the cancel that opens it.
        let open = users
            .get_by_id(f.tenant_id, f.user_id)
            .await
            .unwrap()
            .status
            == Active;
        let enabled = if open {
            vec![SsfEventType::AccountEnabled.uri()]
        } else {
            vec![]
        };
        assert_eq!(announced(), enabled, "{name}");
    }
}

/// #1111: the report of an account that was already `Locked` announces
/// `account-disabled`, and its unlock leaves the lock. The later activation,
/// through either route, announces `account-enabled`, and only once.
#[actix_rt::test]
async fn activating_an_account_locked_before_its_report_announces_it_once() {
    for route in ["put", "unlock route", "both at once"] {
        let f = setup(true).await;
        let auth = test_auth_config();
        let recorder = RecordingPublisher::default();
        let outbox = Arc::new(RecordingOutbox::default());
        account_event_receiver(&f).await;
        let gate = axiam_core::models::reactor::noop_reactor_gate();
        let app = test_app!(f.db, auth, recorder, gate, outbox);
        let announced = || std::mem::take(&mut *outbox.submitted.lock().unwrap());
        let users = SurrealUserRepository::new(f.db.clone());
        let lock = UpdateUser {
            status: Some(UserStatus::Locked),
            ..Default::default()
        };

        change_own_email(&app, &f).await;
        let (tenant, change, token) = notice_link(&recorder.sent);
        users
            .update(f.tenant_id, f.user_id, lock.clone())
            .await
            .unwrap();
        test::call_service(&app, report_request(&tenant, &change, &token)).await;
        assert_eq!(announced(), [SsfEventType::AccountDisabled.uri()]);
        let admin = admin_session(&app, &f).await;
        let report = the_report(&app, &admin).await;
        let resp = unlock_with(
            &app,
            &admin,
            report["id"].as_str().unwrap(),
            json!({ "outcome": "restore_previous" }),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 200);
        assert!(announced().is_empty(), "{route}: still locked");

        let unlock_route = || {
            admin
                .request(
                    test::TestRequest::post().uri(&format!("/api/v1/users/{}/unlock", f.user_id)),
                )
                .to_request()
        };
        let activate = async |route: &str| match route {
            "put" => admin_put(&app, &admin, &f, json!({ "status": "Active" })).await,
            _ => test::call_service(&app, unlock_route())
                .await
                .status()
                .as_u16(),
        };
        if route == "both at once" {
            let (a, b) = tokio::join!(activate("put"), activate("unlock route"));
            assert!(a == 200 || b == 200, "{route}: {a} {b}");
        } else {
            assert_eq!(activate(route).await, 200, "{route}");
        }
        assert_eq!(announced(), [SsfEventType::AccountEnabled.uri()], "{route}");

        // The report's disabling is answered: nothing more is owed for it.
        assert_eq!(activate("put").await, 200);
        users.update(f.tenant_id, f.user_id, lock).await.unwrap();
        assert_eq!(activate("put").await, 200);
        assert!(announced().is_empty(), "{route}: once");
    }
}

/// #1111: without a report there is nothing to answer.
#[actix_rt::test]
async fn activating_a_locked_account_without_a_report_announces_nothing() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let outbox = Arc::new(RecordingOutbox::default());
    account_event_receiver(&f).await;
    let gate = axiam_core::models::reactor::noop_reactor_gate();
    let app = test_app!(f.db, auth, recorder, gate, outbox);
    let admin = admin_session(&app, &f).await;
    for status in ["Locked", "Active"] {
        assert_eq!(
            admin_put(&app, &admin, &f, json!({ "status": status })).await,
            200
        );
    }
    assert!(outbox.submitted.lock().unwrap().is_empty());
}

/// S5g2-R1: an erasure request parks the account without an `account-disabled`,
/// so its cancel announces no `account-enabled`, a lock report resolved before
/// the request or not. Nor does it when an administrator had activated the
/// account in between, which was announced then.
#[actix_rt::test]
async fn an_ordinary_erasure_request_and_its_cancel_announce_nothing() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let outbox = Arc::new(RecordingOutbox::default());
    account_event_receiver(&f).await;
    let gate = axiam_core::models::reactor::noop_reactor_gate();
    let app = test_app!(f.db, auth, recorder, gate, outbox);
    let announced = || std::mem::take(&mut *outbox.submitted.lock().unwrap());
    let users = SurrealUserRepository::new(f.db.clone());
    let erasures = axiam_db::SurrealAccountDeletionRepository::new(f.db.clone());
    let request_erasure = async || {
        let token = Uuid::new_v4().to_string();
        let hash = hex::encode(Sha256::digest(&token));
        let due = chrono::Utc::now() + chrono::Duration::days(30);
        erasures
            .create_with_pending_flag(f.tenant_id, f.user_id, due, hash)
            .await
            .unwrap();
        token
    };
    let cancelled = async |token: &str| {
        let resp = test::call_service(&app, cancel_erasure(token)).await;
        assert_eq!(resp.status().as_u16(), 200);
        let account = users.get_by_id(f.tenant_id, f.user_id).await.unwrap();
        assert_eq!(account.status, UserStatus::Active);
    };

    let token = request_erasure().await;
    cancelled(&token).await;
    assert!(announced().is_empty(), "no report at all");

    change_own_email(&app, &f).await;
    let (tenant, change, link) = notice_link(&recorder.sent);
    test::call_service(&app, report_request(&tenant, &change, &link)).await;
    let admin = admin_session(&app, &f).await;
    let report = the_report(&app, &admin).await;
    let resp = unlock_with(
        &app,
        &admin,
        report["id"].as_str().unwrap(),
        json!({ "outcome": "restore_previous" }),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let pair = [
        SsfEventType::AccountDisabled.uri(),
        SsfEventType::AccountEnabled.uri(),
    ];
    assert_eq!(announced(), pair, "the report and its unlock");
    let token = request_erasure().await;
    cancelled(&token).await;
    assert!(announced().is_empty(), "a report resolved before");

    let token = request_erasure().await;
    let resp = test::call_service(
        &app,
        admin
            .request(test::TestRequest::put().uri(&format!("/api/v1/users/{}", f.user_id)))
            .set_json(json!({ "status": "Active" }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(announced(), [SsfEventType::AccountEnabled.uri()]);
    cancelled(&token).await;
    assert!(announced().is_empty(), "activated before the cancel");
}

/// S5g-M2: the random hash the lock and the unlock write is nobody's password.
/// An account that a sign-in through its organization's provider created, and
/// that never had one, comes out of a lock and an unlock as it went in: the
/// provider that manages it stays its only way in, and a stranger's wrong
/// passwords do not lock it. One whose owner had set a password gets the reset
/// mail, sets a new one, and is counted from then on.
#[actix_rt::test]
async fn a_lock_and_an_unlock_give_an_account_no_password_of_its_own() {
    for own_password in [false, true] {
        let f = setup(true).await;
        let auth = test_auth_config();
        let recorder = RecordingPublisher::default();
        let app = test_app!(f.db, auth, recorder);
        let users = SurrealUserRepository::new(f.db.clone());
        // The marks of an account a federated sign-in created.
        f.db.query(
            "UPDATE user SET federation_provisioned_at = time::now(), \
                 credential_changed_at = NONE; \
             CREATE federation_config:corp SET tenant_id = $tenant, provider = 'Corp', \
                 protocol = 'OAuth2', client_id = 'c', client_secret = '', \
                 attribute_map = {}, enabled = true, manages_accounts = true, \
                 created_at = time::now(), updated_at = time::now(); \
             CREATE federation_link SET tenant_id = $tenant, user_id = $user, \
                 federation_config_id = 'corp', external_subject = 's', \
                 created_at = time::now(), updated_at = time::now()",
        )
        .bind(("tenant", f.tenant_id.to_string()))
        .bind(("user", f.user_id.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
        if own_password {
            let hash = auth
                .peppers()
                .hash(&axiam_test_support::other_password())
                .unwrap();
            let update = UpdateUser {
                password_hash: Some(hash),
                ..Default::default()
            };
            users.update(f.tenant_id, f.user_id, update).await.unwrap();
        }
        let admin = admin_session(&app, &f).await;
        let changed = admin_put(&app, &admin, &f, json!({ "email": "new@example.test" })).await;
        assert_eq!(changed, 200);
        let (tenant, change, token) = notice_link(&recorder.sent);
        test::call_service(&app, report_request(&tenant, &change, &token)).await;
        let locked = users.get_by_id(f.tenant_id, f.user_id).await.unwrap();
        assert_eq!(locked.status, UserStatus::Locked);
        assert!(locked.credential_changed_at.is_some(), "the epoch moves");

        recorder.sent.lock().unwrap().clear();
        let report = the_report(&app, &admin).await;
        let resp = unlock_with(
            &app,
            &admin,
            report["id"].as_str().unwrap(),
            json!({ "outcome": "restore_previous" }),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 200);
        let body: Value = test::read_body_json(resp).await;
        assert_eq!(body["account_status"], "Active");
        assert_eq!(body["password_reset_sent"], own_password);
        let mails = reset_tokens(&recorder.sent);
        assert_eq!(mails.len(), usize::from(own_password));

        // More than the policy's five.
        for _ in 0..6 {
            let resp = login(&app, &f, &axiam_test_support::other_password()).await;
            assert_eq!(resp.status().as_u16(), 401);
        }
        let guessed = users.get_by_id(f.tenant_id, f.user_id).await.unwrap();
        assert_eq!(guessed.locked_until.is_some(), own_password);
        assert_eq!(guessed.failed_login_attempts > 0, own_password);

        let Some(token) = mails.first() else {
            continue;
        };
        let recovered = axiam_test_support::other_password();
        let resp = test::call_service(
            &app,
            test::TestRequest::post()
                .peer_addr(peer())
                .uri("/api/v1/auth/reset/confirm")
                .set_json(json!({
                    "tenant_id": f.tenant_id,
                    "token": token,
                    "new_password": recovered,
                }))
                .to_request(),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 200);
        let resp = login(&app, &f, &recovered).await;
        assert_eq!(resp.status().as_u16(), 200);
    }
}

/// S5g-M2: without a managing provider the reset mail of the unlock is such an
/// account's first password; from it on the account counts wrong ones.
#[actix_rt::test]
async fn the_first_password_after_an_unlock_is_the_accounts_own() {
    let f = setup(true).await;
    let users = SurrealUserRepository::new(f.db.clone());
    f.db.query(
        "UPDATE user SET federation_provisioned_at = time::now(), credential_changed_at = NONE",
    )
    .await
    .unwrap()
    .check()
    .unwrap();
    let write = async |unusable: bool| {
        let update = UpdateUser {
            password_hash: Some("a-hash".into()),
            password_unusable: unusable,
            ..Default::default()
        };
        users.update(f.tenant_id, f.user_id, update).await.unwrap();
        for _ in 0..2 {
            users
                .increment_failed_logins(f.tenant_id, f.user_id, 5, 60, 2.0, 3600)
                .await
                .unwrap();
        }
        let none = users
            .has_no_own_password(f.tenant_id, f.user_id)
            .await
            .unwrap();
        let user = users.get_by_id(f.tenant_id, f.user_id).await.unwrap();
        (none, user.failed_login_attempts)
    };
    assert_eq!(write(true).await, (true, 0), "the lock");
    assert_eq!(write(true).await, (true, 0), "the unlock");
    assert_eq!(write(false).await, (false, 2), "the first password");
    // Of an account that had one, the scramble leaves the mark of one.
    assert_eq!(write(true).await, (false, 4), "locked again");
}

// ---------------------------------------------------------------------------
// O-7b: review follow-ups (H1, H2a, H2b, D-a, D-b, D-c, L2, L3, L5)
// ---------------------------------------------------------------------------

/// The first report of the tenant (newest first), as the reviewer API shows it.
async fn the_report<S>(app: &S, admin: &Session) -> Value
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let resp = test::call_service(
        app,
        admin
            .request(test::TestRequest::get().uri("/api/v1/account-lock-reports"))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let listed: Value = test::read_body_json(resp).await;
    listed["items"][0].clone()
}

/// `POST /api/v1/account-lock-reports/{id}/unlock` with `body`.
async fn unlock_with<S>(
    app: &S,
    admin: &Session,
    report_id: &str,
    body: Value,
) -> actix_web::dev::ServiceResponse
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    test::call_service(
        app,
        admin
            .request(
                test::TestRequest::post()
                    .uri(&format!("/api/v1/account-lock-reports/{report_id}/unlock")),
            )
            .set_json(body)
            .to_request(),
    )
    .await
}

/// An administrator writes `body` to the victim through `PUT /users/{id}`.
async fn admin_put<S>(app: &S, admin: &Session, f: &Fixture, body: Value) -> u16
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    test::call_service(
        app,
        admin
            .request(test::TestRequest::put().uri(&format!("/api/v1/users/{}", f.user_id)))
            .set_json(body)
            .to_request(),
    )
    .await
    .status()
    .as_u16()
}

/// Mark the victim's current address verified, as following its verification
/// link would.
async fn verify_current_address(f: &Fixture) {
    SurrealUserRepository::new(f.db.clone())
        .update(
            f.tenant_id,
            f.user_id,
            UpdateUser {
                email_verified_at: Some(Some(chrono::Utc::now())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
}

async fn count_rows(db: &Surreal<TestDb>, query: &str, user_id: Uuid) -> usize {
    let rows: Vec<Value> = db
        .query(query)
        .bind(("u", user_id.to_string()))
        .await
        .unwrap()
        .take(0)
        .unwrap();
    rows.len()
}

/// A TOTP code for `secret_b32` at `step_offset` steps from now.
fn totp_code(secret_b32: &str, step_offset: i64) -> String {
    let secret = totp_rs::Secret::try_from_base32(secret_b32)
        .unwrap()
        .as_bytes()
        .to_vec();
    let totp = totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .with_issuer(Some("AXIAM-Test"))
        .with_account_name("victim")
        .build()
        .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let step = (now / 30) as i64 + step_offset;
    totp.generate((step.max(0) as u64) * 30).to_string()
}

/// Enrol the account's first TOTP factor with `session` and the current
/// password, on the previous step, so that the present code is still free.
/// Returns the staged secret.
async fn enroll_totp<S>(app: &S, session: &Session) -> String
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let resp = test::call_service(
        app,
        session
            .request(test::TestRequest::post().uri("/api/v1/auth/mfa/enroll"))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200, "TOTP enrol stages a secret");
    let body: Value = test::read_body_json(resp).await;
    let secret = body["secret_base32"].as_str().unwrap().to_owned();
    let resp = test::call_service(
        app,
        session
            .request(test::TestRequest::post().uri("/api/v1/auth/mfa/confirm"))
            .set_json(json!({
                "totp_code": totp_code(&secret, -1),
                "current_password": VICTIM_PASSWORD,
            }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200, "the thief enrols their TOTP");
    secret
}

/// A software passkey: its key and credential id.
struct SoftPasskey {
    key: rcgen::KeyPair,
    cred_id: Vec<u8>,
}

/// Register a discoverable passkey on `session`'s account through the real
/// ceremony (`none` attestation, the current password as step-up, and a code of
/// the authenticator app with secret `totp` if the account has one).
async fn register_passkey<S>(app: &S, session: &Session, totp: Option<&str>) -> SoftPasskey
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use sha2::{Digest, Sha256};

    let resp = test::call_service(
        app,
        session
            .request(test::TestRequest::post().uri("/api/v1/auth/webauthn/register/start"))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200, "registration start");
    let body: Value = test::read_body_json(resp).await;
    let challenge = body["challenge"]["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();

    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let point = key.public_key_raw();
    let cred_id = Uuid::new_v4().as_bytes().to_vec();
    let mut cose = vec![0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
    cose.extend_from_slice(&point[1..33]);
    cose.extend_from_slice(&[0x22, 0x58, 0x20]);
    cose.extend_from_slice(&point[33..65]);
    let mut auth_data = Sha256::digest(b"localhost").to_vec();
    auth_data.push(0x45); // UP | UV | AT
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]);
    auth_data.extend_from_slice(&u16::try_from(cred_id.len()).unwrap().to_be_bytes());
    auth_data.extend_from_slice(&cred_id);
    auth_data.extend_from_slice(&cose);
    let mut att = vec![0xA3, 0x63];
    att.extend_from_slice(b"fmt");
    att.push(0x64);
    att.extend_from_slice(b"none");
    att.push(0x67);
    att.extend_from_slice(b"attStmt");
    att.push(0xA0);
    att.push(0x68);
    att.extend_from_slice(b"authData");
    att.push(0x58);
    att.push(u8::try_from(auth_data.len()).unwrap());
    att.extend_from_slice(&auth_data);
    let client_data = serde_json::to_vec(&json!({
        "type": "webauthn.create",
        "challenge": challenge,
        "origin": "http://localhost:8090",
        "crossOrigin": false,
    }))
    .unwrap();
    let resp = test::call_service(
        app,
        session
            .request(test::TestRequest::post().uri("/api/v1/auth/webauthn/register/finish"))
            .set_json(json!({
                "state_token": body["state_token"],
                "credential_name": "thief's key",
                "current_password": VICTIM_PASSWORD,
                "factor_proof": totp.map(|secret| json!({ "totp_code": totp_code(secret, 0) })),
                "response": {
                    "id": URL_SAFE_NO_PAD.encode(&cred_id),
                    "rawId": URL_SAFE_NO_PAD.encode(&cred_id),
                    "type": "public-key",
                    "response": {
                        "attestationObject": URL_SAFE_NO_PAD.encode(&att),
                        "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data),
                    },
                    "extensions": {}
                },
            }))
            .to_request(),
    )
    .await;
    assert!(
        resp.status().is_success(),
        "the thief registers a passkey: {}",
        resp.status()
    );
    SoftPasskey { key, cred_id }
}

/// A usernameless sign-in with `passkey`: the status of the finish step.
async fn discoverable_sign_in<S>(app: &S, f: &Fixture, passkey: &SoftPasskey) -> u16
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use rcgen::SigningKey as _;
    use sha2::{Digest, Sha256};

    let csrf = "o7b-csrf-token";
    let resp = test::call_service(
        app,
        test::TestRequest::post()
            .peer_addr(peer())
            .uri("/api/v1/auth/webauthn/authenticate/discoverable/start")
            .insert_header(("Cookie", format!("axiam_csrf={csrf}")))
            .insert_header(("X-CSRF-Token", csrf))
            .set_json(json!({ "org_id": f.org_id, "tenant_id": f.tenant_id }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200, "discoverable start");
    let body: Value = test::read_body_json(resp).await;
    let challenge = body["challenge"]["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut auth_data = Sha256::digest(b"localhost").to_vec();
    auth_data.push(0x05); // UP | UV
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    let client_data = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": "http://localhost:8090",
        "crossOrigin": false,
    }))
    .unwrap();
    let mut signed = auth_data.clone();
    signed.extend_from_slice(&Sha256::digest(&client_data));
    let signature = passkey.key.sign(&signed).unwrap();
    let resp = test::call_service(
        app,
        test::TestRequest::post()
            .peer_addr(peer())
            .uri("/api/v1/auth/webauthn/authenticate/discoverable/finish")
            .insert_header(("Cookie", format!("axiam_csrf={csrf}")))
            .insert_header(("X-CSRF-Token", csrf))
            .set_json(json!({
                "state_token": body["state_token"],
                "response": {
                    "id": URL_SAFE_NO_PAD.encode(&passkey.cred_id),
                    "rawId": URL_SAFE_NO_PAD.encode(&passkey.cred_id),
                    "type": "public-key",
                    "response": {
                        "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
                        "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data),
                        "signature": URL_SAFE_NO_PAD.encode(&signature),
                        "userHandle": URL_SAFE_NO_PAD.encode(f.user_id.as_bytes()),
                    },
                    "extensions": {}
                },
            }))
            .to_request(),
    )
    .await;
    resp.status().as_u16()
}

/// H-152: a usernameless passkey sign-in asks `login.post_auth`, then
/// `token.pre_issue`, once each; a veto on the token refuses it. Here because
/// this file has the software authenticator.
#[actix_rt::test]
async fn a_passkey_sign_in_asks_the_reactors_about_its_token() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let session = Session::from_response(&login(&app, &f, VICTIM_PASSWORD).await);
    let passkey = register_passkey(&app, &session, None).await;
    let sessions = async || count_rows(&f.db, SESSIONS_OF, f.user_id).await;
    let before = sessions().await;

    for ((gate, seen), status, added) in [
        (event_gate::denying(&["token.pre_issue"]), 401, 0),
        (event_gate::allowing(), 200, 1),
    ] {
        let app = test_app!(f.db, auth, recorder, gate);
        assert_eq!(discoverable_sign_in(&app, &f, &passkey).await, status);
        assert_eq!(
            event_gate::events(&seen),
            ["login.post_auth", "token.pre_issue"]
        );
        assert_eq!(sessions().await, before + added);
    }
}

const SESSIONS_OF: &str = "SELECT * OMIT id FROM session WHERE user_id = $u";

/// H1 (and D-a, "wipe at lock"): a passkey and a TOTP the thief enrolled with
/// the stolen session and password must not survive the lock and the unlock.
#[actix_rt::test]
async fn h1_the_thiefs_passkey_and_totp_do_not_survive_the_lock_and_unlock() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);

    let resp = login(&app, &f, VICTIM_PASSWORD).await;
    assert_eq!(resp.status().as_u16(), 200);
    let thief = Session::from_response(&resp);
    let thiefs_totp = enroll_totp(&app, &thief).await;
    let passkey = register_passkey(&app, &thief, Some(&thiefs_totp)).await;
    assert_eq!(
        discoverable_sign_in(&app, &f, &passkey).await,
        200,
        "control: the thief's passkey signs in on its own"
    );
    let resp = test::call_service(
        &app,
        thief
            .request(test::TestRequest::put().uri(&format!("/api/v1/users/{}", f.user_id)))
            .set_json(json!({ "email": ATTACKER_EMAIL, "current_password": VICTIM_PASSWORD }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);

    let (tenant, change, token) = notice_link(&recorder.sent);
    test::call_service(&app, report_request(&tenant, &change, &token)).await;
    let admin = admin_session(&app, &f).await;
    let report = the_report(&app, &admin).await;
    recorder.sent.lock().unwrap().clear();
    let resp = unlock_with(
        &app,
        &admin,
        report["id"].as_str().unwrap(),
        json!({ "outcome": "restore_previous", "resolution_note": "owner confirmed" }),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);

    assert_ne!(
        discoverable_sign_in(&app, &f, &passkey).await,
        200,
        "the thief's passkey no longer signs in after the unlock"
    );
    let after = SurrealUserRepository::new(f.db.clone())
        .get_by_id(f.tenant_id, f.user_id)
        .await
        .unwrap();
    assert!(
        after.mfa_secret.is_none(),
        "the thief's TOTP secret is gone"
    );
    assert!(!after.mfa_enabled);

    // The owner completes the reset and signs in with the password alone: no
    // challenge the thief's authenticator could answer.
    let reset = reset_tokens(&recorder.sent);
    let new_password = "Owner-Recovered-Passw0rd-19"; // gitleaks:allow
    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .peer_addr(peer())
            .uri("/api/v1/auth/reset/confirm")
            .set_json(json!({
                "tenant_id": f.tenant_id,
                "token": reset.first().expect("a reset mail"),
                "new_password": new_password,
            }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let resp = login(&app, &f, new_password).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "no MFA challenge from the thief's TOTP ({thiefs_totp} is not asked for)"
    );
}

/// D-a: the lock itself wipes the credentials (password scrambled through the
/// repository: OPAQUE record dropped, epoch bumped; every TOTP secret and
/// WebAuthn credential removed), and while the report is open neither the
/// legacy unlock nor `PUT status=Active` reopens the account (409). L2: the
/// report records the lock as complete.
#[actix_rt::test]
async fn d_a_the_lock_wipes_credentials_and_the_legacy_unlocks_refuse() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let resp = login(&app, &f, VICTIM_PASSWORD).await;
    let thief = Session::from_response(&resp);
    let thiefs_totp = enroll_totp(&app, &thief).await;
    register_passkey(&app, &thief, Some(&thiefs_totp)).await;
    f.db.query(
        "CREATE opaque_credential CONTENT { tenant_id: $t, user_id: $u, \
         credential_identifier: 'cid', suite: 'ristretto255_sha512', ksf: 'argon2id', \
         record: 'stale-record' }",
    )
    .bind(("t", f.tenant_id.to_string()))
    .bind(("u", f.user_id.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();
    assert_eq!(
        count_rows(
            &f.db,
            "SELECT * FROM opaque_credential WHERE user_id = $u",
            f.user_id
        )
        .await,
        1
    );
    assert_eq!(
        count_rows(
            &f.db,
            "SELECT * FROM webauthn_credential WHERE user_id = $u",
            f.user_id
        )
        .await,
        1,
        "control: the thief's passkey is stored"
    );
    let users = SurrealUserRepository::new(f.db.clone());
    let before = users.get_by_id(f.tenant_id, f.user_id).await.unwrap();
    let resp = test::call_service(
        &app,
        thief
            .request(test::TestRequest::put().uri(&format!("/api/v1/users/{}", f.user_id)))
            .set_json(json!({ "email": ATTACKER_EMAIL, "current_password": VICTIM_PASSWORD }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let (tenant, change, token) = notice_link(&recorder.sent);
    test::call_service(&app, report_request(&tenant, &change, &token)).await;

    let locked = users.get_by_id(f.tenant_id, f.user_id).await.unwrap();
    assert_eq!(locked.status, UserStatus::Locked);
    assert!(
        locked.credential_version > before.credential_version,
        "the password was scrambled at the lock (epoch {} -> {})",
        before.credential_version,
        locked.credential_version
    );
    assert!(locked.mfa_secret.is_none(), "TOTP removed at the lock");
    assert!(!locked.mfa_enabled);
    assert_eq!(
        count_rows(
            &f.db,
            "SELECT * FROM webauthn_credential WHERE user_id = $u",
            f.user_id
        )
        .await,
        0,
        "every WebAuthn credential removed at the lock"
    );
    assert_eq!(
        count_rows(
            &f.db,
            "SELECT * FROM opaque_credential WHERE user_id = $u",
            f.user_id
        )
        .await,
        0,
        "the OPAQUE record is dropped with the password"
    );

    let admin = admin_session(&app, &f).await;
    let report = the_report(&app, &admin).await;
    assert_eq!(report["lock_incomplete"], false, "the lock completed");

    let resp = test::call_service(
        &app,
        admin
            .request(test::TestRequest::post().uri(&format!("/api/v1/users/{}/unlock", f.user_id)))
            .to_request(),
    )
    .await;
    assert_eq!(
        resp.status().as_u16(),
        409,
        "the legacy unlock refuses while a report is open"
    );
    assert_eq!(
        admin_put(&app, &admin, &f, json!({ "status": "Active" })).await,
        409,
        "PUT status=Active refuses while a report is open"
    );
    // H-144 follow-up: `PendingVerification` lets the account act as `Active`
    // does (a federated sign-in, a token exchange), so it reopens it too.
    assert_eq!(
        admin_put(&app, &admin, &f, json!({ "status": "PendingVerification" })).await,
        409,
        "PUT status=PendingVerification refuses while a report is open"
    );
    assert_eq!(
        users
            .get_by_id(f.tenant_id, f.user_id)
            .await
            .unwrap()
            .status,
        UserStatus::Locked
    );
}

/// H2a: redeeming one notice voids every other unused notice of the account in
/// the same transaction, and no notice is redeemed while a report is open.
#[actix_rt::test]
async fn h2a_stacked_notices_cannot_move_the_account_after_a_report() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let admin = admin_session(&app, &f).await;
    let b = "b-address@example.test";
    let c = "c-address@example.test";

    assert_eq!(
        admin_put(&app, &admin, &f, json!({ "email": b })).await,
        200
    );
    verify_current_address(&f).await;
    assert_eq!(
        admin_put(&app, &admin, &f, json!({ "email": c })).await,
        200
    );
    let links = notice_links(&recorder.sent);
    assert_eq!(links.len(), 2, "A and B were each told");
    let (a_link, b_link) = (links[0].clone(), links[1].clone());

    test::call_service(&app, report_request(&a_link.0, &a_link.1, &a_link.2)).await;
    let users = SurrealUserRepository::new(f.db.clone());
    assert_eq!(
        users.get_by_id(f.tenant_id, f.user_id).await.unwrap().email,
        VICTIM_EMAIL
    );

    let resp = test::call_service(&app, report_request(&b_link.0, &b_link.1, &b_link.2)).await;
    assert_eq!(resp.status().as_u16(), 200, "the same uniform answer");
    let account = users.get_by_id(f.tenant_id, f.user_id).await.unwrap();
    assert_eq!(account.email, VICTIM_EMAIL, "the account stays on A");
    assert_eq!(account.status, UserStatus::Locked);
    let repo = SurrealAccountLockReportRepository::new(f.db.clone());
    assert_eq!(
        repo.list_reports(f.tenant_id, None, page())
            .await
            .unwrap()
            .total,
        1,
        "B's link filed nothing"
    );
    assert!(
        repo.get_notice(f.tenant_id, b_link.1.parse().unwrap())
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_some(),
        "B's notice was voided by A's redemption"
    );

    let report = the_report(&app, &admin).await;
    recorder.sent.lock().unwrap().clear();
    let resp = unlock_with(
        &app,
        &admin,
        report["id"].as_str().unwrap(),
        json!({ "outcome": "restore_previous", "resolution_note": "checked" }),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let sent = recorder.sent.lock().unwrap().clone();
    let resets: Vec<&OutboundMailMessage> = sent
        .iter()
        .filter(|m| m.mail_type == MailType::PasswordReset)
        .collect();
    assert_eq!(resets.len(), 1);
    assert_eq!(resets[0].to_address, VICTIM_EMAIL, "the reset goes to A");
}

/// H2b: when the old address now belongs to another account the lock does not
/// restore it; it unverifies the current address and deletes its reset and
/// verification tokens, and records both facts. `restore_previous` then
/// refuses (409, the report stays open); `reject_report` resolves it with the
/// reset to the report's new address.
#[actix_rt::test]
async fn h2b_an_old_address_held_by_another_account_is_not_restored() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let admin = admin_session(&app, &f).await;
    let b = "b-address@example.test";
    assert_eq!(
        admin_put(&app, &admin, &f, json!({ "email": b })).await,
        200
    );
    verify_current_address(&f).await;
    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .peer_addr(peer())
            .uri("/api/v1/auth/reset")
            .set_json(json!({ "tenant_id": f.tenant_id, "email": b }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let pending_resets = "SELECT * FROM password_reset_token WHERE user_id = $u \
                          AND consumed_at IS NONE";
    settle().await;
    assert_eq!(count_rows(&f.db, pending_resets, f.user_id).await, 1);

    // Another account of the tenant takes the old address.
    SurrealUserRepository::new(f.db.clone())
        .create(CreateUser {
            tenant_id: f.tenant_id,
            username: "newcomer".into(),
            email: VICTIM_EMAIL.into(),
            password: VICTIM_PASSWORD.into(),
            metadata: None,
        })
        .await
        .unwrap();

    let (tenant, change, token) = notice_link(&recorder.sent);
    test::call_service(&app, report_request(&tenant, &change, &token)).await;
    let account = SurrealUserRepository::new(f.db.clone())
        .get_by_id(f.tenant_id, f.user_id)
        .await
        .unwrap();
    assert_eq!(account.status, UserStatus::Locked);
    assert_eq!(account.email, b, "the old address is not restored");
    assert!(
        account.email_verified_at.is_none(),
        "the current address is no longer trusted"
    );
    assert!(
        account.email_is_unproven_claim(),
        "TA-01: it is held as the holder's claim"
    );
    assert_eq!(
        count_rows(&f.db, pending_resets, f.user_id).await,
        0,
        "its pending reset link is gone"
    );
    let report = the_report(&app, &admin).await;
    assert_eq!(report["previous_address_restored"], false);
    assert_eq!(report["current_email"], b);

    let id = report["id"].as_str().unwrap().to_owned();
    recorder.sent.lock().unwrap().clear();
    let resp = unlock_with(
        &app,
        &admin,
        &id,
        json!({ "outcome": "restore_previous", "resolution_note": "checked" }),
    )
    .await;
    assert_eq!(
        resp.status().as_u16(),
        409,
        "the old address belongs to another account"
    );
    assert_eq!(the_report(&app, &admin).await["status"], "open");
    assert!(
        !recorder
            .sent
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.mail_type == MailType::PasswordReset),
        "no reset mail on a refused unlock"
    );

    let resp = unlock_with(
        &app,
        &admin,
        &id,
        json!({ "outcome": "reject_report", "resolution_note": "the change was genuine" }),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["report"]["outcome"], "reject_report");
    let sent = recorder.sent.lock().unwrap().clone();
    let reset = sent
        .iter()
        .find(|m| m.mail_type == MailType::PasswordReset)
        .expect("a reset mail");
    assert_eq!(reset.to_address, b, "to the report's new address");
}

/// TA-01: an account is found by its address in any letter case, and the reset
/// mail goes to the address as it is stored, not as it was typed.
#[actix_rt::test]
async fn ta_01_a_reset_is_mailed_to_the_stored_spelling() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .peer_addr(peer())
            .uri("/api/v1/auth/reset")
            .set_json(json!({ "tenant_id": f.tenant_id, "email": VICTIM_EMAIL.to_uppercase() }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    settle().await;
    let sent = recorder.sent.lock().unwrap();
    let to: Vec<_> = sent.iter().map(|m| m.to_address.as_str()).collect();
    assert_eq!(to, [VICTIM_EMAIL]);
}

/// D-b: the unlock requires an `outcome`; `reject_report` puts the report's
/// new address back, verified, and sends the reset there.
#[actix_rt::test]
async fn d_b_the_reviewer_chooses_where_the_reset_goes() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    change_own_email(&app, &f).await;
    let (tenant, change, token) = notice_link(&recorder.sent);
    test::call_service(&app, report_request(&tenant, &change, &token)).await;
    let admin = admin_session(&app, &f).await;
    let report = the_report(&app, &admin).await;
    let id = report["id"].as_str().unwrap().to_owned();
    assert_eq!(report["previous_address_restored"], true);
    assert_eq!(report["current_email"], VICTIM_EMAIL);

    let resp = unlock_with(
        &app,
        &admin,
        &id,
        json!({ "resolution_note": "no outcome" }),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 400, "the outcome is required");
    assert_eq!(the_report(&app, &admin).await["status"], "open");

    recorder.sent.lock().unwrap().clear();
    let resp = unlock_with(
        &app,
        &admin,
        &id,
        json!({ "outcome": "reject_report", "resolution_note": "the owner moved mailbox" }),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["report"]["status"], "resolved");
    assert_eq!(body["report"]["outcome"], "reject_report");
    let account = SurrealUserRepository::new(f.db.clone())
        .get_by_id(f.tenant_id, f.user_id)
        .await
        .unwrap();
    assert_eq!(account.email, ATTACKER_EMAIL, "the new address is back");
    assert!(account.email_verified_at.is_some(), "marked verified");
    assert_eq!(account.status, UserStatus::Active);
    let sent = recorder.sent.lock().unwrap().clone();
    let reset = sent
        .iter()
        .find(|m| m.mail_type == MailType::PasswordReset)
        .expect("a reset mail");
    assert_eq!(reset.to_address, ATTACKER_EMAIL);
}

/// D-c: an administrator's email change clears the verification and sends the
/// first-verification mail to the new address, as a self change does.
#[actix_rt::test]
async fn d_c_an_administrators_email_change_clears_the_verification() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let admin = admin_session(&app, &f).await;
    let new = "set-by-admin@example.test";
    assert_eq!(
        admin_put(&app, &admin, &f, json!({ "email": new })).await,
        200
    );
    let account = SurrealUserRepository::new(f.db.clone())
        .get_by_id(f.tenant_id, f.user_id)
        .await
        .unwrap();
    assert!(
        account.email_verified_at.is_none(),
        "the new address is not verified by an administrator's word"
    );
    let sent = recorder.sent.lock().unwrap().clone();
    assert!(
        sent.iter()
            .any(|m| m.mail_type == MailType::EmailVerification && m.user_id == f.user_id),
        "the new address is sent the verification mail"
    );
}

/// S3 re-check N1: whether the address changed is decided inside the write. An
/// administrator repeats the address the request read as current while another
/// writer moves the account to a verified one: written over that one, the old
/// address must not come back marked verified, and it is sent the link.
#[actix_rt::test]
async fn n1_an_address_changed_during_an_administrators_write_is_not_left_verified() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let admin = admin_session(&app, &f).await;
    recorder.sent.lock().unwrap().clear();
    // Holds the administrator's write open, so that the other one commits
    // after the request has read the account and before it has written it.
    f.db.query(format!(
        "DEFINE EVENT slow ON TABLE user \
         WHEN $event = 'UPDATE' AND $after.email = '{VICTIM_EMAIL}' THEN {{ sleep(400ms) }}"
    ))
    .await
    .unwrap()
    .check()
    .unwrap();

    let users = SurrealUserRepository::new(f.db.clone());
    let (status, other) = futures::join!(
        admin_put(&app, &admin, &f, json!({ "email": VICTIM_EMAIL })),
        async {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let elsewhere = UpdateUser {
                email: Some("elsewhere@example.test".into()),
                email_verified_at: Some(Some(chrono::Utc::now())),
                ..Default::default()
            };
            users.update(f.tenant_id, f.user_id, elsewhere).await
        }
    );
    assert_eq!(status, 200);
    assert_eq!(other.unwrap().email, "elsewhere@example.test");
    let account = users.get_by_id(f.tenant_id, f.user_id).await.unwrap();
    assert_eq!(account.email, VICTIM_EMAIL, "the administrator wrote last");
    assert!(
        account.email_verified_at.is_none(),
        "the address was written over a different one"
    );
    assert!(
        recorder
            .sent
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.mail_type == MailType::EmailVerification && m.to_address == VICTIM_EMAIL),
        "the unverified address is sent the link"
    );
}

/// Repeating the current address changes nothing: it stays verified, and
/// nobody is mailed.
#[actix_rt::test]
async fn n1_repeating_the_current_address_keeps_it_verified() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let admin = admin_session(&app, &f).await;
    recorder.sent.lock().unwrap().clear();
    assert_eq!(
        admin_put(&app, &admin, &f, json!({ "email": VICTIM_EMAIL })).await,
        200
    );
    let account = SurrealUserRepository::new(f.db.clone())
        .get_by_id(f.tenant_id, f.user_id)
        .await
        .unwrap();
    assert!(account.email_verified_at.is_some());
    assert!(recorder.sent.lock().unwrap().is_empty());
}

/// L3: an unlock that fails leaves the report open, so it can be retried.
#[actix_rt::test]
async fn l3_a_failed_unlock_leaves_the_report_open() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    change_own_email(&app, &f).await;
    let (tenant, change, token) = notice_link(&recorder.sent);
    test::call_service(&app, report_request(&tenant, &change, &token)).await;
    let admin = admin_session(&app, &f).await;
    let id = the_report(&app, &admin).await["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // The account row disappears under the reviewer: the unlock cannot act.
    f.db.query("DELETE type::record('user', $u)")
        .bind(("u", f.user_id.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
    let resp = unlock_with(
        &app,
        &admin,
        &id,
        json!({ "outcome": "restore_previous", "resolution_note": "checked" }),
    )
    .await;
    assert!(!resp.status().is_success(), "the unlock fails");
    assert_eq!(
        the_report(&app, &admin).await["status"],
        "open",
        "and the report is still open for a retry"
    );
}

/// Allows everything; once armed, the authorization cache's invalidation
/// succeeds `left` more times and then fails.
struct FailingInvalidation {
    left: AtomicIsize,
}

impl AuthzChecker for FailingInvalidation {
    fn check_access<'a>(
        &'a self,
        request: &'a AccessRequest,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<AccessDecision>> + Send + 'a>> {
        let _ = request;
        Box::pin(async { Ok(AccessDecision::Allow) })
    }

    fn invalidate_subject<'a>(
        &'a self,
        _tenant_id: Uuid,
        _subject_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
        let left = self.left.fetch_sub(1, Ordering::SeqCst);
        Box::pin(async move {
            if left > 0 {
                Ok(())
            } else {
                Err(AxiamError::Internal("invalidation unavailable".into()))
            }
        })
    }
}

/// N-030: whatever step of the unlock fails, the account is never `Active`
/// while its report is still open.
#[actix_rt::test]
async fn a_failing_step_never_leaves_an_active_account_with_an_open_report() {
    for successes in [0, 1] {
        let f = setup(true).await;
        let auth = test_auth_config();
        let recorder = RecordingPublisher::default();
        let checker = Arc::new(FailingInvalidation {
            left: AtomicIsize::new(isize::MAX),
        });
        let app = test_app!(
            f.db,
            auth,
            recorder,
            axiam_core::models::reactor::noop_reactor_gate(),
            Arc::new(RecordingOutbox::default()),
            checker.clone() as Arc<dyn AuthzChecker>
        );
        change_own_email(&app, &f).await;
        let (tenant, change, token) = notice_link(&recorder.sent);
        test::call_service(&app, report_request(&tenant, &change, &token)).await;
        let admin = admin_session(&app, &f).await;
        let id = the_report(&app, &admin).await["id"]
            .as_str()
            .unwrap()
            .to_owned();
        checker.left.store(successes, Ordering::SeqCst);

        let resp = unlock_with(&app, &admin, &id, json!({ "outcome": "restore_previous" })).await;

        let status = resp.status().as_u16();
        let report = the_report(&app, &admin).await;
        let account = SurrealUserRepository::new(f.db.clone())
            .get_by_id(f.tenant_id, f.user_id)
            .await
            .unwrap();
        assert!(
            account.status != UserStatus::Active || report["status"] == "resolved",
            "{successes}: an Active account with an open report"
        );
        if successes == 0 {
            // Before the write: nothing moved, and the reviewer retries.
            assert_ne!(status, 200);
            assert_eq!(account.status, UserStatus::Locked);
            assert_eq!(report["status"], "open");
        } else {
            // After the write: it is complete, and the late failure says so.
            assert_eq!(status, 200, "{successes}");
            assert_eq!(account.status, UserStatus::Active);
            assert_eq!(report["status"], "resolved");
            assert_eq!(report["lock_incomplete"], false);
        }
    }
}

/// N-029: of two reviewers unlocking one report at the same time with
/// different outcomes, one wins completely and the other changes nothing.
#[actix_rt::test]
async fn of_two_concurrent_reviewers_one_wins_and_the_other_changes_nothing() {
    for round in 0..4 {
        let f = setup(true).await;
        let auth = test_auth_config();
        let recorder = RecordingPublisher::default();
        let outbox = Arc::new(RecordingOutbox::default());
        account_event_receiver(&f).await;
        let gate = axiam_core::models::reactor::noop_reactor_gate();
        let app = test_app!(f.db, auth, recorder, gate, outbox);
        change_own_email(&app, &f).await;
        let (tenant, change, token) = notice_link(&recorder.sent);
        test::call_service(&app, report_request(&tenant, &change, &token)).await;
        let admin = admin_session(&app, &f).await;
        let id = the_report(&app, &admin).await["id"]
            .as_str()
            .unwrap()
            .to_owned();
        recorder.sent.lock().unwrap().clear();
        outbox.submitted.lock().unwrap().clear();

        let mut outcomes = [
            ("restore_previous", VICTIM_EMAIL),
            ("reject_report", ATTACKER_EMAIL),
        ];
        if round % 2 == 1 {
            outcomes.reverse();
        }
        let (a, b) = tokio::join!(
            unlock_with(&app, &admin, &id, json!({ "outcome": outcomes[0].0 })),
            unlock_with(&app, &admin, &id, json!({ "outcome": outcomes[1].0 })),
        );
        let statuses = [a.status().as_u16(), b.status().as_u16()];
        let winner = match statuses {
            [200, 409] => 0,
            [409, 200] => 1,
            other => panic!("round {round}: one 200 and one 409, got {other:?}"),
        };
        let (outcome, address) = outcomes[winner];

        let report = the_report(&app, &admin).await;
        assert_eq!(report["status"], "resolved");
        assert_eq!(report["outcome"], outcome, "round {round}");
        let account = SurrealUserRepository::new(f.db.clone())
            .get_by_id(f.tenant_id, f.user_id)
            .await
            .unwrap();
        assert_eq!(account.email, address, "round {round}");
        assert_eq!(account.status, UserStatus::Active);
        assert!(account.email_verified_at.is_some());
        assert_eq!(
            account.email_provenance.map(|p| (p.source, p.address)),
            Some((EmailSource::Verification, address.to_owned()))
        );
        let sent = recorder.sent.lock().unwrap().clone();
        let resets: Vec<&str> = sent
            .iter()
            .filter(|m| m.mail_type == MailType::PasswordReset)
            .map(|m| m.to_address.as_str())
            .collect();
        assert_eq!(resets, [address], "round {round}");
        assert_eq!(password_notices(&recorder.sent).len(), 1, "round {round}");
        assert_eq!(
            std::mem::take(&mut *outbox.submitted.lock().unwrap()),
            [SsfEventType::AccountEnabled.uri()],
            "round {round}"
        );
        for action in ["account.lock_report_resolved", "account.unlocked"] {
            assert_eq!(audit_count(&f.db, f.tenant_id, action).await, 1, "{action}");
        }
    }
}

/// L5: a notice of a tombstoned tenant is unredeemable at once.
#[actix_rt::test]
async fn l5_a_tombstoned_tenants_notice_locks_nothing() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    change_own_email(&app, &f).await;
    let (tenant, change, token) = notice_link(&recorder.sent);
    SurrealTenantRepository::new(f.db.clone())
        .delete(f.tenant_id)
        .await
        .unwrap();
    let resp = test::call_service(&app, report_request(&tenant, &change, &token)).await;
    assert_eq!(resp.status().as_u16(), 200, "the same uniform answer");
    let account = SurrealUserRepository::new(f.db.clone())
        .get_by_id(f.tenant_id, f.user_id)
        .await
        .unwrap();
    assert_ne!(account.status, UserStatus::Locked, "nothing was locked");
    assert_eq!(
        SurrealAccountLockReportRepository::new(f.db.clone())
            .list_reports(f.tenant_id, None, page())
            .await
            .unwrap()
            .total,
        0,
        "no report was filed"
    );
}

/// L2 (fail closed): a report filed by the redemption alone, before the
/// handler has finished the credential wipe, reads as `lock_incomplete`.
#[actix_rt::test]
async fn l2_a_redemption_alone_files_the_report_as_lock_incomplete() {
    let f = setup(true).await;
    let repo = SurrealAccountLockReportRepository::new(f.db.clone());
    let hash = "d".repeat(64);
    let n = repo
        .create_notice(
            axiam_core::models::account_lock_report::CreateEmailChangeNotice {
                tenant_id: f.tenant_id,
                user_id: f.user_id,
                old_email: "old@example.test".into(),
                new_email: VICTIM_EMAIL.into(),
                token_hash: hash.clone(),
                expires_at: chrono::Utc::now() + chrono::Duration::days(7),
            },
        )
        .await
        .unwrap();
    repo.redeem_notice(f.tenant_id, n.id, &hash).await.unwrap();
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let admin = admin_session(&app, &f).await;
    let report = the_report(&app, &admin).await;
    assert_eq!(report["lock_incomplete"], true);
    let account = SurrealUserRepository::new(f.db.clone())
        .get_by_id(f.tenant_id, f.user_id)
        .await
        .unwrap();
    assert_eq!(
        account.status,
        UserStatus::Locked,
        "the status is written in the redemption's own transaction"
    );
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
                _ => test::TestRequest::post().set_json(json!({ "outcome": "restore_previous" })),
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

/// CA-02: the random password of a reported account, and the one of its unlock,
/// follow the setting that keeps the form of 1.7: the reset of 1.7 fails on
/// any other.
#[actix_rt::test]
async fn the_password_of_a_reported_account_is_scrambled_in_the_configured_form() {
    for (compat, form) in [(true, "$argon2id$"), (false, "v2.")] {
        let f = setup(true).await;
        let auth = AuthConfig {
            pepper: Some(Uuid::new_v4().to_string().into()),
            password_hash_1_7_compat: compat,
            ..test_auth_config()
        };
        let users = SurrealUserRepository::new(f.db.clone());
        users
            .update(
                f.tenant_id,
                f.user_id,
                UpdateUser {
                    password_hash: Some(auth.peppers().hash(VICTIM_PASSWORD).unwrap()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let recorder = RecordingPublisher::default();
        let app = test_app!(f.db, auth, recorder);
        change_own_email(&app, &f).await;
        let hash = || async {
            users
                .get_by_id(f.tenant_id, f.user_id)
                .await
                .unwrap()
                .password_hash
        };
        let before = hash().await;
        let (tenant, change, token) = notice_link(&recorder.sent);
        test::call_service(&app, report_request(&tenant, &change, &token)).await;
        let scrambled = hash().await;
        assert_ne!(scrambled, before);
        assert!(
            scrambled.starts_with(form),
            "report: not in the form {form}"
        );

        // `admin_session` stores its own account without a pepper.
        let reviewing = AuthConfig {
            pepper: None,
            pepper_previous: None,
            ..auth.clone()
        };
        let signing_in = test_app!(f.db, reviewing, recorder);
        let admin = admin_session(&signing_in, &f).await;
        let report = the_report(&app, &admin).await;
        let resp = unlock_with(
            &app,
            &admin,
            report["id"].as_str().unwrap(),
            json!({ "resolution_note": "confirmed", "outcome": "restore_previous" }),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 200);
        let unlocked = hash().await;
        assert_ne!(unlocked, scrambled);
        assert!(unlocked.starts_with(form), "unlock: not in the form {form}");
    }
}

/// R-01: the hashes of the lock and of the unlock take a permit. The report is
/// public and its answer says nothing, so it waits for one rather than drop the
/// lock; the reviewer's unlock answers 503 and changes nothing.
#[actix_rt::test]
async fn the_lock_and_the_unlock_hash_under_a_permit() {
    let f = setup(true).await;
    let auth = AuthConfig {
        max_concurrent_hashes: 1,
        hash_acquire_timeout_secs: 0,
        ..test_auth_config()
    };
    let recorder = RecordingPublisher::default();
    let permits;
    let app = test_app!(
        f.db,
        auth,
        recorder,
        axiam_core::models::reactor::noop_reactor_gate(),
        Arc::new(RecordingOutbox::default()),
        Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>,
        permits
    );
    change_own_email(&app, &f).await;
    let (tenant, change, token) = notice_link(&recorder.sent);
    let admin = admin_session(&app, &f).await;
    let users = SurrealUserRepository::new(f.db.clone());
    let read = || async { users.get_by_id(f.tenant_id, f.user_id).await.unwrap() };
    let before = read().await;

    let held = permits.clone().try_acquire_owned().expect("the one permit");
    let mut report = std::pin::pin!(test::call_service(
        &app,
        report_request(&tenant, &change, &token)
    ));
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(1), &mut report)
            .await
            .is_err(),
        "the report waits for a permit"
    );
    assert_eq!(read().await.password_hash, before.password_hash);
    drop(held);
    assert_eq!(report.await.status().as_u16(), 200);
    let locked = read().await;
    assert_eq!(locked.status, UserStatus::Locked);
    assert_ne!(locked.password_hash, before.password_hash);

    let resp = test::call_service(
        &app,
        admin
            .request(test::TestRequest::get().uri("/api/v1/account-lock-reports?status=open"))
            .to_request(),
    )
    .await;
    let listed: Value = test::read_body_json(resp).await;
    let report_id = listed["items"][0]["id"].as_str().unwrap().to_owned();

    let _held = permits.try_acquire_owned().expect("the one permit");
    let body = json!({ "resolution_note": "confirmed", "outcome": "restore_previous" });
    let resp = unlock_with(&app, &admin, &report_id, body).await;
    assert_eq!(resp.status().as_u16(), 503);
    let still = read().await;
    assert_eq!(still.status, UserStatus::Locked);
    assert_eq!(still.password_hash, locked.password_hash);
}
