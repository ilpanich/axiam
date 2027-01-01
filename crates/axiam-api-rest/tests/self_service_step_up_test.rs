//! SB-08 (audit lead N1): a console session alone must not be enough to take
//! an account over durably.
//!
//! The chain the audit traced, all with ONE session and no knowledge of the
//! password: change the account's email to an attacker address, replace the
//! confirmed TOTP factor with the attacker's, request a password reset to the
//! new address, confirm it, and sign in with the new password and the
//! attacker's TOTP. `change_password` already refuses a session-only caller
//! (T-04-21: it re-verifies the current password); these tests hold the paths
//! beside it to the same rule (maintainer decision D-1):
//!
//! * a self-service email change requires the current password, and the new
//!   address is sent the first-verification mail and stays unverified until
//!   that link is followed;
//! * a password reset is never mailed to an address whose `email_verified_at`
//!   is unset;
//! * enrolling (TOTP confirm, passkey finish), deleting or resetting an MFA
//!   method on one's own account requires the current password. Since the
//!   wave-3 review (H1) that includes the FIRST factor; a directory account
//!   proves the directory's password instead of a local one (F-03, M-3).
//!
//! An administrator acting on another user is not affected: that is the way
//! out for a user who has lost a factor or their password.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_core::error::AxiamResult;
use axiam_core::models::directory::{
    DirectoryAuthError, DirectoryAuthenticator, DirectoryFuture, DirectoryIdentity,
};
use axiam_core::models::mail::{MailType, OutboundMailMessage};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::settings::system_defaults;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    MailPublisher, OrganizationRepository, SettingsRepository, TenantRepository, UserRepository,
    WebauthnCredentialRepository,
};
use axiam_db::repository::{
    SurrealOrganizationRepository, SurrealSessionRepository, SurrealSettingsRepository,
    SurrealTenantRepository, SurrealUserRepository, SurrealWebauthnCredentialRepository,
};
use serde_json::{Value, json};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

#[path = "support/after_answer.rs"]
mod after_answer;
use after_answer::{settle, wait_until};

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

const DIRECTORY_PASSWORD: &str = "Directory-Held-Passw0rd-11"; // gitleaks:allow
const DIRECTORY_ENTRY: &str = "entry-uuid-1";

/// A directory that accepts [`DIRECTORY_PASSWORD`], or answers nothing at all.
struct StubDirectory {
    down: bool,
}

impl DirectoryAuthenticator for StubDirectory {
    fn authenticate<'a>(
        &'a self,
        _tenant_id: Uuid,
        login_name: &'a str,
        password: &'a str,
    ) -> DirectoryFuture<'a, Result<DirectoryIdentity, DirectoryAuthError>> {
        Box::pin(async move {
            if self.down {
                return Err(DirectoryAuthError::Unavailable);
            }
            if password != DIRECTORY_PASSWORD {
                return Err(DirectoryAuthError::InvalidCredentials);
            }
            Ok(DirectoryIdentity {
                external_id: DIRECTORY_ENTRY.into(),
                dn: "uid=victim,ou=people,dc=example,dc=test".into(),
                username: Some(login_name.to_owned()),
                email: Some(VICTIM_EMAIL.into()),
                display_name: None,
            })
        })
    }
}

macro_rules! test_app {
    ($db:expr, $auth:expr, $recorder:expr) => {
        test_app!($db, $auth, $recorder, StubDirectory { down: false })
    };
    ($db:expr, $auth:expr, $recorder:expr, $directory:expr) => {{
        let mut state = AppState::for_test($db.clone(), $auth.clone());
        state.auth_service = state
            .auth_service
            .clone()
            .with_directory_authenticator(Arc::new($directory));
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

/// A TOTP code for `secret_b32` at `step_offset` steps from now. The server
/// records the last step used, so a second code in one test takes the next
/// step (the verifier's skew of one accepts it).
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

/// The proof fields of a request: none, the password, or the password and a
/// code of the authenticator app the account has (TA-30).
fn no_proof() -> Value {
    json!({})
}

fn password(password: &str) -> Value {
    json!({ "current_password": password })
}

fn password_and_code(password: &str, secret: &str, step_offset: i64) -> Value {
    json!({
        "current_password": password,
        "factor_proof": { "totp_code": totp_code(secret, step_offset) },
    })
}

/// Enrol a TOTP factor with `session` and the fields of `proof`, confirming with the code `step_offset` steps from now. Returns the
/// confirm status and the secret that was staged.
///
/// The server refuses a code from a step at or before the last one the
/// account used (SECHRD-01), whichever secret it came from; the offsets keep
/// one test's codes on distinct, increasing steps, as 30 seconds between the
/// victim's and the attacker's actions would.
async fn enroll_totp<S>(app: &S, session: &Session, proof: Value, step_offset: i64) -> (u16, String)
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
    let mut confirm = proof;
    confirm["totp_code"] = json!(totp_code(&secret, step_offset));
    let resp = test::call_service(
        app,
        session
            .request(test::TestRequest::post().uri("/api/v1/auth/mfa/confirm"))
            .set_json(confirm)
            .to_request(),
    )
    .await;
    (resp.status().as_u16(), secret)
}

/// The victim signs in and enrols TOTP as their first factor. Returns the
/// session (the one the attacker later holds) and the victim's TOTP secret.
async fn victim_with_totp<S>(app: &S, f: &Fixture) -> (Session, String)
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let resp = login(app, f, VICTIM_PASSWORD).await;
    assert_eq!(resp.status().as_u16(), 200, "victim signs in");
    let session = Session::from_response(&resp);
    let (status, secret) = enroll_totp(app, &session, password(VICTIM_PASSWORD), -1).await;
    assert_eq!(
        status, 200,
        "the victim enrols the FIRST factor, with the current password (H1)"
    );
    (session, secret)
}

fn reset_mails_to(sent: &Arc<Mutex<Vec<OutboundMailMessage>>>, address: &str) -> Vec<String> {
    sent.lock()
        .unwrap()
        .iter()
        .filter(|m| m.mail_type == MailType::PasswordReset && m.to_address == address)
        .map(|m| m.template_context["token"].as_str().unwrap().to_owned())
        .collect()
}

// ---------------------------------------------------------------------------
// The whole chain (the audit's validation plan, asserting the secure outcome)
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn n1_chain_a_session_alone_cannot_take_the_account_over() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let (session, _victim_secret) = victim_with_totp(&app, &f).await;

    // Everything below uses only the session: the password is never sent.
    // 1. Point the account at the attacker's mailbox.
    let resp = test::call_service(
        &app,
        session
            .request(test::TestRequest::put().uri(&format!("/api/v1/users/{}", f.user_id)))
            .set_json(json!({ "email": ATTACKER_EMAIL }))
            .to_request(),
    )
    .await;
    let email_change = resp.status().as_u16();

    // 2. Replace the confirmed TOTP factor with the attacker's.
    let (totp_replace, attacker_secret) = enroll_totp(&app, &session, no_proof(), 0).await;

    // 3. Ask for a reset to the attacker's address.
    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .peer_addr(peer())
            .uri("/api/v1/auth/reset")
            .set_json(json!({ "tenant_id": f.tenant_id, "email": ATTACKER_EMAIL }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200, "reset answers uniformly");
    settle().await;
    let tokens = reset_mails_to(&recorder.sent, ATTACKER_EMAIL);

    // 4. Confirm it, and sign in with the new password and the attacker's TOTP.
    let mut takeover = None;
    if let Some(token) = tokens.first() {
        let resp = test::call_service(
            &app,
            test::TestRequest::post()
                .peer_addr(peer())
                .uri("/api/v1/auth/reset/confirm")
                .set_json(json!({
                    "tenant_id": f.tenant_id,
                    "token": token,
                    "new_password": ATTACKER_PASSWORD,
                }))
                .to_request(),
        )
        .await;
        let confirm = resp.status().as_u16();
        let resp = login(&app, &f, ATTACKER_PASSWORD).await;
        let login_status = resp.status().as_u16();
        let mut verify = None;
        if login_status == 202 {
            let body: Value = test::read_body_json(resp).await;
            let challenge = body["challenge_token"].as_str().unwrap_or_default();
            let resp = test::call_service(
                &app,
                test::TestRequest::post()
                    .peer_addr(peer())
                    .uri("/api/v1/auth/mfa/verify")
                    .set_json(json!({
                        "challenge_token": challenge,
                        "totp_code": totp_code(&attacker_secret, 1),
                    }))
                    .to_request(),
            )
            .await;
            verify = Some((
                resp.status().as_u16(),
                cookie_value(&resp, "axiam_access").is_some(),
            ));
        }
        takeover = Some((confirm, login_status, verify));
    }

    let observed = format!(
        "email change {email_change}, TOTP replacement {totp_replace}, \
         reset mails to the attacker {}, reset confirm / login / mfa verify {takeover:?}",
        tokens.len()
    );
    assert!(
        !(200..300).contains(&email_change),
        "a session alone must not change the account's email: {observed}"
    );
    assert!(
        !(200..300).contains(&totp_replace),
        "a session alone must not replace a confirmed TOTP factor: {observed}"
    );
    assert!(
        tokens.is_empty(),
        "no reset link may reach the attacker's address: {observed}"
    );
    assert!(
        !matches!(takeover, Some((_, _, Some((200, true))))),
        "the chain must not end in a signed-in attacker: {observed}"
    );
}

// ---------------------------------------------------------------------------
// Part 1: step-up on a self-service email change; the new address is verified
// through the first-verification flow
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn self_email_change_requires_the_current_password_and_reverification() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let resp = login(&app, &f, VICTIM_PASSWORD).await;
    assert_eq!(resp.status().as_u16(), 200);
    let session = Session::from_response(&resp);
    let uri = format!("/api/v1/users/{}", f.user_id);
    let user_repo = SurrealUserRepository::new(f.db.clone());

    // No step-up: refused, nothing written.
    let resp = test::call_service(
        &app,
        session
            .request(test::TestRequest::put().uri(&uri))
            .set_json(json!({ "email": "new@example.test" }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 400, "no current_password: refused");
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "validation_error", "{body}");

    // Wrong password: refused like `change_password` refuses it.
    let resp = test::call_service(
        &app,
        session
            .request(test::TestRequest::put().uri(&uri))
            .set_json(json!({ "email": "new@example.test", "current_password": "wrong-password" }))
            .to_request(),
    )
    .await;
    assert_eq!(
        resp.status().as_u16(),
        401,
        "wrong current_password: refused"
    );
    let unchanged = user_repo.get_by_id(f.tenant_id, f.user_id).await.unwrap();
    assert_eq!(unchanged.email, VICTIM_EMAIL);
    assert!(unchanged.email_verified_at.is_some());
    assert_eq!(
        unchanged.failed_login_attempts, 1,
        "a wrong step-up password counts against the lockout policy"
    );

    // Fields other than the email still need no step-up.
    let resp = test::call_service(
        &app,
        session
            .request(test::TestRequest::put().uri(&uri))
            .set_json(json!({ "metadata": { "display_name": "V" } }))
            .to_request(),
    )
    .await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "a metadata-only edit is unchanged"
    );

    // Correct password: the address changes, is unverified, and is sent the
    // first-verification mail; no reset mail can reach it before that.
    let resp = test::call_service(
        &app,
        session
            .request(test::TestRequest::put().uri(&uri))
            .set_json(json!({ "email": "new@example.test", "current_password": VICTIM_PASSWORD }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["email"], "new@example.test");
    assert_eq!(body["email_verified"], false);
    let verification: Vec<String> = recorder
        .sent
        .lock()
        .unwrap()
        .iter()
        .filter(|m| {
            m.mail_type == MailType::EmailVerification && m.to_address == "new@example.test"
        })
        .map(|m| m.template_context["token"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        verification.len(),
        1,
        "the new address is sent the first-verification mail"
    );

    let reset = |email: &'static str| {
        test::TestRequest::post()
            .peer_addr(peer())
            .uri("/api/v1/auth/reset")
            .set_json(json!({ "tenant_id": f.tenant_id, "email": email }))
            .to_request()
    };
    let resp = test::call_service(&app, reset("new@example.test")).await;
    assert_eq!(resp.status().as_u16(), 200);
    settle().await;
    assert!(reset_mails_to(&recorder.sent, "new@example.test").is_empty());

    // Following the link verifies the new address; recovery then reaches it.
    // The browser that opens it need not be signed in, so no cookie is sent.
    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .peer_addr(peer())
            .uri("/api/v1/auth/verify-email")
            .set_json(json!({ "tenant_id": f.tenant_id, "token": verification[0] }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200, "the verification link works");
    let resp = test::call_service(&app, reset("new@example.test")).await;
    assert_eq!(resp.status().as_u16(), 200);
    wait_until(|| !reset_mails_to(&recorder.sent, "new@example.test").is_empty()).await;
    assert_eq!(reset_mails_to(&recorder.sent, "new@example.test").len(), 1);
}

#[actix_rt::test]
async fn admin_email_change_of_another_user_needs_no_step_up() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);

    // A second user acting as the administrator (the authz checker allows).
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
        &app,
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
    let admin_session = Session::from_response(&resp);

    let resp = test::call_service(
        &app,
        admin_session
            .request(test::TestRequest::put().uri(&format!("/api/v1/users/{}", f.user_id)))
            .set_json(json!({ "email": "fixed-by-admin@example.test" }))
            .to_request(),
    )
    .await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "the administrator path is the way out and asks for no step-up"
    );
}

// ---------------------------------------------------------------------------
// Part 2: no reset mail to an address whose `email_verified_at` is unset
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn password_reset_is_not_mailed_to_an_unverified_address() {
    let f = setup(false).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);

    let reset = || {
        test::TestRequest::post()
            .peer_addr(peer())
            .uri("/api/v1/auth/reset")
            .set_json(json!({ "tenant_id": f.tenant_id, "email": VICTIM_EMAIL }))
            .to_request()
    };
    let resp = test::call_service(&app, reset()).await;
    assert_eq!(resp.status().as_u16(), 200, "uniform answer (D-15)");
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["sent"], json!(true));
    settle().await;
    assert!(
        reset_mails_to(&recorder.sent, VICTIM_EMAIL).is_empty(),
        "an Active account whose address was never verified is not sent a reset link"
    );

    // Once the address is verified the same request is mailed.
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
    let resp = test::call_service(&app, reset()).await;
    assert_eq!(resp.status().as_u16(), 200);
    wait_until(|| !reset_mails_to(&recorder.sent, VICTIM_EMAIL).is_empty()).await;
    assert_eq!(reset_mails_to(&recorder.sent, VICTIM_EMAIL).len(), 1);
}

// ---------------------------------------------------------------------------
// Part 3: re-authentication on MFA changes once a confirmed method exists
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn totp_replacement_requires_the_current_password_and_the_factor() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let (session, secret) = victim_with_totp(&app, &f).await;
    let user_repo = SurrealUserRepository::new(f.db.clone());
    let stored = |u: &axiam_core::models::user::User| u.mfa_secret.clone();
    let before = stored(&user_repo.get_by_id(f.tenant_id, f.user_id).await.unwrap());

    let (status, _) = enroll_totp(&app, &session, no_proof(), 0).await;
    assert_eq!(
        status, 400,
        "no current_password: the confirmed factor stays"
    );
    let (status, _) = enroll_totp(
        &app,
        &session,
        password_and_code("wrong-password", &secret, 0),
        0,
    )
    .await;
    assert_eq!(
        status, 401,
        "wrong current_password: the confirmed factor stays"
    );
    let (status, _) = enroll_totp(&app, &session, password(VICTIM_PASSWORD), 0).await;
    assert_eq!(
        status, 403,
        "the password without the confirmed factor: it stays (TA-30)"
    );
    let after = user_repo.get_by_id(f.tenant_id, f.user_id).await.unwrap();
    assert_eq!(
        stored(&after),
        before,
        "the victim's secret was not replaced"
    );
    assert!(after.mfa_enabled);

    let (status, _) = enroll_totp(
        &app,
        &session,
        password_and_code(VICTIM_PASSWORD, &secret, 0),
        0,
    )
    .await;
    assert_eq!(
        status, 200,
        "with the current password and the factor it is replaced"
    );
}

#[actix_rt::test]
async fn passkey_registration_beside_a_confirmed_factor_requires_both_proofs() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let (session, secret) = victim_with_totp(&app, &f).await;
    let credentials = SurrealWebauthnCredentialRepository::new(f.db.clone());

    assert_eq!(
        register_passkey(&app, &session, no_proof()).await,
        400,
        "no current_password: refused"
    );
    assert_eq!(
        register_passkey(
            &app,
            &session,
            password_and_code("wrong-password", &secret, 0)
        )
        .await,
        401
    );
    assert_eq!(
        register_passkey(&app, &session, password(VICTIM_PASSWORD)).await,
        403,
        "the password without the confirmed factor: refused (TA-30)"
    );
    assert!(
        credentials
            .list_by_user(f.tenant_id, f.user_id)
            .await
            .unwrap()
            .is_empty(),
        "no passkey was registered"
    );
    assert_eq!(
        register_passkey(
            &app,
            &session,
            password_and_code(VICTIM_PASSWORD, &secret, 0)
        )
        .await,
        201
    );
    assert_eq!(
        credentials
            .list_by_user(f.tenant_id, f.user_id)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// Wave-3 review H1 (SB-08 follow-up). The FIRST factor needs the step-up
/// too. A passkey is a way into the account on its own: a discoverable
/// credential signs in through `finish_discoverable_authentication` with a full
/// session, without the password, and survives a password reset. Exempting the
/// first one let a hijacked session of a victim without MFA plant one.
/// (Rewritten from `first_passkey_needs_no_step_up`, which pinned that
/// behaviour; ground rule 2.)
#[actix_rt::test]
async fn first_passkey_requires_the_current_password() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let resp = login(&app, &f, VICTIM_PASSWORD).await;
    let session = Session::from_response(&resp);
    let credentials = SurrealWebauthnCredentialRepository::new(f.db.clone());

    assert_eq!(
        register_passkey(&app, &session, no_proof()).await,
        400,
        "no current_password: a session alone cannot plant the first passkey"
    );
    assert_eq!(
        register_passkey(&app, &session, password("wrong-password")).await,
        401
    );
    assert!(
        credentials
            .list_by_user(f.tenant_id, f.user_id)
            .await
            .unwrap()
            .is_empty(),
        "no passkey was registered"
    );
    assert_eq!(
        register_passkey(&app, &session, password(VICTIM_PASSWORD)).await,
        201,
        "with the current password the first passkey is registered"
    );
}

/// Wave-3 review H1: the first TOTP factor needs the step-up as well. An
/// attacker's TOTP enrolled from a hijacked session would hold the victim at
/// a second factor they do not have (a denial of service on the victim).
#[actix_rt::test]
async fn first_totp_requires_the_current_password() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let resp = login(&app, &f, VICTIM_PASSWORD).await;
    let session = Session::from_response(&resp);
    let user_repo = SurrealUserRepository::new(f.db.clone());

    let (status, _) = enroll_totp(&app, &session, no_proof(), -1).await;
    assert_eq!(status, 400, "no current_password: no first TOTP factor");
    let (status, _) = enroll_totp(&app, &session, password("wrong-password"), -1).await;
    assert_eq!(status, 401);
    assert!(
        !user_repo
            .get_by_id(f.tenant_id, f.user_id)
            .await
            .unwrap()
            .mfa_enabled,
        "no factor was enrolled"
    );
    let (status, _) = enroll_totp(&app, &session, password(VICTIM_PASSWORD), 0).await;
    assert_eq!(status, 200);
}

/// Sign the victim in, then bind the account to the directory: the session a
/// thief holds.
async fn directory_session<S>(app: &S, f: &Fixture) -> Session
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
    SurrealUserRepository::new(f.db.clone())
        .mark_directory_account(f.tenant_id, f.user_id, DIRECTORY_ENTRY)
        .await
        .unwrap();
    session
}

async fn failed_attempts(f: &Fixture) -> u32 {
    SurrealUserRepository::new(f.db.clone())
        .get_by_id(f.tenant_id, f.user_id)
        .await
        .unwrap()
        .failed_login_attempts
}

async fn passkeys(f: &Fixture) -> usize {
    SurrealWebauthnCredentialRepository::new(f.db.clone())
        .list_by_user(f.tenant_id, f.user_id)
        .await
        .unwrap()
        .len()
}

/// F-03 / M-3: a directory account's factors, the first included, need the
/// directory's password. (Rewritten from
/// `directory_account_first_factor_needs_no_step_up`, which pinned the
/// exemption.)
#[actix_rt::test]
async fn directory_account_passkeys_need_the_directory_password() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let session = directory_session(&app, &f).await;

    assert_eq!(
        register_passkey(&app, &session, no_proof()).await,
        400,
        "no current_password: a session alone cannot plant a passkey"
    );
    assert_eq!(failed_attempts(&f).await, 0);
    assert_eq!(
        register_passkey(&app, &session, password("wrong-password")).await,
        401
    );
    assert_eq!(failed_attempts(&f).await, 1, "the refused bind is counted");
    assert_eq!(
        register_passkey(&app, &session, password(VICTIM_PASSWORD)).await,
        401,
        "the local hash is not a credential of a directory account"
    );
    assert_eq!(passkeys(&f).await, 0);

    assert_eq!(
        register_passkey(&app, &session, password(DIRECTORY_PASSWORD)).await,
        201
    );
    // A later factor is held to the same proof, and to the first one (TA-30).
    assert_eq!(register_passkey(&app, &session, no_proof()).await, 400);
    assert_eq!(
        register_passkey(&app, &session, password(DIRECTORY_PASSWORD)).await,
        403
    );
    assert_eq!(passkeys(&f).await, 1);
}

#[actix_rt::test]
async fn directory_account_totp_needs_the_directory_password() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let session = directory_session(&app, &f).await;

    let (status, _) = enroll_totp(&app, &session, no_proof(), -1).await;
    assert_eq!(status, 400, "no current_password: no first TOTP factor");
    let (status, _) = enroll_totp(&app, &session, password("wrong-password"), -1).await;
    assert_eq!(status, 401);
    assert_eq!(failed_attempts(&f).await, 1, "the refused bind is counted");
    assert!(
        !SurrealUserRepository::new(f.db.clone())
            .get_by_id(f.tenant_id, f.user_id)
            .await
            .unwrap()
            .mfa_enabled
    );

    let (status, secret) = enroll_totp(&app, &session, password(DIRECTORY_PASSWORD), 0).await;
    assert_eq!(status, 200);
    // Replacing it is held to the same proof, and to the factor (TA-30).
    // A new app, because enrolments are rate limited.
    let app = test_app!(f.db, auth, recorder);
    let (status, _) = enroll_totp(&app, &session, no_proof(), 1).await;
    assert_eq!(status, 400);
    let (status, _) = enroll_totp(&app, &session, password(DIRECTORY_PASSWORD), 1).await;
    assert_eq!(status, 403);
    let proof = password_and_code(DIRECTORY_PASSWORD, &secret, 1);
    let (status, _) = enroll_totp(&app, &session, proof, 1).await;
    assert_eq!(status, 200);
}

/// A directory that cannot answer refuses, and counts nothing against the
/// account.
#[actix_rt::test]
async fn a_directory_that_is_down_refuses_the_enrolment() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder, StubDirectory { down: true });
    let session = directory_session(&app, &f).await;

    assert_eq!(
        register_passkey(&app, &session, password(DIRECTORY_PASSWORD)).await,
        401
    );
    let (status, _) = enroll_totp(&app, &session, password(DIRECTORY_PASSWORD), -1).await;
    assert_eq!(status, 401);
    assert_eq!(passkeys(&f).await, 0);
    assert_eq!(failed_attempts(&f).await, 0);
}

/// A directory account's email is the directory's: its owner cannot change it,
/// with any password.
#[actix_rt::test]
async fn a_directory_account_cannot_change_its_own_email() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let session = directory_session(&app, &f).await;

    for password in [None, Some(DIRECTORY_PASSWORD), Some(VICTIM_PASSWORD)] {
        let mut body = json!({ "email": ATTACKER_EMAIL });
        if let Some(p) = password {
            body["current_password"] = json!(p);
        }
        let resp = test::call_service(
            &app,
            session
                .request(test::TestRequest::put().uri(&format!("/api/v1/users/{}", f.user_id)))
                .set_json(body)
                .to_request(),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 400);
    }
    let stored = SurrealUserRepository::new(f.db.clone())
        .get_by_id(f.tenant_id, f.user_id)
        .await
        .unwrap();
    assert_eq!(stored.email, VICTIM_EMAIL);
}

#[actix_rt::test]
async fn self_mfa_reset_and_method_delete_require_both_proofs() {
    let f = setup(true).await;
    let auth = test_auth_config();
    let recorder = RecordingPublisher::default();
    let app = test_app!(f.db, auth, recorder);
    let (session, secret) = victim_with_totp(&app, &f).await;
    let user_repo = SurrealUserRepository::new(f.db.clone());

    // Delete the TOTP method: the account holds a passkey too, so it is not
    // the last method and only the step-up decides. Add the passkey directly.
    assert_eq!(
        register_passkey(
            &app,
            &session,
            password_and_code(VICTIM_PASSWORD, &secret, 0)
        )
        .await,
        201
    );
    let delete = |body: Option<Value>| {
        let mut req = session.request(
            test::TestRequest::delete()
                .uri(&format!("/api/v1/users/{}/mfa-methods/totp", f.user_id)),
        );
        if let Some(body) = body {
            req = req.set_json(body);
        }
        req.to_request()
    };
    assert_eq!(
        test::call_service(&app, delete(None))
            .await
            .status()
            .as_u16(),
        400
    );
    assert_eq!(
        test::call_service(&app, delete(Some(password_and_code("nope", &secret, 1))))
            .await
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        test::call_service(&app, delete(Some(password(VICTIM_PASSWORD))))
            .await
            .status()
            .as_u16(),
        403,
        "the password without the factor (TA-30)"
    );
    assert!(
        user_repo
            .get_by_id(f.tenant_id, f.user_id)
            .await
            .unwrap()
            .mfa_enabled,
        "the TOTP method is still there"
    );

    let reset = |body: Option<Value>| {
        let mut req = session.request(
            test::TestRequest::post().uri(&format!("/api/v1/users/{}/reset-mfa", f.user_id)),
        );
        if let Some(body) = body {
            req = req.set_json(body);
        }
        req.to_request()
    };
    assert_eq!(
        test::call_service(&app, reset(None))
            .await
            .status()
            .as_u16(),
        400
    );
    assert_eq!(
        test::call_service(&app, reset(Some(password_and_code("nope", &secret, 1))))
            .await
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        test::call_service(&app, reset(Some(password(VICTIM_PASSWORD))))
            .await
            .status()
            .as_u16(),
        403,
        "the password without the factor (TA-30)"
    );
    assert!(
        user_repo
            .get_by_id(f.tenant_id, f.user_id)
            .await
            .unwrap()
            .mfa_enabled,
        "no factor was removed"
    );
    assert_eq!(
        test::call_service(
            &app,
            reset(Some(password_and_code(VICTIM_PASSWORD, &secret, 1)))
        )
        .await
        .status()
        .as_u16(),
        204
    );
    assert!(
        !user_repo
            .get_by_id(f.tenant_id, f.user_id)
            .await
            .unwrap()
            .mfa_enabled
    );
}

/// Register a passkey on `session`'s account through the real ceremony
/// (`none` attestation); `current_password` is sent when `Some`. Returns the
/// status of `register/finish`.
async fn register_passkey<S>(app: &S, session: &Session, proof: Value) -> u16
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
    let mut finish = proof;
    finish["state_token"] = body["state_token"].clone();
    finish["credential_name"] = json!("key");
    finish["response"] = none_registration(&challenge);
    test::call_service(
        app,
        session
            .request(test::TestRequest::post().uri("/api/v1/auth/webauthn/register/finish"))
            .set_json(finish)
            .to_request(),
    )
    .await
    .status()
    .as_u16()
}

/// A `none`-attestation registration response over `challenge` (the same
/// hand-written CBOR `webauthn_test.rs` uses).
fn none_registration(challenge: &str) -> Value {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use sha2::{Digest, Sha256};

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
    json!({
        "id": URL_SAFE_NO_PAD.encode(&cred_id),
        "rawId": URL_SAFE_NO_PAD.encode(&cred_id),
        "type": "public-key",
        "response": {
            "attestationObject": URL_SAFE_NO_PAD.encode(&att),
            "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data),
        },
        "extensions": {}
    })
}
