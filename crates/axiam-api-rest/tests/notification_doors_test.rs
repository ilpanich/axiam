//! Notification events are raised at every door (TA-13, V-02, F-14).
//!
//! Every request goes through the real routes behind the audit middleware; the
//! sink records, per request row, the tenant it was filed under and the events
//! a notification rule would see for it.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_audit::AuditMiddleware;
use axiam_audit::middleware::{AuditEvent, AuditEventSink};
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_core::models::account_lock_report::{AccountLockReportStatus, CreateEmailChangeNotice};
use axiam_core::models::group::CreateGroup;
use axiam_core::models::notification_rule::NotificationEventType as Event;
use axiam_core::models::opaque::{OpaqueKsf, OpaqueMode, OpaqueSuite};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::role::CreateRole;
use axiam_core::models::service_account::CreateServiceAccount;
use axiam_core::models::settings::system_defaults;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::models::webauthn_credential::{CreateWebauthnCredential, WebauthnCredentialType};
use axiam_core::repository::{
    AccountLockReportRepository, GroupRepository, OrganizationRepository, Pagination,
    RoleRepository, ServiceAccountRepository, SettingsRepository, SsoHandoffCode,
    SsoHandoffCodeRepository, TenantRepository, UserRepository, WebauthnCredentialRepository,
};
use axiam_db::{
    SurrealAccountLockReportRepository, SurrealAuditLogRepository, SurrealGroupRepository,
    SurrealOrganizationRepository, SurrealRoleRepository, SurrealServiceAccountRepository,
    SurrealSettingsRepository, SurrealSsoHandoffCodeRepository, SurrealTenantRepository,
    SurrealUserRepository, SurrealWebauthnCredentialRepository,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

#[derive(Default)]
struct Sink(Mutex<Vec<Row>>);

#[derive(Debug, Clone)]
struct Row {
    tenant_id: Uuid,
    action: String,
    events: Vec<Event>,
}

impl AuditEventSink for Sink {
    fn on_event<'a>(
        &'a self,
        event: &'a AuditEvent,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        self.0.lock().unwrap().push(Row {
            tenant_id: event.entry.tenant_id,
            action: event.entry.action.clone(),
            events: events_of(event),
        });
        Box::pin(async {})
    }
}

fn events_of(event: &AuditEvent) -> Vec<Event> {
    event.notification_events()
}

struct Fx {
    db: Surreal<Db>,
    org_id: Uuid,
    tenant_id: Uuid,
    users: Vec<Uuid>,
    auth: AuthConfig,
    password: String,
    sink: Arc<Sink>,
    audit: AuditMiddleware,
}

impl Fx {
    async fn new() -> Self {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        let org = SurrealOrganizationRepository::new(db.clone())
            .create(CreateOrganization {
                name: "O".into(),
                slug: "o".into(),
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
        let password = axiam_test_support::test_password();
        let repo = SurrealUserRepository::new(db.clone());
        let mut users = Vec::new();
        for name in ["admin", "d1", "d2", "d3"] {
            let user = repo
                .create(CreateUser {
                    tenant_id: tenant.id,
                    username: name.into(),
                    email: format!("{name}@example.com"),
                    password: password.clone(),
                    metadata: None,
                })
                .await
                .unwrap();
            repo.update(
                tenant.id,
                user.id,
                UpdateUser {
                    status: Some(UserStatus::Active),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            users.push(user.id);
        }
        let mut session_key = [0u8; 32];
        let mut setup_key = [0u8; 32];
        let mut mfa_key = [0u8; 32];
        for key in [&mut session_key, &mut setup_key, &mut mfa_key] {
            getrandom::fill(key).unwrap();
        }
        let auth = AuthConfig {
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
            opaque_session_key: Some(session_key),
            opaque_setup_key: Some(setup_key),
            mfa_encryption_key: Some(mfa_key),
            ..AuthConfig::default()
        };
        let sink = Arc::new(Sink::default());
        let audit = AuditMiddleware::spawn_with_sink(
            SurrealAuditLogRepository::new(db.clone()),
            Some(sink.clone() as Arc<dyn AuditEventSink>),
        );
        Self {
            db,
            org_id: org.id,
            tenant_id: tenant.id,
            users,
            auth,
            password,
            sink,
            audit,
        }
    }

    fn token(&self) -> String {
        issue_access_token(
            self.users[0],
            self.tenant_id,
            self.org_id,
            &[],
            &self.auth,
            Uuid::new_v4().to_string(),
            AUD_USER,
        )
        .unwrap()
    }

    async fn rows(&self) -> Vec<Row> {
        assert!(self.audit.drain(Duration::from_secs(10)).await);
        tokio::time::sleep(Duration::from_millis(500)).await;
        self.sink.0.lock().unwrap().clone()
    }

    /// The last row must be filed under the tenant and raise exactly `expected`.
    async fn expect(&self, what: &str, expected: &[Event], failures: &mut Vec<String>) {
        let row = self.rows().await.pop().expect("a request row");
        if row.tenant_id != self.tenant_id || row.events != expected {
            failures.push(format!(
                "{what}: {} tenant={} events={:?}, want {expected:?}",
                row.action, row.tenant_id, row.events
            ));
        }
    }
}

macro_rules! app {
    ($fx:expr) => {
        test::init_service(
            App::new()
                .wrap($fx.audit.clone())
                .app_data(web::Data::new($fx.auth.clone()))
                .app_data(web::Data::new(AppState::<Db>::for_test(
                    $fx.db.clone(),
                    $fx.auth.clone(),
                )))
                .app_data(web::Data::new(
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                ))
                .configure(|cfg| register_api_v1_routes::<Db>(cfg, &RateLimitConfig::default())),
        )
        .await
    };
}

fn peer() -> SocketAddr {
    "203.0.113.9:5000".parse().unwrap()
}

macro_rules! post {
    ($app:expr, $uri:expr, $body:expr) => {
        test::call_service(
            &$app,
            test::TestRequest::post()
                .uri($uri)
                .peer_addr(peer())
                .set_json($body)
                .to_request(),
        )
        .await
    };
}

#[actix_web::test]
async fn every_sign_in_door_raises_login_failure_for_its_tenant() {
    let fx = Fx::new().await;
    let mut defaults = system_defaults();
    defaults.opaque_mode = OpaqueMode::Optional;
    defaults.opaque_suite = OpaqueSuite::Ristretto255Sha512;
    defaults.opaque_ksf = OpaqueKsf::Argon2id;
    SurrealSettingsRepository::new(fx.db.clone())
        .set_org_settings(fx.org_id, defaults)
        .await
        .unwrap();
    let app = app!(fx);
    let mut failures = Vec::new();

    // OPAQUE: an exchange for a name that does not exist, and one that does.
    for name in ["nobody", "d1"] {
        let (_, ke1) = axiam_opaque::ClientLoginState::start("not-the-password-0").unwrap();
        let resp = post!(
            app,
            "/api/v1/auth/opaque/login/start",
            json!({ "org_id": fx.org_id, "tenant_id": fx.tenant_id,
                    "username_or_email": name, "ke1": ke1 })
        );
        assert_eq!(resp.status().as_u16(), 200);
        let started: serde_json::Value = test::read_body_json(resp).await;
        // A first step is no failed sign-in.
        fx.expect("opaque start", &[], &mut failures).await;
        let resp = post!(
            app,
            "/api/v1/auth/opaque/login/finish",
            json!({ "opaque_session": started["opaque_session"],
                    "ke3": hex::encode([0u8; 64]) })
        );
        assert_eq!(resp.status().as_u16(), 401);
        fx.expect("opaque finish", &[Event::LoginFailure], &mut failures)
            .await;
    }

    // Second factor: the password step is no failure, the wrong code is one.
    SurrealUserRepository::new(fx.db.clone())
        .update(
            fx.tenant_id,
            fx.users[2],
            UpdateUser {
                mfa_enabled: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let resp = post!(
        app,
        "/api/v1/auth/login",
        json!({ "org_id": fx.org_id, "tenant_id": fx.tenant_id,
                "username_or_email": "d2", "password": fx.password })
    );
    assert_eq!(resp.status().as_u16(), 202);
    let challenge: serde_json::Value = test::read_body_json(resp).await;
    fx.expect("password step of MFA", &[], &mut failures).await;
    let resp = post!(
        app,
        "/api/v1/auth/mfa/verify",
        json!({ "challenge_token": challenge["challenge_token"], "totp_code": "000000" })
    );
    assert!(resp.status().is_client_error() || resp.status().is_server_error());
    fx.expect("mfa verify", &[Event::LoginFailure], &mut failures)
        .await;

    // A passkey whose assertion does not verify.
    let resp = post!(
        app,
        "/api/v1/auth/webauthn/authenticate/discoverable/start",
        json!({ "org_id": fx.org_id, "tenant_id": fx.tenant_id })
    );
    assert_eq!(resp.status().as_u16(), 200);
    let started: serde_json::Value = test::read_body_json(resp).await;
    let resp = post!(
        app,
        "/api/v1/auth/webauthn/authenticate/discoverable/finish",
        json!({ "state_token": started["state_token"], "response": {
            "id": "AAAA", "rawId": "AAAA", "type": "public-key", "extensions": {},
            "response": { "authenticatorData": "AAAA", "clientDataJSON": "AAAA",
                          "signature": "AAAA", "userHandle": "AAAA" } } })
    );
    assert!(resp.status().is_client_error());
    fx.expect("passkey finish", &[Event::LoginFailure], &mut failures)
        .await;

    // Federation: a handoff code redeemed by another browser.
    let code = Uuid::new_v4().to_string();
    SurrealSsoHandoffCodeRepository::new(fx.db.clone())
        .insert(&SsoHandoffCode {
            code_hash: hex::encode(<sha2::Sha256 as sha2::Digest>::digest(code.as_bytes())),
            tenant_id: fx.tenant_id,
            user_id: fx.users[1],
            redirect_uri: "https://app.example.com/".into(),
            expires_at: chrono::Utc::now() + chrono::Duration::seconds(60),
            authenticated_at: None,
            browser_binding_hash: Some("0".repeat(64)),
        })
        .await
        .unwrap();
    let resp = post!(
        app,
        "/api/v1/auth/federation/handoff",
        json!({ "code": code })
    );
    assert_eq!(resp.status().as_u16(), 401);
    fx.expect("federation handoff", &[Event::LoginFailure], &mut failures)
        .await;

    assert!(failures.is_empty(), "{failures:#?}");
}

#[actix_web::test]
async fn every_grant_door_raises_its_event() {
    let fx = Fx::new().await;
    let role = SurrealRoleRepository::new(fx.db.clone())
        .create(CreateRole {
            tenant_id: fx.tenant_id,
            name: "r".into(),
            description: String::new(),
            is_global: true,
        })
        .await
        .unwrap()
        .id;
    let group = SurrealGroupRepository::new(fx.db.clone())
        .create(CreateGroup {
            tenant_id: fx.tenant_id,
            name: "g".into(),
            description: String::new(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let (account, _) = SurrealServiceAccountRepository::new(fx.db.clone())
        .create(CreateServiceAccount {
            tenant_id: fx.tenant_id,
            name: "sa".into(),
            description: None,
        })
        .await
        .unwrap();
    let sa = account.id;
    let user = fx.users[1];
    let app = app!(fx);
    let mut failures = Vec::new();
    let token = fx.token();

    let cases: Vec<(actix_web::http::Method, String, serde_json::Value, Event)> = {
        use actix_web::http::Method;
        let (on, off) = (Event::RoleAssigned, Event::RoleUnassigned);
        vec![
            (
                Method::POST,
                format!("/api/v1/roles/{role}/groups"),
                json!({ "group_id": group }),
                on,
            ),
            (
                Method::DELETE,
                format!("/api/v1/roles/{role}/groups/{group}"),
                json!({}),
                off,
            ),
            (
                Method::POST,
                format!("/api/v1/roles/{role}/service-accounts"),
                json!({ "service_account_id": sa }),
                on,
            ),
            (
                Method::DELETE,
                format!("/api/v1/roles/{role}/service-accounts/{sa}"),
                json!({}),
                off,
            ),
            (
                Method::POST,
                format!("/api/v1/groups/{group}/members"),
                json!({ "user_id": user }),
                on,
            ),
            (
                Method::DELETE,
                format!("/api/v1/groups/urn:uuid:{group}/members/{user}"),
                json!({}),
                off,
            ),
            (
                Method::POST,
                format!("/api/v1/groups/{group}/service-accounts"),
                json!({ "service_account_id": sa }),
                on,
            ),
            (
                Method::DELETE,
                format!("/api/v1/groups/{group}/service-accounts/{sa}"),
                json!({}),
                off,
            ),
        ]
    };
    for (method, path, body, event) in cases {
        let resp = test::call_service(
            &app,
            test::TestRequest::default()
                .method(method)
                .uri(&path)
                .peer_addr(peer())
                .insert_header(("Authorization", format!("Bearer {token}")))
                .set_json(body)
                .to_request(),
        )
        .await;
        let status = resp.status();
        assert!(status.is_success(), "{path}: {status}");
        fx.expect(&path, &[event], &mut failures).await;
    }

    assert!(failures.is_empty(), "{failures:#?}");
}

/// V-02: another spelling of a route or id raises the same event, and the row
/// keeps the spelling it was sent in.
#[actix_web::test]
async fn another_spelling_of_a_route_or_id_raises_the_same_event() {
    let fx = Fx::new().await;
    let app = app!(fx);
    let mut failures = Vec::new();
    let login = json!({ "org_id": fx.org_id, "tenant_id": fx.tenant_id,
                        "username_or_email": "d1", "password": "not-the-password-0" });
    for path in ["/api/v1/auth/login", "/api/v1/auth/%6cogin"] {
        let resp = test::call_service(
            &app,
            test::TestRequest::post()
                .uri(path)
                .peer_addr(peer())
                .insert_header(("Authorization", "Bearer x"))
                .set_json(&login)
                .to_request(),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 401);
        fx.expect(path, &[Event::LoginFailure], &mut failures).await;
    }
    // %XX of the first character of an id.
    let first = fx.users[2].to_string();
    let escaped = format!("%{:02X}{}", first.as_bytes()[0], &first[1..]);
    let token = fx.token();
    for id in [
        fx.users[1].to_string(),
        escaped,
        format!("urn:uuid:{}", fx.users[3]),
    ] {
        let path = format!("/api/v1/users/{id}");
        let resp = test::call_service(
            &app,
            test::TestRequest::delete()
                .uri(&path)
                .peer_addr(peer())
                .insert_header(("Authorization", format!("Bearer {token}")))
                .to_request(),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 204, "{path}");
        fx.expect(&path, &[Event::UserDeleted], &mut failures).await;
        let row = fx.rows().await.pop().unwrap();
        assert_eq!(
            row.action,
            format!("DELETE {path}"),
            "the recorded action is as sent"
        );
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// A `none`-attestation registration response over `challenge`, for a fresh
/// P-256 credential (`webauthn_test.rs` writes it the same way).
fn registration(challenge: &str) -> serde_json::Value {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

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
    auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
    auth_data.extend_from_slice(&u16::try_from(cred_id.len()).unwrap().to_be_bytes());
    auth_data.extend_from_slice(&cred_id);
    auth_data.extend_from_slice(&cose);
    let mut att = b"\xA3\x63fmt\x64none\x67attStmt\xA0\x68authData\x58".to_vec();
    att.push(u8::try_from(auth_data.len()).unwrap());
    att.extend_from_slice(&auth_data);
    let client_data = serde_json::to_vec(&json!({
        "type": "webauthn.create", "challenge": challenge,
        "origin": "http://localhost:8090", "crossOrigin": false,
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

/// TA-66 (R-11): a factor added to or removed from an account that exists is
/// `mfa_enrollment_changed`.
#[actix_web::test]
async fn every_factor_change_raises_mfa_enrollment_changed() {
    let fx = Fx::new().await;
    let app = app!(fx);
    let mut failures = Vec::new();
    let token = fx.token();

    macro_rules! send {
        ($req:expr, $uri:expr, $body:expr) => {{
            let resp = test::call_service(
                &app,
                $req.uri($uri)
                    .peer_addr(peer())
                    .insert_header(("Authorization", format!("Bearer {token}")))
                    .set_json($body)
                    .to_request(),
            )
            .await;
            assert!(resp.status().is_success(), "{} {}", $uri, resp.status());
            resp
        }};
    }
    macro_rules! ceremony {
        ($start:expr, $finish:expr, $extra:expr) => {{
            let resp = send!(test::TestRequest::post(), $start, $extra);
            let started: serde_json::Value = test::read_body_json(resp).await;
            let challenge = started["challenge"]["publicKey"]["challenge"]
                .as_str()
                .unwrap();
            let mut body = $extra;
            body["state_token"] = started["state_token"].clone();
            body["credential_name"] = json!("key");
            body["response"] = registration(challenge);
            let resp = send!(test::TestRequest::post(), $finish, body);
            let finished: serde_json::Value = test::read_body_json(resp).await;
            finished
        }};
    }

    // Two passkeys on the caller's own account, then one removed again.
    let mut ids = Vec::new();
    for _ in 0..2 {
        let created = ceremony!(
            "/api/v1/auth/webauthn/register/start",
            "/api/v1/auth/webauthn/register/finish",
            json!({ "current_password": fx.password })
        );
        ids.push(created["id"].as_str().unwrap().to_owned());
        fx.expect("register", &[Event::MfaEnrollmentChanged], &mut failures)
            .await;
    }
    send!(
        test::TestRequest::delete(),
        &format!("/api/v1/users/{}/mfa-methods/{}", fx.users[0], ids[0]),
        json!({ "current_password": fx.password })
    );
    fx.expect("delete", &[Event::MfaEnrollmentChanged], &mut failures)
        .await;

    // An administrator resets another account's factors.
    send!(
        test::TestRequest::post(),
        &format!("/api/v1/users/{}/reset-mfa", fx.users[1]),
        json!({})
    );
    fx.expect("admin reset", &[Event::MfaEnrollmentChanged], &mut failures)
        .await;

    // The first factor of an existing account, under an enforcing tenant.
    let mut defaults = system_defaults();
    defaults.mfa_enforced = true;
    SurrealSettingsRepository::new(fx.db.clone())
        .set_org_settings(fx.org_id, defaults)
        .await
        .unwrap();
    let resp = post!(
        app,
        "/api/v1/auth/login",
        json!({ "org_id": fx.org_id, "tenant_id": fx.tenant_id,
                "username_or_email": "d3", "password": fx.password })
    );
    assert_eq!(resp.status().as_u16(), 403);
    let setup: serde_json::Value = test::read_body_json(resp).await;
    ceremony!(
        "/api/v1/auth/webauthn/setup/register/start",
        "/api/v1/auth/webauthn/setup/register/finish",
        json!({ "setup_token": setup["setup_token"] })
    );
    fx.expect("setup", &[Event::MfaEnrollmentChanged], &mut failures)
        .await;

    assert!(failures.is_empty(), "{failures:#?}");
}

/// Give `user` a passkey that no browser holds.
async fn add_passkey(db: &Surreal<Db>, tenant_id: Uuid, user_id: Uuid) {
    SurrealWebauthnCredentialRepository::new(db.clone())
        .create(CreateWebauthnCredential {
            tenant_id,
            user_id,
            credential_id: Uuid::new_v4().to_string(),
            name: "key".into(),
            credential_type: WebauthnCredentialType::Passkey,
            passkey_json: "{}".into(),
            aaguid: None,
            attestation_format: None,
            attested: false,
            authenticator_name: None,
            algorithm: None,
        })
        .await
        .unwrap();
}

/// TA-72 (R-15): the "this wasn't me" link takes a person's factors away. That
/// is `mfa_enrollment_changed` in the person's tenant, once: neither a repeated
/// use of the link nor the unlock, which repeats the wipe, raises it again. An
/// unlock that removes a factor added since is an act of its own.
#[actix_web::test]
async fn the_reported_address_change_raises_mfa_enrollment_changed_once() {
    let fx = Fx::new().await;
    let app = app!(fx);
    let mut failures = Vec::new();
    let token = fx.token();
    let secret = "a".repeat(64);

    // `d1` has a passkey, `d2` a passkey and one added after the lock, and
    // `d3` no factor at all.
    for (user, name, held, added, at_lock, at_unlock) in [
        (fx.users[1], "d1", true, false, true, false),
        (fx.users[2], "d2", true, true, true, true),
        (fx.users[3], "d3", false, false, false, false),
    ] {
        if held {
            add_passkey(&fx.db, fx.tenant_id, user).await;
        }
        let events = |raised: bool| -> &[Event] {
            if raised {
                &[Event::MfaEnrollmentChanged]
            } else {
                &[]
            }
        };
        let notice = SurrealAccountLockReportRepository::new(fx.db.clone())
            .create_notice(CreateEmailChangeNotice {
                tenant_id: fx.tenant_id,
                user_id: user,
                old_email: format!("{name}@example.com"),
                new_email: format!("{name}-new@example.com"),
                token_hash: hex::encode(Sha256::digest(secret.as_bytes())),
                expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            })
            .await
            .unwrap();
        let body = json!({ "tenant_id": fx.tenant_id, "change_id": notice.id, "token": secret });
        let uri = "/api/v1/auth/email-change/report";
        assert_eq!(post!(app, uri, body.clone()).status().as_u16(), 200);
        fx.expect(&format!("{name}: link"), events(at_lock), &mut failures)
            .await;
        assert_eq!(post!(app, uri, body).status().as_u16(), 200);
        let repeated = fx.rows().await.pop().unwrap();
        if !repeated.events.is_empty() {
            failures.push(format!("{name}: link again: {:?}", repeated.events));
        }

        if added {
            add_passkey(&fx.db, fx.tenant_id, user).await;
        }
        let report = SurrealAccountLockReportRepository::new(fx.db.clone())
            .list_reports(
                fx.tenant_id,
                Some(AccountLockReportStatus::Open),
                Pagination::default(),
            )
            .await
            .unwrap()
            .items
            .into_iter()
            .find(|report| report.user_id == user)
            .expect("an open report");
        let resp = test::call_service(
            &app,
            test::TestRequest::post()
                .uri(&format!(
                    "/api/v1/account-lock-reports/{}/unlock",
                    report.id
                ))
                .peer_addr(peer())
                .insert_header(("Authorization", format!("Bearer {token}")))
                .set_json(json!({ "outcome": "restore_previous" }))
                .to_request(),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 200);
        fx.expect(&format!("{name}: unlock"), events(at_unlock), &mut failures)
            .await;
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
