//! A lockout is recorded once, when the failed attempt locks the account, and
//! that record is what an `account_locked` notification rule mails.
//!
//! The answer of the attempt says nothing about it: it stays the answer a
//! wrong credential gets.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::handlers::password_notice::PasswordDisabledMail;
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_audit::{AccountLockoutAudit, NotificationSink, NotifyEveryRow, NotifyingAuditLog};
use axiam_auth::config::AuthConfig;
use axiam_core::at_rest::Location;
use axiam_core::error::AxiamResult;
use axiam_core::models::account_lockout::{
    AUDIT_LOGIN_ACCOUNT_LOCKED_OUT, AUDIT_LOGIN_PASSWORD_DISABLED,
};
use axiam_core::models::audit::{ActorType, AuditLogEntry, AuditOutcome};
use axiam_core::models::mail::OutboundMailMessage;
use axiam_core::models::notification_rule::{CreateNotificationRule, NotificationEventType};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::settings::system_defaults;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, User, UserStatus};
use axiam_core::repository::{
    AuditLogFilter, AuditLogRepository, MailPublisher, NotificationRuleRepository,
    OrganizationRepository, Pagination, SettingsRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealAuditLogRepository, SurrealOrganizationRepository, SurrealSessionRepository,
    SurrealSettingsRepository, SurrealTenantRepository, SurrealUserRepository,
};
use axiam_db::{SurrealNotificationRuleRepository, SurrealNotificationWindowRepository};
use axiam_test_support::{other_password, test_password};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

const THRESHOLD: u32 = 3;

fn auth_config() -> AuthConfig {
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
        mfa_encryption_key: Some(random_key()),
        ..AuthConfig::default()
    }
}

fn random_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    key[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    key
}

struct Fx {
    db: Surreal<TestDb>,
    org_id: Uuid,
    tenant_id: Uuid,
    victim: Uuid,
}

async fn fixture() -> Fx {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Lockout Org".into(),
            slug: "lockout-org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Lockout Tenant".into(),
            slug: "lockout-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let mut settings = system_defaults();
    settings.max_failed_login_attempts = THRESHOLD;
    SurrealSettingsRepository::new(db.clone())
        .set_org_settings(org.id, settings)
        .await
        .unwrap();
    let users = SurrealUserRepository::new(db.clone());
    let user = users
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "victim".into(),
            email: "victim@example.com".into(),
            password: test_password(),
            metadata: None,
        })
        .await
        .unwrap();
    users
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
    Fx {
        db,
        org_id: org.id,
        tenant_id: tenant.id,
        victim: user.id,
    }
}

impl Fx {
    async fn user(&self) -> User {
        SurrealUserRepository::new(self.db.clone())
            .get_by_id(self.tenant_id, self.victim)
            .await
            .unwrap()
    }

    async fn change(&self, input: UpdateUser) {
        SurrealUserRepository::new(self.db.clone())
            .update(self.tenant_id, self.victim, input)
            .await
            .unwrap();
    }

    async fn rows(&self) -> Vec<AuditLogEntry> {
        SurrealAuditLogRepository::new(self.db.clone())
            .list(
                self.tenant_id,
                AuditLogFilter {
                    action: Some(AUDIT_LOGIN_ACCOUNT_LOCKED_OUT.into()),
                    ..Default::default()
                },
                Pagination::default(),
            )
            .await
            .unwrap()
            .items
    }

    /// The rows once there are `wanted`: they are written off the response
    /// path. Waits a little longer, so that one too many is seen as well.
    async fn settled_rows(&self, wanted: usize) -> Vec<AuditLogEntry> {
        for _ in 0..300 {
            if self.rows().await.len() >= wanted {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        self.rows().await
    }
}

macro_rules! app {
    ($fx:expr, $auth:expr) => {
        app!(
            $fx,
            $auth,
            AppState::for_test($fx.db.clone(), $auth.clone())
        )
    };
    ($fx:expr, $auth:expr, $state:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new(
                    Arc::new(SurrealSessionRepository::new($fx.db.clone()))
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

/// `(status, body)` of one POST. Each `n` is another client address, so the
/// per-address limiter is not what is observed.
async fn post<S>(app: &S, uri: &str, n: u8, body: serde_json::Value) -> (u16, serde_json::Value)
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let req = test::TestRequest::post()
        .peer_addr(SocketAddr::from(([10, 78, 0, n], 40_000)))
        .uri(uri)
        .set_json(body)
        .to_request();
    let resp = test::call_service(app, req).await;
    let status = resp.status().as_u16();
    (status, test::read_body_json(resp).await)
}

fn sign_in(fx: &Fx, password: &str) -> serde_json::Value {
    serde_json::json!({
        "tenant_id": fx.tenant_id,
        "org_id": fx.org_id,
        "username_or_email": "victim",
        "password": password,
    })
}

#[actix_rt::test]
async fn a_password_lockout_is_recorded_once_and_the_answer_stays_the_same() {
    let fx = fixture().await;
    let auth = auth_config();
    let app = app!(fx, auth);

    let mut answers = Vec::new();
    for n in 0..THRESHOLD as u8 - 1 {
        answers.push(
            post(
                &app,
                "/api/v1/auth/login",
                n,
                sign_in(&fx, &other_password()),
            )
            .await,
        );
    }
    assert!(
        fx.settled_rows(0).await.is_empty(),
        "no lock below the threshold"
    );
    for n in 10..14 {
        answers.push(
            post(
                &app,
                "/api/v1/auth/login",
                n,
                sign_in(&fx, &other_password()),
            )
            .await,
        );
    }
    assert_eq!(answers[0].0, 401);
    assert!(
        answers.iter().all(|a| *a == answers[0]),
        "the locking attempt and those after it answer as a wrong password"
    );

    let user = fx.user().await;
    assert!(axiam_auth::lockout::is_locked_out(&user));
    let rows = fx.settled_rows(1).await;
    assert_eq!(rows.len(), 1, "one row for one lockout");
    let row = &rows[0];
    assert_eq!(row.tenant_id, fx.tenant_id);
    assert_eq!(row.actor_id, fx.victim);
    assert_eq!(row.actor_type, ActorType::User);
    assert_eq!(row.resource_id, Some(fx.victim));
    assert_eq!(row.outcome, AuditOutcome::Denied);
    let recorded = row.metadata.to_string();
    assert!(
        !recorded.contains("victim"),
        "neither the name nor the address is recorded"
    );

    // The lock runs out; the next wrong password locks again, which is a
    // lockout of its own.
    fx.change(UpdateUser {
        locked_until: Some(Some(chrono::Utc::now() - chrono::Duration::seconds(1))),
        ..Default::default()
    })
    .await;
    post(
        &app,
        "/api/v1/auth/login",
        20,
        sign_in(&fx, &other_password()),
    )
    .await;
    assert_eq!(fx.settled_rows(2).await.len(), 2, "a second lockout");
}

#[actix_rt::test]
async fn guesses_sent_together_record_one_lockout() {
    let fx = fixture().await;
    let auth = auth_config();
    let app = app!(fx, auth);
    let wrong = other_password();
    futures::future::join_all(
        (0..12).map(|n| post(&app, "/api/v1/auth/login", n, sign_in(&fx, &wrong))),
    )
    .await;
    assert!(axiam_auth::lockout::is_locked_out(&fx.user().await));
    assert_eq!(fx.settled_rows(1).await.len(), 1);
}

#[actix_rt::test]
async fn a_second_factor_lockout_is_recorded_once() {
    let fx = fixture().await;
    let auth = auth_config();
    let sealed = auth
        .mfa_keyring()
        .unwrap()
        .seal_text(
            &Location::mfa_secret(fx.tenant_id, fx.victim),
            Uuid::new_v4().as_bytes(),
        )
        .unwrap();
    fx.change(UpdateUser {
        mfa_enabled: Some(true),
        mfa_secret: Some(Some(sealed)),
        ..Default::default()
    })
    .await;
    let app = app!(fx, auth);
    let (status, body) = post(
        &app,
        "/api/v1/auth/login",
        0,
        sign_in(&fx, &test_password()),
    )
    .await;
    assert_eq!(status, 202, "the password step asks for the second factor");
    let challenge = body["challenge_token"].as_str().unwrap().to_owned();

    let mut answers = Vec::new();
    for n in 1..=THRESHOLD as u8 + 2 {
        // Not six digits: never the right code.
        let body = serde_json::json!({"challenge_token": challenge, "totp_code": "wrong"});
        answers.push(post(&app, "/api/v1/auth/mfa/verify", n, body).await);
    }
    assert!(axiam_auth::lockout::is_locked_out(&fx.user().await));
    assert!(answers.iter().all(|a| *a == answers[0]));
    assert_eq!(fx.settled_rows(1).await.len(), 1);
}

#[derive(Clone, Default)]
struct Outbox(Arc<Mutex<Vec<OutboundMailMessage>>>);

impl MailPublisher for Outbox {
    async fn publish(&self, msg: OutboundMailMessage) -> AxiamResult<()> {
        self.0.lock().unwrap().push(msg);
        Ok(())
    }
}

/// The composition root's wiring, with a recorder for the mail queue: a rule
/// for `account_locked` mails once when the account is locked.
#[actix_rt::test]
async fn an_account_locked_rule_mails_once_for_a_password_lockout() {
    let fx = fixture().await;
    SurrealNotificationRuleRepository::new(fx.db.clone())
        .create(CreateNotificationRule {
            tenant_id: fx.tenant_id,
            name: "lockouts".into(),
            description: String::new(),
            events: vec![NotificationEventType::AccountLocked],
            recipient_emails: vec!["soc@example.com".into()],
            window_minutes: None,
        })
        .await
        .unwrap();
    let outbox = Outbox::default();
    let sink = AccountLockoutAudit::new(
        NotifyingAuditLog::new(
            SurrealAuditLogRepository::new(fx.db.clone()),
            Arc::new(NotificationSink::new(
                SurrealNotificationRuleRepository::new(fx.db.clone()),
                SurrealNotificationWindowRepository::new(fx.db.clone()),
                outbox.clone(),
            )),
            SurrealTenantRepository::new(fx.db.clone()),
            Arc::new(NotifyEveryRow),
        ),
        SurrealUserRepository::new(fx.db.clone()),
        Duration::ZERO,
    );
    let auth = auth_config();
    let mut state = AppState::for_test(fx.db.clone(), auth.clone());
    state.user_repo = state.user_repo.clone().with_lockout_sink(Arc::new(sink));
    state.auth_service = axiam_auth::service::AuthService::new(
        state.user_repo.clone(),
        state.session_repo.clone(),
        axiam_db::SurrealFederationLinkRepository::new(fx.db.clone()),
        axiam_db::SurrealRefreshTokenRepository::new(fx.db.clone()),
        auth.clone(),
        Arc::new(tokio::sync::Semaphore::new(4)),
    );
    let app = app!(fx, auth, state);

    for n in 0..THRESHOLD as u8 + 3 {
        post(
            &app,
            "/api/v1/auth/login",
            n,
            sign_in(&fx, &other_password()),
        )
        .await;
    }
    assert_eq!(fx.settled_rows(1).await.len(), 1);
    let sent = outbox.0.lock().unwrap();
    assert_eq!(sent.len(), 1, "one mail for one lockout");
    assert_eq!(sent[0].to_address, "soc@example.com");
    assert_eq!(sent[0].tenant_id, fx.tenant_id);
    assert_eq!(sent[0].template_context["event"], "account_locked");
}

/// TA-31: the hundredth failed password in a row writes one row and tells the
/// owner, and a directory account is left to its directory.
#[actix_rt::test]
async fn the_hundredth_failed_password_is_recorded_and_the_owner_told() {
    let fx = fixture().await;
    fx.change(UpdateUser {
        email_verified_at: Some(Some(chrono::Utc::now())),
        ..Default::default()
    })
    .await;
    let outbox = Outbox::default();
    let sink = AccountLockoutAudit::new(
        SurrealAuditLogRepository::new(fx.db.clone()),
        SurrealUserRepository::new(fx.db.clone()),
        Duration::ZERO,
    )
    .with_owner_notice(Arc::new(PasswordDisabledMail::new(
        SurrealUserRepository::new(fx.db.clone()),
        SurrealTenantRepository::new(fx.db.clone()),
        outbox.clone(),
    )));
    let users = SurrealUserRepository::new(fx.db.clone()).with_lockout_sink(Arc::new(sink));
    // No temporary lock in the way.
    let fail = async || {
        users
            .increment_failed_password_logins(fx.tenant_id, fx.victim, 1000, 1, 1.0, 1)
            .await
            .unwrap();
    };
    for _ in 0..99 {
        fail().await;
    }
    assert!(!fx.user().await.password_disabled());
    for _ in 0..3 {
        fail().await;
    }
    assert!(fx.user().await.password_disabled());
    assert!(!users.admit_password(fx.tenant_id, fx.victim).await.unwrap());

    let filter = AuditLogFilter {
        action: Some(AUDIT_LOGIN_PASSWORD_DISABLED.into()),
        ..Default::default()
    };
    for _ in 0..300 {
        if !outbox.0.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let rows = SurrealAuditLogRepository::new(fx.db.clone())
        .list(fx.tenant_id, filter, Pagination::default())
        .await
        .unwrap()
        .items;
    assert_eq!(rows.len(), 1);
    {
        let sent = outbox.0.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].to_address, "victim@example.com");
    }

    // A charge taken back leaves the count where it was (OPAQUE).
    fx.change(UpdateUser {
        password_hash: Some(axiam_auth::password::hash_password(&other_password(), None).unwrap()),
        ..Default::default()
    })
    .await;
    assert_eq!(fx.user().await.password_failures, 0);
    users
        .increment_failed_logins_in_advance(fx.tenant_id, fx.victim, 1000, 1, 1.0, 1)
        .await
        .unwrap();
    let charged = fx.user().await;
    assert_eq!(charged.password_failures, 1);
    users
        .refund_failed_login(
            fx.tenant_id,
            fx.victim,
            charged.failed_login_attempts,
            charged.last_failed_login_at.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fx.user().await.password_failures, 0);

    // A directory account's password is the directory's business.
    users
        .mark_directory_account(fx.tenant_id, fx.victim, "entry-uuid")
        .await
        .unwrap();
    fail().await;
    assert_eq!(fx.user().await.password_failures, 0);
    assert!(!fx.user().await.password_disabled());
}
