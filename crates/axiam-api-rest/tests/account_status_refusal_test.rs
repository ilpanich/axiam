//! U-5 over HTTP — a sign-in refused for the account's status answers as a
//! wrong password does (ASVS 5.0 V6.3.8).
//!
//! A right password on a locked, inactive, deleted, anonymised or (past its
//! grace) pending account used to be answered `Authentication failed: account
//! is inactive` and its kin: text reachable only after the password verified,
//! so a credential-stuffing run could read "this password is valid" off the
//! wire. Each test compares the refusal's status code and body, byte for byte,
//! with the wrong-password answer.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::sign_in_refusal::{RepositorySignInRefusalSink, VerificationMailer};
use axiam_core::error::AxiamResult;
use axiam_core::models::mail::OutboundMailMessage;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::sign_in_refusal::AUDIT_LOGIN_REFUSED_ACCOUNT_STATUS;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    AuditLogFilter, AuditLogRepository, MailPublisher, OrganizationRepository, Pagination,
    TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealAuditLogRepository, SurrealOrganizationRepository, SurrealSessionRepository,
    SurrealTenantRepository, SurrealUserRepository,
};
use axiam_test_support::{other_password, test_password};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

const TEST_PEER: &str = "127.0.0.1:12345";

const REFUSED: [UserStatus; 5] = [
    UserStatus::Locked,
    UserStatus::Inactive,
    UserStatus::Deleted,
    UserStatus::Anonymized,
    UserStatus::PendingVerification,
];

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
        // No grace: a pending account is refused at once.
        email_verification_grace_period_hours: 0,
        ..AuthConfig::default()
    }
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
            name: "U5 Org".into(),
            slug: "u5-org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "U5 Tenant".into(),
            slug: "u5-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let users = SurrealUserRepository::new(db.clone());
    let mut ids = Vec::new();
    for name in ["victim", "baseline"] {
        let user = users
            .create(CreateUser {
                tenant_id: tenant.id,
                username: name.into(),
                email: format!("{name}@example.com"),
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
        ids.push(user.id);
    }
    Fx {
        db,
        org_id: org.id,
        tenant_id: tenant.id,
        victim: ids[0],
    }
}

impl Fx {
    async fn set_status(&self, status: UserStatus) {
        SurrealUserRepository::new(self.db.clone())
            .update(
                self.tenant_id,
                self.victim,
                UpdateUser {
                    status: Some(status),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }
}

macro_rules! app {
    ($state:expr, $db:expr, $auth:expr) => {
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

/// `(status, body)` of one `POST /auth/login`.
async fn login<S>(app: &S, fx: &Fx, name: &str, password: &str) -> (u16, serde_json::Value)
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/login")
        .set_json(serde_json::json!({
            "tenant_id": fx.tenant_id,
            "org_id": fx.org_id,
            "username_or_email": name,
            "password": password,
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    let status = resp.status().as_u16();
    (status, test::read_body_json(resp).await)
}

#[actix_rt::test]
async fn login_answers_every_refused_status_as_a_wrong_password() {
    let auth = auth_config();
    let baseline = {
        let fx = fixture().await;
        let state = AppState::for_test(fx.db.clone(), auth.clone());
        let app = app!(state, fx.db, auth);
        let wrong = login(&app, &fx, "baseline", &other_password()).await;
        assert_eq!(wrong.0, 401, "{wrong:?}");
        let unknown = login(&app, &fx, "nobody", &test_password()).await;
        assert_eq!(unknown, wrong, "unknown user vs wrong password");
        wrong
    };

    // A fresh account per status: `Deleted` and `Anonymized` cannot be left.
    for status in REFUSED {
        let fx = fixture().await;
        let state = AppState::for_test(fx.db.clone(), auth.clone());
        let app = app!(state, fx.db, auth);
        fx.set_status(status.clone()).await;
        let got = login(&app, &fx, "victim", &test_password()).await;
        assert_eq!(
            got, baseline,
            "a correct password on a {status:?} account must answer as a wrong one"
        );
    }
}

/// Collects what would have been queued for delivery.
#[derive(Clone, Default)]
struct Outbox(Arc<Mutex<Vec<OutboundMailMessage>>>);

impl MailPublisher for Outbox {
    async fn publish(&self, msg: OutboundMailMessage) -> AxiamResult<()> {
        self.0.lock().unwrap().push(msg);
        Ok(())
    }
}

/// The composition root's wiring: an audit sink with a mailer over `outbox`.
fn recording_state(fx: &Fx, auth: &AuthConfig, outbox: &Outbox) -> AppState<TestDb> {
    let mut state = AppState::for_test(fx.db.clone(), auth.clone());
    let sink = Arc::new(RepositorySignInRefusalSink::new(
        SurrealAuditLogRepository::new(fx.db.clone()),
    ));
    sink.attach_mailer(Arc::new(VerificationMailer::new(
        state.mail.email_verification_service.clone(),
        state.tenant_repo.clone(),
        outbox.clone(),
        auth.clone(),
    )));
    state.auth_service = state.auth_service.clone().with_sign_in_refusal_sink(sink);
    state
}

#[actix_rt::test]
async fn login_refusal_is_audited_and_a_pending_account_is_mailed_once() {
    let fx = fixture().await;
    let auth = auth_config();
    let outbox = Outbox::default();
    let state = recording_state(&fx, &auth, &outbox);
    let app = app!(state, fx.db, auth);
    let audit = SurrealAuditLogRepository::new(fx.db.clone());
    let rows = || async {
        audit
            .list(
                fx.tenant_id,
                AuditLogFilter {
                    action: Some(AUDIT_LOGIN_REFUSED_ACCOUNT_STATUS.into()),
                    ..Default::default()
                },
                Pagination::default(),
            )
            .await
            .unwrap()
            .items
    };

    let wrong = login(&app, &fx, "baseline", &other_password()).await;

    // Inactive: audited, nothing mailed, the answer a wrong password gets.
    fx.set_status(UserStatus::Inactive).await;
    assert_eq!(login(&app, &fx, "victim", &test_password()).await, wrong);
    let found = rows().await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].metadata["status"], "inactive");
    assert_eq!(found[0].metadata["path"], "password");
    assert_eq!(found[0].actor_id, fx.victim);

    // Pending: the same answer, a second row, and one fresh mail to the
    // account's own address — and none for the next attempt (the cooldown).
    fx.set_status(UserStatus::PendingVerification).await;
    assert_eq!(login(&app, &fx, "victim", &test_password()).await, wrong);
    for _ in 0..200 {
        if !outbox.0.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(login(&app, &fx, "victim", &test_password()).await, wrong);
    tokio::time::sleep(Duration::from_millis(300)).await;
    {
        let sent = outbox.0.lock().unwrap();
        assert_eq!(sent.len(), 1, "one mail, none inside the cooldown");
        assert_eq!(sent[0].to_address, "victim@example.com");
        assert_eq!(sent[0].user_id, fx.victim);
    }
    let found = rows().await;
    assert_eq!(found.len(), 3);
    assert_eq!(
        found
            .iter()
            .filter(|r| r.metadata["status"] == "pending_verification")
            .count(),
        2
    );
}
