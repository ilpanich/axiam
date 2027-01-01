//! U-5 — a sign-in refused for the account's status answers as a wrong
//! password does (ASVS 5.0 V6.3.8).
//!
//! A credential that verifies for a locked, inactive, deleted, anonymised or
//! (past its grace) pending account used to be answered `account is inactive` /
//! `account is locked` / `account is pending verification`. Those texts are
//! reachable only after the password is right, so they confirmed to a
//! credential-stuffing run that the password was valid. Every test here compares
//! the refusal with what a wrong password gets on the same path: byte for byte.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axiam_auth::config::AuthConfig;
use axiam_auth::service::{AuthService, LoginInput, LoginResult, VerifyMfaInput};
use axiam_auth::sign_in_refusal::{RepositorySignInRefusalSink, VerificationMailer};
use axiam_auth::verification::EmailVerificationService;
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::mail::{MailType, OutboundMailMessage};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::sign_in_refusal::AUDIT_LOGIN_REFUSED_ACCOUNT_STATUS;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{AuditLogFilter, AuditLogRepository, MailPublisher, Pagination};
use axiam_core::repository::{OrganizationRepository, TenantRepository, UserRepository};
use axiam_db::repository::{
    SurrealAuditLogRepository, SurrealEmailVerificationTokenRepository,
    SurrealFederationLinkRepository, SurrealOrganizationRepository, SurrealRefreshTokenRepository,
    SurrealSessionRepository, SurrealTenantRepository, SurrealUserRepository,
};
use axiam_test_support::{other_password, test_password};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

const TEST_PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n-----END PRIVATE KEY-----"; // nosemgrep: generic.secrets.security.detected-private-key
const TEST_PUBLIC_KEY: &str = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=
-----END PUBLIC KEY-----";

/// Every status that refuses a sign-in. `PendingVerification` refuses once the
/// grace period is over, which `config()` makes immediate.
///
/// In an order a test can walk with one account: `Deleted` is terminal (it
/// "cannot be reactivated"), so it goes last, and a test that goes back to
/// `Active` between statuses builds a fresh fixture instead.
const REFUSED: [UserStatus; 5] = [
    UserStatus::Locked,
    UserStatus::Inactive,
    UserStatus::PendingVerification,
    UserStatus::Anonymized,
    UserStatus::Deleted,
];

fn config() -> AuthConfig {
    AuthConfig {
        jwt_private_key_pem: TEST_PRIVATE_KEY.into(),
        jwt_public_key_pem: TEST_PUBLIC_KEY.into(),
        jwt_issuer: "axiam-test".into(),
        mfa_encryption_key: Some([42u8; 32]),
        // No grace: a pending account is refused at once.
        email_verification_grace_period_hours: 0,
        max_failed_login_attempts: 5,
        ..AuthConfig::default()
    }
}

type Svc = AuthService<
    SurrealUserRepository<Db>,
    SurrealSessionRepository<Db>,
    SurrealFederationLinkRepository<Db>,
    SurrealRefreshTokenRepository<Db>,
>;

struct Fx {
    svc: Svc,
    users: SurrealUserRepository<Db>,
    org_id: Uuid,
    tenant_id: Uuid,
    /// The account whose status each test changes.
    victim: Uuid,
    /// A second, always-Active account: the wrong-password baseline.
    #[allow(dead_code)]
    baseline: Uuid,
    db: Surreal<Db>,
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
    let svc = AuthService::new(
        users.clone(),
        SurrealSessionRepository::new(db.clone()),
        SurrealFederationLinkRepository::new(db.clone()),
        SurrealRefreshTokenRepository::new(db.clone()),
        config(),
        Arc::new(tokio::sync::Semaphore::new(4)),
    );
    Fx {
        svc,
        users,
        org_id: org.id,
        tenant_id: tenant.id,
        victim: ids[0],
        baseline: ids[1],
        db,
    }
}

impl Fx {
    async fn set_status(&self, status: UserStatus) {
        self.users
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

    fn input(&self, name: &str, password: &str) -> LoginInput {
        LoginInput {
            tenant_id: self.tenant_id,
            org_id: self.org_id,
            username_or_email: name.into(),
            password: password.into(),
            ip_address: None,
            user_agent: None,
            mfa_policy: None,
            lockout_policy: None,
        }
    }

    async fn login(&self, name: &str, password: &str) -> AxiamError {
        match self.svc.login(self.input(name, password)).await {
            Err(e) => e,
            Ok(_) => panic!("a sign-in that must be refused succeeded"),
        }
    }

    async fn failures(&self) -> u32 {
        self.users
            .get_by_id(self.tenant_id, self.victim)
            .await
            .unwrap()
            .failed_login_attempts
    }
}

/// The wrong-password answer on the password path.
async fn wrong_password_answer(fx: &Fx) -> String {
    format!("{:?}", fx.login("baseline", &other_password()).await)
}

#[tokio::test]
async fn password_login_refuses_every_status_as_a_wrong_password() {
    let fx = fixture().await;
    let wrong = wrong_password_answer(&fx).await;
    assert!(wrong.contains("invalid credentials"), "{wrong}");
    let unknown = format!("{:?}", fx.login("nobody", &test_password()).await);
    assert_eq!(unknown, wrong, "unknown user vs wrong password");

    for status in REFUSED {
        let fx = fixture().await;
        fx.set_status(status.clone()).await;
        let got = format!("{:?}", fx.login("victim", &test_password()).await);
        assert_eq!(
            got, wrong,
            "a correct password on a {status:?} account must answer as a wrong one"
        );
        // And by e-mail, the other lookup.
        let got = format!(
            "{:?}",
            fx.login("victim@example.com", &test_password()).await
        );
        assert_eq!(got, wrong, "{status:?} by e-mail");
    }
}

/// The OPAQUE route reaches `complete_authenticated_login` with the credential
/// already proved; the directory and JIT paths end there too.
#[tokio::test]
async fn complete_authenticated_login_refuses_every_status_as_a_wrong_password() {
    let wrong = wrong_password_answer(&fixture().await).await;
    for status in REFUSED {
        let fx = fixture().await;
        fx.set_status(status.clone()).await;
        let user = fx.users.get_by_id(fx.tenant_id, fx.victim).await.unwrap();
        let err = fx
            .svc
            .complete_authenticated_login(user, fx.tenant_id, fx.org_id, None, None, None)
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(format!("{err:?}"), wrong, "{status:?}");
    }
}

/// A right password on a refused account is not a successful sign-in: it must
/// not reset the failure counter.
#[tokio::test]
async fn a_right_password_on_a_refused_account_does_not_clear_the_failure_counter() {
    for status in REFUSED {
        let fx = fixture().await;
        // Two wrong guesses first, so there is progress to lose.
        for _ in 0..2 {
            let _ = fx.login("victim", &other_password()).await;
        }
        assert_eq!(fx.failures().await, 2, "{status:?}: two wrong guesses");

        fx.set_status(status.clone()).await;
        let _ = fx.login("victim", &test_password()).await;
        assert_eq!(
            fx.failures().await,
            2,
            "{status:?}: a correct password on a refused account must not reset lockout progress"
        );
    }
}

/// `ensure_can_sign_in` is the WebAuthn gate (discoverable ceremony, second
/// factor): whatever it refuses with must read as a wrong credential.
#[tokio::test]
async fn the_webauthn_gate_refuses_every_status_as_invalid_credentials() {
    let wrong = format!(
        "{:?}",
        AxiamError::from(axiam_auth::error::AuthError::InvalidCredentials)
    );
    for status in REFUSED {
        let fx = fixture().await;
        fx.set_status(status.clone()).await;
        let user = fx.users.get_by_id(fx.tenant_id, fx.victim).await.unwrap();
        let err = fx.svc.ensure_can_sign_in(&user).await.unwrap_err();
        assert_eq!(format!("{:?}", AxiamError::from(err)), wrong, "{status:?}");
    }
}

/// An MFA challenge outlives a status change. The code is judged as a wrong
/// code is, and the account's status is not named.
#[tokio::test]
async fn mfa_verify_refuses_every_status_as_a_wrong_code() {
    let mut wrong = None;
    for status in REFUSED {
        let fx = mfa_fixture().await;
        let wrong = wrong.get_or_insert_with(String::new);
        if wrong.is_empty() {
            // The wrong-code answer on an Active account.
            let token = challenge(&fx).await;
            *wrong = format!("{:?}", verify(&fx, token, "000000".into()).await);
            assert!(wrong.contains("invalid MFA code"), "{wrong}");
        }
        let token = challenge(&fx).await;
        fx.set_status(status.clone()).await;
        let err = verify(&fx, token, "000000".into()).await;
        assert_eq!(format!("{err:?}"), *wrong, "{status:?}");
    }
}

/// A fixture whose `victim` has confirmed TOTP.
async fn mfa_fixture() -> Fx {
    let fx = fixture().await;
    let enrollment = fx.svc.enroll_mfa(fx.tenant_id, fx.victim).await.unwrap();
    let secret = totp_rs::Secret::try_from_base32(&enrollment.secret_base32).unwrap();
    let totp = totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret.as_bytes().to_vec())
        .with_issuer(Some("AXIAM-Test"))
        .with_account_name("victim@example.com")
        .build()
        .unwrap();
    fx.svc
        .confirm_mfa(
            fx.tenant_id,
            fx.victim,
            &totp.generate_current().to_string(),
        )
        .await
        .unwrap();
    fx
}

async fn challenge(fx: &Fx) -> String {
    match fx
        .svc
        .login(fx.input("victim", &test_password()))
        .await
        .unwrap()
    {
        LoginResult::MfaRequired(m) => m.challenge_token,
        _ => panic!("expected an MFA challenge"),
    }
}

async fn verify(fx: &Fx, challenge_token: String, totp_code: String) -> AxiamError {
    fx.svc
        .verify_mfa(VerifyMfaInput {
            challenge_token,
            totp_code,
            ip_address: None,
            user_agent: None,
            lockout_policy: None,
        })
        .await
        .map(|_| ())
        .unwrap_err()
}

// ---------------------------------------------------------------------
// The real reason is recorded server-side
// ---------------------------------------------------------------------

/// Collects what would have been queued for delivery.
#[derive(Clone, Default)]
struct Outbox(Arc<Mutex<Vec<OutboundMailMessage>>>);

impl MailPublisher for Outbox {
    async fn publish(&self, msg: OutboundMailMessage) -> AxiamResult<()> {
        self.0.lock().unwrap().push(msg);
        Ok(())
    }
}

impl Outbox {
    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    /// The mail goes out from a spawned task (the response never waits for
    /// it), so a test waits for it.
    async fn wait_for(&self, n: usize) {
        for _ in 0..200 {
            if self.len() >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// A fixture whose service records refusals, audits on its own repository and
/// mails through `outbox` with the given cooldown.
async fn recording_fixture(cooldown: Duration) -> (Fx, Outbox, SurrealAuditLogRepository<Db>) {
    let mut fx = fixture().await;
    let audit = SurrealAuditLogRepository::new(fx.db.clone());
    let outbox = Outbox::default();
    let sink = Arc::new(RepositorySignInRefusalSink::new(audit.clone()));
    sink.attach_mailer(Arc::new(VerificationMailer::with_cooldown(
        EmailVerificationService::new(
            fx.users.clone(),
            SurrealEmailVerificationTokenRepository::new(fx.db.clone()),
            SurrealFederationLinkRepository::new(fx.db.clone()),
        ),
        SurrealTenantRepository::new(fx.db.clone()),
        outbox.clone(),
        config(),
        cooldown,
    )));
    fx.svc = fx.svc.clone().with_sign_in_refusal_sink(sink);
    (fx, outbox, audit)
}

async fn refusal_rows(
    audit: &SurrealAuditLogRepository<Db>,
    tenant_id: Uuid,
) -> Vec<axiam_core::models::audit::AuditLogEntry> {
    audit
        .list(
            tenant_id,
            AuditLogFilter {
                action: Some(AUDIT_LOGIN_REFUSED_ACCOUNT_STATUS.into()),
                ..Default::default()
            },
            Pagination::default(),
        )
        .await
        .unwrap()
        .items
}

#[tokio::test]
async fn a_refused_status_is_audited_with_its_real_reason_and_no_secret() {
    let names = [
        (UserStatus::Locked, "locked"),
        (UserStatus::Inactive, "inactive"),
        (UserStatus::PendingVerification, "pending_verification"),
        (UserStatus::Anonymized, "anonymized"),
        (UserStatus::Deleted, "deleted"),
    ];
    for (status, name) in names {
        let (fx, _outbox, audit) = recording_fixture(Duration::from_secs(900)).await;
        // An Active account's right password writes no such row, and a wrong
        // one neither: the row is for status refusals only.
        let _ = fx
            .svc
            .login(fx.input("victim", &test_password()))
            .await
            .unwrap();
        let _ = fx.login("victim", &other_password()).await;
        assert_eq!(refusal_rows(&audit, fx.tenant_id).await.len(), 0);

        fx.set_status(status.clone()).await;
        // A deleted account is a tombstone: its username no longer answers to
        // a login name, so that sign-in is an unknown user's. The service-level
        // seam an OPAQUE exchange, a directory bind and a JIT login reach with
        // the account in hand is what sees it.
        let user = fx.users.get_by_id(fx.tenant_id, fx.victim).await.unwrap();
        let _ = fx
            .svc
            .complete_authenticated_login(user, fx.tenant_id, fx.org_id, None, None, None)
            .await;
        let rows = refusal_rows(&audit, fx.tenant_id).await;
        assert_eq!(rows.len(), 1, "{status:?}: {rows:?}");
        let row = &rows[0];
        assert_eq!(row.metadata["status"], name);
        assert_eq!(row.actor_id, fx.victim);
        assert_eq!(row.metadata["path"], "password");
        assert_eq!(row.outcome, axiam_core::models::audit::AuditOutcome::Denied);
        let text = serde_json::to_string(&row.metadata).unwrap();
        assert!(
            !text.contains(&test_password()),
            "the password is in the row"
        );
        assert!(
            !text.contains("victim@example.com"),
            "the address is in the row"
        );
    }
}

#[tokio::test]
async fn recording_changes_nothing_the_caller_can_see() {
    let wrong = wrong_password_answer(&fixture().await).await;
    for status in REFUSED {
        let (fx, outbox, _audit) = recording_fixture(Duration::from_secs(900)).await;
        fx.set_status(status.clone()).await;
        let got = format!("{:?}", fx.login("victim", &test_password()).await);
        assert_eq!(got, wrong, "{status:?}: with a sink attached");
        // Only a pending account is mailed, and the answer above is equal
        // whether or not one was.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let expected = usize::from(status == UserStatus::PendingVerification);
        assert_eq!(outbox.len(), expected, "{status:?}");
    }
}

#[tokio::test]
async fn a_pending_account_is_quietly_sent_one_fresh_mail_per_cooldown() {
    let (fx, outbox, _audit) = recording_fixture(Duration::from_secs(900)).await;
    fx.set_status(UserStatus::PendingVerification).await;

    let first = format!("{:?}", fx.login("victim", &test_password()).await);
    outbox.wait_for(1).await;
    assert_eq!(
        outbox.len(),
        1,
        "the first refused attempt mails the account"
    );
    {
        let sent = outbox.0.lock().unwrap();
        assert_eq!(sent[0].mail_type, MailType::EmailVerification);
        assert_eq!(sent[0].to_address, "victim@example.com", "its own address");
        assert_eq!(sent[0].user_id, fx.victim);
        let url = sent[0].template_context["action_url"].as_str().unwrap();
        assert!(url.contains("/auth/verify-email?tenant_id="), "{url}");
        assert!(url.contains("#token="), "{url}");
    }

    // A second attempt inside the cooldown sends nothing, and the caller can
    // not tell: the answer is the same.
    let second = format!("{:?}", fx.login("victim", &test_password()).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(outbox.len(), 1, "no second mail inside the cooldown");
    assert_eq!(first, second);
    assert_eq!(first, wrong_password_answer(&fx).await);
}

#[tokio::test]
async fn the_daily_cap_of_the_resend_endpoint_still_bounds_the_mails() {
    // No cooldown at all: only the resend endpoint's own cap (2 a day) is left.
    let (fx, outbox, _audit) = recording_fixture(Duration::ZERO).await;
    fx.set_status(UserStatus::PendingVerification).await;
    for _ in 0..4 {
        let _ = fx.login("victim", &test_password()).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert_eq!(outbox.len(), 2, "two mails a day, as `resend-verification`");
}

#[tokio::test]
async fn the_webauthn_and_federation_gates_answer_generically_and_record() {
    let wrong = format!(
        "{:?}",
        AxiamError::from(axiam_auth::error::AuthError::InvalidCredentials)
    );
    // The federation rule admits a pending account (every federated account is
    // pending for life), and records nothing for an admission.
    {
        let (fx, _outbox, audit) = recording_fixture(Duration::from_secs(900)).await;
        fx.set_status(UserStatus::PendingVerification).await;
        let user = fx.users.get_by_id(fx.tenant_id, fx.victim).await.unwrap();
        fx.svc
            .admit_federated_account(&user, "federation", None)
            .await
            .unwrap();
        assert_eq!(refusal_rows(&audit, fx.tenant_id).await.len(), 0);
    }
    for status in [
        UserStatus::Locked,
        UserStatus::Inactive,
        UserStatus::Anonymized,
        UserStatus::Deleted,
    ] {
        let (fx, _outbox, audit) = recording_fixture(Duration::from_secs(900)).await;
        fx.set_status(status.clone()).await;
        let user = fx.users.get_by_id(fx.tenant_id, fx.victim).await.unwrap();
        let err = fx
            .svc
            .admit_account_to_sign_in(&user, "webauthn_discoverable", None)
            .await
            .unwrap_err();
        assert_eq!(format!("{err:?}"), wrong, "webauthn {status:?}");
        let err = fx
            .svc
            .admit_federated_account(&user, "federation", None)
            .await
            .unwrap_err();
        assert_eq!(format!("{err:?}"), wrong, "federation {status:?}");
        let paths: Vec<String> = refusal_rows(&audit, fx.tenant_id)
            .await
            .iter()
            .map(|r| r.metadata["path"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            paths
                .iter()
                .filter(|p| *p == "webauthn_discoverable")
                .count(),
            1,
            "{status:?}"
        );
        assert_eq!(
            paths.iter().filter(|p| *p == "federation").count(),
            1,
            "{status:?}"
        );
    }
}

/// A running failed-login lockout refuses a federated sign-in as a status does.
/// The row names the lock, not the status underneath it, and nobody is mailed:
/// every federated account is pending verification, and a new link would not
/// open the lock. A served lockout refuses nothing.
#[tokio::test]
async fn the_federation_gate_refuses_a_locked_out_account() {
    let (fx, outbox, audit) = recording_fixture(Duration::from_secs(900)).await;
    fx.set_status(UserStatus::PendingVerification).await;
    let mut user = fx.users.get_by_id(fx.tenant_id, fx.victim).await.unwrap();

    user.locked_until = Some(chrono::Utc::now() - chrono::Duration::minutes(1));
    fx.svc
        .admit_federated_account(&user, "federation", None)
        .await
        .expect("a served lockout");

    user.locked_until = Some(chrono::Utc::now() + chrono::Duration::minutes(1));
    let err = fx
        .svc
        .admit_federated_account(&user, "federation", None)
        .await
        .expect_err("a running lockout");
    assert_eq!(
        format!("{err:?}"),
        format!(
            "{:?}",
            AxiamError::from(axiam_auth::error::AuthError::InvalidCredentials)
        )
    );
    let rows = refusal_rows(&audit, fx.tenant_id).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].metadata["status"], "locked");
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(outbox.len(), 0, "a lockout is not answered with a mail");
}

#[tokio::test]
async fn only_a_pending_account_is_mailed() {
    for status in [
        UserStatus::Locked,
        UserStatus::Inactive,
        UserStatus::Anonymized,
        UserStatus::Deleted,
    ] {
        let (fx, outbox, _audit) = recording_fixture(Duration::ZERO).await;
        fx.set_status(status).await;
        let _ = fx.login("victim", &test_password()).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(outbox.len(), 0);
    }
}

#[tokio::test]
async fn a_refused_mfa_verify_is_audited_under_its_own_path() {
    let (fx, _outbox, audit) = recording_fixture(Duration::from_secs(900)).await;
    let enrollment = fx.svc.enroll_mfa(fx.tenant_id, fx.victim).await.unwrap();
    let secret = totp_rs::Secret::try_from_base32(&enrollment.secret_base32).unwrap();
    let totp = totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret.as_bytes().to_vec())
        .with_issuer(Some("AXIAM-Test"))
        .with_account_name("victim@example.com")
        .build()
        .unwrap();
    fx.svc
        .confirm_mfa(
            fx.tenant_id,
            fx.victim,
            &totp.generate_current().to_string(),
        )
        .await
        .unwrap();
    let token = challenge(&fx).await;
    fx.set_status(UserStatus::Inactive).await;
    let _ = verify(&fx, token, "000000".into()).await;
    let rows = refusal_rows(&audit, fx.tenant_id).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].metadata["path"], "mfa_verify");
    assert_eq!(rows[0].metadata["status"], "inactive");
}
