//! R-06: a request that is dropped while its password hash runs keeps the hash
//! permit until the hash has ended.
//!
//! Each test gives the runtime one blocking thread and occupies it, so the hash
//! a request starts stays queued until the test releases the thread.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use axiam_auth::config::AuthConfig;
use axiam_auth::crypto_gate::HashGate;
use axiam_auth::password::{self, Peppers};
use axiam_auth::password_reset::PasswordResetService;
use axiam_auth::policy::evaluate_password;
use axiam_auth::service::{AuthService, LoginInput};
use axiam_core::models::directory::{
    DirectoryAuthError, DirectoryAuthenticator, DirectoryFuture, DirectoryIdentity,
};
use axiam_core::models::password_history::CreatePasswordHistoryEntry;
use axiam_core::models::settings::PasswordPolicy;
use axiam_core::models::user::{CreateUser, UpdateUser, User, UserStatus};
use axiam_core::repository::{PasswordHistoryRepository, UserRepository};
use axiam_db::repository::{
    SurrealFederationLinkRepository, SurrealPasswordHistoryRepository,
    SurrealPasswordResetTokenRepository, SurrealRefreshTokenRepository, SurrealSessionRepository,
    SurrealUserRepository,
};
use axiam_test_support::{other_password, test_password};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use tokio::sync::Semaphore;
use uuid::Uuid;

const PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n-----END PRIVATE KEY-----"; // nosemgrep: generic.secrets.security.detected-private-key
const PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n-----END PUBLIC KEY-----";

fn one_blocking_thread<F: Future>(test: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap()
        .block_on(test)
}

/// Run `request` until it holds the only permit, drop it as a client that
/// hangs up does, and see that the permit comes free only with the hash.
async fn abandoned_request_keeps_the_permit<F: Future>(permits: &Semaphore, request: F) {
    let (release, held) = std::sync::mpsc::channel::<()>();
    let blocker = tokio::task::spawn_blocking(move || {
        let _ = held.recv();
    });
    {
        let mut request = std::pin::pin!(request);
        std::future::poll_fn(|cx| {
            let done = Pin::as_mut(&mut request).poll(cx).is_ready();
            assert!(!done, "the request ended while its hash was held back");
            if permits.available_permits() == 0 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
    assert!(
        permits.try_acquire().is_err(),
        "the permit is free while the hash of the dropped request has not ended"
    );
    release.send(()).unwrap();
    blocker.await.unwrap();
    // Comes free once the abandoned hash has run.
    drop(permits.acquire().await.unwrap());
}

async fn active_user() -> (Surreal<Db>, Uuid, User) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let tenant_id = Uuid::new_v4();
    let users = SurrealUserRepository::new(db.clone());
    let id = users
        .create(CreateUser {
            tenant_id,
            username: "alice".into(),
            email: "alice@example.com".into(),
            password: test_password(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let user = users
        .update(
            tenant_id,
            id,
            UpdateUser {
                status: Some(UserStatus::Active),
                email_verified_at: Some(Some(chrono::Utc::now())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    (db, tenant_id, user)
}

type Service = AuthService<
    SurrealUserRepository<Db>,
    SurrealSessionRepository<Db>,
    SurrealFederationLinkRepository<Db>,
    SurrealRefreshTokenRepository<Db>,
>;

fn auth_service(db: &Surreal<Db>, permits: Arc<Semaphore>) -> Service {
    AuthService::new(
        SurrealUserRepository::new(db.clone()),
        SurrealSessionRepository::new(db.clone()),
        SurrealFederationLinkRepository::new(db.clone()),
        SurrealRefreshTokenRepository::new(db.clone()),
        AuthConfig {
            jwt_private_key_pem: PRIV_PEM.into(),
            jwt_public_key_pem: PUB_PEM.into(),
            jwt_issuer: "axiam-test".into(),
            ..Default::default()
        },
        permits,
    )
}

fn sign_in(tenant_id: Uuid, name: &str) -> LoginInput {
    LoginInput {
        tenant_id,
        org_id: Uuid::new_v4(),
        username_or_email: name.into(),
        password: other_password(),
        ip_address: None,
        user_agent: None,
        mfa_policy: None,
        lockout_policy: None,
    }
}

fn policy() -> PasswordPolicy {
    PasswordPolicy {
        min_length: 8,
        require_uppercase: false,
        require_lowercase: false,
        require_digits: false,
        require_symbols: false,
        password_history_count: 5,
        hibp_check_enabled: false,
    }
}

#[test]
fn a_dropped_sign_in_keeps_its_permit() {
    one_blocking_thread(async {
        let (db, tenant_id, _) = active_user().await;
        let permits = Arc::new(Semaphore::new(1));
        let svc = auth_service(&db, permits.clone());
        abandoned_request_keeps_the_permit(&permits, svc.login(sign_in(tenant_id, "alice"))).await;
    });
}

#[test]
fn a_dropped_sign_in_of_an_unknown_name_keeps_its_permit() {
    one_blocking_thread(async {
        let (db, tenant_id, _) = active_user().await;
        let permits = Arc::new(Semaphore::new(1));
        let svc = auth_service(&db, permits.clone());
        abandoned_request_keeps_the_permit(&permits, svc.login(sign_in(tenant_id, "nobody"))).await;
    });
}

/// A directory that never answers.
struct SilentDirectory;

impl DirectoryAuthenticator for SilentDirectory {
    fn authenticate<'a>(
        &'a self,
        _tenant_id: Uuid,
        _login_name: &'a str,
        _password: &'a str,
    ) -> DirectoryFuture<'a, Result<DirectoryIdentity, DirectoryAuthError>> {
        Box::pin(std::future::pending())
    }

    fn authenticate_for_provisioning<'a>(
        &'a self,
        _tenant_id: Uuid,
        _login_name: &'a str,
        _password: &'a str,
    ) -> DirectoryFuture<'a, Result<DirectoryIdentity, DirectoryAuthError>> {
        Box::pin(std::future::pending())
    }
}

#[test]
fn a_sign_in_dropped_while_the_directory_is_asked_keeps_its_permit() {
    one_blocking_thread(async {
        let (db, tenant_id, _) = active_user().await;
        let permits = Arc::new(Semaphore::new(1));
        let svc = auth_service(&db, permits.clone())
            .with_directory_authenticator(Arc::new(SilentDirectory));
        abandoned_request_keeps_the_permit(&permits, svc.login(sign_in(tenant_id, "nobody"))).await;
    });
}

#[test]
fn a_dropped_password_change_keeps_its_permit() {
    one_blocking_thread(async {
        let (db, tenant_id, user) = active_user().await;
        let permits = Arc::new(Semaphore::new(1));
        let svc = auth_service(&db, permits.clone());
        let history = SurrealPasswordHistoryRepository::new(db);
        let (current, new, policy) = (test_password(), other_password(), policy());
        abandoned_request_keeps_the_permit(
            &permits,
            svc.change_password(
                tenant_id,
                user.id,
                Uuid::new_v4(),
                &current,
                &new,
                &policy,
                &history,
                None,
            ),
        )
        .await;
    });
}

#[test]
fn a_dropped_re_verification_keeps_its_permit() {
    one_blocking_thread(async {
        let (db, tenant_id, user) = active_user().await;
        let permits = Arc::new(Semaphore::new(1));
        let svc = auth_service(&db, permits.clone());
        let current = test_password();
        abandoned_request_keeps_the_permit(
            &permits,
            svc.verify_current_password(tenant_id, user.id, &current, None),
        )
        .await;
    });
}

#[test]
fn a_dropped_reset_request_keeps_its_permit() {
    one_blocking_thread(async {
        let (db, tenant_id, user) = active_user().await;
        let permits = Arc::new(Semaphore::new(1));
        let svc = PasswordResetService::new(
            SurrealUserRepository::new(db.clone()),
            SurrealPasswordResetTokenRepository::new(db.clone()),
            SurrealFederationLinkRepository::new(db.clone()),
            SurrealPasswordHistoryRepository::new(db.clone()),
            SurrealSessionRepository::new(db.clone()),
            SurrealRefreshTokenRepository::new(db),
            permits.clone(),
            5,
        );
        let peppers = Peppers::default();
        abandoned_request_keeps_the_permit(
            &permits,
            svc.find_resettable(tenant_id, &user.email, &peppers),
        )
        .await;
    });
}

#[test]
fn a_dropped_history_check_keeps_its_permit() {
    one_blocking_thread(async {
        let (db, tenant_id, user) = active_user().await;
        let history = SurrealPasswordHistoryRepository::new(db);
        history
            .create(CreatePasswordHistoryEntry {
                tenant_id,
                user_id: user.id,
                password_hash: user.password_hash.clone(),
            })
            .await
            .unwrap();
        let permits = Arc::new(Semaphore::new(1));
        let gate = HashGate {
            semaphore: &permits,
            wait: std::time::Duration::from_secs(5),
        };
        let (new, peppers, policy) = (other_password(), Peppers::default(), policy());
        abandoned_request_keeps_the_permit(
            &permits,
            evaluate_password(
                &new, &peppers, &policy, tenant_id, user.id, &history, None, gate,
            ),
        )
        .await;
    });
}

#[test]
fn a_dropped_hash_upgrade_keeps_its_permit() {
    one_blocking_thread(async {
        let (db, tenant_id, user) = active_user().await;
        let users = SurrealUserRepository::new(db);
        let permits = Arc::new(Semaphore::new(1));
        abandoned_request_keeps_the_permit(
            &permits,
            password::upgrade_after_sign_in(
                &users,
                &permits,
                Peppers::default(),
                tenant_id,
                user.id,
                test_password(),
                &user.password_hash,
            ),
        )
        .await;
    });
}
