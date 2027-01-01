//! F-06 (N-031): no hash permit is held while the breached-password service is
//! asked.
//!
//! A binary of its own: a stalled lookup that is then cut off counts against
//! the process-wide HIBP breaker.

use std::sync::Arc;

use axiam_auth::config::AuthConfig;
use axiam_auth::password::Peppers;
use axiam_auth::password_reset::PasswordResetService;
use axiam_auth::service::AuthService;
use axiam_core::models::settings::PasswordPolicy;
use axiam_core::models::user::{CreateUser, UpdateUser, User, UserStatus};
use axiam_core::repository::UserRepository;
use axiam_db::repository::{
    SurrealFederationLinkRepository, SurrealPasswordHistoryRepository,
    SurrealPasswordResetTokenRepository, SurrealRefreshTokenRepository, SurrealSessionRepository,
    SurrealUserRepository,
};
use axiam_test_support::{other_password, test_password};
use chrono::Utc;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use uuid::Uuid;

fn policy() -> PasswordPolicy {
    PasswordPolicy {
        min_length: 8,
        require_uppercase: false,
        require_lowercase: false,
        require_digits: false,
        require_symbols: false,
        password_history_count: 5,
        hibp_check_enabled: true,
    }
}

/// A client whose every request goes to a proxy that takes it and never
/// answers, and the free permits seen while it waits. The connection is then
/// cut, which the breach check treats as an unavailable service.
async fn stalled_service(
    permits: Arc<Semaphore>,
) -> (reqwest::Client, tokio::task::JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(proxy).unwrap())
        .build()
        .unwrap();
    let seen = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.read_exact(&mut [0u8; 7]).await.unwrap();
        permits.available_permits()
    });
    (client, seen)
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
                email_verified_at: Some(Some(Utc::now())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    (db, tenant_id, user)
}

#[tokio::test]
async fn a_password_change_holds_no_permit_during_the_breach_check() {
    let (db, tenant_id, user) = active_user().await;
    let permits = Arc::new(Semaphore::new(1));
    let svc = AuthService::new(
        SurrealUserRepository::new(db.clone()),
        SurrealSessionRepository::new(db.clone()),
        SurrealFederationLinkRepository::new(db.clone()),
        SurrealRefreshTokenRepository::new(db.clone()),
        AuthConfig::default(),
        permits.clone(),
    );
    let (client, seen) = stalled_service(permits).await;
    let history = SurrealPasswordHistoryRepository::new(db);

    let (current, new, policy) = (test_password(), other_password(), policy());
    svc.change_password(
        tenant_id,
        user.id,
        Uuid::new_v4(),
        &current,
        &new,
        &policy,
        &history,
        Some(&client),
    )
    .await
    .expect("an unavailable breach check does not refuse the change");
    assert_eq!(seen.await.unwrap(), 1, "permit held during the lookup");
}

#[tokio::test]
async fn a_password_reset_holds_no_permit_during_the_breach_check() {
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
    let (token, _, _) = svc
        .initiate_reset(tenant_id, &user.email, 1, &Peppers::default())
        .await
        .unwrap()
        .expect("a reset token");
    let (client, seen) = stalled_service(permits).await;

    svc.confirm_reset(
        tenant_id,
        &token,
        &other_password(),
        &policy(),
        &Peppers::default(),
        Some(&client),
    )
    .await
    .expect("an unavailable breach check does not refuse the reset");
    assert_eq!(seen.await.unwrap(), 1, "permit held during the lookup");
}
