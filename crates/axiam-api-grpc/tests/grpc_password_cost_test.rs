//! CA-02: what `ValidateCredentials` costs while a pepper is rotated.
//!
//! A binary of its own because `argon2_runs` counts for the whole process: keep
//! it to one test.

use std::sync::Arc;

use axiam_api_grpc::proto::ValidateCredentialsRequest;
use axiam_api_grpc::proto::user_service_server::UserService;
use axiam_api_grpc::services::UserServiceImpl;
use axiam_api_grpc::services::user::{BoxFuture, CredentialAuditSink, UserServiceAuthorizer};
use axiam_auth::config::AuthConfig;
use axiam_auth::password::{Peppers, argon2_runs, hash_password, warm_up_equalisation};
use axiam_core::models::audit::CreateAuditLogEntry;
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::UserRepository;
use axiam_db::repository::SurrealUserRepository;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use tokio::sync::Semaphore;
use tonic::Request;
use uuid::Uuid;

const PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n-----END PRIVATE KEY-----";
const PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n-----END PUBLIC KEY-----";

struct AllowAll;

impl UserServiceAuthorizer for AllowAll {
    fn require<'a>(
        &'a self,
        _tenant_id: Uuid,
        _subject_id: Uuid,
        _action: &'a str,
    ) -> BoxFuture<'a, Result<(), tonic::Status>> {
        Box::pin(async { Ok(()) })
    }
}

struct NoAudit;

impl CredentialAuditSink for NoAudit {
    fn record(&self, _entry: CreateAuditLogEntry) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// A refusal costs one run for each configured pepper, whether or not the
/// account exists and whichever pepper its hash is under.
#[tokio::test]
async fn a_refusal_costs_the_same_for_known_and_unknown_accounts() {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let users = SurrealUserRepository::new(db.clone());
    let tenant = Uuid::new_v4();
    let right = format!("pw-{}", Uuid::new_v4());
    // Two peppers and a password that is nobody's, none a literal (CodeQL).
    let old_pepper = Uuid::new_v4().to_string();
    let new_pepper = Uuid::new_v4().to_string();
    let wrong = Uuid::new_v4().to_string();
    for (name, pepper, status) in [
        ("old", old_pepper.as_str(), UserStatus::Active),
        ("new", new_pepper.as_str(), UserStatus::Active),
        ("inactive", old_pepper.as_str(), UserStatus::Inactive),
    ] {
        let id = users
            .create(CreateUser {
                tenant_id: tenant,
                username: name.into(),
                email: format!("{name}@example.com"),
                password: right.clone(),
                metadata: None,
            })
            .await
            .unwrap()
            .id;
        users
            .update(
                tenant,
                id,
                UpdateUser {
                    password_hash: Some(hash_password(&right, Some(pepper)).unwrap()),
                    status: Some(status),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }

    // As the server does at start, so that no request makes the dummy hash.
    warm_up_equalisation(&Peppers::default());
    for (previous, runs) in [(None, 1), (Some(old_pepper.as_str()), 2)] {
        let config = AuthConfig {
            jwt_private_key_pem: PRIV_PEM.into(),
            jwt_public_key_pem: PUB_PEM.into(),
            jwt_issuer: "axiam-test".into(),
            pepper: Some(new_pepper.clone().into()),
            pepper_previous: previous.map(Into::into),
            ..Default::default()
        };
        let token = axiam_auth::token::issue_service_account_token(
            Uuid::new_v4(),
            tenant,
            Uuid::new_v4(),
            Uuid::new_v4().to_string(),
            None,
            &config,
        )
        .unwrap();
        let claims = axiam_auth::token::validate_access_token(&token, &config).unwrap();
        let service = UserServiceImpl::with_static_lockout_policy(
            users.clone(),
            config,
            Arc::new(Semaphore::new(1)),
            Arc::new(AllowAll),
            Arc::new(NoAudit),
        );
        for (name, password) in [
            ("nobody", wrong.as_str()),
            ("old", wrong.as_str()),
            ("new", wrong.as_str()),
            ("inactive", right.as_str()),
        ] {
            let mut request = Request::new(ValidateCredentialsRequest {
                tenant_id: tenant.to_string(),
                username_or_email: name.into(),
                password: password.into(),
            });
            request.extensions_mut().insert(claims.clone());
            let before = argon2_runs();
            let answer = service.validate_credentials(request).await.unwrap();
            assert!(!answer.into_inner().valid, "{name}");
            assert_eq!(argon2_runs() - before, runs, "{name}, {previous:?}");
        }
    }
}
