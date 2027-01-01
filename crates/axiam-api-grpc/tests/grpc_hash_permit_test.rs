//! F-06: `ValidateCredentials` holds no hash permit while it waits for
//! anything but the hash.
//! R-06: and it keeps the permit until the hash has ended, also when the call
//! is dropped.

use std::future::Future;
use std::sync::Arc;
use std::task::Poll;

use axiam_api_grpc::proto::ValidateCredentialsRequest;
use axiam_api_grpc::proto::user_service_server::UserService;
use axiam_api_grpc::services::UserServiceImpl;
use axiam_api_grpc::services::user::{BoxFuture, CredentialAuditSink, UserServiceAuthorizer};
use axiam_auth::config::AuthConfig;
use axiam_core::models::audit::CreateAuditLogEntry;
use axiam_db::repository::SurrealUserRepository;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use tokio::sync::{Notify, Semaphore};
use tonic::Request;
use uuid::Uuid;

const PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n-----END PRIVATE KEY-----"; // nosemgrep: generic.secrets.security.detected-private-key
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

/// An audit store that does not answer until it is released.
#[derive(Default)]
struct HeldAudit {
    reached: Notify,
    release: Notify,
}

struct Sink(Arc<HeldAudit>);

impl CredentialAuditSink for Sink {
    fn record(&self, _entry: CreateAuditLogEntry) -> BoxFuture<'_, ()> {
        Box::pin(async {
            self.0.reached.notify_one();
            self.0.release.notified().await;
        })
    }
}

#[tokio::test]
async fn no_hash_permit_is_held_while_an_unknown_name_is_audited() {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let tenant = Uuid::new_v4();
    let config = AuthConfig {
        jwt_private_key_pem: PRIV_PEM.into(),
        jwt_public_key_pem: PUB_PEM.into(),
        jwt_issuer: "axiam-test".into(),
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
    let permits = Arc::new(Semaphore::new(1));
    let audit = Arc::new(HeldAudit::default());
    let service = UserServiceImpl::with_static_lockout_policy(
        SurrealUserRepository::new(db),
        config,
        permits.clone(),
        Arc::new(AllowAll),
        Arc::new(Sink(audit.clone())),
    );
    let mut request = Request::new(ValidateCredentialsRequest {
        tenant_id: tenant.to_string(),
        username_or_email: "nobody".into(),
        password: Uuid::new_v4().to_string(),
    });
    request.extensions_mut().insert(claims);

    let (answer, ()) = tokio::join!(service.validate_credentials(request), async {
        audit.reached.notified().await;
        let free = permits.available_permits();
        audit.release.notify_one();
        assert_eq!(free, 1, "the permit is still held during the audit write");
    });
    assert!(!answer.unwrap().into_inner().valid);
}

/// One blocking thread, occupied: the hash of the call stays queued while the
/// call is dropped, as a caller that hangs up drops it.
#[test]
fn a_dropped_credential_check_keeps_its_permit() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        let tenant = Uuid::new_v4();
        let config = AuthConfig {
            jwt_private_key_pem: PRIV_PEM.into(),
            jwt_public_key_pem: PUB_PEM.into(),
            jwt_issuer: "axiam-test".into(),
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
        let permits = Arc::new(Semaphore::new(1));
        let service = UserServiceImpl::with_static_lockout_policy(
            SurrealUserRepository::new(db),
            config,
            permits.clone(),
            Arc::new(AllowAll),
            Arc::new(Sink(Arc::default())),
        );
        let mut request = Request::new(ValidateCredentialsRequest {
            tenant_id: tenant.to_string(),
            username_or_email: "nobody".into(),
            password: Uuid::new_v4().to_string(),
        });
        request.extensions_mut().insert(claims);

        let (release, held) = std::sync::mpsc::channel::<()>();
        let blocker = tokio::task::spawn_blocking(move || {
            let _ = held.recv();
        });
        {
            let mut call = std::pin::pin!(service.validate_credentials(request));
            std::future::poll_fn(|cx| {
                let done = call.as_mut().poll(cx).is_ready();
                assert!(!done, "the call ended while its hash was held back");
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
            "the permit is free while the hash of the dropped call has not ended"
        );
        release.send(()).unwrap();
        blocker.await.unwrap();
        drop(permits.acquire().await.unwrap());
    });
}
