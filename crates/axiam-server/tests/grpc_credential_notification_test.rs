//! TA-66 (R-11): a password refused over gRPC `ValidateCredentials` reaches the
//! tenant's `login_failure` rules.
//!
//! The real service, repositories and dispatcher, behind the audit log the
//! composition root gives the gRPC listener
//! (`axiam_server::grpc_notification::grpc_audit_log`); only the mail broker is
//! a recorder.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axiam_api_grpc::proto::ValidateCredentialsRequest;
use axiam_api_grpc::proto::user_service_server::UserService;
use axiam_api_grpc::services::UserServiceImpl;
use axiam_api_grpc::services::user::{BoxFuture, UserServiceAuthorizer};
use axiam_audit::NotificationSink;
use axiam_auth::config::AuthConfig;
use axiam_core::error::AxiamResult;
use axiam_core::models::mail::OutboundMailMessage;
use axiam_core::models::notification_rule::{CreateNotificationRule, NotificationEventType};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    AuditLogFilter, AuditLogRepository, MailPublisher, NotificationRuleRepository,
    OrganizationRepository, Pagination, TenantRepository, UserRepository,
};
use axiam_db::{
    SurrealAuditLogRepository, SurrealNotificationRuleRepository,
    SurrealNotificationWindowRepository, SurrealOrganizationRepository, SurrealTenantRepository,
    SurrealUserRepository, run_migrations,
};
use axiam_server::grpc_notification::grpc_audit_log;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use tokio::sync::Semaphore;
use tonic::Request;
use uuid::Uuid;

const PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n-----END PRIVATE KEY-----"; // nosemgrep: generic.secrets.security.detected-private-key
const PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n-----END PUBLIC KEY-----";

#[derive(Clone, Default)]
struct RecordedMail(Arc<Mutex<Vec<OutboundMailMessage>>>);

impl MailPublisher for RecordedMail {
    async fn publish(&self, msg: OutboundMailMessage) -> AxiamResult<()> {
        self.0.lock().unwrap().push(msg);
        Ok(())
    }
}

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

#[tokio::test]
async fn a_password_refused_over_grpc_raises_login_failure_for_its_tenant() {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    run_migrations(&db).await.unwrap();
    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Org".into(),
            slug: "org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Tenant".into(),
            slug: "tenant".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let password = Uuid::new_v4().to_string();
    let users = SurrealUserRepository::new(db.clone());
    let user = users
        .create(CreateUser {
            tenant_id: tenant,
            username: "alice".into(),
            email: "alice@example.com".into(),
            password: password.clone(),
            metadata: None,
        })
        .await
        .unwrap();
    users
        .update(
            tenant,
            user.id,
            UpdateUser {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let rules = SurrealNotificationRuleRepository::new(db.clone());
    rules
        .create(CreateNotificationRule {
            tenant_id: tenant,
            name: "logins".into(),
            description: String::new(),
            events: vec![NotificationEventType::LoginFailure],
            recipient_emails: vec!["soc@example.com".into()],
            window_minutes: None,
        })
        .await
        .unwrap();
    let mail = RecordedMail::default();
    let audit = grpc_audit_log(
        SurrealAuditLogRepository::new(db.clone()),
        Arc::new(NotificationSink::new(
            rules,
            SurrealNotificationWindowRepository::new(db.clone()),
            mail.clone(),
        )),
        SurrealTenantRepository::new(db.clone()),
    );

    let config = AuthConfig {
        jwt_private_key_pem: PRIV_PEM.into(),
        jwt_public_key_pem: PUB_PEM.into(),
        jwt_issuer: "axiam-test".into(),
        ..Default::default()
    };
    let caller = axiam_auth::token::issue_service_account_token(
        Uuid::new_v4(),
        tenant,
        org.id,
        Uuid::new_v4().to_string(),
        None,
        &config,
    )
    .unwrap();
    let claims = axiam_auth::token::validate_access_token(&caller, &config).unwrap();
    let service = UserServiceImpl::with_static_lockout_policy(
        SurrealUserRepository::new(db.clone()),
        config,
        Arc::new(Semaphore::new(4)),
        Arc::new(AllowAll),
        Arc::new(audit.clone()),
    );
    let validate = async |name: &str, password: &str| {
        let mut request = Request::new(ValidateCredentialsRequest {
            tenant_id: tenant.to_string(),
            username_or_email: name.into(),
            password: password.into(),
        });
        request.extensions_mut().insert(claims.clone());
        service
            .validate_credentials(request)
            .await
            .unwrap()
            .into_inner()
            .valid
    };
    let sent = async |at_least: usize| {
        // The rules run off the call's path.
        for _ in 0..100 {
            if mail.0.lock().unwrap().len() >= at_least {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        mail.0.lock().unwrap().clone()
    };

    assert!(validate("alice", &password).await);
    assert!(
        sent(0).await.is_empty(),
        "a valid credential raises nothing"
    );

    assert!(!validate("alice", "not-the-password-0").await);
    let after = sent(1).await;
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].tenant_id, tenant);
    assert_eq!(after[0].org_id, org.id);
    assert_eq!(after[0].template_context["event"], "login_failure");
    assert!(
        !after[0]
            .template_context
            .to_string()
            .contains("not-the-password-0")
    );

    // An unknown name is the same event; the rule's window counts it.
    assert!(!validate("nobody", "not-the-password-0").await);
    assert_eq!(sent(2).await.len(), 1, "one mail per window");

    let rows = audit
        .list(tenant, AuditLogFilter::default(), Pagination::default())
        .await
        .unwrap();
    assert_eq!(rows.total, 3);
    assert!(
        !serde_json::to_string(&rows.items)
            .unwrap()
            .contains("not-the-password-0")
    );
}
