//! #1110 — a stored template is what gets mailed, for the five kinds the
//! database used to refuse, through both ways a mail leaves AXIAM: the send
//! path of the broker consumer and the in-process worker of the minimal
//! profile.
//!
//! The provider is a SendGrid-shaped loopback mock, reached through the
//! tests-only `allowing_private_http_for_tests` seam, so the rendered message
//! is observable.

use std::time::Duration;

use axiam_amqp::mail_consumer::{send_with_retry_and_audit, template_kind_for};
use axiam_amqp::messages::{MailType, OutboundMailMessage};
use axiam_amqp::{in_process_mail_channel, spawn_in_process_mail_worker};
use axiam_core::models::account_lock_report::CreateEmailChangeNotice;
use axiam_core::models::email::{ApiProviderConfig, ProviderConfig, SetOrgEmailConfig};
use axiam_core::models::email_template::SetEmailTemplate;
use axiam_core::repository::{
    AccountLockReportRepository, EmailConfigRepository, EmailTemplateRepository, MailPublisher,
    UserRepository,
};
use axiam_db::{
    SurrealAccountLockReportRepository, SurrealAuditLogRepository, SurrealEmailConfigRepository,
    SurrealEmailTemplateRepository, SurrealOrganizationRepository, SurrealTenantRepository,
    SurrealUserRepository,
};
use axiam_email::EmailEgress;
use axiam_test_support::MockServer;
use chrono::Utc;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;
use wiremock::matchers::method;
use wiremock::{Mock, ResponseTemplate};

const TYPES: [MailType; 6] = [
    MailType::EmailChangeNotice,
    MailType::FederationLinked,
    MailType::FederationLinkInvitation,
    MailType::FederationUnlinked,
    MailType::PasswordChanged,
    MailType::SignInFactorChanged,
];

struct Setup {
    db: Surreal<Db>,
    server: MockServer,
    key: [u8; 32],
    messages: Vec<OutboundMailMessage>,
}

/// An organization with a mock provider, a custom template for each of the
/// five kinds (the tenant's own for the first, the organization's for the
/// rest), and one message of each type for one user.
async fn setup() -> Setup {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;

    let (org_id, tenant_id) = (Uuid::new_v4(), Uuid::new_v4());
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    key[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    SurrealEmailConfigRepository::new(db.clone(), key.into())
        .set_org_config(
            org_id,
            SetOrgEmailConfig {
                enabled: true,
                from_name: "Test".into(),
                from_email: "test@example.com".into(),
                reply_to: None,
                provider: ProviderConfig::SendGrid(ApiProviderConfig {
                    api_key: axiam_test_support::test_password(),
                    api_url: Some(server.uri()),
                }),
            },
        )
        .await
        .unwrap();

    let user = SurrealUserRepository::new(db.clone())
        .create(axiam_core::models::user::CreateUser {
            tenant_id,
            username: "alice".into(),
            email: "alice@example.com".into(),
            password: axiam_test_support::test_password(),
            metadata: None,
        })
        .await
        .unwrap();
    let notice = SurrealAccountLockReportRepository::new(db.clone())
        .create_notice(CreateEmailChangeNotice {
            tenant_id,
            user_id: user.id,
            old_email: "previous@example.com".into(),
            new_email: user.email.clone(),
            token_hash: "d".repeat(64),
            expires_at: Utc::now() + chrono::Duration::days(1),
        })
        .await
        .unwrap();

    let templates = SurrealEmailTemplateRepository::new(db.clone());
    let mut messages = Vec::new();
    for (index, mail_type) in TYPES.into_iter().enumerate() {
        let kind = template_kind_for(&mail_type);
        let input = SetEmailTemplate {
            kind,
            subject: format!("custom {kind}"),
            html_body: "<p>custom html for {{username}}</p>".into(),
            text_body: "custom text for {{username}}".into(),
        };
        if index == 0 {
            templates
                .set_tenant_template(tenant_id, input)
                .await
                .expect("a tenant can store this kind");
        } else {
            templates
                .set_org_template(org_id, input)
                .await
                .expect("an organization can store this kind");
        }
        messages.push(OutboundMailMessage {
            mail_type,
            tenant_id,
            org_id,
            user_id: user.id,
            to_address: "previous@example.com".into(),
            template_context: serde_json::json!({ "change_id": notice.id.to_string() }),
            attempt_count: 0,
            enqueued_at: Utc::now(),
        });
    }
    Setup {
        db,
        server,
        key,
        messages,
    }
}

fn egress() -> EmailEgress {
    EmailEgress::default().allowing_private_http_for_tests()
}

/// Every one of the five custom texts reached the provider, rendered.
async fn assert_all_delivered(server: &MockServer) {
    let mut bodies = Vec::new();
    for _ in 0..600 {
        bodies = server.received_requests().await.unwrap_or_default();
        if bodies.len() >= TYPES.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(bodies.len(), TYPES.len());
    let all: String = bodies
        .iter()
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .collect();
    for mail_type in TYPES {
        let subject = format!("custom {}", template_kind_for(&mail_type));
        assert!(all.contains(&subject), "missing: {subject}");
    }
    assert_eq!(all.matches("custom text for alice").count(), TYPES.len());
    assert_eq!(all.matches("custom html for alice").count(), TYPES.len());
}

#[tokio::test]
async fn the_broker_consumers_send_path_mails_the_stored_template() {
    let s = setup().await;
    for message in &s.messages {
        send_with_retry_and_audit(
            message,
            &egress(),
            &SurrealEmailConfigRepository::new(s.db.clone(), s.key.into()),
            &SurrealAuditLogRepository::new(s.db.clone()),
            &SurrealUserRepository::new(s.db.clone()),
            &SurrealEmailTemplateRepository::new(s.db.clone()),
            &SurrealTenantRepository::new(s.db.clone()),
            &SurrealOrganizationRepository::new(s.db.clone()),
            &SurrealAccountLockReportRepository::new(s.db.clone()),
        )
        .await
        .expect("sent");
    }
    assert_all_delivered(&s.server).await;
}

#[tokio::test]
async fn the_in_process_worker_mails_the_stored_template() {
    let s = setup().await;
    let (publisher, queue) = in_process_mail_channel();
    let _worker = spawn_in_process_mail_worker(
        queue,
        egress(),
        SurrealEmailConfigRepository::new(s.db.clone(), s.key.into()),
        SurrealAuditLogRepository::new(s.db.clone()),
        SurrealUserRepository::new(s.db.clone()),
        SurrealEmailTemplateRepository::new(s.db.clone()),
        SurrealTenantRepository::new(s.db.clone()),
        SurrealOrganizationRepository::new(s.db.clone()),
        SurrealAccountLockReportRepository::new(s.db.clone()),
        |_attempt| Duration::from_millis(5),
    );
    for message in &s.messages {
        publisher.publish(message.clone()).await.unwrap();
    }
    assert_all_delivered(&s.server).await;
}
