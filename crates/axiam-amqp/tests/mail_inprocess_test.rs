//! The minimal profile's in-process mail worker (T23.8.1, G-8, D-59), driven
//! through the real broker-free send path against an in-memory datastore and an
//! SMTP server that is not there: a published message is attempted
//! [`MAX_RETRIES`] times, with the retries re-dispatched in process, and the
//! PII-minimal `email.delivery_failed` row is the whole record afterwards.

use std::sync::OnceLock;
use std::time::Duration;

use axiam_amqp::mail_consumer::MAX_RETRIES;
use axiam_amqp::messages::{MailType, OutboundMailMessage};
use axiam_amqp::{in_process_mail_channel, spawn_in_process_mail_worker};
use axiam_core::models::email::{ProviderConfig, SetOrgEmailConfig, SmtpConfig};
use axiam_core::repository::{
    AuditLogFilter, AuditLogRepository, EmailConfigRepository, MailPublisher, Pagination,
};
use axiam_db::{
    SurrealAccountLockReportRepository, SurrealAuditLogRepository, SurrealEmailConfigRepository,
    SurrealEmailTemplateRepository, SurrealOrganizationRepository, SurrealTenantRepository,
    SurrealUserRepository,
};
use axiam_email::EmailEgress;
use chrono::Utc;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

async fn setup_db() -> Surreal<Db> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

/// An AES-256-GCM key generated at run time, never a literal.
fn email_key() -> [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    *KEY.get_or_init(|| {
        let mut bytes = [0u8; 32];
        bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        bytes
    })
}

fn failing_smtp() -> ProviderConfig {
    ProviderConfig::Smtp(SmtpConfig {
        host: "127.0.0.1".into(),
        port: 1, // nothing listens here: every attempt fails
        username: "user".into(),
        password: axiam_test_support::test_password(),
        starttls: false,
    })
}

fn message(org_id: Uuid, tenant_id: Uuid, user_id: Uuid) -> OutboundMailMessage {
    OutboundMailMessage {
        mail_type: MailType::PasswordReset,
        tenant_id,
        org_id,
        user_id,
        to_address: "victim@example.com".into(),
        template_context: serde_json::json!({"action_url": "https://example.com/action"}),
        attempt_count: 0,
        enqueued_at: Utc::now(),
    }
}

#[tokio::test]
async fn a_failing_message_is_retried_in_process_then_leaves_one_audit_row() {
    let db = setup_db().await;
    let org_id = Uuid::new_v4();
    let tenant_id = Uuid::new_v4();
    // SA-14: the recipient is the user record's address or nobody, so the
    // message names a real user.
    let user_id = {
        use axiam_core::repository::UserRepository;
        SurrealUserRepository::new(db.clone())
            .create(axiam_core::models::user::CreateUser {
                tenant_id,
                username: "alice".into(),
                email: "alice@example.com".into(),
                password: format!("fixture-{}", Uuid::new_v4()),
                metadata: None,
            })
            .await
            .unwrap()
            .id
    };
    SurrealEmailConfigRepository::new(db.clone(), email_key().into())
        .set_org_config(
            org_id,
            SetOrgEmailConfig {
                enabled: true,
                from_name: "Test".into(),
                from_email: "test@example.com".into(),
                reply_to: None,
                provider: failing_smtp(),
            },
        )
        .await
        .unwrap();

    let (publisher, queue) = in_process_mail_channel();
    let _worker = spawn_in_process_mail_worker(
        queue,
        EmailEgress::default(),
        SurrealEmailConfigRepository::new(db.clone(), email_key().into()),
        SurrealAuditLogRepository::new(db.clone()),
        SurrealUserRepository::new(db.clone()),
        SurrealEmailTemplateRepository::new(db.clone()),
        SurrealTenantRepository::new(db.clone()),
        SurrealOrganizationRepository::new(db.clone()),
        SurrealAccountLockReportRepository::new(db.clone()),
        // The production schedule is 10 s doubling; a millisecond here.
        |_attempt| Duration::from_millis(5),
    );

    publisher
        .publish(message(org_id, tenant_id, user_id))
        .await
        .unwrap();

    let audit = SurrealAuditLogRepository::new(db.clone());
    let mut rows = Vec::new();
    for _ in 0..600 {
        let page = audit
            .list(
                tenant_id,
                AuditLogFilter::default(),
                Pagination {
                    offset: 0,
                    limit: 100,
                    search: None,
                },
            )
            .await
            .unwrap();
        rows = page
            .items
            .into_iter()
            .filter(|e| e.action == "email.delivery_failed")
            .collect();
        if !rows.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(
        rows.len(),
        1,
        "exactly one email.delivery_failed row, after {MAX_RETRIES} attempts"
    );
    let row = &rows[0];
    assert_eq!(row.actor_id, user_id, "keyed on the user, never an address");
    let meta = row.metadata.to_string();
    assert!(!meta.contains("victim@example.com"), "D-16: no recipient");
    assert!(meta.contains("error_class"));
    // The last attempt carries attempt_count = MAX_RETRIES - 1: the retries
    // were re-dispatched with an incremented count.
    assert!(
        meta.contains(&format!("\"attempt_count\":{}", MAX_RETRIES - 1)),
        "the exhausting attempt is the {MAX_RETRIES}th: {meta}"
    );
}

/// A listener that accepts and says nothing; reports each accept.
async fn silent_server() -> (u16, tokio::sync::mpsc::UnboundedReceiver<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            held.push(socket);
            let _ = tx.send(());
        }
    });
    (port, rx)
}

/// V-01 (T-582): a tenant chooses its SMTP server. One that stays silent holds
/// that tenant's mail only, not another's.
#[tokio::test]
async fn one_tenants_silent_server_does_not_hold_anothers_mail() {
    let db = setup_db().await;
    let egress =
        EmailEgress::new(axiam_email::egress::AddressPolicy::new().admitting_loopback_for_tests());
    let (port_a, mut accepts_a) = silent_server().await;
    let (port_b, mut accepts_b) = silent_server().await;
    let mut parties = Vec::new();
    for (name, port) in [("a", port_a), ("b", port_b)] {
        let (org_id, tenant_id) = (Uuid::new_v4(), Uuid::new_v4());
        let user_id = {
            use axiam_core::repository::UserRepository;
            SurrealUserRepository::new(db.clone())
                .create(axiam_core::models::user::CreateUser {
                    tenant_id,
                    username: name.into(),
                    email: format!("{name}@example.com"),
                    password: axiam_test_support::test_password(),
                    metadata: None,
                })
                .await
                .unwrap()
                .id
        };
        SurrealEmailConfigRepository::new(db.clone(), email_key().into())
            .set_org_config(
                org_id,
                SetOrgEmailConfig {
                    enabled: true,
                    from_name: "Test".into(),
                    from_email: "test@example.com".into(),
                    reply_to: None,
                    provider: ProviderConfig::Smtp(SmtpConfig {
                        host: "127.0.0.1".into(),
                        port,
                        username: "user".into(),
                        password: axiam_test_support::test_password(),
                        starttls: true,
                    }),
                },
            )
            .await
            .unwrap();
        parties.push((org_id, tenant_id, user_id));
    }

    let (publisher, queue) = in_process_mail_channel();
    let _worker = spawn_in_process_mail_worker(
        queue,
        egress,
        SurrealEmailConfigRepository::new(db.clone(), email_key().into()),
        SurrealAuditLogRepository::new(db.clone()),
        SurrealUserRepository::new(db.clone()),
        SurrealEmailTemplateRepository::new(db.clone()),
        SurrealTenantRepository::new(db.clone()),
        SurrealOrganizationRepository::new(db.clone()),
        SurrealAccountLockReportRepository::new(db.clone()),
        |_attempt| Duration::from_millis(5),
    );
    for (org_id, tenant_id, user_id) in parties {
        publisher
            .publish(message(org_id, tenant_id, user_id))
            .await
            .unwrap();
    }
    tokio::time::timeout(Duration::from_secs(20), accepts_a.recv())
        .await
        .expect("tenant A's mail is attempted");
    // Well inside A's 60 s deadline: B does not wait for it.
    tokio::time::timeout(Duration::from_secs(10), accepts_b.recv())
        .await
        .expect("V-01: tenant A's silent server holds tenant B's mail");
}
