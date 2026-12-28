//! Over a real RabbitMQ: a message no queue takes is an error, and a queue
//! deleted while the connection stays open is declared again.
//!
//! The tests delete and declare the server's own queues, so they need a broker
//! nothing else is using (`just dev-up`, or CI's) and run one at a time:
//!
//! ```text
//! cargo test -p axiam-amqp --test topology_repair_broker_test -- --ignored --test-threads=1
//! ```

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use axiam_amqp::authz_consumer::start_authz_consumer;
use axiam_amqp::connection::queues;
use axiam_amqp::messages::{
    AuthzRequest, CURRENT_KEY_VERSION, MailType, OutboundMailMessage, derive_tenant_key,
    sign_payload,
};
use axiam_amqp::outbound::{OutboundTopology, run_outbound_consumer, spawn_outbound_consumer};
use axiam_amqp::reactor::{LapinReactorTransport, ReactorTransport};
use axiam_amqp::{
    AmqpConfig, AmqpManager, AmqpOutboundPublisher, AmqpTlsConfig, InternalQueueGate,
    InternalSigner, MailOutboundPublisher, OutboundDeliverers, OutboundRetryConfig, ReplyQueues,
    start_mail_consumer,
};
use axiam_authz::AuthorizationEngine;
use axiam_core::models::email::{ProviderConfig, SetOrgEmailConfig, SmtpConfig};
use axiam_core::models::reactor::{FailurePolicy, Reactor, ReactorMode};
use axiam_core::outbound::{
    DeliveryOutcome, OutboundDeliverer, OutboundError, OutboundFuture, OutboundKind,
    OutboundMessage,
};
use axiam_core::repository::{EmailConfigRepository, MailPublisher, UserRepository};
use axiam_db::repository::{
    SurrealGroupRepository, SurrealPermissionRepository, SurrealResourceRepository,
    SurrealRoleRepository, SurrealScopeRepository, SurrealTenantRepository,
};
use axiam_db::{
    SurrealAccountLockReportRepository, SurrealAmqpNonceRepository, SurrealAuditLogRepository,
    SurrealEmailConfigRepository, SurrealEmailTemplateRepository, SurrealOrganizationRepository,
    SurrealUserRepository,
};
use chrono::Utc;
use lapin::options::{
    BasicGetOptions, BasicPublishOptions, QueueDeclareOptions, QueueDeleteOptions,
};
use lapin::types::FieldTable;
use lapin::{BasicProperties, Channel};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

/// Longer than the consumer's first reconnect wait (1 s) and the retry TTL.
const PATIENCE: Duration = Duration::from_secs(15);

/// The master signing key of this run.
fn master_key() -> Vec<u8> {
    static KEY: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        [Uuid::new_v4(), Uuid::new_v4()]
            .iter()
            .flat_map(|u| u.into_bytes())
            .collect()
    })
    .clone()
}

fn test_amqp_config() -> AmqpConfig {
    AmqpConfig {
        url: std::env::var("AXIAM__AMQP__URL")
            .unwrap_or_else(|_| "amqps://axiam:axiam@localhost:5671".to_string()),
        tls: AmqpTlsConfig {
            ca_cert_path: Some(
                std::env::var("AXIAM__AMQP__TLS__CA_CERT_PATH").unwrap_or_else(|_| {
                    concat!(
                        env!("CARGO_MANIFEST_DIR"),
                        "/../../docker/.secrets/broker-tls/ca.pem"
                    )
                    .to_string()
                }),
            ),
            ..AmqpTlsConfig::default()
        },
        ..AmqpConfig::default()
    }
}

async fn connect() -> Arc<AmqpManager> {
    Arc::new(
        AmqpManager::connect_with_retry(&test_amqp_config())
            .await
            .expect("connect to a live RabbitMQ"),
    )
}

async fn setup_db() -> Surreal<Db> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

async fn delete(amqp: &AmqpManager, queue: &str) {
    let channel = amqp.create_channel().await.expect("channel");
    channel
        .queue_delete(queue.into(), QueueDeleteOptions::default())
        .await
        .expect("delete queue");
}

/// Whether the queue is there. A passive declare of a missing queue closes its
/// channel, hence one channel per look.
async fn exists(amqp: &AmqpManager, queue: &str) -> bool {
    let channel = amqp.create_channel().await.expect("channel");
    channel
        .queue_declare(
            queue.into(),
            QueueDeclareOptions {
                passive: true,
                ..QueueDeclareOptions::default()
            },
            FieldTable::default(),
        )
        .await
        .is_ok()
}

async fn wait_for_queue(amqp: &AmqpManager, queue: &str) {
    let started = std::time::Instant::now();
    while !exists(amqp, queue).await {
        assert!(
            started.elapsed() < PATIENCE,
            "{queue} was not declared again"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The body of the next message on `queue`, if one comes in time.
async fn next_on(amqp: &AmqpManager, queue: &str) -> Option<Vec<u8>> {
    let started = std::time::Instant::now();
    while started.elapsed() < PATIENCE {
        if exists(amqp, queue).await {
            let channel = amqp.create_channel().await.expect("channel");
            let got = channel
                .basic_get(queue.into(), BasicGetOptions { no_ack: true })
                .await
                .expect("basic.get");
            if let Some(message) = got {
                return Some(message.delivery.data);
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
}

/// The kind's three queues, empty.
async fn fresh_topology(amqp: &AmqpManager, kind: OutboundKind) -> OutboundTopology {
    let topology = OutboundTopology::for_kind(kind);
    for queue in [&topology.primary, &topology.retry, &topology.dlq] {
        delete(amqp, queue).await;
    }
    amqp.declare_outbound_topology(kind)
        .await
        .expect("declare topology");
    topology
}

fn message(kind: OutboundKind) -> OutboundMessage {
    OutboundMessage {
        kind,
        tenant_id: Uuid::new_v4(),
        target_id: Uuid::new_v4(),
        delivery_id: Uuid::new_v4(),
        event_type: "user.created".into(),
        payload: serde_json::json!({}),
        attempt: 0,
    }
}

/// Answers the attempts in order, then `Delivered`; counts them.
struct Scripted {
    kind: OutboundKind,
    first: Option<DeliveryOutcome>,
    attempts: Arc<AtomicU32>,
}

impl OutboundDeliverer for Scripted {
    fn kind(&self) -> OutboundKind {
        self.kind
    }

    fn deliver_attempt<'a>(
        &'a self,
        _msg: &'a OutboundMessage,
    ) -> OutboundFuture<'a, Result<DeliveryOutcome, OutboundError>> {
        let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
        let outcome = match (&self.first, attempt) {
            (Some(first), 0) => first.clone(),
            _ => DeliveryOutcome::Delivered {
                response_status: None,
            },
        };
        Box::pin(async move { Ok(outcome) })
    }
}

/// The production consumer of `kind`, subscribed; returns the producers'
/// publisher and the attempt counter.
async fn consumer(
    amqp: &Arc<AmqpManager>,
    kind: OutboundKind,
    first: Option<DeliveryOutcome>,
) -> (AmqpOutboundPublisher, Arc<AtomicU32>) {
    let db = setup_db().await;
    let publisher = AmqpOutboundPublisher::new(
        amqp.create_publisher_channel().await.expect("channel"),
        InternalSigner::new(master_key()),
    );
    let attempts = Arc::new(AtomicU32::new(0));
    let mut deliverers = OutboundDeliverers::new();
    deliverers
        .register(Arc::new(Scripted {
            kind,
            first,
            attempts: Arc::clone(&attempts),
        }))
        .expect("register");
    let skew = chrono::Duration::seconds(300);
    let gate = InternalQueueGate::new(
        master_key(),
        true,
        skew,
        chrono::Duration::days(1),
        SurrealAmqpNonceRepository::new(db.clone()),
    );
    spawn_outbound_consumer(
        Arc::clone(amqp),
        kind,
        deliverers,
        publisher.clone(),
        SurrealAuditLogRepository::new(db),
        OutboundRetryConfig {
            max_attempts: 3,
            backoff_base_ms: 500,
            backoff_ceiling_ms: 500,
        },
        gate,
    );
    wait_for_consumers(amqp, &OutboundTopology::for_kind(kind).primary).await;
    (publisher, attempts)
}

async fn wait_for_consumers(amqp: &AmqpManager, queue: &str) {
    let started = std::time::Instant::now();
    loop {
        let channel = amqp.create_channel().await.expect("channel");
        let declared = channel
            .queue_declare(
                queue.into(),
                QueueDeclareOptions {
                    passive: true,
                    ..QueueDeclareOptions::default()
                },
                FieldTable::default(),
            )
            .await;
        if declared.is_ok_and(|q| q.consumer_count() > 0) {
            return;
        }
        assert!(started.elapsed() < PATIENCE, "no consumer on {queue}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_for_attempts(attempts: &AtomicU32, wanted: u32) {
    let started = std::time::Instant::now();
    while attempts.load(Ordering::SeqCst) < wanted {
        assert!(
            started.elapsed() < PATIENCE,
            "expected {wanted} attempts, saw {}",
            attempts.load(Ordering::SeqCst)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn retry() -> Option<DeliveryOutcome> {
    Some(DeliveryOutcome::Retry {
        reason: "receiver down".into(),
    })
}

#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn normal_delivery_and_retry_are_unchanged() {
    let amqp = connect().await;
    let kind = OutboundKind::CibaPing;
    fresh_topology(&amqp, kind).await;
    let (publisher, attempts) = consumer(&amqp, kind, retry()).await;

    publisher.publish(&message(kind)).await.expect("enqueue");
    wait_for_attempts(&attempts, 2).await;
    publisher.publish(&message(kind)).await.expect("enqueue");
    wait_for_attempts(&attempts, 3).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(attempts.load(Ordering::SeqCst), 3, "nothing is sent twice");
}

/// A publish the broker cannot route is not a success, also while other
/// publishes on the same channel are being confirmed.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn an_unroutable_publish_is_an_error() {
    let amqp = connect().await;
    let kind = OutboundKind::Webhook;
    let topology = fresh_topology(&amqp, kind).await;
    let publisher = AmqpOutboundPublisher::new(
        amqp.create_publisher_channel().await.expect("channel"),
        InternalSigner::new(master_key()),
    );
    delete(&amqp, &topology.retry).await;

    // Enough of them that the broker acknowledges several at once, which is
    // when a returned message can be read for another publish.
    let mut tasks = Vec::new();
    for i in 0..20_000 {
        let publisher = publisher.clone();
        tasks.push(tokio::spawn(async move {
            let msg = message(kind);
            let routable = i % 2 == 0;
            let result = if routable {
                publisher.publish(&msg).await
            } else {
                publisher.publish_retry(&msg, 60_000).await
            };
            (routable, result.is_ok())
        }));
    }
    let mut wrong = 0;
    for task in tasks {
        let (routable, ok) = task.await.expect("task");
        wrong += u32::from(routable != ok);
    }
    assert_eq!(wrong, 0, "publishes reported wrongly");

    delete(&amqp, queues::MAIL_OUTBOUND).await;
    let mail = MailOutboundPublisher::new(
        amqp.create_publisher_channel().await.expect("channel"),
        InternalSigner::new(master_key()),
    );
    let result = mail
        .publish(mail_message(Uuid::new_v4(), Uuid::new_v4()))
        .await;
    assert!(
        result.is_err(),
        "mail to a deleted queue was reported queued"
    );
    amqp.declare_queues().await.expect("restore queues");
}

/// The server's publishers: concurrent publishes to a deleted queue declare it
/// again, and each of them ends up in it.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn concurrent_publishes_to_a_deleted_queue_are_all_kept() {
    let amqp = connect().await;
    let kind = OutboundKind::Webhook;
    let topology = fresh_topology(&amqp, kind).await;
    let publisher = AmqpOutboundPublisher::new(
        amqp.create_publisher_channel().await.expect("channel"),
        InternalSigner::new(master_key()),
    )
    .with_topology_repair(Arc::clone(&amqp));
    delete(&amqp, &topology.retry).await;

    let mut tasks = Vec::new();
    for _ in 0..2_000 {
        let publisher = publisher.clone();
        tasks.push(tokio::spawn(async move {
            publisher.publish_retry(&message(kind), 60_000).await
        }));
    }
    for task in tasks {
        task.await.expect("task").expect("publish");
    }

    let channel = amqp.create_channel().await.expect("channel");
    let retry = channel
        .queue_declare(
            topology.retry.as_str().into(),
            QueueDeclareOptions {
                passive: true,
                ..QueueDeclareOptions::default()
            },
            FieldTable::default(),
        )
        .await
        .expect("the retry queue");
    assert_eq!(retry.message_count(), 2_000);
    delete(&amqp, &topology.retry).await;
}

#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_deleted_retry_queue_loses_no_delivery() {
    let amqp = connect().await;
    let kind = OutboundKind::Webhook;
    let topology = fresh_topology(&amqp, kind).await;
    let (publisher, attempts) = consumer(&amqp, kind, retry()).await;
    delete(&amqp, &topology.retry).await;

    publisher.publish(&message(kind)).await.expect("enqueue");

    wait_for_attempts(&attempts, 2).await;
    assert!(exists(&amqp, &topology.retry).await);
}

/// The broker cancels the consumer of a deleted queue; the queue and the
/// consumer come back, and a later message arrives.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_deleted_primary_queue_is_declared_again() {
    let amqp = connect().await;
    let kind = OutboundKind::SsfPush;
    let topology = fresh_topology(&amqp, kind).await;
    let (publisher, attempts) = consumer(&amqp, kind, None).await;

    delete(&amqp, &topology.primary).await;
    wait_for_queue(&amqp, &topology.primary).await;
    wait_for_consumers(&amqp, &topology.primary).await;
    publisher.publish(&message(kind)).await.expect("enqueue");

    wait_for_attempts(&attempts, 1).await;
}

#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_dead_letter_reaches_a_dlq_deleted_at_run_time() {
    let amqp = connect().await;
    let kind = OutboundKind::ScimPush;
    let topology = fresh_topology(&amqp, kind).await;
    let (publisher, _attempts) = consumer(
        &amqp,
        kind,
        Some(DeliveryOutcome::DeadLetter {
            reason: "gone".into(),
        }),
    )
    .await;
    delete(&amqp, &topology.dlq).await;

    publisher.publish(&message(kind)).await.expect("enqueue");

    assert!(
        next_on(&amqp, &topology.dlq).await.is_some(),
        "the dead letter was dropped"
    );
}

/// A retry copy that cannot be queued leaves the delivery with the broker: it
/// comes again after a growing wait, not at once. (A consumer without the means
/// to declare the retry queue stands in for any reason it stays unusable.)
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_delivery_whose_retry_cannot_be_queued_stays_and_is_paced() {
    let amqp = connect().await;
    let kind = OutboundKind::Webhook;
    let topology = fresh_topology(&amqp, kind).await;
    delete(&amqp, &topology.retry).await;

    let db = setup_db().await;
    let publisher = AmqpOutboundPublisher::new(
        amqp.create_publisher_channel().await.expect("channel"),
        InternalSigner::new(master_key()),
    );
    let attempts = Arc::new(AtomicU32::new(0));
    let mut deliverers = OutboundDeliverers::new();
    deliverers
        .register(Arc::new(AlwaysRetry(Arc::clone(&attempts))))
        .expect("register");
    let gate = InternalQueueGate::new(
        master_key(),
        true,
        chrono::Duration::seconds(300),
        chrono::Duration::days(1),
        SurrealAmqpNonceRepository::new(db.clone()),
    );
    let channel = amqp.create_channel().await.expect("channel");
    let producer = publisher.clone();
    let consuming = tokio::spawn(async move {
        run_outbound_consumer(
            channel,
            kind,
            &deliverers,
            &publisher,
            &SurrealAuditLogRepository::new(db),
            OutboundRetryConfig::default(),
            &gate,
            || {},
        )
        .await
    });

    producer.publish(&message(kind)).await.expect("enqueue");
    // Waits of 1 s and 2 s: the third attempt is due after 3 s.
    tokio::time::sleep(Duration::from_millis(5_000)).await;
    let seen = attempts.load(Ordering::SeqCst);
    assert!((2..=3).contains(&seen), "attempts in 5 s: {seen}");

    consuming.abort();
    let _ = consuming.await;
    assert!(
        next_on(&amqp, &topology.primary).await.is_some(),
        "the delivery is gone"
    );
}

struct AlwaysRetry(Arc<AtomicU32>);

impl OutboundDeliverer for AlwaysRetry {
    fn kind(&self) -> OutboundKind {
        OutboundKind::Webhook
    }

    fn deliver_attempt<'a>(
        &'a self,
        _msg: &'a OutboundMessage,
    ) -> OutboundFuture<'a, Result<DeliveryOutcome, OutboundError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(DeliveryOutcome::Retry {
                reason: "receiver down".into(),
            })
        })
    }
}

// ---------------------------------------------------------------------------
// Authorization responses
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_deleted_shared_response_queue_loses_no_decision() {
    let amqp = connect().await;
    delete(&amqp, queues::AUTHZ_REQUEST).await;
    amqp.declare_queues().await.expect("declare queues");
    let db = setup_db().await;
    let engine = AuthorizationEngine::new(
        SurrealRoleRepository::new(db.clone()),
        SurrealPermissionRepository::new(db.clone()),
        SurrealResourceRepository::new(db.clone()),
        SurrealScopeRepository::new(db.clone()),
        SurrealGroupRepository::new(db.clone()),
    );
    tokio::spawn(start_authz_consumer(
        amqp.create_publisher_channel().await.expect("channel"),
        engine,
        master_key(),
        SurrealAmqpNonceRepository::new(db.clone()),
        SurrealTenantRepository::new(db),
        chrono::Duration::seconds(300),
        ReplyQueues::parse("").expect("an empty list"),
    ));
    wait_for_consumers(&amqp, queues::AUTHZ_REQUEST).await;
    delete(&amqp, queues::AUTHZ_RESPONSE).await;

    let channel: Channel = amqp.create_publisher_channel().await.expect("channel");
    let tenant_id = Uuid::new_v4();
    let mut request = AuthzRequest {
        correlation_id: Uuid::new_v4(),
        tenant_id,
        subject_id: Uuid::new_v4(),
        action: "read".into(),
        resource_id: Uuid::new_v4(),
        scope: None,
        key_version: CURRENT_KEY_VERSION,
        nonce: Uuid::new_v4(),
        issued_at: Utc::now(),
        hmac_signature: None,
    };
    let key = derive_tenant_key(&master_key(), tenant_id, CURRENT_KEY_VERSION);
    request.hmac_signature = Some(sign_payload(&key, &serde_json::to_vec(&request).unwrap()));
    channel
        .basic_publish(
            "".into(),
            queues::AUTHZ_REQUEST.into(),
            BasicPublishOptions::default(),
            &serde_json::to_vec(&request).unwrap(),
            BasicProperties::default(),
        )
        .await
        .expect("publish")
        .await
        .expect("confirm");

    assert!(
        next_on(&amqp, queues::AUTHZ_RESPONSE).await.is_some(),
        "the decision was dropped"
    );
}

// ---------------------------------------------------------------------------
// Mail
// ---------------------------------------------------------------------------

fn mail_message(org_id: Uuid, user_id: Uuid) -> OutboundMailMessage {
    OutboundMailMessage {
        mail_type: MailType::PasswordReset,
        tenant_id: Uuid::new_v4(),
        org_id,
        user_id,
        to_address: String::new(),
        template_context: serde_json::json!({}),
        attempt_count: 0,
        enqueued_at: Utc::now(),
    }
}

/// The queue is deleted while a mail that failed to send waits for its retry:
/// the retry copy must still be queued.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_mail_retry_survives_a_deleted_queue() {
    let amqp = connect().await;
    delete(&amqp, queues::MAIL_OUTBOUND).await;
    amqp.declare_queues().await.expect("declare queues");

    let db = setup_db().await;
    let org_id = Uuid::new_v4();
    let tenant_id = Uuid::new_v4();
    let user_id = SurrealUserRepository::new(db.clone())
        .create(axiam_core::models::user::CreateUser {
            tenant_id,
            username: "alice".into(),
            email: "alice@example.com".into(),
            password: format!("fixture-{}", Uuid::new_v4()),
            metadata: None,
        })
        .await
        .expect("seed user")
        .id;
    let email_key: [u8; 32] = {
        let mut key = [0u8; 32];
        key.copy_from_slice(&master_key()[..32]);
        key
    };
    let email_repo = SurrealEmailConfigRepository::new(db.clone(), email_key);
    email_repo
        .set_org_config(
            org_id,
            SetOrgEmailConfig {
                enabled: true,
                from_name: "Test".into(),
                from_email: "test@example.com".into(),
                reply_to: None,
                provider: ProviderConfig::Smtp(SmtpConfig {
                    host: "127.0.0.1".into(),
                    port: 1, // nothing listens: every send fails
                    username: "user".into(),
                    password: Uuid::new_v4().to_string(),
                    starttls: false,
                }),
            },
        )
        .await
        .expect("email config");

    let signer = InternalSigner::new(master_key());
    let gate = InternalQueueGate::new(
        master_key(),
        true,
        chrono::Duration::seconds(300),
        chrono::Duration::days(1),
        SurrealAmqpNonceRepository::new(db.clone()),
    );
    let publisher = MailOutboundPublisher::new(
        amqp.create_publisher_channel().await.expect("channel"),
        signer.clone(),
    );
    tokio::spawn(start_mail_consumer(
        amqp.create_channel().await.expect("channel"),
        gate,
        signer,
        axiam_email::EmailEgress::default(),
        email_repo,
        SurrealAuditLogRepository::new(db.clone()),
        SurrealUserRepository::new(db.clone()),
        SurrealEmailTemplateRepository::new(db.clone()),
        SurrealTenantRepository::new(db.clone()),
        SurrealOrganizationRepository::new(db.clone()),
        SurrealAccountLockReportRepository::new(db),
    ));
    wait_for_consumers(&amqp, queues::MAIL_OUTBOUND).await;

    let mut msg = mail_message(org_id, user_id);
    msg.tenant_id = tenant_id;
    publisher.publish(msg).await.expect("enqueue");
    // Inside the backoff before the retry copy is published.
    tokio::time::sleep(Duration::from_millis(500)).await;
    delete(&amqp, queues::MAIL_OUTBOUND).await;

    assert!(
        next_on(&amqp, queues::MAIL_OUTBOUND).await.is_some(),
        "the mail was dropped"
    );
}

// ---------------------------------------------------------------------------
// Reactors
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_deleted_reactor_queue_is_declared_again() {
    let amqp = connect().await;
    let transport = LapinReactorTransport::start(Arc::clone(&amqp), master_key());
    let started = std::time::Instant::now();
    while !transport.is_connected() {
        assert!(started.elapsed() < PATIENCE, "no reactor session");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let reactor = Reactor {
        id: Uuid::new_v4(),
        tenant_id: Uuid::new_v4(),
        name: "listener".into(),
        description: String::new(),
        events: vec!["login.post_auth".into()],
        mode: ReactorMode::Listen,
        priority: 0,
        timeout_ms: 5_000,
        failure_policy: FailurePolicy::FailOpen,
        enabled: true,
        created_at: Utc::now(),
        updated_at: Utc::now(),
        last_seen_at: None,
    };
    let queue = axiam_amqp::reactor::protocol::queue_name(reactor.tenant_id, reactor.id);
    let publish = || transport.publish_listen(&reactor, "login.post_auth", serde_json::json!({}));
    publish().await.expect("first event");
    delete(&amqp, &queue).await;

    publish().await.expect("event after the deletion");

    assert!(
        next_on(&amqp, &queue).await.is_some(),
        "the event was dropped"
    );
    delete(&amqp, &queue).await;
}
