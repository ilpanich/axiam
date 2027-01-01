//! Over a real RabbitMQ: what is left of messages, consumers and channels when
//! the broker refuses something, stops answering, or goes away.
//!
//! The tests delete and declare the server's own queues and create broker
//! accounts through the management API, so they need a broker nothing else is
//! using (`docker/docker-compose.ci-broker.yml` or `just dev-up`) and run one
//! at a time:
//!
//! ```text
//! cargo test -p axiam-amqp --test broker_failure_test -- --ignored --test-threads=1
//! ```

mod broker;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use axiam_amqp::audit_consumer::start_audit_consumer;
use axiam_amqp::authz_consumer::start_authz_consumer;
use axiam_amqp::cache_invalidation::{
    CacheReplica, ConnectionWatch, TrustGate, declare_cache_invalidation_topology,
};
use axiam_amqp::connection::queues;
use axiam_amqp::mail_consumer::default_retry_delay;
use axiam_amqp::messages::{
    AuditEventMessage, AuthzRequest, CURRENT_KEY_VERSION, MailType, OutboundMailMessage,
    derive_tenant_key, sign_payload,
};
use axiam_amqp::outbound::{OutboundTopology, run_outbound_consumer, spawn_outbound_consumer};
use axiam_amqp::reactor::protocol::{REACTOR_EXCHANGE, queue_name};
use axiam_amqp::reactor::{
    LapinReactorTransport, ReactorReply, ReactorTransport as _, ReplyDecision,
};
use axiam_amqp::{
    AmqpManager, AmqpOutboundPublisher, CacheInvalidationPublisher, InternalQueueGate,
    InternalSigner, MailOutboundPublisher, OutboundDeliverers, OutboundRetryConfig, ReplyQueues,
    run_cache_invalidation_consumer, start_mail_consumer, start_mail_consumer_until,
};
use axiam_authz::AuthorizationEngine;
use axiam_authz::decision_cache::{DecisionCache, DecisionCacheConfig};
use axiam_authz::invalidation::InvalidationEvent;
use axiam_core::error::AxiamResult;
use axiam_core::models::email::{ApiProviderConfig, ProviderConfig, SetOrgEmailConfig};
use axiam_core::models::reactor::{FailurePolicy, Reactor, ReactorMode};
use axiam_core::models::tenant::TenantAdmission;
use axiam_core::outbound::{
    DeliveryOutcome, OutboundDeliverer, OutboundError, OutboundFuture, OutboundKind,
    OutboundMessage,
};
use axiam_core::repository::{
    AmqpNonceRepository, AuditLogFilter, AuditLogRepository, EmailConfigRepository, MailPublisher,
    Pagination,
};
use axiam_db::repository::{
    SurrealGroupRepository, SurrealPermissionRepository, SurrealResourceRepository,
    SurrealRoleRepository, SurrealScopeRepository, SurrealTenantRepository,
};
use axiam_db::{
    SurrealAccountLockReportRepository, SurrealAmqpNonceRepository, SurrealAuditLogRepository,
    SurrealEmailConfigRepository, SurrealEmailTemplateRepository, SurrealOrganizationRepository,
    SurrealUserRepository,
};
use axiam_test_support::MockServer;
use chrono::Utc;
use futures_lite::StreamExt;
use lapin::options::{
    BasicGetOptions, BasicNackOptions, BasicPublishOptions, ExchangeDeclareOptions,
    ExchangeDeleteOptions, QueueBindOptions, QueueDeclareOptions,
};
use lapin::types::FieldTable;
use lapin::{BasicProperties, Channel, ExchangeKind};
use surrealdb::Surreal;
use surrealdb::engine::local::Db;
use tokio::task::JoinHandle;
use uuid::Uuid;
use wiremock::matchers::method;
use wiremock::{Mock, ResponseTemplate};

use broker::{
    Account, Outage, PATIENCE, Replica, connect, connect_as, connect_with, delete, eventually,
    exists, master_key, messages, next_on, setup_db, wait_for_consumers, wait_for_queue,
};

// ---------------------------------------------------------------------------
// The server's consumers and publishers
// ---------------------------------------------------------------------------

struct AnyTenant;

impl TenantAdmission for AnyTenant {
    fn admit(
        &self,
        _tenant_id: Uuid,
    ) -> std::pin::Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }
}

fn skew() -> chrono::Duration {
    chrono::Duration::seconds(300)
}

fn gate(db: &Surreal<Db>) -> InternalQueueGate {
    InternalQueueGate::new(
        master_key(),
        true,
        skew(),
        chrono::Duration::days(1),
        SurrealAmqpNonceRepository::new(db.clone()),
    )
}

/// Holds the broker's answers back from the moment a request is evaluated.
struct ThenHold(Arc<Outage>);

impl TenantAdmission for ThenHold {
    fn admit(
        &self,
        _tenant_id: Uuid,
    ) -> std::pin::Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + '_>> {
        self.0.hold_answers(true);
        Box::pin(async { Ok(()) })
    }
}

/// Any subject gets a denial: there are no roles.
fn authz_consumer(amqp: &Arc<AmqpManager>, channel: Channel, db: &Surreal<Db>) -> JoinHandle<()> {
    authz_consumer_admitting(amqp, channel, db, AnyTenant)
}

fn authz_consumer_admitting(
    amqp: &Arc<AmqpManager>,
    channel: Channel,
    db: &Surreal<Db>,
    tenants: impl TenantAdmission + 'static,
) -> JoinHandle<()> {
    tokio::spawn(start_authz_consumer(
        Arc::clone(amqp),
        channel,
        AuthorizationEngine::new(
            SurrealRoleRepository::new(db.clone()),
            SurrealPermissionRepository::new(db.clone()),
            SurrealResourceRepository::new(db.clone()),
            SurrealScopeRepository::new(db.clone()),
            SurrealGroupRepository::new(db.clone()),
        ),
        master_key(),
        SurrealAmqpNonceRepository::new(db.clone()),
        tenants,
        skew(),
        ReplyQueues::parse("").expect("an empty list"),
    ))
}

fn audit_consumer(channel: Channel, db: &Surreal<Db>) -> JoinHandle<()> {
    tokio::spawn(start_audit_consumer(
        channel,
        SurrealAuditLogRepository::new(db.clone()),
        master_key(),
        SurrealAmqpNonceRepository::new(db.clone()),
        AnyTenant,
        skew(),
    ))
}

fn email_config(db: &Surreal<Db>) -> SurrealEmailConfigRepository<Db> {
    let mut key = [0u8; 32];
    key.copy_from_slice(&master_key()[..32]);
    SurrealEmailConfigRepository::new(db.clone(), key.into())
}

fn mail_consumer(amqp: &Arc<AmqpManager>, channel: Channel, db: &Surreal<Db>) -> JoinHandle<()> {
    tokio::spawn(start_mail_consumer(
        Arc::clone(amqp),
        channel,
        gate(db),
        InternalSigner::new(master_key()),
        axiam_email::EmailEgress::default().allowing_private_http_for_tests(),
        email_config(db),
        SurrealAuditLogRepository::new(db.clone()),
        SurrealUserRepository::new(db.clone()),
        SurrealEmailTemplateRepository::new(db.clone()),
        SurrealTenantRepository::new(db.clone()),
        SurrealOrganizationRepository::new(db.clone()),
        SurrealAccountLockReportRepository::new(db.clone()),
    ))
}

/// Refuses the first `refusals` attempts for good, then delivers.
struct Receiver {
    kind: OutboundKind,
    refusals: u32,
    attempts: Arc<AtomicU32>,
}

impl OutboundDeliverer for Receiver {
    fn kind(&self) -> OutboundKind {
        self.kind
    }

    fn deliver_attempt<'a>(
        &'a self,
        _msg: &'a OutboundMessage,
    ) -> OutboundFuture<'a, Result<DeliveryOutcome, OutboundError>> {
        let refused = self.attempts.fetch_add(1, Ordering::SeqCst) < self.refusals;
        Box::pin(async move {
            Ok(if refused {
                DeliveryOutcome::DeadLetter {
                    reason: "gone".into(),
                }
            } else {
                DeliveryOutcome::Delivered {
                    response_status: None,
                }
            })
        })
    }
}

/// Fails every delivery for now, and holds the broker's answers back from the
/// first one on.
struct FailsThenHolds {
    kind: OutboundKind,
    outage: Arc<Outage>,
    attempts: Arc<AtomicU32>,
}

impl OutboundDeliverer for FailsThenHolds {
    fn kind(&self) -> OutboundKind {
        self.kind
    }

    fn deliver_attempt<'a>(
        &'a self,
        _msg: &'a OutboundMessage,
    ) -> OutboundFuture<'a, Result<DeliveryOutcome, OutboundError>> {
        if self.attempts.fetch_add(1, Ordering::SeqCst) == 0 {
            self.outage.hold_answers(true);
        }
        Box::pin(async {
            Ok(DeliveryOutcome::Retry {
                reason: "busy".into(),
            })
        })
    }
}

fn deliverers(kind: OutboundKind, refusals: u32) -> (OutboundDeliverers, Arc<AtomicU32>) {
    let attempts = Arc::new(AtomicU32::new(0));
    let mut deliverers = OutboundDeliverers::new();
    deliverers
        .register(Arc::new(Receiver {
            kind,
            refusals,
            attempts: Arc::clone(&attempts),
        }))
        .expect("register");
    (deliverers, attempts)
}

/// The publisher the server gives its producers.
async fn outbound_publisher(amqp: &Arc<AmqpManager>) -> AmqpOutboundPublisher {
    lone_publisher(amqp)
        .await
        .with_topology_repair(Arc::clone(amqp))
}

/// A publisher with one channel and no means to repair anything.
async fn lone_publisher(amqp: &Arc<AmqpManager>) -> AmqpOutboundPublisher {
    AmqpOutboundPublisher::new(
        amqp.create_publisher_channel().await.expect("channel"),
        InternalSigner::new(master_key()),
    )
}

async fn mail_publisher(amqp: &Arc<AmqpManager>) -> MailOutboundPublisher {
    MailOutboundPublisher::new(
        amqp.create_publisher_channel().await.expect("channel"),
        InternalSigner::new(master_key()),
    )
    .with_topology_repair(Arc::clone(amqp))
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

/// The queues of authorization, audit and mail, empty.
async fn fresh_queues(amqp: &AmqpManager) {
    for queue in [
        queues::AUTHZ_REQUEST,
        queues::AUTHZ_REQUEST_DLQ,
        queues::AUTHZ_RESPONSE,
        queues::AUDIT_EVENTS,
        queues::AUDIT_EVENTS_DLQ,
        // First, so that nothing comes back into the fresh mail queue.
        queues::MAIL_OUTBOUND_DEFERRED,
        queues::MAIL_OUTBOUND,
    ] {
        delete(amqp, queue).await;
    }
    amqp.declare_queues().await.expect("declare queues");
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

fn delivery(kind: OutboundKind) -> OutboundMessage {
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

fn mail() -> OutboundMailMessage {
    OutboundMailMessage {
        mail_type: MailType::PasswordReset,
        tenant_id: Uuid::new_v4(),
        org_id: Uuid::new_v4(),
        user_id: Uuid::new_v4(),
        to_address: String::new(),
        template_context: serde_json::json!({}),
        attempt_count: 0,
        enqueued_at: Utc::now(),
    }
}

/// A signed request, and its nonce.
fn authz_request(tenant_id: Uuid) -> (Vec<u8>, Uuid) {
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
    (serde_json::to_vec(&request).unwrap(), request.nonce)
}

/// A signed event, and its nonce.
fn audit_event(tenant_id: Uuid) -> (Vec<u8>, Uuid) {
    let mut event = AuditEventMessage {
        tenant_id,
        actor_id: Uuid::new_v4(),
        actor_type: "User".into(),
        action: "orders.cancelled".into(),
        resource_id: None,
        outcome: "Success".into(),
        ip_address: None,
        metadata: None,
        key_version: CURRENT_KEY_VERSION,
        nonce: Uuid::new_v4(),
        issued_at: Utc::now(),
        hmac_signature: None,
    };
    let key = derive_tenant_key(&master_key(), tenant_id, CURRENT_KEY_VERSION);
    event.hmac_signature = Some(sign_payload(&key, &serde_json::to_vec(&event).unwrap()));
    (serde_json::to_vec(&event).unwrap(), event.nonce)
}

async fn send(amqp: &AmqpManager, queue: &str, body: &[u8]) {
    send_for_reply(amqp, queue, body, "").await;
}

/// `reply_to` may be empty: none.
async fn send_for_reply(amqp: &AmqpManager, queue: &str, body: &[u8], reply_to: &str) {
    amqp.create_publisher_channel()
        .await
        .expect("channel")
        .basic_publish(
            "".into(),
            queue.into(),
            BasicPublishOptions::default(),
            body,
            BasicProperties::default().with_reply_to(reply_to.into()),
        )
        .await
        .expect("publish")
        .await
        .expect("confirm");
}

/// Put `body` on `queue` as the broker returns it after a consumer that got it
/// has vanished without settling it.
async fn send_as_redelivery(amqp: &AmqpManager, queue: &str, body: &[u8]) {
    send(amqp, queue, body).await;
    let channel = amqp.create_channel().await.expect("channel");
    let got = channel
        .basic_get(queue.into(), BasicGetOptions::default())
        .await
        .expect("basic.get")
        .expect("the message");
    assert!(!got.delivery.redelivered);
    channel.close(200, "vanish".into()).await.expect("close");
    drop(got);
    eventually("the message is back", async || {
        messages(amqp, queue).await == 1
    })
    .await;
}

async fn audit_rows(db: &Surreal<Db>, tenant_id: Uuid) -> u64 {
    SurrealAuditLogRepository::new(db.clone())
        .list(tenant_id, AuditLogFilter::default(), Pagination::default())
        .await
        .expect("list")
        .total
}

// ---------------------------------------------------------------------------
// Consumers
// ---------------------------------------------------------------------------

/// lapin reports a closed channel with one error and then nothing: a consumer
/// that waits for the end of the stream waits forever, and nothing restarts it.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_consumer_whose_channel_is_closed_ends() {
    let amqp = connect().await;
    fresh_queues(&amqp).await;
    let kind = OutboundKind::Webhook;
    let topology = fresh_topology(&amqp, kind).await;
    let db = setup_db().await;
    let channel = async || amqp.create_channel().await.expect("channel");

    let mut consumers = Vec::new();
    let c = channel().await;
    consumers.push(("authz", c.clone(), authz_consumer(&amqp, c, &db)));
    let c = channel().await;
    consumers.push(("audit", c.clone(), audit_consumer(c, &db)));
    let c = channel().await;
    consumers.push(("mail", c.clone(), mail_consumer(&amqp, c, &db)));

    let c = channel().await;
    let (publisher, audit_db, outbound_gate) = (outbound_publisher(&amqp).await, &db, gate(&db));
    let audit = SurrealAuditLogRepository::new(audit_db.clone());
    let own = c.clone();
    consumers.push((
        "outbound",
        c,
        tokio::spawn(async move {
            let (deliverers, _) = deliverers(kind, 0);
            let cfg = OutboundRetryConfig::default();
            let gate = &outbound_gate;
            run_outbound_consumer(own, kind, &deliverers, &publisher, &audit, cfg, gate, || {})
                .await
                .expect("subscribed");
        }),
    ));

    let mut watch = ConnectionWatch::new(amqp.connection());
    let c = channel().await;
    let own = c.clone();
    let cache = Arc::new(DecisionCache::new(DecisionCacheConfig::default()));
    let subscribed = Arc::new(tokio::sync::Notify::new());
    let on_subscribed = Arc::clone(&subscribed);
    let trusted = Arc::clone(&cache);
    consumers.push((
        "cache invalidation",
        c,
        tokio::spawn(async move {
            run_cache_invalidation_consumer(
                &own,
                &mut watch,
                &mut TrustGate::default(),
                &CacheReplica {
                    cache,
                    master_key: master_key(),
                    replica_id: Uuid::new_v4(),
                    skew: skew(),
                    liveness: None,
                },
                || on_subscribed.notify_one(),
            )
            .await
            .expect("subscribed");
        }),
    ));

    for queue in [
        queues::AUTHZ_REQUEST,
        queues::AUDIT_EVENTS,
        queues::MAIL_OUTBOUND,
        topology.primary.as_str(),
    ] {
        wait_for_consumers(&amqp, queue).await;
    }
    subscribed.notified().await;

    for (name, channel, consumer) in consumers {
        // Not any error will do: lapin may be reconnecting after the channel
        // before this one was closed, and then brings this consumer back.
        eventually("the broker closes the channel", async || {
            let missing = channel
                .queue_declare(
                    format!("missing-{}", Uuid::new_v4()).into(),
                    QueueDeclareOptions {
                        passive: true,
                        ..QueueDeclareOptions::default()
                    },
                    FieldTable::default(),
                )
                .await;
            missing.is_err_and(|e| e.is_amqp_soft_error())
        })
        .await;
        let ended = tokio::time::timeout(PATIENCE, consumer).await;
        assert!(
            ended.is_ok(),
            "the {name} consumer waits on a closed channel"
        );
        ended.unwrap().expect("no panic");
    }
    assert!(
        !trusted.is_trusted(),
        "a cache without its consumer is not trusted"
    );
}

/// An account that may no longer declare: the answer to one request is lost,
/// the consumer is not.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_refused_declaration_does_not_stop_the_authorization_consumer() {
    let admin = connect().await;
    fresh_queues(&admin).await;
    let account = Account::create("^$", ".*", ".*").await;
    let amqp = connect_as(Some(&account), None).await;
    let db = setup_db().await;
    let consumer = authz_consumer(
        &amqp,
        amqp.create_publisher_channel().await.expect("channel"),
        &db,
    );
    wait_for_consumers(&admin, queues::AUTHZ_REQUEST).await;
    delete(&admin, queues::AUTHZ_RESPONSE).await;

    let (unanswered, _) = authz_request(Uuid::new_v4());
    send(&admin, queues::AUTHZ_REQUEST, &unanswered).await;
    // Refused only after the declaration was.
    assert_eq!(
        next_on(&admin, queues::AUTHZ_REQUEST_DLQ).await,
        Some(unanswered),
        "the unanswered request is not kept"
    );
    assert!(!exists(&admin, queues::AUTHZ_RESPONSE).await);
    admin.declare_queues().await.expect("restore the queue");

    let (request, _) = authz_request(Uuid::new_v4());
    send(&admin, queues::AUTHZ_REQUEST, &request).await;
    assert!(
        next_on(&admin, queues::AUTHZ_RESPONSE).await.is_some(),
        "requests are no longer answered"
    );
    consumer.abort();
    account.remove().await;
}

/// The nonce of the event is recorded, its row is not: the consumer that took
/// it lost its connection in between.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_redelivered_audit_event_is_recorded_and_a_replay_is_not() {
    let amqp = connect().await;
    fresh_queues(&amqp).await;
    let db = setup_db().await;
    let tenant_id = Uuid::new_v4();
    let (event, nonce) = audit_event(tenant_id);
    SurrealAmqpNonceRepository::new(db.clone())
        .insert_nonce(tenant_id, nonce, Utc::now() + skew())
        .await
        .expect("first delivery");
    send_as_redelivery(&amqp, queues::AUDIT_EVENTS, &event).await;

    let consumer = audit_consumer(amqp.create_channel().await.expect("channel"), &db);
    eventually("the redelivered event is in the log", async || {
        audit_rows(&db, tenant_id).await == 1
    })
    .await;

    // A copy somebody published, and an event of its own behind it.
    send(&amqp, queues::AUDIT_EVENTS, &event).await;
    send(&amqp, queues::AUDIT_EVENTS, &audit_event(tenant_id).0).await;
    eventually("the later event is in the log", async || {
        audit_rows(&db, tenant_id).await >= 2
    })
    .await;
    assert_eq!(audit_rows(&db, tenant_id).await, 2, "the copy was recorded");
    consumer.abort();
}

#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_redelivered_authorization_request_is_answered() {
    let amqp = connect().await;
    fresh_queues(&amqp).await;
    let db = setup_db().await;
    let tenant_id = Uuid::new_v4();
    let (request, nonce) = authz_request(tenant_id);
    SurrealAmqpNonceRepository::new(db.clone())
        .insert_nonce(tenant_id, nonce, Utc::now() + skew())
        .await
        .expect("first delivery");
    send_as_redelivery(&amqp, queues::AUTHZ_REQUEST, &request).await;

    let channel = amqp.create_publisher_channel().await.expect("channel");
    let consumer = authz_consumer(&amqp, channel, &db);
    assert!(
        next_on(&amqp, queues::AUTHZ_RESPONSE).await.is_some(),
        "the request was refused as a replay of itself"
    );
    consumer.abort();
}

// ---------------------------------------------------------------------------
// Dead letters
// ---------------------------------------------------------------------------

/// The dead-letter queue is gone and the account may not declare it: the
/// delivery stays queued until the queue is back.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_dead_letter_waits_for_a_queue_that_cannot_be_restored() {
    let admin = connect().await;
    let kind = OutboundKind::CibaPing;
    let topology = fresh_topology(&admin, kind).await;
    let account = Account::create("^$", ".*", ".*").await;
    let amqp = connect_as(Some(&account), None).await;
    let db = setup_db().await;
    let (deliverers, attempts) = deliverers(kind, u32::MAX);
    let publisher = outbound_publisher(&amqp).await;
    let consumer = spawn_outbound_consumer(
        Arc::clone(&amqp),
        kind,
        deliverers,
        publisher.clone(),
        SurrealAuditLogRepository::new(db.clone()),
        OutboundRetryConfig::default(),
        gate(&db),
    );
    wait_for_consumers(&admin, &topology.primary).await;
    delete(&admin, &topology.dlq).await;

    let msg = delivery(kind);
    publisher.publish(&msg).await.expect("enqueue");
    eventually("the delivery comes again", async || {
        attempts.load(Ordering::SeqCst) >= 2
    })
    .await;
    assert_eq!(
        audit_rows(&db, msg.tenant_id).await,
        0,
        "the log says dead-lettered"
    );

    admin
        .declare_outbound_topology(kind)
        .await
        .expect("restore");
    assert!(
        next_on(&admin, &topology.dlq).await.is_some(),
        "the dead letter was dropped"
    );
    assert_eq!(audit_rows(&db, msg.tenant_id).await, 1);
    consumer.abort();
    account.remove().await;
}

/// One queue somebody recreated with other arguments does not keep the others
/// from coming back.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_mismatched_dead_letter_queue_does_not_stop_the_repair() {
    let amqp = connect().await;
    let kind = OutboundKind::Webhook;
    let topology = fresh_topology(&amqp, kind).await;
    delete(&amqp, &topology.dlq).await;
    let mut other = FieldTable::default();
    other.insert("x-max-length".into(), lapin::types::AMQPValue::LongInt(10));
    amqp.create_channel()
        .await
        .expect("channel")
        .queue_declare(
            topology.dlq.as_str().into(),
            QueueDeclareOptions {
                durable: true,
                ..QueueDeclareOptions::default()
            },
            other,
        )
        .await
        .expect("somebody's queue");
    delete(&amqp, &topology.retry).await;
    delete(&amqp, &topology.primary).await;

    let publisher = outbound_publisher(&amqp).await;
    let published = publisher.publish(&delivery(kind)).await;
    assert!(published.is_ok(), "{published:?}");
    wait_for_queue(&amqp, &topology.retry).await;
    fresh_topology(&amqp, kind).await;
}

/// What the consumers of audit events and authorization requests refuse stays
/// in their dead-letter queues, unchanged.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn refused_events_and_requests_are_kept() {
    let amqp = connect().await;
    fresh_queues(&amqp).await;
    let db = setup_db().await;
    let audit = audit_consumer(amqp.create_channel().await.expect("channel"), &db);
    let channel = amqp.create_publisher_channel().await.expect("channel");
    let authz = authz_consumer(&amqp, channel, &db);

    for (queue, dlq) in [
        (queues::AUDIT_EVENTS, queues::AUDIT_EVENTS_DLQ),
        (queues::AUTHZ_REQUEST, queues::AUTHZ_REQUEST_DLQ),
    ] {
        let unsigned = Uuid::new_v4().into_bytes();
        send(&amqp, queue, &unsigned).await;
        let kept = next_on(&amqp, dlq).await;
        assert!(kept.is_some(), "{queue}: the refused message was dropped");
        assert_eq!(kept.unwrap(), unsigned);
    }
    audit.abort();
    authz.abort();
}

/// Refuse a message on [`queues::AUDIT_EVENTS`]: does the dead-letter queue
/// have it?
async fn a_refused_event_is_kept(admin: &AmqpManager) -> bool {
    let (before, body) = (
        messages(admin, queues::AUDIT_EVENTS_DLQ).await,
        Uuid::new_v4().into_bytes(),
    );
    send(admin, queues::AUDIT_EVENTS, &body).await;
    let channel = admin.create_channel().await.expect("channel");
    let got = channel
        .basic_get(queues::AUDIT_EVENTS.into(), BasicGetOptions::default())
        .await
        .expect("basic.get")
        .expect("the message");
    got.delivery
        .acker
        .nack(BasicNackOptions::default())
        .await
        .expect("nack");
    // The broker has handled the refusal once it answers on the same channel.
    channel.close(200, "done".into()).await.expect("close");
    assert_eq!(messages(admin, queues::AUDIT_EVENTS).await, 0);
    messages(admin, queues::AUDIT_EVENTS_DLQ).await > before
}

/// The server starts with an account that may do what 1.8 needed and no more,
/// and with an exchange an operator made under the name. Refused messages are
/// dropped then, as in 1.8.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn dead_letter_exchanges_are_no_condition_for_the_start() {
    let admin = connect().await;
    fresh_queues(&admin).await;
    assert!(a_refused_event_is_kept(&admin).await);
    let delete_exchange = async |name: &str| {
        admin
            .create_channel()
            .await
            .expect("channel")
            .exchange_delete(name.into(), ExchangeDeleteOptions::default())
            .await
            .expect("delete");
    };
    // Bound by an earlier start.
    delete_exchange(queues::AUDIT_EVENTS_DLQ).await;
    delete_exchange(queues::AUTHZ_REQUEST_DLQ).await;

    let account = Account::create(".*", ".*", "^(?!axiam\\..*\\.dlq$).*").await;
    let amqp = connect_as(Some(&account), None).await;
    amqp.declare_queues()
        .await
        .expect("start without the binding");
    let refusal = amqp
        .create_channel()
        .await
        .expect("channel")
        .queue_bind(
            queues::AUDIT_EVENTS_DLQ.into(),
            queues::AUDIT_EVENTS_DLQ.into(),
            "".into(),
            QueueBindOptions::default(),
            FieldTable::default(),
        )
        .await
        .expect_err("the account may not bind")
        .to_string();
    assert!(refusal.contains("ACCESS_REFUSED"), "{refusal}");
    assert!(!a_refused_event_is_kept(&admin).await, "who bound it?");

    let exchange = queues::AUDIT_EVENTS_DLQ;
    delete_exchange(exchange).await;
    admin
        .create_channel()
        .await
        .expect("channel")
        .exchange_declare(
            exchange.into(),
            ExchangeKind::Direct,
            ExchangeDeclareOptions::default(),
            FieldTable::default(),
        )
        .await
        .expect("somebody's exchange");
    admin
        .declare_queues()
        .await
        .expect("start with another exchange of that name");
    assert!(!a_refused_event_is_kept(&admin).await, "who bound it?");

    delete_exchange(exchange).await;
    admin.declare_queues().await.expect("restore");
    assert!(a_refused_event_is_kept(&admin).await);
    account.remove().await;
}

/// A mail holds an address and often a live link: neither a refused nor a
/// failed one is kept.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_failed_mail_is_not_kept() {
    let amqp = connect().await;
    delete(&amqp, queues::MAIL_OUTBOUND_DLQ).await;
    fresh_queues(&amqp).await;
    let db = setup_db().await;
    let channel = amqp.create_channel().await.expect("channel");
    let consumer = mail_consumer(&amqp, channel.clone(), &db);
    wait_for_consumers(&amqp, queues::MAIL_OUTBOUND).await;

    // No email configuration: the mail cannot be sent.
    let mails = mail_publisher(&amqp).await;
    mails.publish(mail()).await.expect("publish");
    // Handled one by one: with the second refusal in the log, the failed mail
    // and the first refused one are settled.
    for refused in 1..=2 {
        let unsigned = Uuid::new_v4().into_bytes();
        send(&amqp, queues::MAIL_OUTBOUND, &unsigned).await;
        eventually("the refusal is in the system's audit log", async || {
            audit_rows(&db, Uuid::nil()).await == refused
        })
        .await;
    }
    channel.close(200, "done".into()).await.expect("close");
    assert!(messages(&amqp, queues::MAIL_OUTBOUND).await <= 1);
    assert_eq!(messages(&amqp, queues::MAIL_OUTBOUND_DLQ).await, 0);
    consumer.abort();
}

// ---------------------------------------------------------------------------
// A broker that confirms late
// ---------------------------------------------------------------------------

/// Longer than a publish on behalf of a request waits.
const LATE: Duration = Duration::from_secs(12);

/// A retry copy confirmed late is still the only copy.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_late_confirm_does_not_multiply_a_delivery() {
    let admin = connect().await;
    let kind = OutboundKind::Webhook;
    let topology = fresh_topology(&admin, kind).await;
    let db = setup_db().await;
    let outage = Arc::new(Outage::proxy().await);
    let amqp = connect_as(None, Some(outage.port)).await;
    let attempts = Arc::new(AtomicU32::new(0));
    let mut deliverers = OutboundDeliverers::new();
    deliverers
        .register(Arc::new(FailsThenHolds {
            kind,
            outage: Arc::clone(&outage),
            attempts: Arc::clone(&attempts),
        }))
        .expect("register");
    let consumer = spawn_outbound_consumer(
        Arc::clone(&amqp),
        kind,
        deliverers,
        outbound_publisher(&amqp).await,
        SurrealAuditLogRepository::new(db.clone()),
        // The copies stay on the retry queue.
        OutboundRetryConfig {
            backoff_base_ms: 600_000,
            backoff_ceiling_ms: 600_000,
            ..OutboundRetryConfig::default()
        },
        gate(&db),
    );
    let msg = delivery(kind);
    outbound_publisher(&admin)
        .await
        .publish(&msg)
        .await
        .expect("enqueue");
    eventually("the retry copy is queued", async || {
        messages(&admin, &topology.retry).await == 1
    })
    .await;
    tokio::time::sleep(LATE).await;
    outage.hold_answers(false);
    eventually("the retry is in the log", async || {
        audit_rows(&db, msg.tenant_id).await == 1
    })
    .await;
    assert_eq!(attempts.load(Ordering::SeqCst), 1, "delivered again");
    assert_eq!(messages(&admin, &topology.retry).await, 1, "a second copy");
    consumer.abort();
    fresh_topology(&admin, kind).await;
}

#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_late_confirm_does_not_multiply_a_mail() {
    let admin = connect().await;
    fresh_queues(&admin).await;
    let db = setup_db().await;
    let provider = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .up_to_n_times(1)
        .mount(&provider)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(202))
        .mount(&provider)
        .await;
    let org_id = Uuid::new_v4();
    email_config(&db)
        .set_org_config(
            org_id,
            SetOrgEmailConfig {
                enabled: true,
                from_name: "Tenant".into(),
                from_email: "noreply@example.com".into(),
                reply_to: None,
                provider: ProviderConfig::SendGrid(ApiProviderConfig {
                    api_key: Uuid::new_v4().to_string(),
                    api_url: Some(format!("{}/v3/mail/send", provider.uri())),
                }),
            },
        )
        .await
        .expect("email config");
    let sent_to = async |address: &str| {
        let requests = provider.received_requests().await.unwrap_or_default();
        requests
            .iter()
            .filter(|r| String::from_utf8_lossy(&r.body).contains(address))
            .count()
    };
    let to = |address: &str| OutboundMailMessage {
        mail_type: MailType::Notification,
        org_id,
        to_address: address.into(),
        ..mail()
    };

    let outage = Outage::proxy().await;
    let amqp = connect_as(None, Some(outage.port)).await;
    let channel = amqp.create_channel().await.expect("channel");
    let consumer = mail_consumer(&amqp, channel, &db);
    let mails = mail_publisher(&admin).await;
    mails
        .publish(to("first@example.com"))
        .await
        .expect("publish");
    eventually("the provider was asked", async || {
        sent_to("first@example.com").await == 1
    })
    .await;
    outage.hold_answers(true);
    tokio::time::sleep(default_retry_delay(1) + LATE).await;
    outage.hold_answers(false);
    eventually("the retry is sent", async || {
        sent_to("first@example.com").await >= 2
    })
    .await;
    mails
        .publish(to("last@example.com"))
        .await
        .expect("publish");
    eventually("the mail behind it is sent", async || {
        sent_to("last@example.com").await == 1
    })
    .await;
    assert_eq!(sent_to("first@example.com").await, 2, "sent again");
    consumer.abort();
}

/// Its answer arrives, so the request is not refused.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_late_confirm_does_not_refuse_an_authorization_request() {
    let admin = connect().await;
    fresh_queues(&admin).await;
    let db = setup_db().await;
    let outage = Arc::new(Outage::proxy().await);
    let amqp = connect_as(None, Some(outage.port)).await;
    let channel = amqp.create_publisher_channel().await.expect("channel");
    let consumer = authz_consumer_admitting(&amqp, channel, &db, ThenHold(Arc::clone(&outage)));
    wait_for_consumers(&admin, queues::AUTHZ_REQUEST).await;
    // Opens the channel the answers are published on.
    send(
        &admin,
        queues::AUTHZ_REQUEST,
        &authz_request(Uuid::new_v4()).0,
    )
    .await;
    eventually("the request is evaluated", async || outage.holds_answers()).await;
    outage.hold_answers(false);
    assert!(next_on(&admin, queues::AUTHZ_RESPONSE).await.is_some());

    send(
        &admin,
        queues::AUTHZ_REQUEST,
        &authz_request(Uuid::new_v4()).0,
    )
    .await;
    eventually("the answer is queued", async || {
        messages(&admin, queues::AUTHZ_RESPONSE).await == 1
    })
    .await;
    tokio::time::sleep(LATE).await;
    outage.hold_answers(false);
    // Requests are handled one by one: the next answer comes once that request
    // is settled.
    send(
        &admin,
        queues::AUTHZ_REQUEST,
        &authz_request(Uuid::new_v4()).0,
    )
    .await;
    eventually("the next answer is queued", async || {
        messages(&admin, queues::AUTHZ_RESPONSE).await == 2
    })
    .await;
    assert_eq!(messages(&admin, queues::AUTHZ_REQUEST_DLQ).await, 0);
    consumer.abort();
}

/// The queues requesters named never confirm. That is their loss alone: the
/// consumer waits for the first one, and hardly for the others.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn unconfirmed_answers_to_requesters_do_not_stop_authorization() {
    let admin = connect().await;
    fresh_queues(&admin).await;
    let db = setup_db().await;
    let outage = Outage::proxy().await;
    // Only what the consumer publishes goes through the proxy.
    let amqp = connect_as(None, Some(outage.port)).await;
    let channel = admin.create_channel().await.expect("channel");
    let consumer = authz_consumer(&amqp, channel, &db);
    let owner = admin.create_channel().await.expect("channel");
    let mut own_queues = Vec::new();
    for _ in 0..10 {
        let queue = owner
            .queue_declare(
                "".into(),
                QueueDeclareOptions::exclusive(),
                FieldTable::default(),
            )
            .await
            .expect("a requester's queue");
        own_queues.push(queue.name().to_string());
    }
    let stuck = own_queues[0].as_str();
    let ask = async |reply_to: &str| {
        let request = authz_request(Uuid::new_v4()).0;
        send_for_reply(&admin, queues::AUTHZ_REQUEST, &request, reply_to).await;
    };
    // Opens the channels for both kinds of answers.
    ask(stuck).await;
    assert!(next_on(&admin, stuck).await.is_some());
    ask("").await;
    assert!(next_on(&admin, queues::AUTHZ_RESPONSE).await.is_some());

    outage.hold_answers(true);
    let started = std::time::Instant::now();
    for _ in 0..10 {
        ask(stuck).await;
    }
    for queue in &own_queues[1..] {
        ask(queue).await;
    }
    ask("").await;
    let limit = Duration::from_secs(10);
    // Seven more queues at a second each, and time to work.
    let margin = Duration::from_secs(12);
    while messages(&admin, queues::AUTHZ_RESPONSE).await == 0 {
        assert!(
            started.elapsed() < limit + margin,
            "the other tenant's request is not answered"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(messages(&admin, queues::AUTHZ_REQUEST_DLQ).await, 0);
    assert_eq!(messages(&admin, stuck).await, 1, "sent again");

    outage.hold_answers(false);
    assert!(next_on(&admin, stuck).await.is_some());
    eventually("the queue gets answers again", async || {
        ask(stuck).await;
        messages(&admin, stuck).await > 0
    })
    .await;
    assert_eq!(messages(&admin, queues::AUTHZ_REQUEST_DLQ).await, 0);
    consumer.abort();
}

// ---------------------------------------------------------------------------
// Publishers
// ---------------------------------------------------------------------------

/// The connection is cut after the broker took the message and before its
/// confirm arrives: an error, although the message is there.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_publish_cut_off_before_its_confirm_is_an_error() {
    let admin = connect().await;
    let kind = OutboundKind::Webhook;
    let topology = fresh_topology(&admin, kind).await;
    let outage = Outage::proxy().await;
    let amqp = connect_as(None, Some(outage.port)).await;
    let publisher = outbound_publisher(&amqp).await;

    outage.hold_answers(true);
    let unconfirmed = {
        let publisher = publisher.clone();
        tokio::spawn(async move { publisher.publish(&delivery(kind)).await })
    };
    eventually("the message is queued", async || {
        messages(&admin, &topology.primary).await == 1
    })
    .await;
    outage.down();
    eventually("the outage is noticed", async || {
        !amqp.connection().status().connected()
    })
    .await;
    outage.hold_answers(false);
    outage.up();
    let result = tokio::time::timeout(PATIENCE, unconfirmed)
        .await
        .expect("the publish ends")
        .expect("no panic");
    assert!(result.is_err(), "nobody confirmed it");

    // The same publisher works again, and reports each publish rightly.
    eventually("publishing works again", async || {
        publisher.publish(&delivery(kind)).await.is_ok()
    })
    .await;
    let before = messages(&admin, &topology.primary).await;
    for _ in 0..20 {
        publisher.publish(&delivery(kind)).await.expect("publish");
    }
    assert_eq!(messages(&admin, &topology.primary).await, before + 20);
}

/// A publish whose caller gave up still waits for its confirm on its channel,
/// and the broker may confirm several publishes at once: the next one could be
/// answered with that one's outcome. So it is not sent until that one was.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_cancelled_publish_does_not_answer_for_the_next_one() {
    let admin = connect().await;
    let kind = OutboundKind::Webhook;
    let topology = fresh_topology(&admin, kind).await;
    let outage = Outage::proxy().await;
    let amqp = connect_as(None, Some(outage.port)).await;

    let publisher = lone_publisher(&amqp).await;
    publisher.publish(&delivery(kind)).await.expect("publish");
    outage.hold_answers(true);
    let cancelled = {
        let publisher = publisher.clone();
        tokio::spawn(async move { publisher.publish(&delivery(kind)).await })
    };
    eventually("the message is queued", async || {
        messages(&admin, &topology.primary).await == 2
    })
    .await;
    cancelled.abort();
    let _ = cancelled.await;
    let next = tokio::spawn(async move { publisher.publish(&delivery(kind)).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        messages(&admin, &topology.primary).await,
        2,
        "sent while the cancelled one was unanswered"
    );
    outage.hold_answers(false);
    next.await.expect("no panic").expect("publish");
    assert_eq!(messages(&admin, &topology.primary).await, 3);

    // Cancelling costs the server's publisher neither a turn nor the ability
    // to publish.
    let publisher = outbound_publisher(&amqp).await;
    for _ in 0..3 {
        let already = messages(&admin, &topology.primary).await;
        outage.hold_answers(true);
        let cancelled: Vec<_> = (0..8)
            .map(|_| {
                let publisher = publisher.clone();
                tokio::spawn(async move { publisher.publish(&delivery(kind)).await })
            })
            .collect();
        // Those that need a new channel wait for the broker to open it.
        eventually("a message is queued", async || {
            messages(&admin, &topology.primary).await > already
        })
        .await;
        for publish in cancelled {
            publish.abort();
            let _ = publish.await;
        }
        outage.hold_answers(false);
        publisher.publish(&delivery(kind)).await.expect("publish");
    }
}

/// lapin opens the channels of a connection again after an outage. One nobody
/// uses any more must not be among them: after enough outages there would be no
/// channel number left.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn outages_do_not_use_up_channel_numbers() {
    let admin = connect().await;
    let kind = OutboundKind::Webhook;
    fresh_topology(&admin, kind).await;
    let account = Account::create(".*", ".*", ".*").await;
    let outage = Outage::proxy().await;
    let amqp = connect_as(Some(&account), Some(outage.port)).await;
    let publisher = outbound_publisher(&amqp).await;
    declare_cache_invalidation_topology(
        &amqp.create_channel().await.expect("channel"),
        Uuid::new_v4(),
    )
    .await
    .expect("topology");
    let broadcast =
        CacheInvalidationPublisher::new(Arc::clone(&amqp) as Arc<_>, master_key(), Uuid::new_v4());
    let event = InvalidationEvent::Tenant {
        tenant_id: Uuid::new_v4(),
    };

    for _ in 0..4 {
        let warm: Vec<_> = (0..200)
            .map(|_| {
                let publisher = publisher.clone();
                tokio::spawn(async move { publisher.publish(&delivery(kind)).await })
            })
            .collect();
        for publish in warm {
            publish.await.expect("no panic").expect("publish");
        }
        broadcast.publish_event(event).await.expect("broadcast");

        outage.down();
        eventually("the outage is noticed", async || {
            !amqp.connection().status().connected()
        })
        .await;
        for _ in 0..20 {
            assert!(publisher.publish(&delivery(kind)).await.is_err());
            assert!(broadcast.publish_event(event).await.is_err());
        }
        outage.up();
        eventually("publishing works again", async || {
            publisher.publish(&delivery(kind)).await.is_ok()
                && broadcast.publish_event(event).await.is_ok()
        })
        .await;
    }

    // The manager's own channel, eight of the publisher, one of the broadcast.
    let mut open = 0;
    eventually("the broker has counted", async || {
        open = account.channels().await;
        open > 0
    })
    .await;
    let started = std::time::Instant::now();
    while open > 10 {
        assert!(
            started.elapsed() < PATIENCE,
            "{open} channels after four outages"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        open = account.channels().await;
    }
    account.remove().await;
}

/// The broker keeps the connection open and answers nothing, as it does with a
/// memory or disk alarm. Every publish ends, those waiting for a turn too.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn publishes_end_when_the_broker_stops_answering() {
    let admin = connect().await;
    fresh_queues(&admin).await;
    let kind = OutboundKind::Webhook;
    let topology = fresh_topology(&admin, kind).await;
    let outage = Outage::proxy().await;
    let amqp = connect_as(None, Some(outage.port)).await;
    let publisher = outbound_publisher(&amqp).await;
    let mails = mail_publisher(&amqp).await;
    let broadcast =
        CacheInvalidationPublisher::new(Arc::clone(&amqp) as Arc<_>, master_key(), Uuid::new_v4());
    let event = InvalidationEvent::Tenant {
        tenant_id: Uuid::new_v4(),
    };
    declare_cache_invalidation_topology(
        &admin.create_channel().await.expect("channel"),
        Uuid::new_v4(),
    )
    .await
    .expect("topology");
    broadcast.publish_event(event).await.expect("broadcast");

    outage.hold_answers(true);
    let mut waiting = Vec::new();
    for _ in 0..20 {
        let publisher = publisher.clone();
        waiting.push(tokio::spawn(async move {
            publisher.publish(&delivery(kind)).await.is_err()
        }));
    }
    for _ in 0..10 {
        let mails = mails.clone();
        waiting.push(tokio::spawn(
            async move { mails.publish(mail()).await.is_err() },
        ));
    }
    waiting.push(tokio::spawn(async move {
        broadcast.publish_event(event).await.is_err()
    }));
    let started = tokio::time::Instant::now();
    for publish in waiting {
        let ended = tokio::time::timeout_at(started + PATIENCE, publish).await;
        let failed = ended.expect("a publish waits without a limit");
        assert!(failed.expect("no panic"), "nobody confirmed it");
    }

    // A failed publish is not one that did not happen.
    assert!(messages(&admin, &topology.primary).await >= 1);
    outage.hold_answers(false);
    eventually("publishing works again", async || {
        publisher.publish(&delivery(kind)).await.is_ok() && mails.publish(mail()).await.is_ok()
    })
    .await;
}

// ---------------------------------------------------------------------------
// Reactors
// ---------------------------------------------------------------------------

fn reactor(id: Uuid, mode: ReactorMode) -> Reactor {
    Reactor {
        id,
        tenant_id: Uuid::new_v4(),
        name: "reactor".into(),
        description: String::new(),
        events: vec!["login.post_auth".into()],
        mode,
        priority: 0,
        timeout_ms: 5_000,
        failure_policy: FailurePolicy::FailClosed,
        enabled: true,
        created_at: Utc::now(),
        updated_at: Utc::now(),
        last_seen_at: None,
    }
}

fn dispatch(
    transport: &LapinReactorTransport,
    reactor: &Reactor,
    correlation_id: Uuid,
) -> JoinHandle<bool> {
    let (transport, reactor) = (transport.clone(), reactor.clone());
    tokio::spawn(async move {
        let payload = serde_json::json!({});
        transport
            .round_trip(&reactor, "login.post_auth", correlation_id, payload, 10_000)
            .await
            .is_ok()
    })
}

/// Take the reactor's event: where does it want the reply?
async fn event_received(admin: &AmqpManager, queue: &str) -> String {
    wait_for_queue(admin, queue).await;
    let channel = admin.create_channel().await.expect("channel");
    let mut reply_to = None;
    eventually("the reactor gets its event", async || {
        let got = channel
            .basic_get(queue.into(), BasicGetOptions { no_ack: true })
            .await
            .expect("basic.get");
        reply_to = got.and_then(|m| m.delivery.properties.reply_to().clone());
        reply_to.is_some()
    })
    .await;
    reply_to.expect("a reply queue").to_string()
}

async fn reply(admin: &AmqpManager, reactor: &Reactor, correlation_id: Uuid, reply_to: &str) {
    let reply = ReactorReply {
        correlation_id,
        tenant_id: reactor.tenant_id,
        event: "login.post_auth".into(),
        decision: ReplyDecision::Allow,
        reason: None,
        patch: None,
        require_mfa: false,
        key_version: CURRENT_KEY_VERSION,
        nonce: Uuid::new_v4(),
        issued_at: Utc::now(),
        hmac_signature: None,
    };
    send(admin, reply_to, &serde_json::to_vec(&reply).unwrap()).await;
}

/// Residual 2.3: lapin was refused when it declared the reactors' reply queue
/// again after an outage, because only the broker may give a name like that, and
/// then made the whole connection once more.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn an_outage_costs_the_reactors_one_connection_and_a_new_reply_queue() {
    let admin = connect().await;
    let outage = Outage::proxy().await;
    let amqp = connect_as(None, Some(outage.port)).await;
    let transport = LapinReactorTransport::start(Arc::clone(&amqp), master_key());
    let reactor = reactor(Uuid::new_v4(), ReactorMode::Intercept);
    let queue = queue_name(reactor.tenant_id, reactor.id);
    let round_trip = async || {
        eventually("a reactor session", async || transport.is_connected()).await;
        let correlation_id = Uuid::new_v4();
        let waiting = dispatch(&transport, &reactor, correlation_id);
        let reply_to = event_received(&admin, &queue).await;
        reply(&admin, &reactor, correlation_id, &reply_to).await;
        assert!(waiting.await.expect("no panic"), "the round trip failed");
        reply_to
    };
    let before = round_trip().await;
    let connected = Arc::new(AtomicU32::new(0));
    let counter = tokio::spawn({
        let mut events = Box::pin(amqp.connection().events_listener());
        let connected = Arc::clone(&connected);
        async move {
            while let Some(event) = events.next().await {
                if matches!(event, lapin::Event::Connected) {
                    connected.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });
    // A new listener is told of the connection there is.
    eventually("the listener listens", async || {
        connected.swap(0, Ordering::Relaxed) == 1
    })
    .await;

    outage.down();
    eventually("the session ends with its connection", async || {
        !transport.is_connected()
    })
    .await;
    outage.up();
    let after = round_trip().await;
    // A second connection would follow within lapin's wait.
    tokio::time::sleep(Duration::from_secs(5)).await;

    assert_eq!(connected.load(Ordering::Relaxed), 1, "connections made");
    assert_ne!(before, after);
    assert!(transport.is_connected());
    counter.abort();
    delete(&admin, &queue).await;
}

/// Residual 2.3: an account that lacks a right is told which, by the errors the
/// server logs.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_missing_right_is_named() {
    let admin = connect().await;
    fresh_queues(&admin).await;
    for (configure, write, read, lacks) in [
        ("^$", ".*", ".*", "`configure` on queue 'axiam."),
        // Dead-lettering needs `write` on the exchange and `read` on the queue.
        ("^axiam\\..*", "^$", ".*", "`write` on exchange 'axiam."),
        ("^axiam\\..*", ".*", "^$", "`read` on queue 'axiam."),
    ] {
        // The broker looks at the last two only when it makes the queue.
        delete(&admin, queues::AUDIT_EVENTS).await;
        let account = Account::create(configure, write, read).await;
        let amqp = connect_as(Some(&account), None).await;
        let error = amqp.declare_queues().await.expect_err("a right is missing");
        let said = error.to_string();
        let named = format!("the broker account lacks the right {lacks}");
        assert!(said.contains(&named), "{said}");
        account.remove().await;
    }
    fresh_queues(&admin).await;
}

#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn reactors_and_consumers_survive_outages_together() {
    let admin = connect().await;
    fresh_queues(&admin).await;
    let kind = OutboundKind::Webhook;
    fresh_topology(&admin, kind).await;
    let db = setup_db().await;
    let outage = Outage::proxy().await;
    let amqp = connect_as(None, Some(outage.port)).await;
    let transport = LapinReactorTransport::start(Arc::clone(&amqp), master_key());
    let channel = async || amqp.create_publisher_channel().await.expect("channel");
    let (deliverers, attempts) = deliverers(kind, 0);
    let consumers = [
        ("authz", authz_consumer(&amqp, channel().await, &db)),
        ("audit", audit_consumer(channel().await, &db)),
        ("mail", mail_consumer(&amqp, channel().await, &db)),
    ];
    let outbound = spawn_outbound_consumer(
        Arc::clone(&amqp),
        kind,
        deliverers,
        outbound_publisher(&amqp).await,
        SurrealAuditLogRepository::new(db.clone()),
        OutboundRetryConfig::default(),
        gate(&db),
    );
    let reactor = reactor(Uuid::new_v4(), ReactorMode::Intercept);
    let queue = queue_name(reactor.tenant_id, reactor.id);
    let deliveries = outbound_publisher(&admin).await;

    // lapin restores the channels in no fixed order.
    for outages in 0..6 {
        if outages > 0 {
            outage.down();
            eventually("the outage is noticed", async || {
                !amqp.connection().status().connected()
            })
            .await;
            outage.up();
        }

        send(
            &admin,
            queues::AUTHZ_REQUEST,
            &authz_request(Uuid::new_v4()).0,
        )
        .await;
        assert!(
            next_on(&admin, queues::AUTHZ_RESPONSE).await.is_some(),
            "no authorization after {outages} outages"
        );
        let tenant_id = Uuid::new_v4();
        send(&admin, queues::AUDIT_EVENTS, &audit_event(tenant_id).0).await;
        eventually("the event is in the log", async || {
            audit_rows(&db, tenant_id).await == 1
        })
        .await;
        let refused = audit_rows(&db, Uuid::nil()).await;
        send(&admin, queues::MAIL_OUTBOUND, &Uuid::new_v4().into_bytes()).await;
        eventually("the mail is refused", async || {
            audit_rows(&db, Uuid::nil()).await > refused
        })
        .await;
        let delivered = attempts.load(Ordering::SeqCst);
        deliveries.publish(&delivery(kind)).await.expect("enqueue");
        eventually("the webhook is delivered", async || {
            attempts.load(Ordering::SeqCst) > delivered
        })
        .await;

        eventually("a reactor answers", async || {
            if !transport.is_connected() {
                return false;
            }
            let correlation_id = Uuid::new_v4();
            let waiting = dispatch(&transport, &reactor, correlation_id);
            // A session that ends right now fails the dispatch.
            let received = tokio::select! {
                reply_to = event_received(&admin, &queue) => reply_to,
                () = tokio::time::sleep(Duration::from_secs(3)) => return false,
            };
            reply(&admin, &reactor, correlation_id, &received).await;
            waiting.await.expect("no panic")
        })
        .await;
        for (name, consumer) in &consumers {
            assert!(
                !consumer.is_finished(),
                "the {name} consumer ended after {outages} outages"
            );
        }
    }
    for (_, consumer) in consumers {
        consumer.abort();
    }
    outbound.abort();
    delete(&admin, &queue).await;
}

/// How often [`a_silent_partition_ends_in_recovery_or_a_restart`] repeats it.
/// `AXIAM_TEST_PARTITION_ROUNDS` sets another number.
const PARTITION_ROUNDS: usize = 1;

/// #1167: the network goes silent for 14 s while the server opens channels, and
/// comes back. Either the consumers work again, or they end or the watchdog
/// fires, for which the server stops to be started again. Nothing in between:
/// lapin locks up if a channel was being opened when it notices.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_silent_partition_ends_in_recovery_or_a_restart() {
    const SILENCE: Duration = Duration::from_secs(14);
    // The watchdog waits 68 s at this heartbeat, from when lapin has connected
    // again, which can be some dials after the silence.
    const COMES_BACK: Duration = Duration::from_secs(150);
    let rounds = std::env::var("AXIAM_TEST_PARTITION_ROUNDS")
        .map_or(PARTITION_ROUNDS, |n| n.parse().expect("a number of rounds"));

    let admin = connect().await;
    let db = setup_db().await;
    let mut stuck = 0;
    for round in 1..=rounds {
        fresh_queues(&admin).await;
        let outage = Outage::proxy().await;
        let port = outage.port;
        // The server's own runtime: lapin locks up the threads that touch it.
        let server = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime");
        let dead = Arc::new(AtomicBool::new(false));
        let noticed = Arc::clone(&dead);
        let db = db.clone();
        let started = server.spawn(async move {
            // The broker proposes 60 s, with which 14 s go unnoticed.
            let amqp = connect_with(None, Some(port), "?heartbeat=4").await;
            amqp.watch_library(move || noticed.store(true, Ordering::Release))
                .expect("the watchdog starts");
            let transport = LapinReactorTransport::start(Arc::clone(&amqp), master_key());
            let channel = amqp.create_channel().await.expect("channel");
            let consumer = authz_consumer(&amqp, channel, &db);
            // What publishers do all the time, so that one is under way when
            // the connection is lost.
            let opening = Arc::clone(&amqp);
            tokio::spawn(async move {
                loop {
                    let amqp = Arc::clone(&opening);
                    tokio::spawn(async move { amqp.create_channel().await.map(drop) });
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            });
            (amqp, transport, consumer)
        });
        let (amqp, transport, consumer) = started.await.expect("no panic");
        wait_for_consumers(&admin, queues::AUTHZ_REQUEST).await;

        outage.silence(true);
        tokio::time::sleep(SILENCE).await;
        outage.silence(false);

        let back = std::time::Instant::now();
        let end = loop {
            let (request, _) = authz_request(Uuid::new_v4());
            send(&admin, queues::AUTHZ_REQUEST, &request).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            if messages(&admin, queues::AUTHZ_RESPONSE).await > 0 && transport.is_connected() {
                let amqp = Arc::clone(&amqp);
                let opened = server.spawn(async move { amqp.create_channel().await.map(drop) });
                if let Ok(Ok(Ok(()))) = tokio::time::timeout(PATIENCE, opened).await {
                    break "recovered";
                }
            }
            if consumer.is_finished() {
                break "restart (the consumer ended)";
            }
            if dead.load(Ordering::Acquire) {
                break "restart (the watchdog fired)";
            }
            if back.elapsed() > COMES_BACK {
                stuck += 1;
                break "STUCK";
            }
        };
        eprintln!("round {round}: {end} after {:?}", back.elapsed());
        // To drop a channel of a locked-up connection waits for ever.
        std::mem::forget((amqp, transport));
        server.shutdown_background();
    }
    assert_eq!(stuck, 0, "of {rounds} partitions ended in a silent process");
}

/// The other side of it: a broker that is only away for longer than the watchdog
/// waits for a connected library is left to lapin.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn the_watchdog_leaves_an_unreachable_broker_to_lapin() {
    let outage = Outage::proxy().await;
    let amqp = connect_with(None, Some(outage.port), "?heartbeat=4").await;
    let dead = Arc::new(AtomicBool::new(false));
    let noticed = Arc::clone(&dead);
    amqp.watch_library(move || noticed.store(true, Ordering::Release))
        .expect("the watchdog starts");

    outage.down();
    tokio::time::sleep(Duration::from_secs(75)).await;
    assert!(!dead.load(Ordering::Acquire), "fired during the outage");
    outage.up();
    // lapin's next dial can be a minute away.
    let back = std::time::Instant::now();
    while amqp.create_channel().await.is_err() {
        assert!(back.elapsed() < Duration::from_secs(90), "not reconnected");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(!dead.load(Ordering::Acquire), "fired after the outage");
}

/// A queue the server may not declare fails the dispatches to that reactor, not
/// the ones other tenants are waiting for.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_refused_reactor_queue_does_not_fail_other_tenants() {
    let admin = connect().await;
    let served = reactor(Uuid::new_v4(), ReactorMode::Intercept);
    let refused = reactor(Uuid::new_v4(), ReactorMode::Listen);
    let queue = queue_name(served.tenant_id, served.id);
    let configure =
        format!("^({REACTOR_EXCHANGE}|axiam.reactor.replies.*|{queue})$").replace(".r", "\\.r");
    let account = Account::create(&configure, ".*", ".*").await;
    let amqp = connect_as(Some(&account), None).await;
    let transport = LapinReactorTransport::start(Arc::clone(&amqp), master_key());
    eventually("a reactor session", async || transport.is_connected()).await;

    let correlation_id = Uuid::new_v4();
    let waiting = dispatch(&transport, &served, correlation_id);
    let reply_to = event_received(&admin, &queue).await;

    let result = transport
        .publish_listen(&refused, "login.post_auth", serde_json::json!({}))
        .await;
    assert!(result.is_err(), "its queue does not exist");

    reply(&admin, &served, correlation_id, &reply_to).await;
    let answered = waiting.await.expect("no panic");
    assert!(answered, "the round trip failed");
    delete(&admin, &queue).await;
    account.remove().await;
}

/// lapin restores the connection and the consumer by itself. The invalidations
/// of the gap are lost all the same, so the cache starts again, empty.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn the_decision_cache_is_trusted_again_after_an_outage() {
    let others = connect().await;
    let outage = Outage::proxy().await;
    let replica = Replica::start(&connect_as(None, Some(outage.port)).await);
    replica.trusted(PATIENCE).await;
    let before = replica.cache_an_allow();

    outage.down();
    eventually("trust ends with the connection", async || {
        !replica.cache.is_trusted()
    })
    .await;
    outage.up();

    replica.trusted(PATIENCE * 2).await;
    assert!(!replica.has(&before), "an allow from before the outage");
    replica.hears_the_others(&others).await;
}

/// Too short for the heartbeat to notice.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_short_cut_empties_the_decision_cache() {
    let others = connect().await;
    let outage = Outage::proxy().await;
    let replica = Replica::start(&connect_as(None, Some(outage.port)).await);
    replica.trusted(PATIENCE).await;

    for _ in 0..3 {
        let before = replica.cache_an_allow();
        outage.down();
        tokio::time::sleep(Duration::from_millis(5)).await;
        outage.up();
        eventually("the cache is emptied", async || !replica.has(&before)).await;
        replica.trusted(PATIENCE * 2).await;
    }
    replica.hears_the_others(&others).await;
}

/// The broadcasts of a replica with another signing key: the first empties the
/// cache at once, the next one a second later, without another message. The
/// cache stays in use (#1176).
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn unverifiable_invalidations_empty_the_decision_cache_and_do_not_turn_it_off() {
    let others = connect().await;
    let replica = Replica::start(&connect().await);
    replica.trusted(PATIENCE).await;
    let stranger = CacheInvalidationPublisher::new(
        others.clone(),
        b"the signing key of another deployment".to_vec(),
        Uuid::new_v4(),
    );
    for _ in 0..3 {
        let revoked = replica.cache_an_allow();
        stranger
            .publish_event(InvalidationEvent::Tenant {
                tenant_id: revoked.tenant_id,
            })
            .await
            .expect("confirmed");
        eventually("the cache is emptied", async || !replica.has(&revoked)).await;
        assert!(replica.cache.is_trusted());
    }
    replica.hears_the_others(&others).await;
}

/// Nothing is routed to the queue any more, and the connection stays up.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn the_decision_cache_is_trusted_again_after_its_binding_was_removed() {
    let others = connect().await;
    let replica = Replica::start(&connect().await);
    replica.trusted(PATIENCE).await;
    let before = replica.cache_an_allow();

    others
        .create_channel()
        .await
        .expect("channel")
        .exchange_delete(
            axiam_amqp::exchanges::AUTHZ_CACHE_INVALIDATE.into(),
            ExchangeDeleteOptions::default(),
        )
        .await
        .expect("delete the exchange, and the bindings with it");
    eventually("trust ends without heartbeats", async || {
        !replica.cache.is_trusted()
    })
    .await;

    replica.trusted(PATIENCE * 2).await;
    assert!(!replica.has(&before), "an allow from before the gap");
    replica.hears_the_others(&others).await;
}

// ---------------------------------------------------------------------------
// Mail: one tenant's provider holds its own mail only (V-01, T-582)
// ---------------------------------------------------------------------------

/// A mail consumer with the deadline of a deployment (60 s), whose SMTP and
/// HTTP providers may be on loopback.
fn loopback_egress() -> axiam_email::EmailEgress {
    axiam_email::EmailEgress::new(
        axiam_email::egress::AddressPolicy::new().admitting_loopback_for_tests(),
    )
    .allowing_private_http_for_tests()
}

fn loopback_mail_consumer(
    amqp: &Arc<AmqpManager>,
    channel: Channel,
    db: &Surreal<Db>,
) -> JoinHandle<()> {
    tokio::spawn(start_mail_consumer(
        Arc::clone(amqp),
        channel,
        gate(db),
        InternalSigner::new(master_key()),
        loopback_egress(),
        email_config(db),
        SurrealAuditLogRepository::new(db.clone()),
        SurrealUserRepository::new(db.clone()),
        SurrealEmailTemplateRepository::new(db.clone()),
        SurrealTenantRepository::new(db.clone()),
        SurrealOrganizationRepository::new(db.clone()),
        SurrealAccountLockReportRepository::new(db.clone()),
    ))
}

async fn org_with_provider(db: &Surreal<Db>, provider: ProviderConfig) -> Uuid {
    let org_id = Uuid::new_v4();
    email_config(db)
        .set_org_config(
            org_id,
            SetOrgEmailConfig {
                enabled: true,
                from_name: "Tenant".into(),
                from_email: "noreply@example.com".into(),
                reply_to: None,
                provider,
            },
        )
        .await
        .expect("email config");
    org_id
}

fn http_provider(server: &MockServer) -> ProviderConfig {
    ProviderConfig::SendGrid(ApiProviderConfig {
        api_key: Uuid::new_v4().to_string(),
        api_url: Some(format!("{}/v3/mail/send", server.uri())),
    })
}

/// An SMTP server that accepts and says nothing; counts its connections.
async fn silent_smtp() -> (ProviderConfig, Arc<AtomicU32>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("address").port();
    let accepted = Arc::new(AtomicU32::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            held.push(socket);
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    let provider = ProviderConfig::Smtp(axiam_core::models::email::SmtpConfig {
        host: "127.0.0.1".into(),
        port,
        username: "user".into(),
        password: Uuid::new_v4().to_string(),
        starttls: true,
    });
    (provider, accepted)
}

/// A notification mail of one tenant of `org_id` to `address`.
fn notification(org_id: Uuid, tenant_id: Uuid, address: &str) -> OutboundMailMessage {
    OutboundMailMessage {
        mail_type: MailType::Notification,
        org_id,
        tenant_id,
        to_address: address.into(),
        ..mail()
    }
}

async fn sent_to(server: &MockServer, address: &str) -> usize {
    let requests = server.received_requests().await.unwrap_or_default();
    requests
        .iter()
        .filter(|r| String::from_utf8_lossy(&r.body).contains(address))
        .count()
}

/// Far more of tenant A's mail than a consumer holds is queued before tenant
/// B's one.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_silent_smtp_server_holds_only_its_own_tenants_mail() {
    let amqp = connect().await;
    fresh_queues(&amqp).await;
    let db = setup_db().await;
    let (silent, accepted) = silent_smtp().await;
    let provider = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(202))
        .mount(&provider)
        .await;
    let org_a = org_with_provider(&db, silent).await;
    let org_b = org_with_provider(&db, http_provider(&provider)).await;
    let mails = mail_publisher(&amqp).await;
    let (tenant_a, tenant_b) = (Uuid::new_v4(), Uuid::new_v4());
    for n in 0..400 {
        mails
            .publish(notification(org_a, tenant_a, &format!("a{n}@example.com")))
            .await
            .expect("publish");
    }
    mails
        .publish(notification(org_b, tenant_b, "b@example.com"))
        .await
        .expect("publish");

    let channel = amqp.create_channel().await.expect("channel");
    let consumer = loopback_mail_consumer(&amqp, channel, &db);
    eventually("tenant B's mail is sent", async || {
        sent_to(&provider, "b@example.com").await == 1
    })
    .await;
    assert_eq!(accepted.load(Ordering::SeqCst), 1, "one send per tenant");
    consumer.abort();
}

/// The wait before a retry (10 s) is not the consumer's.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_mail_waiting_for_its_retry_does_not_hold_the_next() {
    let amqp = connect().await;
    fresh_queues(&amqp).await;
    let db = setup_db().await;
    let failing = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&failing)
        .await;
    let working = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(202))
        .mount(&working)
        .await;
    let org_a = org_with_provider(&db, http_provider(&failing)).await;
    let org_b = org_with_provider(&db, http_provider(&working)).await;
    let mails = mail_publisher(&amqp).await;
    mails
        .publish(notification(org_a, Uuid::new_v4(), "a@example.com"))
        .await
        .expect("publish");
    mails
        .publish(notification(org_b, Uuid::new_v4(), "b@example.com"))
        .await
        .expect("publish");

    let started = std::time::Instant::now();
    let channel = amqp.create_channel().await.expect("channel");
    let consumer = loopback_mail_consumer(&amqp, channel, &db);
    eventually("tenant B's mail is sent", async || {
        sent_to(&working, "b@example.com").await == 1
    })
    .await;
    assert!(started.elapsed() < default_retry_delay(1));
    // The retry still happens.
    eventually("tenant A's retry is sent", async || {
        sent_to(&failing, "a@example.com").await == 2
    })
    .await;
    consumer.abort();
}

/// More of one tenant's mail than a consumer holds: the rest waits on the
/// broker, and every mail is sent exactly once.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_burst_of_one_tenant_is_sent_completely_and_once() {
    let amqp = connect().await;
    fresh_queues(&amqp).await;
    let db = setup_db().await;
    let provider = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(202).set_delay(Duration::from_millis(20)))
        .mount(&provider)
        .await;
    let org_id = org_with_provider(&db, http_provider(&provider)).await;
    let tenant_id = Uuid::new_v4();
    let mails = mail_publisher(&amqp).await;
    for n in 0..100 {
        mails
            .publish(notification(
                org_id,
                tenant_id,
                &format!("n{n}@example.com"),
            ))
            .await
            .expect("publish");
    }
    let channel = amqp.create_channel().await.expect("channel");
    let consumer = loopback_mail_consumer(&amqp, channel, &db);
    let started = std::time::Instant::now();
    while provider.received_requests().await.unwrap_or_default().len() < 100 {
        assert!(started.elapsed() < Duration::from_secs(60), "mail was lost");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Nothing comes a second time.
    tokio::time::sleep(Duration::from_secs(7)).await;
    assert_eq!(
        provider.received_requests().await.unwrap_or_default().len(),
        100
    );
    for n in [0, 50, 99] {
        assert_eq!(
            sent_to(&provider, &format!("\"n{n}@example.com\"")).await,
            1
        );
    }
    consumer.abort();
}

/// A stop lets the send that runs finish; the rest stays on the queue.
#[tokio::test]
#[ignore = "needs a live RabbitMQ broker"]
async fn a_stopped_mail_consumer_finishes_its_send_and_loses_nothing() {
    let amqp = connect().await;
    fresh_queues(&amqp).await;
    let db = setup_db().await;
    let provider = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(202).set_delay(Duration::from_secs(1)))
        .mount(&provider)
        .await;
    let org_id = org_with_provider(&db, http_provider(&provider)).await;
    let tenant_id = Uuid::new_v4();
    let mails = mail_publisher(&amqp).await;
    for n in 0..5 {
        mails
            .publish(notification(
                org_id,
                tenant_id,
                &format!("s{n}@example.com"),
            ))
            .await
            .expect("publish");
    }

    let channel = amqp.create_channel().await.expect("channel");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let consumer = tokio::spawn(start_mail_consumer_until(
        async {
            let _ = stopped.await;
        },
        Arc::clone(&amqp),
        channel,
        gate(&db),
        InternalSigner::new(master_key()),
        loopback_egress(),
        email_config(&db),
        SurrealAuditLogRepository::new(db.clone()),
        SurrealUserRepository::new(db.clone()),
        SurrealEmailTemplateRepository::new(db.clone()),
        SurrealTenantRepository::new(db.clone()),
        SurrealOrganizationRepository::new(db.clone()),
        SurrealAccountLockReportRepository::new(db.clone()),
    ));
    eventually("the first send runs", async || {
        !provider
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty()
    })
    .await;
    stop.send(()).expect("the consumer listens");
    tokio::time::timeout(PATIENCE, consumer)
        .await
        .expect("the consumer returns")
        .expect("no panic");
    // The dropped channel is closed, which returns the other four.
    eventually("the rest is queued again", async || {
        messages(&amqp, queues::MAIL_OUTBOUND).await == 4
    })
    .await;
    assert_eq!(
        provider.received_requests().await.unwrap_or_default().len(),
        1
    );
}
