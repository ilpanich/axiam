//! H-034 over a real RabbitMQ: which queue an authorization decision reaches.
//!
//! An exclusive queue the broker named and direct reply-to get the answer; a
//! named queue gets it only when the operator listed it, and the decision goes
//! to the shared `axiam.authz.response` queue otherwise. Needs the broker of
//! `just dev-up`, as `reactor_containerized_test.rs` does:
//!
//! ```text
//! cargo test -p axiam-amqp --test authz_reply_queue_broker_test -- --ignored --test-threads=1
//! ```

use std::sync::Arc;
use std::time::Duration;

use axiam_amqp::authz_consumer::start_authz_consumer;
use axiam_amqp::cache_invalidation::ConnectionWatch;
use axiam_amqp::connection::queues;
use axiam_amqp::messages::{
    AuthzRequest, AuthzResponse, CURRENT_KEY_VERSION, derive_tenant_key, sign_payload,
};
use axiam_amqp::reply_queue::refused_total;
use axiam_amqp::{AmqpConfig, AmqpManager, AmqpTlsConfig, ReplyQueues};
use axiam_authz::AuthorizationEngine;
use axiam_db::SurrealAmqpNonceRepository;
use axiam_db::repository::{
    SurrealGroupRepository, SurrealPermissionRepository, SurrealResourceRepository,
    SurrealRoleRepository, SurrealScopeRepository, SurrealTenantRepository,
};
use chrono::Utc;
use futures_lite::StreamExt;
use lapin::options::{
    BasicConsumeOptions, BasicGetOptions, BasicPublishOptions, BasicRecoverOptions,
    QueueDeclareOptions, QueueDeleteOptions, QueuePurgeOptions,
};
use lapin::types::FieldTable;
use lapin::{BasicProperties, Channel};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

/// The master signing key of this run: random, the same for every call.
fn master_key() -> &'static [u8] {
    static KEY: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let parts = [uuid::Uuid::new_v4(), uuid::Uuid::new_v4()];
        parts.iter().flat_map(|u| u.into_bytes()).collect()
    })
}
const DIRECT_REPLY_TO: &str = "amq.rabbitmq.reply-to";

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

/// The production consumer on its own channel, over an in-memory datastore
/// without a tenant: every request is answered with a deny, which is all a test
/// of the route needs.
async fn start_consumer(amqp: &Arc<AmqpManager>, listed: &str) -> tokio::task::JoinHandle<()> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let engine = AuthorizationEngine::new(
        SurrealRoleRepository::new(db.clone()),
        SurrealPermissionRepository::new(db.clone()),
        SurrealResourceRepository::new(db.clone()),
        SurrealScopeRepository::new(db.clone()),
        SurrealGroupRepository::new(db.clone()),
    );
    let channel = amqp.create_channel().await.expect("consumer channel");
    tokio::spawn(start_authz_consumer(
        Arc::clone(amqp),
        channel,
        engine,
        master_key().to_vec(),
        SurrealAmqpNonceRepository::new(db.clone()),
        SurrealTenantRepository::new(db),
        chrono::Duration::seconds(300),
        ReplyQueues::parse(listed).expect("a list that may be set"),
    ))
}

/// Stop a consumer, so that the next one is alone on the request queue: its
/// channel is closed when the aborted task has dropped it.
async fn stop(consumer: tokio::task::JoinHandle<()>) {
    consumer.abort();
    let _ = consumer.await;
}

/// Publish one signed request that asks for its answer on `reply_to`, or names
/// no queue when that is empty; returns its correlation id.
async fn request(channel: &Channel, reply_to: &str) -> Uuid {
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
    let properties = match reply_to {
        "" => BasicProperties::default(),
        queue => BasicProperties::default().with_reply_to(queue.into()),
    };
    let key = derive_tenant_key(master_key(), tenant_id, CURRENT_KEY_VERSION);
    request.hmac_signature = Some(sign_payload(&key, &serde_json::to_vec(&request).unwrap()));
    channel
        .basic_publish(
            "".into(),
            queues::AUTHZ_REQUEST.into(),
            BasicPublishOptions::default(),
            &serde_json::to_vec(&request).unwrap(),
            properties,
        )
        .await
        .expect("publish")
        .await
        .expect("confirm");
    request.correlation_id
}

/// The correlation id of the next message on `queue`, if one comes in time.
async fn answered(channel: &Channel, queue: &str, wait: Duration) -> Option<Uuid> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        if let Some(message) = channel
            .basic_get(queue.into(), BasicGetOptions { no_ack: true })
            .await
            .expect("basic_get")
        {
            let response: AuthzResponse =
                serde_json::from_slice(&message.data).expect("an AuthzResponse");
            return Some(response.correlation_id);
        }
        if tokio::time::Instant::now() > deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn setup() -> (Arc<AmqpManager>, Channel) {
    let amqp = AmqpManager::connect_with_retry(&test_amqp_config())
        .await
        .map(Arc::new)
        .expect("connect to live RabbitMQ (just dev-up)");
    amqp.declare_queues().await.expect("declare queues");
    let channel = amqp.create_channel().await.expect("requester channel");
    for queue in [queues::AUTHZ_REQUEST, queues::AUTHZ_RESPONSE] {
        channel
            .queue_purge(queue.into(), QueuePurgeOptions::default())
            .await
            .expect("purge");
    }
    (amqp, channel)
}

/// The queue every bundled SDK requester declares: empty name, exclusive.
#[tokio::test]
#[ignore = "requires a live RabbitMQ broker (just dev-up)"]
async fn an_exclusive_queue_the_broker_named_gets_the_answer() {
    let (amqp, channel) = setup().await;
    let consumer = start_consumer(&amqp, "").await;
    let queue = channel
        .queue_declare(
            "".into(),
            QueueDeclareOptions {
                exclusive: true,
                auto_delete: true,
                ..QueueDeclareOptions::default()
            },
            FieldTable::default(),
        )
        .await
        .expect("declare an exclusive queue");
    let name = queue.name().as_str().to_owned();
    assert!(name.starts_with("amq.gen-"), "{name}");

    let id = request(&channel, &name).await;
    assert_eq!(
        answered(&channel, &name, Duration::from_secs(10)).await,
        Some(id)
    );
    stop(consumer).await;
}

/// Direct reply-to: the broker rewrites the name the requester sent. A name of
/// that shape that names nobody is dropped by the broker: it neither stops the
/// consumer nor costs the connection everything else shares, also if its token
/// cannot be decoded (N-007).
#[tokio::test]
#[ignore = "requires a live RabbitMQ broker (just dev-up)"]
async fn direct_reply_to_gets_the_answer() {
    let (amqp, channel) = setup().await;
    let consumer = start_consumer(&amqp, "").await;
    let requester = amqp.create_channel().await.expect("reply channel");
    let mut replies = requester
        .basic_consume(
            DIRECT_REPLY_TO.into(),
            "".into(),
            BasicConsumeOptions {
                no_ack: true,
                ..BasicConsumeOptions::default()
            },
            FieldTable::default(),
        )
        .await
        .expect("consume from direct reply-to");

    let mut connection = ConnectionWatch::new(amqp.connection());
    for unknown in [
        "amq.rabbitmq.reply-to.not-a-token",
        // A node part and a key part, neither of them right.
        "amq.rabbitmq.reply-to.not.token",
        "amq.rabbitmq.reply-to.g1h2AA==.Zm9v",
        "amq.rabbitmq.reply-to.g1h2AAA.%%%",
        "amq.rabbitmq.reply-to.AAAA.AAAA",
        "amq.rabbitmq.reply-to..",
        "amq.gen-unknown",
    ] {
        request(&channel, unknown).await;
    }
    let id = request(&requester, DIRECT_REPLY_TO).await;
    let reply = tokio::time::timeout(Duration::from_secs(10), replies.next())
        .await
        .expect("an answer in time")
        .expect("a delivery")
        .expect("no channel error");
    let response: AuthzResponse = serde_json::from_slice(&reply.data).expect("an AuthzResponse");
    assert_eq!(response.correlation_id, id);
    assert!(!connection.lost(), "the broker closed the connection");
    stop(consumer).await;
}

/// H-034: a queue with a name of its own, which may be anybody's, gets nothing;
/// the decision goes to the shared queue.
#[tokio::test]
#[ignore = "requires a live RabbitMQ broker (just dev-up)"]
async fn a_named_queue_gets_nothing_until_the_operator_lists_it() {
    let (amqp, channel) = setup().await;
    let name = format!("h034.replies.{}", Uuid::new_v4());
    channel
        .queue_declare(
            name.as_str().into(),
            QueueDeclareOptions {
                durable: true,
                ..QueueDeclareOptions::default()
            },
            FieldTable::default(),
        )
        .await
        .expect("declare a named queue");

    let consumer = start_consumer(&amqp, "").await;
    let refused = refused_total();
    let id = request(&channel, &name).await;
    assert_eq!(
        answered(&channel, queues::AUTHZ_RESPONSE, Duration::from_secs(10)).await,
        Some(id),
        "the decision is not lost"
    );
    assert_eq!(answered(&channel, &name, Duration::ZERO).await, None);
    assert_eq!(refused_total(), refused + 1);
    stop(consumer).await;

    for listed in [name.as_str(), "h034.replies.*"] {
        let consumer = start_consumer(&amqp, listed).await;
        let id = request(&channel, &name).await;
        assert_eq!(
            answered(&channel, &name, Duration::from_secs(10)).await,
            Some(id),
            "listed as {listed}"
        );
        assert_eq!(
            answered(&channel, queues::AUTHZ_RESPONSE, Duration::ZERO).await,
            None
        );
        stop(consumer).await;
    }
    assert_eq!(refused_total(), refused + 1);

    let _ = channel
        .queue_delete(name.as_str().into(), QueueDeleteOptions::default())
        .await;
}

/// B5: an answer that is on the shared queue only because its `reply_to` was not
/// honoured is dropped by the broker after a minute; the answer to a request
/// that named no queue waits for its reader. Takes a little over a minute.
#[tokio::test]
#[ignore = "requires a live RabbitMQ broker (just dev-up)"]
async fn an_answer_nobody_reads_expires_on_the_shared_queue() {
    let (amqp, channel) = setup().await;
    let consumer = start_consumer(&amqp, "").await;
    // Read in the order of the queue, and put back.
    let waiting = async || {
        let mut waiting = Vec::new();
        while let Some(message) = channel
            .basic_get(queues::AUTHZ_RESPONSE.into(), BasicGetOptions::default())
            .await
            .expect("basic_get")
        {
            let response: AuthzResponse = serde_json::from_slice(&message.data).unwrap();
            let expiration = message.properties.expiration().clone();
            waiting.push((
                response.correlation_id,
                expiration.map(|ms| ms.as_str().to_owned()),
            ));
        }
        channel
            .basic_recover(BasicRecoverOptions { requeue: true })
            .await
            .expect("requeue");
        waiting
    };

    let refused = request(&channel, "h034.nobody").await;
    let shared = request(&channel, "").await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while waiting().await.len() < 2 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        waiting().await,
        [(refused, Some("60000".into())), (shared, None)]
    );

    tokio::time::sleep(Duration::from_secs(62)).await;
    assert_eq!(waiting().await, [(shared, None)]);
    stop(consumer).await;
}
