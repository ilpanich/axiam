//! H-140 — the "read your trust anchors again" broadcast.
//!
//! The message path is tested broker-free, as the cache invalidation's is. The
//! last test drives a real RabbitMQ and is ignored by default, by the
//! convention of `reactor_containerized_test.rs`:
//!
//! ```text
//! just dev-up
//! cargo test -p axiam-amqp --test trust_anchor_reload_test -- --ignored
//! ```

use std::sync::Arc;
use std::time::Duration;

use axiam_amqp::cache_invalidation::{
    InvalidationOutcome, NonceGuard, build_signed_heartbeat, build_signed_invalidation,
    process_invalidation,
};
use axiam_amqp::internal_envelope::Rejection;
use axiam_amqp::trust_anchor_reload::{ReloadOutcome, build_signed_reload, process_reload};
use axiam_amqp::{
    AmqpConfig, AmqpManager, AmqpTlsConfig, InternalSigner, PublisherChannelFactory,
    TrustAnchorReloadPublisher, keep_trust_anchor_reload_consumer,
};
use axiam_authz::invalidation::InvalidationEvent;
use chrono::Utc;
use tokio::sync::Notify;
use uuid::Uuid;

/// The master signing key of this run: random, the same for every call.
fn master_key() -> &'static [u8] {
    static KEY: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let parts = [uuid::Uuid::new_v4(), uuid::Uuid::new_v4()];
        parts.iter().flat_map(|u| u.into_bytes()).collect()
    })
}

fn skew() -> chrono::Duration {
    chrono::Duration::seconds(300)
}

fn signer() -> InternalSigner {
    InternalSigner::new(master_key().to_vec())
}

fn deliver(raw: &[u8], replica: Uuid, guard: &NonceGuard) -> ReloadOutcome {
    process_reload(raw, master_key(), replica, guard, skew(), Utc::now())
}

#[test]
fn one_message_reaches_every_other_replica_and_is_ignored_by_its_sender() {
    let sender = Uuid::new_v4();
    let raw = build_signed_reload(&signer(), sender, Utc::now()).unwrap();

    for _ in 0..3 {
        assert_eq!(
            deliver(&raw, Uuid::new_v4(), &NonceGuard::new()),
            ReloadOutcome::Reload
        );
    }
    let guard = NonceGuard::new();
    assert_eq!(deliver(&raw, sender, &guard), ReloadOutcome::SelfEcho);
    assert!(guard.is_empty(), "an echo takes no replay capacity");
}

/// The message names its sender and nothing else.
#[test]
fn the_message_carries_no_anchors() {
    let sender = Uuid::new_v4();
    let raw = build_signed_reload(&signer(), sender, Utc::now()).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(value["body"], serde_json::json!({ "origin_id": sender }));
}

#[test]
fn a_replayed_stale_or_altered_message_is_refused() {
    let guard = NonceGuard::new();
    let replica = Uuid::new_v4();
    let raw = build_signed_reload(&signer(), Uuid::new_v4(), Utc::now()).unwrap();
    assert_eq!(deliver(&raw, replica, &guard), ReloadOutcome::Reload);
    assert_eq!(
        deliver(&raw, replica, &guard),
        ReloadOutcome::Rejected(Rejection::Replay)
    );

    for offset in [-301, 301] {
        let at = Utc::now() + chrono::Duration::seconds(offset);
        let raw = build_signed_reload(&signer(), Uuid::new_v4(), at).unwrap();
        assert_eq!(
            deliver(&raw, replica, &NonceGuard::new()),
            ReloadOutcome::Rejected(Rejection::Stale)
        );
    }

    let mut value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    value.as_object_mut().unwrap().remove("hmac_signature");
    assert_eq!(
        deliver(&serde_json::to_vec(&value).unwrap(), replica, &guard),
        ReloadOutcome::Rejected(Rejection::Unsigned)
    );
    let other_nonce = Uuid::new_v4().to_string();
    let nonce = value["nonce"].as_str().unwrap();
    let altered = String::from_utf8(raw).unwrap().replace(nonce, &other_nonce);
    assert_eq!(
        deliver(altered.as_bytes(), replica, &guard),
        ReloadOutcome::Rejected(Rejection::BadSignature)
    );
    assert_eq!(
        deliver(b"not json", replica, &guard),
        ReloadOutcome::Rejected(Rejection::Malformed)
    );
}

/// A message signed for another purpose under the same master key, and one
/// signed under another key, are not reload messages.
#[test]
fn a_message_signed_for_something_else_is_refused() {
    let guard = NonceGuard::new();
    let body = serde_json::json!({ "origin_id": Uuid::new_v4() });
    let mail = signer().seal("mail", &body, Utc::now()).unwrap();
    assert_eq!(
        deliver(&mail, Uuid::new_v4(), &guard),
        ReloadOutcome::Rejected(Rejection::WrongPurpose)
    );
    let foreign = InternalSigner::new(Uuid::new_v4().into_bytes().to_vec());
    let raw = build_signed_reload(&foreign, Uuid::new_v4(), Utc::now()).unwrap();
    assert_eq!(
        deliver(&raw, Uuid::new_v4(), &guard),
        ReloadOutcome::Rejected(Rejection::BadSignature)
    );
}

/// Mixed versions. An earlier release is not bound to the new exchange, so it
/// never sees the message; if one were republished to it, its consumer
/// (`process_invalidation`, whose message shape is unchanged) refuses it and
/// goes on. The reverse holds too.
#[test]
fn the_reload_and_the_cache_invalidation_consumers_survive_each_others_messages() {
    let guard = NonceGuard::new();
    let replica = Uuid::new_v4();
    let now = Utc::now();
    let invalidate =
        |raw: &[u8]| process_invalidation(raw, master_key(), replica, &guard, skew(), now);

    let event = InvalidationEvent::Tenant {
        tenant_id: Uuid::new_v4(),
    };
    let invalidation = build_signed_invalidation(master_key(), Uuid::new_v4(), event, now).unwrap();
    let (heartbeat, _) = build_signed_heartbeat(master_key(), Uuid::new_v4(), now).unwrap();
    let reload = build_signed_reload(&signer(), Uuid::new_v4(), now).unwrap();

    assert!(matches!(
        invalidate(&reload),
        InvalidationOutcome::Rejected(_)
    ));
    assert_eq!(
        invalidate(&invalidation),
        InvalidationOutcome::Applied(event),
        "the consumer goes on after the message it does not know"
    );
    for raw in [&invalidation, &heartbeat] {
        assert_eq!(
            deliver(raw, replica, &guard),
            ReloadOutcome::Rejected(Rejection::Malformed)
        );
    }
}

/// Over a real broker: two replicas, one message, and both queues get it. The
/// receiving replica is asked for a read when it subscribes, and again by the
/// message; the sender only by its own subscription.
#[tokio::test]
#[ignore = "requires a live RabbitMQ broker (just dev-up)"]
async fn the_broadcast_reaches_the_other_replica_over_a_real_broker() {
    let config = AmqpConfig {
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
    };
    let manager = Arc::new(
        AmqpManager::connect_with_retry(&config)
            .await
            .expect("broker"),
    );

    let (sender, receiver) = (Uuid::new_v4(), Uuid::new_v4());
    let mut wakes = Vec::new();
    for replica in [sender, receiver] {
        let wake = Arc::new(Notify::new());
        tokio::spawn(keep_trust_anchor_reload_consumer(
            Arc::clone(&manager) as Arc<dyn PublisherChannelFactory>,
            Arc::clone(&wake),
            master_key().to_vec(),
            replica,
            skew(),
        ));
        tokio::time::timeout(Duration::from_secs(10), wake.notified())
            .await
            .expect("a read is asked for on subscribing");
        wakes.push(wake);
    }

    TrustAnchorReloadPublisher::new(
        Arc::clone(&manager) as Arc<dyn PublisherChannelFactory>,
        signer(),
        sender,
    )
    .publish()
    .await
    .expect("confirmed by the broker");

    tokio::time::timeout(Duration::from_secs(10), wakes[1].notified())
        .await
        .expect("the other replica is told");
    assert!(
        tokio::time::timeout(Duration::from_secs(1), wakes[0].notified())
            .await
            .is_err(),
        "the sender ignores its own message"
    );
}
