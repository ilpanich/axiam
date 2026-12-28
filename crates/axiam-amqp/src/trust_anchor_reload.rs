//! Cross-replica reload of the mTLS client trust anchors over RabbitMQ (H-140).
//!
//! Flagging, un-flagging or revoking an organization CA reloads the listeners
//! of the replica that served the request. This module tells the others. It is
//! the pattern of [`crate::cache_invalidation`]: a fanout exchange, one
//! exclusive auto-delete queue per replica, a signed message, a freshness
//! window and a nonce guard in this replica's memory.
//!
//! # The message carries no anchors
//!
//! It says "read the database again" and nothing else. What a listener trusts
//! is therefore never taken from the broker: a forged or replayed message could
//! at worst cause a read of the set that is stored anyway. It travels in the
//! [`InternalEnvelope`](crate::internal_envelope::InternalEnvelope) under a
//! server-only key and a purpose of its own, so neither a tenant's AMQP subkey
//! nor a message for another queue can produce one.
//!
//! # A lost message is not a lost change
//!
//! Messages are transient, and a replica that is disconnected misses them. The
//! consumer asks for a read each time it subscribes, and the server re-reads
//! the database on an interval whether or not there is a broker. That is why,
//! unlike a cache invalidation, a failed publish does not fail the request, and
//! why there is no heartbeat here.
//!
//! # A flood is one read
//!
//! A delivery only sets a [`Notify`], which holds a single permit however often
//! it is set. The task behind it re-reads at most once a second.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures_lite::StreamExt;
use lapin::options::{
    BasicAckOptions, BasicConsumeOptions, BasicPublishOptions, ExchangeDeclareOptions,
    QueueBindOptions,
};
use lapin::types::FieldTable;
use lapin::{BasicProperties, Channel, Confirmation, ExchangeKind};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::cache_invalidation::{NonceGuard, PublisherChannelFactory, invalidation_queue_options};
use crate::connection::{TemporaryChannel, exchanges};
use crate::error::AmqpError;
use crate::internal_envelope::{InternalSigner, Rejection, verify_envelope};
use crate::messages::is_fresh;
use crate::reconnect::ReconnectBackoff;

/// The `purpose` of the reload message's envelope, mixed into its key.
pub const TRUST_ANCHOR_RELOAD_PURPOSE: &str = "mtls.trust_anchors.reload";

/// How long one publish may take, confirm included.
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(10);

/// The envelope's body: which replica sent it, and nothing about the anchors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReloadMessage {
    /// The publishing replica, so that it ignores its own echo.
    origin_id: Uuid,
}

/// What a delivery asks of this replica.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadOutcome {
    /// Verified, fresh and new: read the anchors again.
    Reload,
    /// This replica's own broadcast. It reloaded before it published.
    SelfEcho,
    /// Refused; nothing happens.
    Rejected(Rejection),
}

/// Per-replica queue name. One queue **per replica**, never a shared one.
pub fn reload_queue_name(replica_id: Uuid) -> String {
    format!("{}.{}", exchanges::MTLS_TRUST_ANCHORS_RELOAD, replica_id)
}

/// The signed wire bytes of one reload broadcast.
///
/// # Errors
///
/// Serialization, which cannot fail for this message in practice.
pub fn build_signed_reload(
    signer: &InternalSigner,
    origin_id: Uuid,
    now: DateTime<Utc>,
) -> Result<Vec<u8>, AmqpError> {
    signer
        .seal(
            TRUST_ANCHOR_RELOAD_PURPOSE,
            &ReloadMessage { origin_id },
            now,
        )
        .map_err(|e| AmqpError::Publish(format!("serialize trust-anchor reload: {e}")))
}

/// Verify one delivery. Pure: no broker, no database, `now` injected.
pub fn process_reload(
    raw: &[u8],
    master_key: &[u8],
    local_origin: Uuid,
    guard: &NonceGuard,
    skew: chrono::Duration,
    now: DateTime<Utc>,
) -> ReloadOutcome {
    let verified = serde_json::from_slice(raw)
        .map_err(|_| Rejection::Malformed)
        .and_then(|value| verify_envelope(master_key, TRUST_ANCHOR_RELOAD_PURPOSE, raw, value));
    let envelope = match verified {
        Ok(envelope) => envelope,
        Err(rejection) => return ReloadOutcome::Rejected(rejection),
    };
    if !is_fresh(envelope.issued_at, now, skew) {
        return ReloadOutcome::Rejected(Rejection::Stale);
    }
    let Ok(message) = serde_json::from_value::<ReloadMessage>(envelope.body) else {
        return ReloadOutcome::Rejected(Rejection::MalformedBody);
    };
    if message.origin_id == local_origin {
        return ReloadOutcome::SelfEcho;
    }
    if !guard.check_and_record(envelope.nonce, envelope.issued_at + skew, now) {
        return ReloadOutcome::Rejected(Rejection::Replay);
    }
    ReloadOutcome::Reload
}

async fn declare_exchange(channel: &Channel) -> Result<(), AmqpError> {
    channel
        .exchange_declare(
            exchanges::MTLS_TRUST_ANCHORS_RELOAD.into(),
            ExchangeKind::Fanout,
            ExchangeDeclareOptions {
                durable: true,
                ..ExchangeDeclareOptions::default()
            },
            FieldTable::default(),
        )
        .await
        .map_err(AmqpError::Declaration)
}

/// Publishes the reload broadcast.
pub struct TrustAnchorReloadPublisher {
    channels: Arc<dyn PublisherChannelFactory>,
    signer: InternalSigner,
    origin_id: Uuid,
}

impl TrustAnchorReloadPublisher {
    /// `origin_id` is this replica's id; its consumer must be given the same.
    pub fn new(
        channels: Arc<dyn PublisherChannelFactory>,
        signer: InternalSigner,
        origin_id: Uuid,
    ) -> Self {
        Self {
            channels,
            signer,
            origin_id,
        }
    }

    /// Publish one "read your anchors again" and wait for the broker's confirm.
    ///
    /// Opens a channel for the one message: an administrator changes a trust
    /// anchor a few times a year, so there is nothing to keep open.
    ///
    /// # Errors
    ///
    /// The broker cannot be reached, refuses the message, or does not confirm
    /// it in time. The other replicas then follow on their next periodic read.
    pub async fn publish(&self) -> Result<(), AmqpError> {
        tokio::time::timeout(PUBLISH_TIMEOUT, self.publish_inner())
            .await
            .map_err(|_| AmqpError::Publish("trust-anchor reload publish timed out".into()))?
    }

    async fn publish_inner(&self) -> Result<(), AmqpError> {
        let payload = build_signed_reload(&self.signer, self.origin_id, Utc::now())?;
        let channel = TemporaryChannel::from(self.channels.open().await?);
        declare_exchange(&channel).await?;
        let confirmation = channel
            .basic_publish(
                exchanges::MTLS_TRUST_ANCHORS_RELOAD.into(),
                "".into(),
                BasicPublishOptions::default(),
                &payload,
                BasicProperties::default()
                    .with_content_type("application/json".into())
                    .with_delivery_mode(1),
            )
            .await
            .map_err(|e| AmqpError::Publish(format!("trust-anchor reload publish failed: {e}")))?
            .await
            .map_err(|e| AmqpError::Publish(format!("trust-anchor reload not confirmed: {e}")))?;
        channel.close(200, "done".into()).await.ok();
        match confirmation {
            Confirmation::Nack(_) => Err(AmqpError::Publish(
                "trust-anchor reload was refused by the broker".into(),
            )),
            Confirmation::NotRequested => Err(AmqpError::Publish(
                "the trust-anchor reload channel has no publisher confirms".into(),
            )),
            Confirmation::Ack(_) => Ok(()),
        }
    }
}

/// Keep [`run_trust_anchor_reload_consumer`] running: whenever it ends, open a
/// channel and start it again, after a wait that grows until it subscribes.
/// Never returns.
pub async fn keep_trust_anchor_reload_consumer(
    channels: Arc<dyn PublisherChannelFactory>,
    wake: Arc<Notify>,
    master_key: Vec<u8>,
    replica_id: Uuid,
    skew: chrono::Duration,
) {
    let mut backoff = ReconnectBackoff::new();
    loop {
        let ended = match channels.open().await {
            Ok(channel) => {
                run_trust_anchor_reload_consumer(
                    channel,
                    Arc::clone(&wake),
                    master_key.clone(),
                    replica_id,
                    skew,
                    || backoff.subscribed(),
                )
                .await
            }
            Err(e) => Err(e),
        };
        let wait = backoff.wait();
        warn!(
            error = ?ended.err(),
            retry_in_secs = wait.as_secs(),
            "the mTLS trust-anchor reload consumer is not running; this replica follows changes \
             made on others by its periodic read; reconnecting"
        );
        tokio::time::sleep(wait).await;
    }
}

/// Consume this replica's reload queue until the stream ends, setting `wake`
/// for every verified message, and once on subscribing: a broadcast sent while
/// this replica was not subscribed is gone. `on_subscribed` is called then too.
///
/// [`keep_trust_anchor_reload_consumer`] runs this again whenever it ends.
///
/// # Errors
///
/// The topology cannot be declared or the queue cannot be consumed.
pub async fn run_trust_anchor_reload_consumer(
    channel: Channel,
    wake: Arc<Notify>,
    master_key: Vec<u8>,
    replica_id: Uuid,
    skew: chrono::Duration,
    on_subscribed: impl FnOnce() + Send,
) -> Result<(), AmqpError> {
    declare_exchange(&channel).await?;
    let queue = reload_queue_name(replica_id);
    channel
        .queue_declare(
            queue.as_str().into(),
            invalidation_queue_options(),
            FieldTable::default(),
        )
        .await
        .map_err(AmqpError::Declaration)?;
    channel
        .queue_bind(
            queue.as_str().into(),
            exchanges::MTLS_TRUST_ANCHORS_RELOAD.into(),
            "".into(),
            QueueBindOptions::default(),
            FieldTable::default(),
        )
        .await
        .map_err(AmqpError::Declaration)?;
    let mut consumer = channel
        .basic_consume(
            queue.as_str().into(),
            format!("axiam-trust-anchor-reload-{replica_id}")
                .as_str()
                .into(),
            BasicConsumeOptions::default(),
            FieldTable::default(),
        )
        .await
        .map_err(AmqpError::Channel)?;
    info!(queue = %queue, "mTLS trust-anchor reload consumer subscribed");
    on_subscribed();
    wake.notify_one();

    let guard = NonceGuard::new();
    while let Some(delivery) = consumer.next().await {
        let delivery = delivery.map_err(AmqpError::Channel)?;
        match process_reload(
            &delivery.data,
            &master_key,
            replica_id,
            &guard,
            skew,
            Utc::now(),
        ) {
            ReloadOutcome::Reload => wake.notify_one(),
            ReloadOutcome::SelfEcho => debug!("own trust-anchor reload broadcast; ignored"),
            ReloadOutcome::Rejected(rejection) => warn!(
                reason = rejection.as_str(),
                "mTLS trust-anchor reload message refused"
            ),
        }
        // Acknowledged whatever it said: there is no other consumer to hand a
        // refused broadcast to.
        delivery
            .ack(BasicAckOptions::default())
            .await
            .map_err(AmqpError::Channel)?;
    }
    Ok(())
}
