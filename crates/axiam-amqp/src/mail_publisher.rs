//! Publisher for outbound mail messages to the `axiam.mail.outbound` queue.
//!
//! `MailOutboundPublisher` implements `axiam_core::repository::MailPublisher`
//! so that any crate that depends on `axiam-core` (but not `axiam-amqp`) can
//! accept a `&impl MailPublisher` as a generic parameter without coupling to
//! the AMQP infrastructure layer.

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::mail::OutboundMailMessage;
use axiam_core::repository::MailPublisher;
use std::sync::Arc;

use lapin::{BasicProperties, Channel};
use tracing::{error, warn};

use crate::confirm::{self, PublishChannels, Published};
use crate::connection::{AmqpManager, declare_mail_queues, queues};
use crate::error::AmqpError;
use crate::internal_envelope::{InternalSigner, MAIL_PURPOSE};

/// Publishes outbound mail messages to the `axiam.mail.outbound` queue (D-14).
///
/// Use `create_publisher_channel` on the `AmqpManager` to obtain a channel
/// with publisher confirms enabled before wrapping it here.
///
/// SA-14 (N3): every message is sealed in the server-only signed envelope
/// ([`crate::internal_envelope`]); the mail consumer refuses anything else.
#[derive(Clone)]
pub struct MailOutboundPublisher {
    channel: PublishChannels,
    signer: InternalSigner,
    repair: Option<Arc<AmqpManager>>,
}

impl MailOutboundPublisher {
    pub fn new(channel: Channel, signer: InternalSigner) -> Self {
        Self {
            channel: PublishChannels::new(channel),
            signer,
            repair: None,
        }
    }

    /// Declare the mail queues again, on a channel of `amqp`, when the queue is
    /// gone (deleted at run time), and publish once more. Further publish
    /// channels are opened on `amqp` too.
    pub fn with_topology_repair(mut self, amqp: Arc<AmqpManager>) -> Self {
        self.channel = self.channel.growing(Arc::clone(&amqp));
        self.repair = Some(amqp);
        self
    }

    async fn publish_inner(&self, msg: OutboundMailMessage) -> Result<(), AmqpError> {
        let payload = seal_mail(&self.signer, &msg).map_err(|e| {
            error!(error = %e, "Failed to serialize OutboundMailMessage");
            AmqpError::Publish(e.to_string())
        })?;

        let properties = BasicProperties::default()
            .with_content_type("application/json".into())
            .with_delivery_mode(2); // persistent
        let mut published = self
            .channel
            .publish(queues::MAIL_OUTBOUND, &payload, properties.clone())
            .await
            .inspect_err(|e| error!(error = %e, "Mail publish not confirmed by broker"))?;
        if published == Published::Unroutable
            && let Some(amqp) = &self.repair
        {
            warn!("Mail queue is gone - declaring it again");
            let channel = amqp.create_channel().await?;
            declare_mail_queues(&channel).await?;
            published = self
                .channel
                .publish(queues::MAIL_OUTBOUND, &payload, properties)
                .await?;
        }
        confirm::require_queued(published, "mail")
    }
}

/// Seal `msg` for `axiam.mail.outbound`, current from now.
pub fn seal_mail(
    signer: &InternalSigner,
    msg: &OutboundMailMessage,
) -> Result<Vec<u8>, serde_json::Error> {
    signer.seal(MAIL_PURPOSE, msg, chrono::Utc::now())
}

impl MailPublisher for MailOutboundPublisher {
    async fn publish(&self, msg: OutboundMailMessage) -> AxiamResult<()> {
        self.publish_inner(msg)
            .await
            .map_err(|e| AxiamError::Internal(e.to_string()))
    }
}
