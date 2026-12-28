//! Publisher for outbound mail messages to the `axiam.mail.outbound` queue.
//!
//! `MailOutboundPublisher` implements `axiam_core::repository::MailPublisher`
//! so that any crate that depends on `axiam-core` (but not `axiam-amqp`) can
//! accept a `&impl MailPublisher` as a generic parameter without coupling to
//! the AMQP infrastructure layer.

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::mail::OutboundMailMessage;
use axiam_core::repository::MailPublisher;
use lapin::{BasicProperties, Channel};
use tracing::error;

use crate::confirm::{self, OneAtATime};
use crate::connection::queues;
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
    channel: OneAtATime,
    signer: InternalSigner,
}

impl MailOutboundPublisher {
    pub fn new(channel: Channel, signer: InternalSigner) -> Self {
        Self {
            channel: OneAtATime::new(channel),
            signer,
        }
    }

    async fn publish_inner(&self, msg: OutboundMailMessage) -> Result<(), AmqpError> {
        let payload = seal_mail(&self.signer, &msg).map_err(|e| {
            error!(error = %e, "Failed to serialize OutboundMailMessage");
            AmqpError::Publish(e.to_string())
        })?;

        let properties = BasicProperties::default()
            .with_content_type("application/json".into())
            .with_delivery_mode(2); // persistent
        let published = self
            .channel
            .publish(queues::MAIL_OUTBOUND, &payload, properties)
            .await
            .inspect_err(|e| error!(error = %e, "Mail publish not confirmed by broker"))?;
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
