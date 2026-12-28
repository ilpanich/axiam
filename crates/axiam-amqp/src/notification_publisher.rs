//! Publisher for notification events to the `axiam.notifications` queue.

use lapin::{BasicProperties, Channel};
use tracing::error;

use crate::confirm::{self, PublishChannels};
use crate::connection::queues;
use crate::error::AmqpError;
use crate::messages::NotificationEvent;

/// Publishes notification events to the `axiam.notifications` queue.
#[derive(Clone)]
pub struct NotificationPublisher {
    channel: PublishChannels,
}

impl NotificationPublisher {
    pub fn new(channel: Channel) -> Self {
        Self {
            channel: PublishChannels::new(channel),
        }
    }

    /// Publish a notification event.
    pub async fn publish(&self, event: &NotificationEvent) -> Result<(), AmqpError> {
        let payload = serde_json::to_vec(event).map_err(|e| {
            error!(error = %e, "Failed to serialize notification event");
            AmqpError::Publish(e.to_string())
        })?;

        let properties = BasicProperties::default()
            .with_content_type("application/json".into())
            .with_delivery_mode(2);
        let publish = self
            .channel
            .publish(queues::NOTIFICATIONS, &payload, properties);
        let published = confirm::within_limit(publish)
            .await
            .inspect_err(|e| error!(error = %e, "Notification publish not confirmed by broker"))?;
        confirm::require_queued(published, "notification")
    }
}
