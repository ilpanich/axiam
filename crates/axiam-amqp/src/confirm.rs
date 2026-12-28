//! Publishing to a queue so that a message no queue takes is not a success.
//!
//! A publisher confirm alone does not say that a message was stored: the broker
//! also acknowledges a message it could not route, and then drops it. With
//! `mandatory` it returns such a message first, and lapin hands it over with the
//! acknowledgement.
//!
//! lapin attaches a returned message to whichever confirm completes next, and
//! the broker may acknowledge several publishes at once. The return is only
//! attributed to the right publish while **one publish at a time** waits for
//! its confirm on a channel; publishers shared between tasks use
//! [`OneAtATime`].

use std::sync::Arc;

use lapin::options::BasicPublishOptions;
use lapin::{BasicProperties, Channel, Confirmation};

use crate::error::AmqpError;

/// What the broker did with a publish it answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Published {
    /// A queue has the message.
    Queued,
    /// No queue has that name; the broker dropped the message.
    Unroutable,
    /// The broker refused the message.
    Nacked,
}

/// Publish to `queue` through the default exchange and wait for the confirm.
///
/// The channel must have publisher confirms enabled, and no other publish may
/// be waiting on it (see the module documentation).
pub(crate) async fn publish_to_queue(
    channel: &Channel,
    queue: &str,
    payload: &[u8],
    properties: BasicProperties,
) -> Result<Published, AmqpError> {
    let confirm = channel
        .basic_publish(
            "".into(),
            queue.into(),
            BasicPublishOptions {
                mandatory: true,
                ..BasicPublishOptions::default()
            },
            payload,
            properties,
        )
        .await
        .map_err(|e| AmqpError::Publish(e.to_string()))?;

    // The returned message carries the payload: never log it.
    Ok(
        match confirm
            .await
            .map_err(|e| AmqpError::Publish(e.to_string()))?
        {
            Confirmation::Nack(_) => Published::Nacked,
            Confirmation::Ack(Some(_)) => Published::Unroutable,
            Confirmation::Ack(None) | Confirmation::NotRequested => Published::Queued,
        },
    )
}

/// A confirm-enabled channel shared by concurrent publishers. Clones share it.
#[derive(Clone)]
pub(crate) struct OneAtATime {
    channel: Channel,
    turn: Arc<tokio::sync::Mutex<()>>,
}

impl OneAtATime {
    pub(crate) fn new(channel: Channel) -> Self {
        Self {
            channel,
            turn: Arc::default(),
        }
    }

    /// [`publish_to_queue`], after the publishes already waiting.
    pub(crate) async fn publish(
        &self,
        queue: &str,
        payload: &[u8],
        properties: BasicProperties,
    ) -> Result<Published, AmqpError> {
        let _turn = self.turn.lock().await;
        publish_to_queue(&self.channel, queue, payload, properties).await
    }
}

/// The result of a publish that may not be repeated: only `Queued` is success.
pub(crate) fn require_queued(published: Published, what: &str) -> Result<(), AmqpError> {
    match published {
        Published::Queued => Ok(()),
        Published::Unroutable => Err(AmqpError::Publish(format!(
            "no queue took the {what} publish"
        ))),
        Published::Nacked => Err(AmqpError::Publish(format!("broker nacked {what} publish"))),
    }
}
