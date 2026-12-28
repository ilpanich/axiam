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
//! [`PublishChannels`], which gives each publish a channel to itself.

use std::sync::{Arc, Mutex, PoisonError};

use lapin::options::BasicPublishOptions;
use lapin::{BasicProperties, Channel, Confirmation};
use tokio::sync::Semaphore;

use crate::connection::AmqpManager;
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

/// How many publishes of one publisher may wait for their confirm at once.
const CHANNELS: usize = 8;

/// The confirm-enabled channels of one publisher. Clones share them.
#[derive(Clone)]
pub(crate) struct PublishChannels {
    /// The channel the publisher was built with.
    first: Channel,
    /// Opens further channels; without it the publisher has `first` alone.
    amqp: Option<Arc<AmqpManager>>,
    idle: Arc<Mutex<Vec<Channel>>>,
    turns: Arc<Semaphore>,
}

impl PublishChannels {
    pub(crate) fn new(channel: Channel) -> Self {
        Self {
            idle: Arc::new(Mutex::new(vec![channel.clone()])),
            first: channel,
            amqp: None,
            turns: Arc::new(Semaphore::new(1)),
        }
    }

    /// Let up to [`CHANNELS`] publishes wait for the broker side by side.
    pub(crate) fn growing(mut self, amqp: Arc<AmqpManager>) -> Self {
        self.amqp = Some(amqp);
        self.turns = Arc::new(Semaphore::new(CHANNELS));
        self
    }

    fn idle(&self) -> std::sync::MutexGuard<'_, Vec<Channel>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// [`publish_to_queue`] on a channel nothing else publishes on meanwhile.
    pub(crate) async fn publish(
        &self,
        queue: &str,
        payload: &[u8],
        properties: BasicProperties,
    ) -> Result<Published, AmqpError> {
        let _turn = self
            .turns
            .acquire()
            .await
            .map_err(|e| AmqpError::Publish(e.to_string()))?;
        let idle = self.idle().pop().filter(|c| c.status().connected());
        let channel = match (idle, &self.amqp) {
            (Some(channel), _) => channel,
            (None, Some(amqp)) => amqp.create_publisher_channel().await?,
            (None, None) => self.first.clone(),
        };
        let published = publish_to_queue(&channel, queue, payload, properties).await;
        // A cancelled publish does not get here: its confirm is still due, so
        // the channel is not used again.
        self.idle().push(channel);
        published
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
