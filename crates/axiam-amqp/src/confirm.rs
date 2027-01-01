//! Publishing to a queue so that a message no queue takes is not a success.
//!
//! A publisher confirm alone does not say that a message was stored: the broker
//! also acknowledges a message it could not route, and then drops it. With
//! `mandatory` it returns such a message first, and lapin hands it over with the
//! acknowledgement.
//!
//! lapin attaches a returned message to whichever confirm completes next, and
//! the broker may acknowledge several publishes at once. The return is only
//! attributed to the right publish if a channel carries **one publish at a
//! time** and is used again only once that one was answered. [`PublishChannels`]
//! sees to both, also when a caller stops waiting.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use lapin::options::BasicPublishOptions;
use lapin::{BasicProperties, Channel, Confirmation};
use tokio::sync::Semaphore;

use crate::connection::{AmqpManager, TemporaryChannel, to_the_end};
use crate::error::{AmqpError, Explained};

/// What the broker did with a publish it answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Published {
    /// A queue has the message; or, where the publish did not ask for one, the
    /// broker took it.
    Queued,
    /// No queue has that name; the broker dropped the message.
    Unroutable,
    /// The broker refused the message.
    Nacked,
}

fn failed(e: impl std::fmt::Display) -> AmqpError {
    AmqpError::Publish(e.to_string())
}

fn not_published(e: lapin::Error) -> AmqpError {
    failed(Explained(&e))
}

/// Publish through the default exchange and wait for the confirm.
async fn publish_and_confirm(
    channel: &Channel,
    queue: &str,
    payload: &[u8],
    properties: BasicProperties,
    mandatory: bool,
) -> Result<Published, AmqpError> {
    let options = BasicPublishOptions {
        mandatory,
        ..BasicPublishOptions::default()
    };
    let confirm = channel
        .basic_publish("".into(), queue.into(), options, payload, properties)
        .await
        .map_err(not_published)?;
    // The returned message carries the payload: never log it.
    match confirm.await.map_err(not_published)? {
        Confirmation::Ack(None) => Ok(Published::Queued),
        Confirmation::Ack(Some(_)) => Ok(Published::Unroutable),
        Confirmation::Nack(_) => Ok(Published::Nacked),
        Confirmation::NotRequested => Err(failed("the channel has no publisher confirms")),
    }
}

/// How long one publish may take, with the wait for its turn, a declaration and
/// the confirm. A broker with a memory or disk alarm keeps the connection open
/// and answers nothing, for as long as the alarm lasts.
pub(crate) const PUBLISH_TIMEOUT: Duration = Duration::from_secs(10);

/// Give up on `publish` after [`PUBLISH_TIMEOUT`]: somebody waits for it.
///
/// Not for a consumer that settles a message by the outcome. If it gave the
/// original back while the broker still takes the copy, there would be two of
/// them, at every attempt. It waits for the broker, or for the end of the
/// connection, with which the publish fails. The exception is an answer to a
/// requester's own queue, which counts as given: `authz_consumer`.
///
/// The message may be with the broker by then, or still get there: the error
/// says that nobody confirmed it, not that it was not sent. A caller that
/// publishes again must put up with two.
pub(crate) async fn within_limit<T>(
    publish: impl Future<Output = Result<T, AmqpError>>,
) -> Result<T, AmqpError> {
    tokio::time::timeout(PUBLISH_TIMEOUT, publish)
        .await
        .unwrap_or_else(|_| {
            Err(failed(format!(
                "the broker did not confirm within {} s; the message may still arrive",
                PUBLISH_TIMEOUT.as_secs()
            )))
        })
}

/// How many publishes of one publisher may wait for their confirm at once.
pub(crate) const CHANNELS: usize = 8;

/// The confirm-enabled channels of one publisher. Clones share them.
#[derive(Clone)]
pub(crate) struct PublishChannels {
    /// Opens further channels; without it there is only the one of [`Self::new`].
    amqp: Option<Arc<AmqpManager>>,
    /// Channels on which every publish was answered.
    idle: Arc<Mutex<Vec<TemporaryChannel>>>,
    turns: Arc<Semaphore>,
}

impl PublishChannels {
    /// One channel. A publish that fails on it for another reason than the
    /// broker's answer takes it along, and the later ones fail.
    pub(crate) fn new(channel: Channel) -> Self {
        Self {
            amqp: None,
            idle: Arc::new(Mutex::new(vec![channel.into()])),
            turns: Arc::new(Semaphore::new(1)),
        }
    }

    /// Up to [`CHANNELS`] channels of `amqp`, opened when they are needed.
    pub(crate) fn of(amqp: Arc<AmqpManager>) -> Self {
        Self {
            amqp: Some(amqp),
            idle: Arc::default(),
            turns: Arc::new(Semaphore::new(CHANNELS)),
        }
    }

    /// Let up to [`CHANNELS`] publishes wait for the broker side by side.
    pub(crate) fn growing(self, amqp: Arc<AmqpManager>) -> Self {
        Self {
            idle: self.idle,
            ..Self::of(amqp)
        }
    }

    fn idle(&self) -> std::sync::MutexGuard<'_, Vec<TemporaryChannel>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn take(&self) -> Result<TemporaryChannel, AmqpError> {
        {
            let mut idle = self.idle();
            // Those lapin is about to open again with the connection are kept.
            idle.retain(|c| c.status().connected() || c.status().reconnecting());
            if let Some(i) = idle.iter().position(|c| c.status().connected()) {
                return Ok(idle.swap_remove(i));
            }
        }
        // Fails at once while there is no connection.
        match &self.amqp {
            Some(amqp) => Ok(amqp.create_publisher_channel().await?.into()),
            None => Err(failed("the publisher's channel is not open")),
        }
    }

    /// Publish to `queue`; a message it does not take is [`Published::Unroutable`].
    pub(crate) async fn publish(
        &self,
        queue: &str,
        payload: &[u8],
        properties: BasicProperties,
    ) -> Result<Published, AmqpError> {
        self.run(queue, payload, properties, true).await
    }

    /// As [`Self::publish`], for a queue that may be gone: then the message is
    /// dropped, and that is [`Published::Queued`] too.
    pub(crate) async fn publish_if_there(
        &self,
        queue: &str,
        payload: &[u8],
        properties: BasicProperties,
    ) -> Result<Published, AmqpError> {
        self.run(queue, payload, properties, false).await
    }

    async fn run(
        &self,
        queue: &str,
        payload: &[u8],
        properties: BasicProperties,
        mandatory: bool,
    ) -> Result<Published, AmqpError> {
        let turn = Arc::clone(&self.turns)
            .acquire_owned()
            .await
            .map_err(failed)?;
        let (channels, queue, payload) = (self.clone(), queue.to_owned(), payload.to_vec());
        // If the caller gives up, the publish keeps its turn and its channel
        // until the broker answers. So a broker that does not answer costs no
        // more than CHANNELS channels, and no outcome is read for another
        // publish.
        to_the_end(async move {
            let _turn = turn;
            let channel = channels.take().await?;
            let published =
                publish_and_confirm(&channel, &queue, &payload, properties, mandatory).await?;
            // Not after an error: the broker may have returned a message whose
            // confirm got lost, and the next publish would be given it.
            let mut idle = channels.idle();
            if idle.len() < CHANNELS {
                idle.push(channel);
            }
            Ok(published)
        })
        .await
    }
}

/// The result of a publish that may not be repeated: only `Queued` is success.
pub(crate) fn require_queued(published: Published, what: &str) -> Result<(), AmqpError> {
    match published {
        Published::Queued => Ok(()),
        Published::Unroutable => Err(failed(format!("no queue took the {what} publish"))),
        Published::Nacked => Err(failed(format!("broker nacked {what} publish"))),
    }
}
