//! Keeps the invalidations the broker did not confirm, and sends them again.
//!
//! [`RetryingBroadcaster`] wraps the [`InvalidationBroadcaster`] every engine
//! publishes through, so every caller gets it: also the ones with nobody to
//! answer `503` to (a directory sync, an erasure), and the ones whose repeated
//! request no longer knows whom to flush (a SCIM group `PUT`).
//!
//! The caller's own attempt is unchanged: it is made at once, it takes as long
//! as before, and its failure is returned as before. A caller that answers
//! `503` goes on doing so, because at that moment the other replicas may still
//! serve what was revoked. What is new is that the event is then kept here and
//! retried by one background task ([`RetryTask`]).
//!
//! # Why a late retry is right
//!
//! An event only drops cache entries. Sent late, twice, or behind a newer one,
//! it costs a replica some evaluations and never brings an old decision back.
//! Order therefore does not matter; only loss does. The transport signs each
//! attempt anew, so a late one is not refused as stale.
//!
//! An event is out of the queue while it is being sent. An equal event that is
//! kept meanwhile is queued on its own: it stands for a later write, and the
//! send under way may reach a replica before that write.
//!
//! # Bounds
//!
//! Equal events are kept once, and a tenant's event covers its subjects'. At
//! [`MAX_PENDING`] a further subject event is kept as its tenant's, so beyond
//! that the queue holds at most one event per tenant.
//!
//! The queue is in memory. What is left when the process ends is lost, and then
//! the TTL of the decision cache bounds the staleness of the other replicas, as
//! it does without the broadcast.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axiam_core::error::AxiamResult;
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;

use crate::invalidation::{InvalidationBroadcaster, InvalidationEvent};

/// From this many pending events on, a subject's is kept as its tenant's.
pub const MAX_PENDING: usize = 1_000;

/// The wait before the first retry; it doubles while nothing gets through.
pub const FIRST_WAIT: Duration = Duration::from_millis(250);

/// The longest wait between two retries, and so the longest an event waits once
/// the broker is back.
pub const LONGEST_WAIT: Duration = Duration::from_secs(10);

/// An [`InvalidationBroadcaster`] that keeps what its transport could not
/// confirm. See the module documentation.
pub struct RetryingBroadcaster {
    transport: Arc<dyn InvalidationBroadcaster>,
    /// Oldest first. Never locked across an await.
    pending: Mutex<VecDeque<InvalidationEvent>>,
    kept: Notify,
}

impl RetryingBroadcaster {
    /// Wrap `transport` and start the task that retries.
    #[must_use]
    pub fn spawn(transport: Arc<dyn InvalidationBroadcaster>) -> (Arc<Self>, RetryTask) {
        let broadcaster = Arc::new(Self {
            transport,
            pending: Mutex::default(),
            kept: Notify::new(),
        });
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn({
            let broadcaster = Arc::clone(&broadcaster);
            async move { broadcaster.run(stopped).await }
        });
        let task = RetryTask {
            broadcaster: Arc::clone(&broadcaster),
            stop,
            task,
        };
        (broadcaster, task)
    }

    /// How many events wait for a retry, without the one being sent.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.queue().len()
    }

    fn queue(&self) -> MutexGuard<'_, VecDeque<InvalidationEvent>> {
        // Nothing in here panics half way through a change.
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keep `event` for a retry, unless what is pending already covers it.
    fn keep(&self, event: InvalidationEvent) {
        let tenant_id = event.tenant_id();
        let whole_tenant = InvalidationEvent::Tenant { tenant_id };
        let mut queue = self.queue();
        if queue.contains(&event) || queue.contains(&whole_tenant) {
            return;
        }
        let first = queue.is_empty();
        let full = queue.len() >= MAX_PENDING;
        let event = if full { whole_tenant } else { event };
        if event == whole_tenant {
            queue.retain(|pending| pending.tenant_id() != tenant_id);
        }
        queue.push_back(event);
        drop(queue);
        self.kept.notify_one();
        if full {
            tracing::warn!(
                %tenant_id,
                "too many cache invalidations are waiting for the broker; this tenant's are \
                 replaced by one for the whole tenant"
            );
        } else if first {
            tracing::warn!(
                "a cache invalidation was not confirmed by the broker; it is kept and sent again \
                 until it is"
            );
        }
    }

    /// Until `stopped`: retry what is pending, then once more. Also ends when
    /// the [`RetryTask`] is dropped.
    async fn run(&self, stopped: oneshot::Receiver<()>) {
        let mut stopped = pin!(stopped);
        let mut wait = FIRST_WAIT;
        loop {
            let due = async {
                while self.pending() == 0 {
                    self.kept.notified().await;
                }
                tokio::time::sleep(wait).await;
            };
            // Only the wait is cut short: a send under way is finished.
            tokio::select! {
                biased;
                _ = &mut stopped => break,
                () = due => {}
            }
            wait = if self.send_pending().await {
                FIRST_WAIT
            } else {
                LONGEST_WAIT.min(wait * 2)
            };
        }
        self.send_pending().await;
    }

    /// Send what is pending, up to the first failure: while the broker is away,
    /// every further one would only wait for its time limit. The event that
    /// failed goes to the end, so it does not hold up the others for good.
    /// Returns whether anything got through.
    async fn send_pending(&self) -> bool {
        let mut confirmed = false;
        loop {
            let Some(event) = self.queue().pop_front() else {
                if confirmed {
                    tracing::info!("the pending cache invalidations are confirmed");
                }
                return confirmed;
            };
            if self.broadcast(event).await.is_err() {
                return confirmed;
            }
            confirmed = true;
        }
    }
}

/// An event that is being sent. Dropped before the broker confirmed it, also
/// because its sender gave up, it is kept for a retry.
struct Unconfirmed<'a> {
    broadcaster: &'a RetryingBroadcaster,
    event: Option<InvalidationEvent>,
}

impl Drop for Unconfirmed<'_> {
    fn drop(&mut self) {
        if let Some(event) = self.event.take() {
            self.broadcaster.keep(event);
        }
    }
}

impl InvalidationBroadcaster for RetryingBroadcaster {
    fn broadcast<'a>(
        &'a self,
        event: InvalidationEvent,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
        Box::pin(async move {
            let mut unconfirmed = Unconfirmed {
                broadcaster: self,
                event: Some(event),
            };
            self.transport.broadcast(event).await?;
            unconfirmed.event = None;
            Ok(())
        })
    }
}

/// The task that retries for a [`RetryingBroadcaster`].
pub struct RetryTask {
    broadcaster: Arc<RetryingBroadcaster>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl RetryTask {
    /// Send what is pending once more and end the task, within `bound`.
    /// Returns how many events are lost.
    pub async fn stop(mut self, bound: Duration) -> usize {
        let _ = self.stop.send(());
        if tokio::time::timeout(bound, &mut self.task).await.is_err() {
            // The event it is sending goes back into the queue, and is counted.
            self.task.abort();
            let _ = self.task.await;
        }
        self.broadcaster.pending()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use axiam_core::error::AxiamError;
    use tokio::sync::Semaphore;
    use uuid::Uuid;

    use super::*;

    /// A broker that can be down, or hold a publish until the test lets it go.
    struct Broker {
        up: Mutex<bool>,
        confirmed: Mutex<Vec<InvalidationEvent>>,
        attempts: Mutex<Vec<InvalidationEvent>>,
        refused: Mutex<HashSet<Uuid>>,
        gate: Option<Semaphore>,
    }

    impl Broker {
        fn new(up: bool, gate: Option<Semaphore>) -> Arc<Self> {
            Arc::new(Self {
                up: Mutex::new(up),
                confirmed: Mutex::default(),
                attempts: Mutex::default(),
                refused: Mutex::default(),
                gate,
            })
        }

        fn set_up(&self, up: bool) {
            *self.up.lock().unwrap() = up;
        }

        fn attempts(&self) -> usize {
            self.attempts.lock().unwrap().len()
        }

        fn confirmed(&self) -> Vec<InvalidationEvent> {
            self.confirmed.lock().unwrap().clone()
        }

        /// Let one held publish go on.
        fn release(&self) {
            self.gate.as_ref().unwrap().add_permits(1);
        }

        /// Until `count` publishes were begun.
        async fn begun(&self, count: usize) {
            let begun = async {
                while self.attempts() < count {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(60), begun)
                .await
                .expect("the publish was never begun");
        }
    }

    impl InvalidationBroadcaster for Broker {
        fn broadcast<'a>(
            &'a self,
            event: InvalidationEvent,
        ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
            Box::pin(async move {
                self.attempts.lock().unwrap().push(event);
                if let Some(gate) = &self.gate {
                    gate.acquire().await.unwrap().forget();
                }
                let refused = self.refused.lock().unwrap().contains(&event.tenant_id());
                if refused || !*self.up.lock().unwrap() {
                    return Err(AxiamError::ServiceUnavailable("not confirmed".into()));
                }
                self.confirmed.lock().unwrap().push(event);
                Ok(())
            })
        }
    }

    fn subject(tenant_id: Uuid) -> InvalidationEvent {
        InvalidationEvent::Subject {
            tenant_id,
            subject_id: Uuid::new_v4(),
        }
    }

    fn tenant(tenant_id: Uuid) -> InvalidationEvent {
        InvalidationEvent::Tenant { tenant_id }
    }

    /// Longer than any wait: with the clock paused, everything due has run.
    async fn settle() {
        tokio::time::sleep(LONGEST_WAIT * 3).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_event_is_returned_as_an_error_and_sent_once_the_broker_is_back() {
        let broker = Broker::new(false, None);
        let (retrying, _task) = RetryingBroadcaster::spawn(broker.clone());
        let event = subject(Uuid::new_v4());

        assert!(retrying.broadcast(event).await.is_err());
        assert!(retrying.broadcast(event).await.is_err());
        assert_eq!(retrying.pending(), 1, "kept, and once");
        settle().await;
        assert_eq!(broker.confirmed(), []);

        broker.set_up(true);
        settle().await;
        assert_eq!(broker.confirmed(), [event]);
        assert_eq!(retrying.pending(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_confirmed_event_is_sent_once() {
        let broker = Broker::new(true, None);
        let (retrying, _task) = RetryingBroadcaster::spawn(broker.clone());
        let event = subject(Uuid::new_v4());
        retrying.broadcast(event).await.unwrap();
        settle().await;
        assert_eq!(broker.confirmed(), [event]);
    }

    /// The client of a request goes away while the broker has not answered.
    #[tokio::test(start_paused = true)]
    async fn an_event_whose_caller_gives_up_is_kept() {
        let broker = Broker::new(true, Some(Semaphore::new(0)));
        let (retrying, _task) = RetryingBroadcaster::spawn(broker.clone());
        let event = subject(Uuid::new_v4());
        let caller = tokio::time::timeout(Duration::from_millis(5), retrying.broadcast(event));
        assert!(caller.await.is_err());

        broker.begun(2).await;
        broker.release();
        settle().await;
        assert_eq!(broker.confirmed(), [event]);
    }

    /// The retry under way may reach a replica before the second write, so its
    /// confirm must not settle the second event.
    #[tokio::test(start_paused = true)]
    async fn an_event_kept_while_an_equal_one_is_sent_is_sent_too() {
        let broker = Broker::new(false, Some(Semaphore::new(1)));
        let (retrying, _task) = RetryingBroadcaster::spawn(broker.clone());
        let event = subject(Uuid::new_v4());
        assert!(retrying.broadcast(event).await.is_err());
        broker.begun(2).await; // the retry, held by the broker

        let again = tokio::time::timeout(Duration::from_millis(5), retrying.broadcast(event));
        assert!(again.await.is_err());
        assert_eq!(retrying.pending(), 1);

        broker.set_up(true);
        broker.release();
        broker.begun(4).await;
        broker.release();
        settle().await;
        assert_eq!(broker.confirmed(), [event, event]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_queue_keeps_a_subject_as_its_tenant() {
        let broker = Broker::new(false, None);
        let (retrying, _task) = RetryingBroadcaster::spawn(broker.clone());
        let (busy, other) = (Uuid::new_v4(), Uuid::new_v4());
        let kept = subject(other);
        assert!(retrying.broadcast(kept).await.is_err());
        for _ in 0..MAX_PENDING + 10 {
            assert!(retrying.broadcast(subject(busy)).await.is_err());
        }
        assert_eq!(retrying.pending(), 2);

        broker.set_up(true);
        settle().await;
        let confirmed = broker.confirmed();
        assert_eq!(confirmed.len(), 2);
        assert!(confirmed.contains(&kept) && confirmed.contains(&tenant(busy)));
    }

    /// The queue overflows while one of the tenant's events is being sent: a
    /// failure of that send adds nothing, a tenant's covers it.
    #[tokio::test(start_paused = true)]
    async fn an_overflow_during_a_send_loses_nothing() {
        let broker = Broker::new(false, Some(Semaphore::new(0)));
        let (retrying, _task) = RetryingBroadcaster::spawn(broker.clone());
        let busy = Uuid::new_v4();
        broker.release();
        assert!(retrying.broadcast(subject(busy)).await.is_err());
        broker.begun(2).await; // the retry, held by the broker

        // The callers give up, so their events are kept while the retry hangs.
        let callers = (0..=MAX_PENDING).map(|_| {
            tokio::time::timeout(Duration::from_millis(1), retrying.broadcast(subject(busy)))
        });
        futures::future::join_all(callers).await;
        assert_eq!(retrying.pending(), 1);
        assert_eq!(broker.confirmed(), []);

        broker.release(); // the held retry fails
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(retrying.pending(), 1);

        broker.set_up(true);
        broker.release();
        settle().await;
        assert_eq!(broker.confirmed(), [tenant(busy)]);
    }

    /// One event the broker never takes does not hold up the others.
    #[tokio::test(start_paused = true)]
    async fn an_event_that_always_fails_does_not_block_the_others() {
        let broker = Broker::new(false, None);
        let (retrying, _task) = RetryingBroadcaster::spawn(broker.clone());
        let (bad, good) = (subject(Uuid::new_v4()), subject(Uuid::new_v4()));
        broker.refused.lock().unwrap().insert(bad.tenant_id());
        assert!(retrying.broadcast(bad).await.is_err());
        assert!(retrying.broadcast(good).await.is_err());
        broker.set_up(true);
        settle().await;
        assert_eq!(broker.confirmed(), [good]);
        assert_eq!(retrying.pending(), 1);
    }

    /// A broker that stays away is asked once per wait, not once per event.
    #[tokio::test(start_paused = true)]
    async fn an_outage_is_waited_out_with_a_growing_wait() {
        let broker = Broker::new(false, None);
        let (retrying, _task) = RetryingBroadcaster::spawn(broker.clone());
        for _ in 0..100 {
            assert!(retrying.broadcast(subject(Uuid::new_v4())).await.is_err());
        }
        tokio::time::sleep(Duration::from_secs(600)).await;
        let retries = broker.attempts() - 100;
        assert!((60..=70).contains(&retries), "{retries} retries");
        assert_eq!(retrying.pending(), 100);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_sends_what_is_pending_and_counts_what_is_lost() {
        let broker = Broker::new(false, None);
        let (retrying, task) = RetryingBroadcaster::spawn(broker.clone());
        let event = subject(Uuid::new_v4());
        assert!(retrying.broadcast(event).await.is_err());
        broker.set_up(true);
        assert_eq!(task.stop(Duration::from_secs(1)).await, 0);
        assert_eq!(broker.confirmed(), [event]);

        let broker = Broker::new(false, None);
        let (retrying, task) = RetryingBroadcaster::spawn(broker.clone());
        assert!(retrying.broadcast(event).await.is_err());
        assert_eq!(task.stop(Duration::from_secs(1)).await, 1);
    }

    /// A broker that does not answer cannot hold the stop up, and the event it
    /// was sent counts as lost.
    #[tokio::test(start_paused = true)]
    async fn a_stop_is_bounded() {
        let broker = Broker::new(false, Some(Semaphore::new(1)));
        let (retrying, task) = RetryingBroadcaster::spawn(broker.clone());
        assert!(retrying.broadcast(subject(Uuid::new_v4())).await.is_err());
        broker.begun(2).await;
        let before = tokio::time::Instant::now();
        assert_eq!(task.stop(Duration::from_secs(1)).await, 1);
        assert_eq!(before.elapsed(), Duration::from_secs(1));
    }
}
