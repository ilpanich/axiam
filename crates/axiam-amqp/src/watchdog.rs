//! Ends the process when the AMQP client library no longer answers (#1167).
//!
//! lapin up to and including 4.13.1 can lock itself up while it restores a lost
//! connection: if a channel was being opened when the connection went away, its
//! IO thread waits for a lock it holds. From then on nothing of AMQP works, no
//! consumer ends and no error is reported. Only a new process helps.
//!
//! A probe asks the broker something harmless on a channel of its own every
//! [`PROBE_EVERY`]. Only the broker's answer counts: what is asked on a channel
//! that lapin has yet to restore it refuses by itself, also when it is locked up
//! and never will. What the library ends, or has a reason to wait for, is left
//! to it:
//!
//! * **The broker cannot be reached.** lapin notices within two heartbeats and
//!   dials again, [`RECONNECT_ATTEMPTS`] times; then it fails the connection,
//!   which ends the consumers. Connected without an answer is only suspicious
//!   after those two heartbeats and [`MARGIN`], reconnecting only after the
//!   time all attempts take.
//! * **The broker has blocked the connection** (memory or disk alarm): lapin
//!   holds back what it is given to write. This time does not count.
//! * **A slow machine, a suspended VM.** The time is counted in the watchdog's
//!   own turns of [`TURN`], not read from a clock: while the process does not
//!   run, nothing is counted, however much time has gone by.
//!
//! Both halves are threads of their own, because a locked-up lapin also blocks
//! the async runtime's threads that touch it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::thread;
use std::time::Duration;

use futures_lite::future::block_on;
use lapin::Channel;
use lapin::options::BasicQosOptions;
use tracing::error;

use crate::connection::AmqpManager;

/// One turn of the watchdog.
const TURN: Duration = Duration::from_secs(1);

/// How often the probe asks.
const PROBE_EVERY: Duration = Duration::from_secs(10);

/// What is allowed beyond the time lapin needs itself.
const MARGIN: Duration = Duration::from_secs(60);

/// How often lapin dials before it gives up (`enable_auto_recover`), and the
/// waits between: 1, 2, 4, 8, 16, 32 and ten times 60 s.
const RECONNECT_ATTEMPTS: u32 = 16;
const RECONNECT_WAITS: Duration = Duration::from_secs(663);

/// What the watchdog sees in one turn.
struct Seen {
    connected: bool,
    blocked: bool,
    answers: u64,
    heartbeat: Duration,
}

/// How long the library has not answered, counted in turns.
struct Silence {
    /// The longest lapin may be without a connection before it gives up by itself.
    reconnect_limit: Duration,
    answers: u64,
    connected: bool,
    silent: Duration,
}

impl Silence {
    fn new(dial_timeout: Duration) -> Self {
        Self {
            reconnect_limit: RECONNECT_WAITS + dial_timeout * (RECONNECT_ATTEMPTS + 1) + MARGIN,
            answers: 0,
            connected: true,
            silent: Duration::ZERO,
        }
    }

    /// Counts one turn. Whether the library is taken for dead.
    fn turn(&mut self, seen: &Seen) -> bool {
        if seen.answers != self.answers || seen.connected != self.connected || seen.blocked {
            self.answers = seen.answers;
            self.connected = seen.connected;
            self.silent = Duration::ZERO;
            return false;
        }
        self.silent += TURN;
        let limit = if seen.connected {
            seen.heartbeat * 2 + MARGIN
        } else {
            self.reconnect_limit
        };
        self.silent > limit
    }
}

/// Watches the connection of `amqp` and calls `dead`, once and on a thread of
/// its own, when the library no longer answers. Ends with the connection.
pub(crate) fn spawn(
    amqp: &Arc<AmqpManager>,
    dial_timeout: Duration,
    dead: impl FnOnce() + Send + 'static,
) -> std::io::Result<()> {
    let answers = Arc::new(AtomicU64::new(0));
    let probed = (Arc::downgrade(amqp), Arc::clone(&answers));
    thread::Builder::new()
        .name("amqp-probe".to_owned())
        .spawn(move || probe(&probed.0, &probed.1))?;
    let amqp = Arc::downgrade(amqp);
    thread::Builder::new()
        .name("amqp-watchdog".to_owned())
        .spawn(move || {
            if watch(&amqp, &answers, Silence::new(dial_timeout)) {
                dead();
            }
        })?;
    Ok(())
}

/// Returns `true` when the library is dead, `false` when the connection is gone
/// for good, which ends its consumers.
fn watch(amqp: &Weak<AmqpManager>, answers: &AtomicU64, mut silence: Silence) -> bool {
    loop {
        thread::sleep(TURN);
        let Some(amqp) = amqp.upgrade() else {
            return false;
        };
        let status = amqp.connection().status();
        let seen = Seen {
            // While it dials, lapin calls itself connecting, not reconnecting.
            connected: status.connected(),
            blocked: status.blocked(),
            answers: answers.load(Ordering::Relaxed),
            heartbeat: Duration::from_secs(amqp.connection().configuration().heartbeat().into()),
        };
        if status.closed() || status.errored() {
            return false;
        }
        if silence.turn(&seen) {
            error!(
                connected = seen.connected,
                unanswered_secs = silence.silent.as_secs(),
                "the AMQP client library no longer answers; only a restart helps"
            );
            return true;
        }
    }
}

fn probe(amqp: &Weak<AmqpManager>, answers: &AtomicU64) {
    let mut kept: Option<Channel> = None;
    while let Some(amqp) = amqp.upgrade() {
        // One channel for all probes: opening one while the connection is lost
        // is what locks lapin up.
        let usable = kept
            .take()
            .filter(|channel| channel.status().connected() || channel.status().reconnecting());
        kept = block_on(async {
            let channel = match usable {
                Some(channel) => channel,
                None => amqp.connection().create_channel().await.ok()?,
            };
            // Nothing is consumed on it, so the setting has no effect.
            if (channel.basic_qos(1, BasicQosOptions::default()).await).is_ok() {
                answers.fetch_add(1, Ordering::Relaxed);
            }
            Some(channel)
        });
        drop(amqp);
        thread::sleep(PROBE_EVERY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONNECTED: bool = true;
    const RECONNECTING: bool = false;
    const DIAL: Duration = Duration::from_secs(30);

    fn seen(connected: bool, answers: u64) -> Seen {
        Seen {
            connected,
            blocked: false,
            answers,
            heartbeat: Duration::from_secs(60),
        }
    }

    /// The turn in which `silence` runs out of patience, of the first `turns`.
    fn fires(silence: &mut Silence, turns: u64, mut see: impl FnMut(u64) -> Seen) -> Option<u64> {
        (1..=turns).find(|turn| silence.turn(&see(*turn)))
    }

    #[test]
    fn a_library_that_does_not_answer_is_dead_after_two_heartbeats_and_the_margin() {
        let connected = |_| seen(CONNECTED, 0);
        assert_eq!(fires(&mut Silence::new(DIAL), 1000, connected), Some(181));
    }

    #[test]
    fn a_library_that_answers_is_alive() {
        let answering = |turn| seen(CONNECTED, turn / 100);
        assert_eq!(fires(&mut Silence::new(DIAL), 10_000, answering), None);
    }

    /// Without the broker lapin gives up by itself, after 16 waits and 17 dials.
    #[test]
    fn an_unreachable_broker_is_left_to_lapin() {
        let mut silence = Silence::new(DIAL);
        let noticed = |_| seen(CONNECTED, 0);
        assert_eq!(fires(&mut silence, 120, noticed), None);
        let away = |_| seen(RECONNECTING, 0);
        assert_eq!(fires(&mut silence, 663 + 17 * 30, away), None);
        // It did not give up, so it is stuck.
        assert!(fires(&mut silence, 100, away).is_some());
    }

    #[test]
    fn a_blocked_connection_does_not_count() {
        let blocked = |_| Seen {
            blocked: true,
            ..seen(CONNECTED, 0)
        };
        assert_eq!(fires(&mut Silence::new(DIAL), 10_000, blocked), None);
    }
}
