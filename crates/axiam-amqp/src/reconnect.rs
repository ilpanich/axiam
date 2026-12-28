//! The wait between two attempts to keep a consumer subscribed.

use std::time::Duration;

/// 1 s, doubled after every attempt that did not subscribe, 30 s at most.
#[derive(Debug)]
pub(crate) struct ReconnectBackoff {
    next: Duration,
}

impl ReconnectBackoff {
    const START: Duration = Duration::from_secs(1);
    const MAX: Duration = Duration::from_secs(30);

    pub(crate) fn new() -> Self {
        Self { next: Self::START }
    }

    /// The consumer is subscribed.
    ///
    /// Not earlier: a broker user that may open a channel but not declare or
    /// consume is refused after that, and would be tried again every second for
    /// ever (S4-AB8).
    pub(crate) fn subscribed(&mut self) {
        self.next = Self::START;
    }

    /// How long to wait now.
    pub(crate) fn wait(&mut self) -> Duration {
        let wait = self.next;
        self.next = (wait * 2).min(Self::MAX);
        wait
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_subscription_starts_the_wait_again() {
        let mut backoff = ReconnectBackoff::new();
        let mut waits = |attempts: usize| -> Vec<u64> {
            (0..attempts).map(|_| backoff.wait().as_secs()).collect()
        };
        assert_eq!(waits(7), [1, 2, 4, 8, 16, 30, 30]);
        backoff.subscribed();
        assert_eq!(backoff.wait().as_secs(), 1);
        assert_eq!(backoff.wait().as_secs(), 2);
    }
}
