//! A `wiremock` server that a test can drop inside its async runtime (#1129).
//!
//! `wiremock::MockServer`'s `Drop` verifies the expectations by blocking the
//! thread on a tokio lock. On the thread of a current-thread runtime (tokio's
//! or actix's test runtime), in a task that has spent its cooperative budget,
//! the lock answers "pending" although it is free, and leaves the wake-up to
//! the scheduler that the thread is blocking: the test never ends. How much of
//! the budget is left depends on what the test did since it last waited, so an
//! unrelated query added to a handler can cause it.
//!
//! A thread outside the runtime has no budget, so the drop happens there. An
//! expectation that was not met still fails the test.
//!
//! `scripts/check-mock-server-wrapper.py` refuses wiremock's own type anywhere
//! else in the workspace.

use std::ops::Deref;

/// `wiremock::MockServer`, dropped on a thread of its own.
pub struct MockServer(Option<wiremock::MockServer>);

impl MockServer {
    /// As `wiremock::MockServer::start`.
    pub async fn start() -> Self {
        Self(Some(wiremock::MockServer::start().await))
    }
}

impl Deref for MockServer {
    type Target = wiremock::MockServer;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("present until dropped")
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        let server = self.0.take();
        let verified = std::thread::spawn(move || drop(server)).join();
        if let Err(unmet) = verified
            && !std::thread::panicking()
        {
            std::panic::resume_unwind(unmet);
        }
    }
}
