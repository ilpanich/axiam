//! A `wiremock` server that a test on the actix runtime can drop safely.
//!
//! `wiremock::MockServer`'s `Drop` calls `block_on` for a tokio lock. On the
//! thread of a current-thread runtime, in a task that has spent its cooperative
//! budget, the lock answers "pending" and leaves the wake-up to the scheduler
//! that `block_on` is blocking: the test hangs for ever. Whether the budget is
//! spent at that point depends on how many queries ran since the task last
//! waited, so an unrelated query added to a handler can cause it.
//!
//! A thread outside the runtime has no budget, so the drop happens there. A
//! mock whose expectation was not met still fails the test.

use std::ops::Deref;

pub struct MockServer(Option<wiremock::MockServer>);

impl MockServer {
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
        let dropped = std::thread::spawn(move || drop(server)).join();
        if let Err(panic) = dropped
            && !std::thread::panicking()
        {
            std::panic::resume_unwind(panic);
        }
    }
}
