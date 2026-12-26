//! `POST /auth/reset` answers before it mints and mails the link (H-134), so a
//! test that looks for the mail waits for it.

use std::time::Duration;

/// Wait until `done`, for at most ten seconds; the assertion that follows
/// says what is missing.
#[allow(dead_code)]
pub async fn wait_until(mut done: impl FnMut() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Give work a handler started in the background the time to show, before a
/// test asserts that nothing happened.
#[allow(dead_code)]
pub async fn settle() {
    tokio::time::sleep(Duration::from_millis(300)).await;
}
