//! An answer computed at most once a second, however many callers ask for it
//! (N-010): for the anonymous reads that cost a datastore query each.

use std::future::Future;
use std::time::{Duration, Instant};

use actix_web::web::Bytes;
use tokio::sync::Mutex;

/// The longest a value is served after its computation began.
const TTL: Duration = Duration::from_secs(1);

/// One value, computed by one caller at a time.
#[derive(Debug)]
pub struct ShortCache<T> {
    slot: Mutex<Option<(Instant, T)>>,
}

impl<T> Default for ShortCache<T> {
    fn default() -> Self {
        Self {
            slot: Mutex::new(None),
        }
    }
}

impl<T: Clone> ShortCache<T> {
    /// The cached value if it is younger than [`TTL`], counted from when its
    /// computation began, or was begun after this call arrived; otherwise the
    /// result of `compute`. A failure is a value like any other, so the caller
    /// must make `T` say so: it is then served as a failure.
    pub async fn get_or_compute<F: Future<Output = T>>(&self, compute: impl FnOnce() -> F) -> T {
        let arrived = Instant::now();
        let mut slot = self.slot.lock().await;
        if let Some((started, value)) = slot.as_ref()
            // The second arm keeps callers that queued behind a computation
            // slower than the TTL from each running their own.
            && (started.elapsed() < TTL || *started >= arrived)
        {
            return value.clone();
        }
        let started = Instant::now();
        let value = compute().await;
        *slot = Some((started, value.clone()));
        value
    }
}

/// The revocation feed as it was read: its `ETag` and its serialized body.
#[derive(Debug)]
pub struct RevocationFeedSnapshot {
    pub etag: String,
    pub body: Bytes,
}
