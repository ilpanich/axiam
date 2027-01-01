//! The bounded wait for the shared crypto semaphore (#671, T-102).
//!
//! `axiam-pki` cannot call `axiam_auth::crypto_gate::acquire_hash_permit`
//! (the two crates share a layer), so the PKI services carry the same bound:
//! the deployment's `hash_acquire_timeout_secs`, set at the composition root
//! with each service's `with_permit_wait`.
//!
//! A permit goes with its work onto the blocking pool: held by the request, it
//! would come free when a client hangs up while the work still runs.

use std::sync::Arc;
use std::time::Duration;

use axiam_core::error::{AxiamError, AxiamResult};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The wait a service uses until the composition root replaces it; equal to
/// the default of `hash_acquire_timeout_secs`.
pub const DEFAULT_PERMIT_WAIT: Duration = Duration::from_secs(5);

/// A permit of `semaphore`, or `ServiceUnavailable` (HTTP 503) once `wait` has
/// passed. A closed semaphore is `Internal`, as the untimed call was.
async fn bounded_permit(
    semaphore: &Arc<Semaphore>,
    wait: Duration,
) -> AxiamResult<OwnedSemaphorePermit> {
    match tokio::time::timeout(wait, Arc::clone(semaphore).acquire_owned()).await {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(_closed)) => Err(AxiamError::Internal("crypto semaphore closed".into())),
        Err(_elapsed) => Err(AxiamError::ServiceUnavailable(
            "the service is at capacity; please retry shortly".into(),
        )),
    }
}

/// Run `work` on the blocking pool under a [`bounded_permit`] that ends with it.
pub(crate) async fn run_under_permit<T: Send + 'static>(
    semaphore: &Arc<Semaphore>,
    wait: Duration,
    work: impl FnOnce() -> AxiamResult<T> + Send + 'static,
) -> AxiamResult<T> {
    let permit = bounded_permit(semaphore, wait).await?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|e| AxiamError::Internal(format!("spawn_blocking join error: {e}")))?
}
