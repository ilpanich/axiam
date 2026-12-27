//! The mails an address change made by the directory sync causes
//! (SCIM-NOTICE).
//!
//! The sync is a job of its own crate and mails nobody. It tells the
//! [`AddressChangeSink`] port, which the composition root binds to
//! [`DirectoryAddressNotices`]: the previous address gets the notice with the
//! link that locks the account, as after every other change, and the new one its
//! verification mail.
//!
//! The mails are sent by tasks of their own, a few at a time, so that neither a
//! slow mail queue nor a move of a whole company to a new domain holds up the
//! run. What is still waiting when the server stops is lost: the address is
//! written by then, and the next run finds nothing to change.

use std::sync::Arc;
use std::time::Duration;

use axiam_core::models::audit::ActorType;
use axiam_core::models::user::{AddressChangeSink, ReplacedAddress, User};
use surrealdb::Connection;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::handlers::account_lock_reports::{AddressChangedBy, notify_previous_address};
use crate::handlers::email_verification::enqueue_verification_email;
use crate::state::AppState;

/// Changes whose mails are being sent at the same time.
const CONCURRENT: usize = 8;

/// How long the verification mail of one change may take; the notice has the
/// same limit of its own.
const VERIFICATION_TIMEOUT: Duration = Duration::from_secs(5);

/// The [`AddressChangeSink`] of the running server.
pub struct DirectoryAddressNotices<C: Connection + Clone> {
    state: AppState<C>,
    permits: Arc<Semaphore>,
}

impl<C: Connection + Clone> DirectoryAddressNotices<C> {
    pub fn new(state: AppState<C>) -> Self {
        Self {
            state,
            permits: Arc::new(Semaphore::new(CONCURRENT)),
        }
    }
}

impl<C: Connection + Clone> AddressChangeSink for DirectoryAddressNotices<C> {
    fn address_changed(&self, replaced: ReplacedAddress, after: &User) {
        let state = self.state.clone();
        let permits = Arc::clone(&self.permits);
        let after = after.clone();
        tokio::spawn(async move {
            let Ok(_permit) = permits.acquire().await else {
                return;
            };
            let by = AddressChangedBy {
                actor_id: Uuid::nil(),
                actor_type: ActorType::System,
                ip_address: None,
                source: serde_json::json!({ "source": "directory_sync" }),
            };
            notify_previous_address(&state, Some(&replaced), &after, false, by).await;
            if after.email_verified_at.is_some() {
                return;
            }
            let mail = enqueue_verification_email(&state, after.tenant_id, after.id, &after.email);
            if tokio::time::timeout(VERIFICATION_TIMEOUT, mail)
                .await
                .is_err()
            {
                tracing::warn!(
                    tenant_id = %after.tenant_id,
                    user_id = %after.id,
                    "the verification mail of a changed address was not enqueued in time"
                );
            }
        });
    }
}
