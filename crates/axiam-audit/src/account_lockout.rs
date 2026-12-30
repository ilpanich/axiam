//! The audit row of a lockout, and through it the `account_locked`
//! notification.

use std::sync::Arc;
use std::time::Duration;

use axiam_core::models::account_lockout::{
    AUDIT_LOGIN_ACCOUNT_LOCKED_OUT, AccountLockout, AccountLockoutSink,
};
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::repository::{AuditLogRepository, UserRepository};

use crate::notification::NotificationGate;

/// Appends one [`AUDIT_LOGIN_ACCOUNT_LOCKED_OUT`] row per reported lockout.
/// Given a [`crate::NotifyingAuditLog`], it is what the notification rules see.
///
/// The work is done in a task of its own, so the attempt that locked the
/// account is answered as fast as the one before it. A lockout reported in the
/// last moments of a process, or an OPAQUE one still waiting to be confirmed
/// then, is not recorded; the lock itself stands.
pub struct AccountLockoutAudit<A, U> {
    audit: Arc<A>,
    users: Arc<U>,
    confirm_after: Duration,
}

impl<A, U> AccountLockoutAudit<A, U> {
    /// `confirm_after` is how long a lock charged in advance can still be taken
    /// back: the lifetime of an OPAQUE exchange. `users` answers whether it was.
    pub fn new(audit: A, users: U, confirm_after: Duration) -> Self {
        Self {
            audit: Arc::new(audit),
            users: Arc::new(users),
            confirm_after,
        }
    }
}

/// Whether the lock `lockout` reports was taken back. A lock that ran out was
/// not: its end stays on the account until a sign-in clears it. An account that
/// cannot be read counts as locked; a report too many is better than none.
async fn taken_back<U: UserRepository>(users: &U, lockout: &AccountLockout) -> bool {
    match users.get_by_id(lockout.tenant_id, lockout.user_id).await {
        Ok(user) => user
            .locked_until
            .is_none_or(|until| until < lockout.locked_until),
        Err(_) => false,
    }
}

impl<A, U> AccountLockoutSink for AccountLockoutAudit<A, U>
where
    A: AuditLogRepository + 'static,
    U: UserRepository + 'static,
{
    fn locked_out(&self, lockout: AccountLockout) {
        let (audit, users) = (Arc::clone(&self.audit), Arc::clone(&self.users));
        let confirm_after = self.confirm_after;
        tokio::spawn(async move {
            if lockout.charged_in_advance {
                tokio::time::sleep(confirm_after).await;
                if taken_back(users.as_ref(), &lockout).await {
                    return;
                }
            }
            let entry = CreateAuditLogEntry {
                tenant_id: lockout.tenant_id,
                actor_id: lockout.user_id,
                actor_type: ActorType::User,
                action: AUDIT_LOGIN_ACCOUNT_LOCKED_OUT.to_owned(),
                resource_id: Some(lockout.user_id),
                outcome: AuditOutcome::Denied,
                ip_address: None,
                metadata: Some(serde_json::json!({
                    "locked_until": lockout.locked_until.to_rfc3339(),
                })),
                organization_id: None,
            };
            if let Err(error) = audit.append(entry).await {
                tracing::error!(
                    tenant_id = %lockout.tenant_id,
                    user_id = %lockout.user_id,
                    %error,
                    "the audit row of a lockout could not be written; nobody is notified of it"
                );
            }
        });
    }
}

/// Lets every row through. For a writer that appends one row per event worth a
/// mail, as a lockout is; the rule's own window still coalesces the mails.
pub struct NotifyEveryRow;

impl NotificationGate for NotifyEveryRow {
    fn admit<'a>(
        &'a self,
        _entry: &'a CreateAuditLogEntry,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(std::future::ready(true))
    }
}
