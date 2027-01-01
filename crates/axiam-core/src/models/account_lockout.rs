//! The report that a failed attempt has just locked an account.
//!
//! The caller of the attempt learns nothing about the lock: a locked account
//! is answered as a wrong credential is (`401`), or the answer would tell a
//! guesser that the account exists. So the request's own audit row cannot name
//! a lockout, and a notification rule for `account_locked` has nothing to
//! match in it. The one place that knows is the write that sets the lock. The
//! user repository reports it from there, once per lockout, whichever path the
//! attempt came in on.
//!
//! The contract is the one [`crate::provisioning::ProvisioningSink`] has: a
//! sink is told after the write committed and cannot fail it.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::models::ssf::Late;

/// Audit action: failed attempts have locked an account. Written once per
/// lockout, with the account as actor and resource; `metadata.locked_until`
/// says until when. Not `account.locked`, the lock that follows a reported
/// address change.
pub const AUDIT_LOGIN_ACCOUNT_LOCKED_OUT: &str = "login.account_locked_out";

/// Audit action: 100 consecutive failures have disabled an account's password
/// until it is reset. Written once, with the account as actor and resource.
pub const AUDIT_LOGIN_PASSWORD_DISABLED: &str = "login.password_disabled";

/// One lockout, as the sink sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountLockout {
    /// The tenant the account lives in.
    pub tenant_id: Uuid,
    /// The account that was locked.
    pub user_id: Uuid,
    /// When the lock runs out.
    pub locked_until: DateTime<Utc>,
    /// The attempt was charged before its outcome was known, as an OPAQUE
    /// `login/start` is. A right password takes the charge and the lock back,
    /// so the lock is not worth reporting until that can no longer happen.
    pub charged_in_advance: bool,
}

/// Where a lockout is reported. An implementation must not make the caller
/// wait: a slower answer at the locking attempt would give the lock away.
pub trait AccountLockoutSink: Send + Sync {
    /// The account has just been locked.
    fn locked_out(&self, lockout: AccountLockout);

    /// The account's password has just been disabled. `charged_in_advance` as
    /// in [`AccountLockout`]. The default drops the report.
    fn password_disabled(&self, _tenant_id: Uuid, _user_id: Uuid, _charged_in_advance: bool) {}
}

/// Unbound, it drops the report.
impl AccountLockoutSink for Late<dyn AccountLockoutSink> {
    fn locked_out(&self, lockout: AccountLockout) {
        if let Some(inner) = self.get() {
            inner.locked_out(lockout);
        }
    }

    fn password_disabled(&self, tenant_id: Uuid, user_id: Uuid, charged_in_advance: bool) {
        if let Some(inner) = self.get() {
            inner.password_disabled(tenant_id, user_id, charged_in_advance);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_action_is_a_valid_unreserved_audit_action() {
        assert!(crate::models::audit::is_valid_audit_action(
            AUDIT_LOGIN_ACCOUNT_LOCKED_OUT
        ));
        assert!(
            crate::models::audit::reserved_action_namespace(AUDIT_LOGIN_ACCOUNT_LOCKED_OUT)
                .is_none()
        );
    }
}
