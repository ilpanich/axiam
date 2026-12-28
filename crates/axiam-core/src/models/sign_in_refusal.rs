//! The server-side record of a sign-in refused for the account's status (U-5).
//!
//! A credential that verifies for an account that may not sign in (locked,
//! inactive, deleted, anonymised, or pending verification past its grace) is
//! answered to the caller exactly as a wrong password is — one generic
//! `invalid credentials` — because any other answer confirms that the password
//! is right, which is the oracle a credential-stuffing run needs (ASVS 5.0
//! V6.3.8). The real reason is not lost: it is handed to a
//! [`SignInRefusalSink`], which writes the audit row and, for an account still
//! pending verification, quietly mails a fresh verification link to the
//! account's own address.
//!
//! Like [`crate::models::directory::DirectoryAuditSink`], the port is declared
//! here and implemented in `axiam-auth`, because `AuthService` is already
//! generic over four repositories and must not learn what an audit store or a
//! mail queue is.

use uuid::Uuid;

use crate::models::directory::DirectoryFuture;
use crate::models::user::UserStatus;

/// Audit action: a sign-in whose credential verified was refused because of the
/// account's status. `metadata.status` says which status, `metadata.path` which
/// sign-in path. Never carries a credential, a token or the account's address.
pub const AUDIT_LOGIN_REFUSED_ACCOUNT_STATUS: &str = "login.refused_account_status";

/// One refused sign-in, as the sink sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInRefusal {
    /// The tenant the account lives in.
    pub tenant_id: Uuid,
    /// The account that was refused.
    pub user_id: Uuid,
    /// The account's own address — the only address a verification mail may be
    /// sent to. Never written to the audit row.
    pub email: String,
    /// The status that refused the sign-in.
    pub status: UserStatus,
    /// Which sign-in path refused it (`password`, `opaque`, `mfa_verify`, ...),
    /// or which token of a token exchange named the account.
    pub path: &'static str,
    /// The caller's address, when known.
    pub ip_address: Option<String>,
    /// The address the calling backend of a token exchange named for the end
    /// user (H-149). Nobody checked it: recorded, never used for a decision.
    pub client_ip_unverified: Option<String>,
}

/// Where a refused sign-in is recorded. An implementation never fails its
/// caller: the sign-in is refused whether or not the record could be written.
pub trait SignInRefusalSink: Send + Sync {
    /// Record one refusal.
    fn refused<'a>(&'a self, refusal: SignInRefusal) -> DirectoryFuture<'a, ()>;
}

/// What `AuthService` holds: a shared, type-erased sink.
pub type SharedSignInRefusalSink = std::sync::Arc<dyn SignInRefusalSink>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_action_is_a_valid_unreserved_audit_action() {
        assert!(crate::models::audit::is_valid_audit_action(
            AUDIT_LOGIN_REFUSED_ACCOUNT_STATUS
        ));
        assert!(
            crate::models::audit::reserved_action_namespace(AUDIT_LOGIN_REFUSED_ACCOUNT_STATUS)
                .is_none()
        );
    }
}
