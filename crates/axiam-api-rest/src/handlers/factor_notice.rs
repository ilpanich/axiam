//! The mail that tells an account's owner that a second factor was added or
//! removed (TA-30).
//!
//! Every write that stores or removes a factor of an existing account sends
//! it, after the write: the two enrolments of a signed-in person, the two of a
//! setup token, the removal of one method and the reset of all. Delivery and
//! failures are those of [`super::password_notice`].

use std::time::Duration;

use axiam_core::error::AxiamResult;
use axiam_core::models::mail::{MailType, OutboundMailMessage};
use axiam_core::models::user::{User, UserStatus};
use axiam_core::repository::{TenantRepository, UserRepository};
use chrono::Utc;
use surrealdb::Connection;
use uuid::Uuid;

use crate::state::AppState;

/// How long the notice may hold up the answer to a change that is already
/// written.
const NOTICE_TIMEOUT: Duration = Duration::from_secs(5);

/// What was changed, as the notice tells its reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactorChange {
    AuthenticatorAdded,
    AuthenticatorRemoved,
    PasskeyAdded,
    PasskeyRemoved,
    /// A reset: every factor is gone.
    AllRemoved,
}

impl FactorChange {
    /// The phrase the mail prints before the time of the change.
    #[must_use]
    pub fn phrase(self) -> &'static str {
        match self {
            Self::AuthenticatorAdded => "an authenticator app was added",
            Self::AuthenticatorRemoved => "the authenticator app was removed",
            Self::PasskeyAdded => "a passkey or security key was added",
            Self::PasskeyRemoved => "a passkey or security key was removed",
            Self::AllRemoved => "every second factor was removed",
        }
    }
}

/// Who changed it, as the notice tells its reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactorChangedBy {
    /// The signed-in person.
    Owner,
    /// Whoever signed in with the password and had to set up a factor.
    AtSignIn,
    /// An administrator, acting on another person's account.
    Administrator,
}

impl FactorChangedBy {
    /// The phrase the mail prints after the time of the change.
    #[must_use]
    pub fn phrase(self) -> &'static str {
        match self {
            Self::Owner => "by the account's owner, while signed in",
            Self::AtSignIn => "while signing in with the account's password",
            Self::Administrator => "by an administrator",
        }
    }
}

/// Mail the account that its second factors were changed. Call it once per
/// change, after the write.
///
/// Best-effort, as the password notice is: the change stands, so a failure is
/// logged, never returned, and the answer waits at most [`NOTICE_TIMEOUT`].
pub async fn mail_factor_changed<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    user_id: Uuid,
    change: FactorChange,
    by: FactorChangedBy,
) {
    let sent = send(state, tenant_id, user_id, change, by);
    match tokio::time::timeout(NOTICE_TIMEOUT, sent).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!(
            %tenant_id, %user_id, %error,
            "failed to enqueue the sign-in-factor notice; continuing"
        ),
        Err(_) => tracing::warn!(
            %tenant_id, %user_id,
            "the sign-in-factor notice was not enqueued in time; continuing"
        ),
    }
}

async fn send<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    user_id: Uuid,
    change: FactorChange,
    by: FactorChangedBy,
) -> AxiamResult<()> {
    let user = state.user_repo.get_by_id(tenant_id, user_id).await?;
    if !is_told(&user) {
        return Ok(());
    }
    let org_id = state
        .tenant_repo
        .get_by_id(tenant_id)
        .await
        .map(|t| t.organization_id)
        .unwrap_or_else(|_| Uuid::nil());
    let msg = OutboundMailMessage {
        mail_type: MailType::SignInFactorChanged,
        tenant_id,
        org_id,
        user_id,
        // The consumer re-resolves the recipient from the user record
        // (SEC-055); this is the same address.
        to_address: user.email,
        template_context: serde_json::json!({
            "change": change.phrase(),
            "changed_at": Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
            "changed_by": by.phrase(),
        }),
        attempt_count: 0,
        enqueued_at: Utc::now(),
    };
    state.mail.mail_outbound_publisher.publish(msg).await
}

/// Whether the account is sent the notice: at a verified address only, as the
/// password notice. A directory account is told too, because its second factor
/// is AXIAM's and not its directory's.
fn is_told(user: &User) -> bool {
    !matches!(user.status, UserStatus::Deleted | UserStatus::Anonymized)
        && !user.has_placeholder_email()
        && user.email_verified_at.is_some()
}
