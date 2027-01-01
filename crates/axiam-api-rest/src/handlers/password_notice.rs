//! The mail that tells an account's owner that its password was changed
//! (PWD-NOTICE).
//!
//! Every write that replaces the password of an existing account sends it,
//! after the write: the self-service change, the reset by mail, the two writes
//! of [`super::account_lock_reports`], and SCIM's `PATCH`. A write that creates
//! an account, stores the same password in another form, or makes the account a
//! directory's does not. `tests/password_changed_notice_test.rs` holds the list
//! of all writers.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use axiam_audit::PasswordDisabledNotice;
use axiam_core::error::AxiamResult;
use axiam_core::models::mail::{MailType, OutboundMailMessage};
use axiam_core::models::user::{User, UserStatus};
use axiam_core::repository::{
    FederationConfigRepository, FederationLinkRepository, MailPublisher, TenantRepository,
    UserRepository,
};
use chrono::Utc;
use surrealdb::Connection;
use uuid::Uuid;

use crate::state::AppState;

/// How long the notice may hold up the answer to a change that is already
/// written.
const NOTICE_TIMEOUT: Duration = Duration::from_secs(5);

/// How a password was changed, as the notice tells its reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordChangedBy {
    /// The self-service change, which takes the current password.
    Owner,
    /// A link AXIAM mailed: a password reset, or the report of an address
    /// change, which replaces the password while it locks the account.
    MailedLink,
    /// An administrator's unlock of a reported account, or SCIM.
    AdministratorOrSystem,
}

impl PasswordChangedBy {
    /// The phrase the mail prints after the time of the change.
    #[must_use]
    pub fn phrase(self) -> &'static str {
        match self {
            Self::Owner => "by the account's owner, while signed in",
            Self::MailedLink => "through a link sent by email, such as a password reset link",
            Self::AdministratorOrSystem => "by an administrator or a connected system",
        }
    }
}

/// Mail the account that its password was changed. Call it once per change,
/// after the write.
///
/// Best-effort, as the federation notices are: the change stands, so a failure
/// is logged, never returned, and the answer waits at most [`NOTICE_TIMEOUT`].
/// Nothing is sent for a directory account, a deleted one, or an address that
/// is made up or not verified ([`is_told`]).
pub async fn mail_password_changed<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    user_id: Uuid,
    by: PasswordChangedBy,
) {
    match tokio::time::timeout(NOTICE_TIMEOUT, send(state, tenant_id, user_id, by)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!(
            %tenant_id, %user_id, %error,
            "PWD-NOTICE: failed to enqueue the password-changed notice; continuing"
        ),
        Err(_) => tracing::warn!(
            %tenant_id, %user_id,
            "PWD-NOTICE: the password-changed notice was not enqueued in time; continuing"
        ),
    }
}

async fn send<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    user_id: Uuid,
    by: PasswordChangedBy,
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
    // The mail goes out without the names rather than not at all.
    let linked_providers = match linked_provider_names(state, org_id, &user).await {
        Ok(names) if names.is_empty() => "none".to_owned(),
        Ok(names) => names.join(", "),
        Err(error) => {
            tracing::warn!(%tenant_id, %user_id, %error, "PWD-NOTICE: linked providers not read");
            "unknown".to_owned()
        }
    };
    let msg = OutboundMailMessage {
        mail_type: MailType::PasswordChanged,
        tenant_id,
        org_id,
        user_id,
        // The consumer re-resolves the recipient from the user record
        // (SEC-055); this is the same address.
        to_address: user.email,
        template_context: serde_json::json!({
            "changed_at": Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
            "changed_by": by.phrase(),
            "linked_providers": linked_providers,
        }),
        attempt_count: 0,
        enqueued_at: Utc::now(),
    };
    state.mail.mail_outbound_publisher.publish(msg).await
}

/// The mail that tells an owner that 100 failed attempts have disabled the
/// password (TA-31). It uses the administrator-notification template, addressed
/// to the account's own verified address.
pub struct PasswordDisabledMail<U, T, P> {
    users: U,
    tenants: T,
    publisher: P,
}

impl<U, T, P> PasswordDisabledMail<U, T, P>
where
    U: UserRepository,
    T: TenantRepository,
    P: MailPublisher,
{
    pub fn new(users: U, tenants: T, publisher: P) -> Self {
        Self {
            users,
            tenants,
            publisher,
        }
    }

    async fn send(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<()> {
        let user = self.users.get_by_id(tenant_id, user_id).await?;
        if !is_told(&user) {
            return Ok(());
        }
        let org_id = self
            .tenants
            .get_by_id(tenant_id)
            .await
            .map(|t| t.organization_id)
            .unwrap_or_else(|_| Uuid::nil());
        self.publisher
            .publish(OutboundMailMessage {
                mail_type: MailType::Notification,
                tenant_id,
                org_id,
                user_id,
                to_address: user.email,
                template_context: serde_json::json!({
                    "event": "Password disabled",
                    "action": "password sign-in",
                    "outcome": "Denied",
                    "suppressed_count": "0",
                    "window_note": "",
                    "details": "100 sign-in attempts in a row with a wrong password have \
                        disabled the password of your account. Use \"Forgot password\" on \
                        the sign-in page to set a new one. Passkeys and sign-in through a \
                        linked provider keep working.",
                }),
                attempt_count: 0,
                enqueued_at: Utc::now(),
            })
            .await
    }
}

impl<U, T, P> PasswordDisabledNotice for PasswordDisabledMail<U, T, P>
where
    U: UserRepository,
    T: TenantRepository,
    P: MailPublisher + Send + Sync,
{
    fn password_disabled<'a>(
        &'a self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            if let Err(error) = self.send(tenant_id, user_id).await {
                tracing::warn!(
                    %tenant_id, %user_id, %error,
                    "the password-disabled notice was not enqueued"
                );
            }
        })
    }
}

/// Whether the account is sent the notice: its password is AXIAM's, and its
/// address is one that was verified, as the email-change notice asks of the
/// address it goes to.
fn is_told(user: &User) -> bool {
    !matches!(user.status, UserStatus::Deleted | UserStatus::Anonymized)
        && !user.is_directory_account()
        && !user.has_placeholder_email()
        && user.email_verified_at.is_some()
}

/// The display names of the account's linked providers, each once, in the
/// order they were linked. A link belongs to a provider of the tenant or of
/// the organization's own scope; one whose provider was removed has no name
/// and is no way in.
async fn linked_provider_names<C: Connection + Clone>(
    state: &AppState<C>,
    org_id: Uuid,
    user: &User,
) -> AxiamResult<Vec<String>> {
    let links = state
        .federation
        .federation_link_repo
        .get_by_user_id(user.tenant_id, user.id)
        .await?;
    if links.is_empty() {
        return Ok(Vec::new());
    }
    let configs = &state.federation.federation_config_repo;
    let mut known = configs.list_all(user.tenant_id).await?;
    if let Ok(shared) = state.tenant_repo.get_organization_tenant(org_id).await
        && shared.id != user.tenant_id
    {
        known.extend(configs.list_all(shared.id).await?);
    }
    let mut names: Vec<String> = Vec::new();
    for link in links {
        if let Some(config) = known.iter().find(|c| c.id == link.federation_config_id)
            && !names.contains(&config.provider)
        {
            names.push(config.provider.clone());
        }
    }
    Ok(names)
}
