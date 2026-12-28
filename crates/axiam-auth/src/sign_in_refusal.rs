//! The record of a sign-in refused for the account's status (U-5).
//!
//! [`RepositorySignInRefusalSink`] is the [`SignInRefusalSink`] the composition
//! root attaches to `AuthService`: it appends the audit row
//! ([`AUDIT_LOGIN_REFUSED_ACCOUNT_STATUS`]) and, for an account still pending
//! verification, hands the account to a [`PendingVerificationMailer`] that
//! quietly sends it a fresh activation link.
//!
//! Neither is visible to the caller. The sign-in is answered `invalid
//! credentials` before this runs; the mail is sent from a spawned task so the
//! response does not wait for it, and the answer is identical whether or not a
//! mail went out (ASVS 5.0 V6.3.8).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::directory::DirectoryFuture;
use axiam_core::models::sign_in_refusal::{
    AUDIT_LOGIN_REFUSED_ACCOUNT_STATUS, SignInRefusal, SignInRefusalSink,
};
use axiam_core::models::user::{User, UserStatus};
use axiam_core::repository::{
    AuditLogRepository, EmailVerificationTokenRepository, FederationLinkRepository, MailPublisher,
    TenantRepository, UserRepository,
};
use uuid::Uuid;

use crate::config::AuthConfig;
use crate::verification::{EmailVerificationService, verification_mail};

/// The record of `user` being refused on `path` for its status or a running
/// failed-login lockout.
pub fn refusal_of(user: &User, path: &'static str, ip_address: Option<&str>) -> SignInRefusal {
    // A lockout is recorded as what it is, not as a status that would have
    // let the account in. Every federated account is pending verification
    // for life, and a row saying so would also have a new verification mail
    // sent.
    let status =
        if crate::lockout::is_locked_out(user) && crate::service::account_may_act(user).is_ok() {
            UserStatus::Locked
        } else {
            user.status.clone()
        };
    SignInRefusal {
        tenant_id: user.tenant_id,
        user_id: user.id,
        email: user.email.clone(),
        status,
        path,
        ip_address: ip_address.map(str::to_owned),
        client_ip_unverified: None,
    }
}

/// How long after one verification mail was sent *because of a refused
/// sign-in* the same account is not sent another by that path (U-5).
///
/// On top of the daily cap the resend endpoint applies — the same limiter,
/// [`EmailVerificationService::resend_verification`], is what mints the token
/// here — because a daily cap of two would still let two sign-in attempts in a
/// row send two mails. Held in process memory: a deployment of several
/// instances can send one mail per instance per window, and no more than the
/// daily cap in total, which is counted in the datastore.
pub const PENDING_MAIL_COOLDOWN: Duration = Duration::from_secs(15 * 60);

/// Sends a fresh activation mail to an account refused for being pending.
///
/// Best-effort and silent: it returns nothing and logs its failures.
pub trait PendingVerificationMailer: Send + Sync {
    /// Mail `email` — the account's own address — a new verification link,
    /// unless the account was mailed one within the cooldown or has reached
    /// the daily cap.
    fn send<'a>(
        &'a self,
        tenant_id: Uuid,
        user_id: Uuid,
        email: &'a str,
    ) -> DirectoryFuture<'a, ()>;
}

/// The audit-and-mail sink for status-refused sign-ins.
pub struct RepositorySignInRefusalSink<A> {
    audit: A,
    mailer: OnceLock<Arc<dyn PendingVerificationMailer>>,
}

impl<A: AuditLogRepository> RepositorySignInRefusalSink<A> {
    /// A sink that audits, and mails nothing until a mailer is attached.
    pub fn new(audit: A) -> Self {
        Self {
            audit,
            mailer: OnceLock::new(),
        }
    }

    /// Attach the pending-verification mailer.
    ///
    /// Separate from [`Self::new`] because the composition root builds
    /// `AuthService` (and so this sink) before it builds the mail queue the
    /// mailer publishes to. Attached once; a second call is ignored.
    pub fn attach_mailer(&self, mailer: Arc<dyn PendingVerificationMailer>) {
        let _ = self.mailer.set(mailer);
    }
}

/// The snake_case name a status is recorded under.
fn status_name(status: &UserStatus) -> &'static str {
    match status {
        UserStatus::Active => "active",
        UserStatus::Inactive => "inactive",
        UserStatus::Locked => "locked",
        UserStatus::PendingVerification => "pending_verification",
        UserStatus::Anonymized => "anonymized",
        UserStatus::Deleted => "deleted",
    }
}

impl<A: AuditLogRepository> SignInRefusalSink for RepositorySignInRefusalSink<A> {
    fn refused<'a>(&'a self, refusal: SignInRefusal) -> DirectoryFuture<'a, ()> {
        Box::pin(async move {
            // The row names the status and the path, and what a token exchange
            // said about the end user's address: no credential, no token, no
            // mail address.
            let mut metadata = serde_json::json!({
                "status": status_name(&refusal.status),
                "path": refusal.path,
            });
            if let Some(ip) = &refusal.client_ip_unverified {
                metadata["client_ip_unverified"] = ip.as_str().into();
            }
            let entry = CreateAuditLogEntry {
                tenant_id: refusal.tenant_id,
                actor_id: refusal.user_id,
                actor_type: ActorType::User,
                action: AUDIT_LOGIN_REFUSED_ACCOUNT_STATUS.to_owned(),
                resource_id: Some(refusal.user_id),
                outcome: AuditOutcome::Denied,
                ip_address: refusal.ip_address.clone(),
                metadata: Some(metadata),
                organization_id: None,
            };
            if let Err(error) = self.audit.append(entry).await {
                tracing::error!(
                    target: "axiam::auth",
                    tenant_id = %refusal.tenant_id,
                    %error,
                    "a refused-sign-in audit row could not be written"
                );
            }

            if refusal.status == UserStatus::PendingVerification
                && let Some(mailer) = self.mailer.get()
            {
                // Off the response path: the caller's answer must not depend
                // on whether a mail was sent, nor take longer when one was.
                let mailer = Arc::clone(mailer);
                let (tenant_id, user_id, email) =
                    (refusal.tenant_id, refusal.user_id, refusal.email);
                tokio::spawn(async move {
                    mailer.send(tenant_id, user_id, &email).await;
                });
            }
        })
    }
}

/// The [`PendingVerificationMailer`] over the verification service and the mail
/// queue.
pub struct VerificationMailer<U, V, F, T, P>
where
    U: UserRepository,
    V: EmailVerificationTokenRepository,
    F: FederationLinkRepository,
{
    verification: EmailVerificationService<U, V, F>,
    tenants: T,
    publisher: P,
    config: AuthConfig,
    cooldown: Duration,
    last_sent: Mutex<HashMap<(Uuid, Uuid), Instant>>,
}

impl<U, V, F, T, P> VerificationMailer<U, V, F, T, P>
where
    U: UserRepository,
    V: EmailVerificationTokenRepository,
    F: FederationLinkRepository,
    T: TenantRepository,
    P: MailPublisher,
{
    /// A mailer with the default [`PENDING_MAIL_COOLDOWN`].
    pub fn new(
        verification: EmailVerificationService<U, V, F>,
        tenants: T,
        publisher: P,
        config: AuthConfig,
    ) -> Self {
        Self::with_cooldown(
            verification,
            tenants,
            publisher,
            config,
            PENDING_MAIL_COOLDOWN,
        )
    }

    /// A mailer with an explicit cooldown (tests).
    pub fn with_cooldown(
        verification: EmailVerificationService<U, V, F>,
        tenants: T,
        publisher: P,
        config: AuthConfig,
        cooldown: Duration,
    ) -> Self {
        Self {
            verification,
            tenants,
            publisher,
            config,
            cooldown,
            last_sent: Mutex::new(HashMap::new()),
        }
    }

    /// Claim the account's slot in the cooldown; `false` when it is taken.
    fn claim(&self, tenant_id: Uuid, user_id: Uuid) -> bool {
        let mut last = self
            .last_sent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        if let Some(at) = last.get(&(tenant_id, user_id))
            && now.duration_since(*at) < self.cooldown
        {
            return false;
        }
        if last.len() >= 1024 {
            let cooldown = self.cooldown;
            last.retain(|_, at| now.duration_since(*at) < cooldown);
        }
        last.insert((tenant_id, user_id), now);
        true
    }
}

impl<U, V, F, T, P> PendingVerificationMailer for VerificationMailer<U, V, F, T, P>
where
    U: UserRepository,
    V: EmailVerificationTokenRepository,
    F: FederationLinkRepository,
    T: TenantRepository,
    P: MailPublisher,
{
    fn send<'a>(
        &'a self,
        tenant_id: Uuid,
        user_id: Uuid,
        email: &'a str,
    ) -> DirectoryFuture<'a, ()> {
        Box::pin(async move {
            if !self.claim(tenant_id, user_id) {
                tracing::debug!(
                    target: "axiam::auth",
                    %tenant_id,
                    %user_id,
                    "pending-verification mail suppressed: one was sent within the cooldown"
                );
                return;
            }
            // The resend endpoint's own limiter: the daily cap is counted, and
            // the token minted, inside `resend_verification`.
            let (raw_token, minted_for, expires_at) = match self
                .verification
                .resend_verification(tenant_id, email)
                .await
            {
                Ok(Some(minted)) => minted,
                Ok(None) => return,
                Err(error) => {
                    tracing::debug!(
                        target: "axiam::auth",
                        %tenant_id,
                        %user_id,
                        %error,
                        "pending-verification mail not sent"
                    );
                    return;
                }
            };
            if minted_for != user_id {
                // The address resolved to another account: not this one's mail.
                return;
            }
            let org_id = match self.tenants.get_by_id(tenant_id).await {
                Ok(tenant) => tenant.organization_id,
                Err(error) => {
                    tracing::warn!(
                        target: "axiam::auth",
                        %tenant_id,
                        %error,
                        "could not resolve the organization for a pending-verification mail; \
                         using nil"
                    );
                    Uuid::nil()
                }
            };
            let msg = verification_mail(
                &self.config,
                tenant_id,
                org_id,
                user_id,
                email,
                &raw_token,
                expires_at,
            );
            if let Err(error) = self.publisher.publish(msg).await {
                tracing::warn!(
                    target: "axiam::auth",
                    %tenant_id,
                    %user_id,
                    %error,
                    "failed to enqueue a pending-verification mail"
                );
            }
        })
    }
}
