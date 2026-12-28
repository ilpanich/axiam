//! AMQP consumer for asynchronous outbound mail delivery (D-14).
//!
//! The consumer reads [`OutboundMailMessage`] from `axiam.mail.outbound`,
//! resolves the effective [`EmailConfig`] via [`EmailConfigRepository`],
//! renders the HTML-safe body via [`render_email`] (D-18), and sends via
//! [`EmailService`].
//!
//! On transient send failure the message is re-published with an
//! incremented `attempt_count` for backoff retry.  After
//! [`MAX_RETRIES`] exhausted attempts the message is dead-lettered and a
//! PII-minimal `email.delivery_failed` audit event is appended (D-16).

use crate::confirm::{self, PublishChannels, Published};
use crate::connection::{AmqpManager, mail_queues, queues};
use crate::error::AmqpError;
use crate::internal_envelope::{
    InternalQueueGate, InternalSigner, MAIL_PURPOSE, Rejection, rejection_audit_entry,
};
use crate::mail_publisher::seal_mail;
use crate::messages::{MailType, OutboundMailMessage};
use std::sync::Arc;

use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::email_template::TemplateKind;
use axiam_core::repository::{
    AccountLockReportRepository, AuditLogRepository, EmailConfigRepository,
    EmailTemplateRepository, OrganizationRepository, TenantRepository, UserRepository,
};
use axiam_email::EmailEgress;
use axiam_email::service::EmailService;
use axiam_email::template::{TemplateContext, render_email, resolve_template};
use futures_lite::StreamExt;
use lapin::BasicProperties;
use lapin::Channel;
use lapin::options::{BasicAckOptions, BasicConsumeOptions, BasicNackOptions};
use lapin::types::FieldTable;
use tracing::{error, info, warn};

/// Maximum number of delivery attempts before a message is dead-lettered.
///
/// The first attempt is `attempt_count = 0`; retries increment to
/// `MAX_RETRIES - 1`. On the `MAX_RETRIES`-th attempt failure the message
/// is nack'd (→ DLQ) and `email.delivery_failed` is written.
pub const MAX_RETRIES: u32 = 3;

// ---------------------------------------------------------------------------
// Retry backoff (SECHRD-08 / D-05d)
// ---------------------------------------------------------------------------
//
// In-process exponential backoff before a `RetryNeeded` republish, mirroring
// the only in-repo backoff precedent (`axiam-api-rest/src/webhook.rs`'s
// `initial_delay * multiplier.powi((attempt - 1) as i32)` shape). No RabbitMQ
// delayed-exchange plugin or TTL+DLX parking-lot is introduced — the "no new
// infra" constraint (25-RESEARCH.md Pitfall 6 / Assumptions Log A2). Note the
// single-consumer throughput tradeoff already flagged there: the consumer
// loop blocks on `tokio::time::sleep` for the backoff duration before
// republishing, so a burst of failing sends serializes through this delay.

/// Initial backoff delay (seconds) applied before the first retry republish.
const MAIL_RETRY_INITIAL_DELAY_SECS: f64 = 10.0;

/// Exponential backoff multiplier applied per subsequent retry attempt.
const MAIL_RETRY_BACKOFF_MULTIPLIER: f64 = 2.0;

/// Upper bound on any single backoff delay, to avoid unbounded sleeps.
const MAIL_RETRY_MAX_DELAY_SECS: f64 = 3600.0;

/// Compute the exponential backoff delay (seconds) before republishing a
/// `RetryNeeded` mail message, given the retry's `attempt_count` (the
/// *post-increment* value about to be published: `1` for the first retry,
/// `2` for the second, ...).
///
/// Mirrors `webhook.rs`'s shape: `initial_delay * multiplier.powi(attempt - 1)`,
/// clamped to `[0, MAIL_RETRY_MAX_DELAY_SECS]`.
fn backoff_delay_secs(attempt_count: u32) -> f64 {
    let exponent = attempt_count.saturating_sub(1) as i32;
    let delay = MAIL_RETRY_INITIAL_DELAY_SECS * MAIL_RETRY_BACKOFF_MULTIPLIER.powi(exponent);
    delay.clamp(0.0, MAIL_RETRY_MAX_DELAY_SECS)
}

/// [`backoff_delay_secs`] as a [`std::time::Duration`]: the retry schedule the
/// AMQP consumer sleeps, and the one the in-process mail worker of the minimal
/// profile ([`crate::mail_inprocess`]) uses, so the two cannot drift.
pub fn default_retry_delay(attempt_count: u32) -> std::time::Duration {
    std::time::Duration::from_secs_f64(backoff_delay_secs(attempt_count))
}

// ---------------------------------------------------------------------------
// MailType → TemplateKind mapping
// ---------------------------------------------------------------------------

/// The template a given [`MailType`] renders with.
///
/// Public so a test can assert the *whole* pipeline for each mail type —
/// which template a publisher's message will reach, and therefore which
/// placeholders that publisher has to supply. A test carrying its own copy of
/// this mapping would keep passing after the mapping changed.
pub fn template_kind_for(mail_type: &MailType) -> TemplateKind {
    match mail_type {
        MailType::PasswordReset => TemplateKind::PasswordReset,
        MailType::EmailVerification => TemplateKind::Activation,
        MailType::Notification => TemplateKind::AdminNotification,
        MailType::DeletionCancel => TemplateKind::DeletionScheduled,
        MailType::ExportReady => TemplateKind::ExportReady,
        MailType::CibaApproval => TemplateKind::CibaApproval,
        MailType::EmailChangeNotice => TemplateKind::EmailChangeNotice,
        MailType::FederationLinked => TemplateKind::FederationLinked,
        MailType::FederationLinkInvitation => TemplateKind::FederationLinkInvitation,
        MailType::FederationUnlinked => TemplateKind::FederationUnlinked,
        MailType::PasswordChanged => TemplateKind::PasswordChanged,
    }
}

// ---------------------------------------------------------------------------
// Template context builder
// ---------------------------------------------------------------------------

/// Build a [`TemplateContext`] from an [`OutboundMailMessage`]'s JSON context.
///
/// Any JSON string values found at the top level are inserted as-is.
/// Non-string values are serialized as JSON strings.
fn build_template_context(ctx: &serde_json::Value) -> TemplateContext {
    let mut map = TemplateContext::new();
    if let serde_json::Value::Object(obj) = ctx {
        for (k, v) in obj {
            let s = match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            map.insert(k.clone(), s);
        }
    }
    map
}

/// The recipient's identity, as template placeholders.
///
/// Public so it can be tested directly: `send_with_retry_and_audit` does not
/// return the rendered message, so "did `{{username}}` resolve?" is not
/// observable through it.
///
/// Fills `username`, `email`, `tenant_name` and `org_name` — the four keys every
/// built-in template uses and no publisher supplies. See the call site in
/// [`send_with_retry_and_audit`] for why this lives here.
///
/// Never fails. A lookup that does not resolve simply contributes no keys, and
/// the renderer leaves those placeholders standing. That is a cosmetic loss;
/// refusing to send the mail would not be.
///
/// A notification rule's mail is addressed to an administrator's distribution
/// list rather than to a user, so `msg.user_id` there is the *actor* who
/// triggered the event — which is exactly who the reader wants named. Tenant and
/// organization are the event's, which is also right.
pub async fn identity_context<U, N, O>(
    msg: &OutboundMailMessage,
    user_repo: &U,
    tenant_repo: &N,
    org_repo: &O,
) -> TemplateContext
where
    U: UserRepository,
    N: TenantRepository,
    O: OrganizationRepository,
{
    let mut ctx = TemplateContext::new();

    // Every key the built-in templates use is inserted, resolved or not.
    //
    // The renderer leaves an UNKNOWN placeholder standing — that is the whole
    // reason these emails read "Welcome, {{username}}!" — so an unresolvable
    // lookup that simply skipped its key would reproduce the bug in miniature
    // for whichever fact was missing. A notification about a failed login, for
    // instance, has no actor to name, and would otherwise render
    // "Actor: {{username}}".
    //
    // `UNRESOLVED` is what an honest email says instead. A publisher with a
    // better word for its own case overlays it — see the dispatcher, which
    // names an unauthenticated actor as such.
    const UNRESOLVED: &str = "unknown";
    ctx.insert("username".into(), UNRESOLVED.into());
    ctx.insert("email".into(), UNRESOLVED.into());
    ctx.insert("tenant_name".into(), UNRESOLVED.into());
    ctx.insert("org_name".into(), UNRESOLVED.into());
    // Not identity: the optional sentence of the email-change notice. A notice
    // queued by an earlier release carries none.
    ctx.insert("password_note".into(), String::new());

    if !msg.user_id.is_nil()
        && let Ok(user) = user_repo.get_by_id(msg.tenant_id, msg.user_id).await
    {
        ctx.insert("username".into(), user.username);
        ctx.insert("email".into(), user.email);
    }

    if let Ok(tenant) = tenant_repo.get_by_id(msg.tenant_id).await {
        ctx.insert("tenant_name".into(), tenant.name);
    }

    if !msg.org_id.is_nil()
        && let Ok(org) = org_repo.get_by_id(msg.org_id).await
    {
        ctx.insert("org_name".into(), org.name);
    }

    ctx
}

// ---------------------------------------------------------------------------
// Core send-with-retry-and-audit helper (broker-free, testable directly)
// ---------------------------------------------------------------------------

/// Attempt to send one outbound mail message.
///
/// Returns `Ok(true)` on successful delivery, `Ok(false)` when the attempt
/// failed but more retries remain (caller should re-publish), and
/// `Ok(false)` with audit written when retries are exhausted.
///
/// This function is separate from the consumer loop so unit tests can
/// exercise the failure/audit path without a live AMQP broker.
///
/// # PII safety
/// The `to_address` field is used **only** for delivery and is **never**
/// included in audit metadata (D-16).
///
/// # SEC-055: Recipient resolution
/// The `to_address` field in `OutboundMailMessage` is ignored for every type
/// but `Notification` and `EmailChangeNotice` (see [`recipient_for`]). The
/// recipient is the address of the user `user_id` + `tenant_id` names; when
/// that user cannot be read the call returns [`SendError`] and nothing is sent
/// (SA-14).
#[allow(clippy::too_many_arguments)]
pub async fn send_with_retry_and_audit<E, A, U, T, N, O, L>(
    msg: &OutboundMailMessage,
    egress: &EmailEgress,
    email_config_repo: &E,
    audit_repo: &A,
    user_repo: &U,
    template_repo: &T,
    tenant_repo: &N,
    org_repo: &O,
    notice_repo: &L,
) -> Result<SendOutcome, SendError>
where
    E: EmailConfigRepository,
    A: AuditLogRepository,
    U: UserRepository,
    T: EmailTemplateRepository,
    N: TenantRepository,
    O: OrganizationRepository,
    L: AccountLockReportRepository,
{
    // 1. Resolve effective email config (tenant → org cascade).
    let email_config = email_config_repo
        .get_effective_config(msg.org_id, msg.tenant_id)
        .await
        .map_err(|e| SendError(e.to_string()))?;

    let Some(config) = email_config else {
        return Err(SendError("no email config for org/tenant".into()));
    };

    // 2. Build EmailService from resolved config, its provider held to the
    //    deployment's outbound address policy at the send (#529).
    let svc = EmailService::from_config(&config, egress).map_err(|e| SendError(e.to_string()))?;

    // 3. Resolve the effective template: tenant custom → org custom → built-in
    //    (FUNC-03 / D-05). Each fetch is fail-safe (D-06): a DB error logs a
    //    warning and falls back to `None` so a broken/unfetchable custom
    //    template can never strand a security-critical email — mirroring the
    //    SEC-055 recipient-resolution defensive shape below.
    let kind = template_kind_for(&msg.mail_type);

    let org_template = template_repo
        .get_org_template(msg.org_id, kind)
        .await
        .unwrap_or_else(|e| {
            warn!(
                org_id = %msg.org_id,
                kind = ?kind,
                error = %e,
                "D-06: could not fetch org email template — falling back to built-in"
            );
            None
        });

    let tenant_template = template_repo
        .get_tenant_template(msg.tenant_id, kind)
        .await
        .unwrap_or_else(|e| {
            warn!(
                tenant_id = %msg.tenant_id,
                kind = ?kind,
                error = %e,
                "D-06: could not fetch tenant email template — falling back to built-in"
            );
            None
        });

    let template = resolve_template(kind, org_template.as_ref(), tenant_template.as_ref());

    // 4. Build the template context: the recipient's identity first, then the
    //    message's own keys over the top.
    //
    //    Every built-in template — activation, password reset, deletion,
    //    export — greets the reader with `{{username}}` and names
    //    `{{tenant_name}}`, and NO publisher supplied either. Unknown
    //    placeholders are left as-is by the renderer, so the activation email a
    //    new user received opened "Welcome, {{username}}!" and asked them to
    //    activate their "{{tenant_name}}" account. The emails were being sent;
    //    they were unreadable.
    //
    //    Resolved here rather than at each publisher because it is the same four
    //    facts every time and the consumer already looks two of them up: a
    //    publisher that forgot one would reintroduce exactly this, and there is
    //    no reason a handler enqueuing a password reset should have to know
    //    which placeholders its template happens to use.
    //
    //    Each lookup degrades to omitting its keys rather than failing the send.
    //    A greeting rendered without a name is worse than one with it and far
    //    better than a password-reset link that never arrives.
    let mut ctx = identity_context(msg, user_repo, tenant_repo, org_repo).await;
    ctx.extend(build_template_context(&msg.template_context));

    // 5. SEC-055: Resolve recipient from user repository instead of trusting to_address.
    //    This prevents recipient hijacking if the AMQP message is tampered with.
    //
    //    Notification mail is one exception, and must be: its recipients are
    //    addresses an administrator typed into a notification rule — a security
    //    distribution list, an on-call alias — and are not users of the tenant at
    //    all. Resolving them "back" to a user would have sent every rule's mail to
    //    whoever happened to trigger the event (`user_id` there is the *actor*),
    //    telling the person who just failed a login that someone failed a login,
    //    and telling the administrators who asked to be told nothing.
    //
    //    The hijacking SEC-055 defends against does not apply to this type: the
    //    address is not derived from a user record on either side, so there is no
    //    authoritative value to prefer over the message's. What protects it is
    //    that only `NotificationDispatcher` produces `MailType::Notification`, and
    //    it reads the address straight from the rule row.
    //
    //    O-7: the email-change notice is the other, narrower one — it must reach
    //    the address the account had before the change, which the record no
    //    longer holds. See [`recipient_for`].
    //
    //    SA-14 (N3): for every other type the user record's address is the
    //    only recipient. There used to be a fallback to `to_address` when the
    //    lookup failed — a nil or unknown `user_id` — which handed the choice
    //    of recipient straight back to the message and defeated SEC-055. Every
    //    production publisher of those types names a real user, so a lookup
    //    that fails is refused as a send error: nothing is sent.
    let resolved_address = recipient_for(msg, user_repo, notice_repo).await?;

    // 6. Render HTML-safe email (D-18).
    let email_message = render_email(&template, &resolved_address, &ctx);

    // 6. Attempt delivery.
    let send_result = svc.send(&email_message).await;

    match send_result {
        Ok(_) => Ok(SendOutcome::Delivered),
        Err(e) => {
            let error_msg = e.to_string();
            let error_class = error_class_for(&error_msg);

            if msg.attempt_count + 1 < MAX_RETRIES {
                // More retries remain — signal the caller to re-publish.
                warn!(
                    attempt = msg.attempt_count,
                    max_retries = MAX_RETRIES,
                    error = %error_msg,
                    mail_type = ?msg.mail_type,
                    "mail delivery failed, will retry"
                );
                Ok(SendOutcome::RetryNeeded {
                    error_class: error_class.to_string(),
                })
            } else {
                // Retries exhausted — dead-letter and write PII-minimal audit.
                error!(
                    attempt = msg.attempt_count,
                    max_retries = MAX_RETRIES,
                    error = %error_msg,
                    mail_type = ?msg.mail_type,
                    "mail delivery exhausted retries — dead-lettering"
                );

                // D-16: metadata MUST NOT contain to_address or any raw PII.
                let audit_metadata = serde_json::json!({
                    "provider": svc.provider_name(),
                    "error_class": error_class,
                    "attempt_count": msg.attempt_count,
                    "next_retry_at": null,
                    "mail_type": format!("{:?}", msg.mail_type),
                });

                let entry = CreateAuditLogEntry {
                    tenant_id: msg.tenant_id,
                    actor_id: msg.user_id,
                    actor_type: ActorType::System,
                    action: "email.delivery_failed".into(),
                    resource_id: None,
                    outcome: AuditOutcome::Failure,
                    ip_address: None,
                    metadata: Some(audit_metadata),
                    organization_id: None,
                };

                if let Err(ae) = audit_repo.append(entry).await {
                    error!(
                        error = %ae,
                        "failed to write email.delivery_failed audit event"
                    );
                }

                Ok(SendOutcome::Exhausted)
            }
        }
    }
}

/// The address a message is delivered to (SEC-055, SA-14, O-7).
///
/// * `Notification`: `to_address`, an address an administrator typed into a
///   notification rule; see step 5 of [`send_with_retry_and_audit`].
/// * `EmailChangeNotice` (O-7): `to_address` too, and only for this type. The
///   notice exists to reach the address an account had BEFORE its email was
///   changed, and by the time it is delivered the user record holds the NEW
///   address: resolving the recipient from the record, as SEC-055 does for
///   every other type, would hand the "this wasn't me" link to whoever just
///   changed the address. The publisher (`axiam-api-rest`'s
///   `account_lock_reports` module, the type's only producer) writes the
///   previous address that it read from the user row and recorded in the
///   change's `email_change_notice` row. The user must still resolve in the
///   message's tenant (SA-14's fail-closed rule, so a message naming no
///   account sends nothing), and the exception is bound to the notice record
///   (O-7b, L4): the message's `change_id` must name a notice of the
///   message's tenant, for the same account, still unused, whose `old_email`
///   is exactly `to_address`. Anything else is dropped and logged: a message
///   cannot pick its own recipient, even one that passed the internal
///   queue's signature (SA-14).
/// * Every other type: the user record's current address, whatever
///   `to_address` says. A failed lookup is a send error and nothing is sent.
pub async fn recipient_for<U: UserRepository, L: AccountLockReportRepository>(
    msg: &OutboundMailMessage,
    user_repo: &U,
    notice_repo: &L,
) -> Result<String, SendError> {
    if msg.mail_type == MailType::Notification {
        return Ok(msg.to_address.clone());
    }
    let user = match user_repo.get_by_id(msg.tenant_id, msg.user_id).await {
        Ok(user) => user,
        Err(e) => {
            warn!(
                user_id = %msg.user_id,
                tenant_id = %msg.tenant_id,
                mail_type = ?msg.mail_type,
                error = %e,
                "SEC-055/SA-14: recipient user not found — not sending"
            );
            return Err(SendError(
                "SEC-055: the recipient user could not be resolved".into(),
            ));
        }
    };
    if msg.mail_type != MailType::EmailChangeNotice {
        return Ok(user.email);
    }
    let change_id = msg
        .template_context
        .get("change_id")
        .and_then(serde_json::Value::as_str)
        .and_then(|id| uuid::Uuid::parse_str(id).ok());
    let Some(change_id) = change_id.filter(|_| !msg.to_address.trim().is_empty()) else {
        warn!(
            user_id = %msg.user_id,
            tenant_id = %msg.tenant_id,
            "O-7: an email-change notice without its change id or previous address — not sending"
        );
        return Err(SendError(
            "O-7: an email-change notice must name its change and the previous address".into(),
        ));
    };
    // O-7b (L4): the exception holds only for the notice record it was
    // published for. Read at send time, so a notice spent (or voided by a
    // redemption) before its mail went out is not sent.
    let notice = match notice_repo.get_notice(msg.tenant_id, change_id).await {
        Ok(notice) => notice,
        Err(e) => {
            warn!(
                user_id = %msg.user_id,
                tenant_id = %msg.tenant_id,
                %change_id,
                error = %e,
                "O-7b: the email-change notice record could not be read — not sending"
            );
            return Err(SendError(
                "O-7b: the email-change notice record could not be read".into(),
            ));
        }
    };
    let bound = notice.as_ref().is_some_and(|n| {
        n.user_id == user.id && n.old_email == msg.to_address && n.used_at.is_none()
    });
    if !bound {
        // The reason is logged without any address (D-16).
        let reason = match &notice {
            None => "no such notice in the tenant",
            Some(n) if n.user_id != user.id => "the notice is another account's",
            Some(n) if n.used_at.is_some() => "the notice is already used",
            Some(_) => "the address is not the notice's previous address",
        };
        warn!(
            user_id = %msg.user_id,
            tenant_id = %msg.tenant_id,
            %change_id,
            reason,
            "O-7b: an email-change notice message that its notice record does not vouch for — dropped"
        );
        return Err(SendError(format!(
            "O-7b: the email-change notice was dropped: {reason}"
        )));
    }
    Ok(msg.to_address.clone())
}

/// Outcome of a [`send_with_retry_and_audit`] call.
#[derive(Debug)]
pub enum SendOutcome {
    /// Message was delivered successfully.
    Delivered,
    /// Delivery failed but retries remain; caller must re-publish.
    RetryNeeded { error_class: String },
    /// All retries exhausted; audit event written; caller must dead-letter.
    Exhausted,
}

/// Non-delivery error (config/infra, not transient).
#[derive(Debug)]
pub struct SendError(pub String);

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "mail send error: {}", self.0)
    }
}

/// Classify an error message string into a coarse error class for audit metadata.
///
/// Deliberately coarse — avoids leaking provider-internal error strings into
/// audit logs that may be inspected outside the security boundary.
fn error_class_for(error_msg: &str) -> &'static str {
    let msg = error_msg.to_lowercase();
    if msg.contains("timeout") || msg.contains("timed out") {
        "timeout"
    } else if msg.contains("auth") || msg.contains("credential") || msg.contains("unauthorized") {
        "auth_failure"
    } else if msg.contains("connect") || msg.contains("refused") || msg.contains("network") {
        "connection_error"
    } else if msg.contains("rate") || msg.contains("throttle") || msg.contains("quota") {
        "rate_limited"
    } else {
        "provider_error"
    }
}

// ---------------------------------------------------------------------------
// Admission (SA-14, N3)
// ---------------------------------------------------------------------------

/// Admit one delivery taken off `axiam.mail.outbound`: verify its signed
/// envelope through `gate` and decode the [`OutboundMailMessage`] inside.
///
/// Returns `None` — the caller nacks without requeue, which dead-letters it —
/// for an unsigned, tampered, stale or replayed message, or a body that is not
/// a mail message, after appending an `amqp.internal_message_rejected` row to
/// the system audit log. Broker-free so it can be tested directly.
///
/// `redelivered` is the broker's flag on the delivery: a redelivery of a mail
/// already admitted (this consumer died before it acked) is admitted again
/// rather than dead-lettered as a replay (SR1-1).
pub async fn open_mail_delivery<A>(
    raw: &[u8],
    gate: &InternalQueueGate,
    audit_repo: &A,
    now: chrono::DateTime<chrono::Utc>,
    redelivered: bool,
) -> Option<OutboundMailMessage>
where
    A: AuditLogRepository,
{
    let rejection = match gate
        .open_delivery(MAIL_PURPOSE, raw, now, redelivered)
        .await
    {
        Ok(opened) => match serde_json::from_value(opened.into_body()) {
            Ok(msg) => return Some(msg),
            Err(_) => Rejection::MalformedBody,
        },
        Err(rejection) => rejection,
    };
    warn!(
        reason = rejection.as_str(),
        "mail message refused by the internal-queue gate — dead-lettering (SA-14)"
    );
    if let Err(e) = audit_repo
        .append(rejection_audit_entry(queues::MAIL_OUTBOUND, rejection))
        .await
    {
        error!(error = %e, "failed to write the internal-queue rejection audit row");
    }
    None
}

/// Publish a retry copy, declaring the mail queues again if they are gone.
async fn republish_mail(
    amqp: &Arc<AmqpManager>,
    publisher: &PublishChannels,
    payload: &[u8],
) -> Result<(), AmqpError> {
    let properties = BasicProperties::default().with_delivery_mode(2);
    let queue = queues::MAIL_OUTBOUND;
    let mut published = publisher
        .publish(queue, payload, properties.clone())
        .await?;
    if published == Published::Unroutable {
        warn!("Mail queue is gone - declaring it again");
        amqp.restore_queues(mail_queues()).await;
        published = publisher.publish(queue, payload, properties).await?;
    }
    confirm::require_queued(published, "mail retry")
}

// ---------------------------------------------------------------------------
// AMQP consumer loop
// ---------------------------------------------------------------------------

/// Start consuming outbound mail from `axiam.mail.outbound`.
///
/// Mirrors the `start_audit_consumer` loop pattern. On valid message delivery
/// failure, re-publishes with incremented `attempt_count` for backoff retry
/// (D-14). On exhaustion, nacks (→ DLQ) and writes `email.delivery_failed`
/// audit (D-14, D-16). HTML body is always rendered via `render_email` for
/// HTML-safety (D-18).
///
/// SEC-055: The `user_repo` is used to resolve the actual recipient email
/// address from `user_id + tenant_id`, preventing recipient hijacking via
/// a tampered `to_address` field in the AMQP message.
///
/// SA-14 (N3): every delivery passes [`open_mail_delivery`] first (`gate`),
/// and a retry copy is re-sealed with `signer` — fresh nonce and `issued_at`.
#[allow(clippy::too_many_arguments)]
pub async fn start_mail_consumer<E, A, U, T, N, O, L>(
    amqp: Arc<AmqpManager>,
    channel: Channel,
    gate: InternalQueueGate,
    signer: InternalSigner,
    egress: EmailEgress,
    email_config_repo: E,
    audit_repo: A,
    user_repo: U,
    template_repo: T,
    tenant_repo: N,
    org_repo: O,
    notice_repo: L,
) where
    E: EmailConfigRepository + 'static,
    A: AuditLogRepository + 'static,
    U: UserRepository + 'static,
    T: EmailTemplateRepository + 'static,
    N: TenantRepository + 'static,
    O: OrganizationRepository + 'static,
    L: AccountLockReportRepository + 'static,
{
    info!("Starting mail AMQP consumer");

    // For the retry copies. Not on `channel`: an error there ends the consumer.
    let publisher = PublishChannels::of(Arc::clone(&amqp));
    let mut consumer = match channel
        .basic_consume(
            queues::MAIL_OUTBOUND.into(),
            "axiam-mail-consumer".into(),
            BasicConsumeOptions::default(),
            FieldTable::default(),
        )
        .await
    {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "Failed to start mail consumer");
            return;
        }
    };

    while let Some(delivery_result) = consumer.next().await {
        let delivery = match delivery_result {
            Ok(d) => d,
            Err(e) => {
                // lapin reports a closed channel once and then nothing.
                error!(error = %e, "Mail consumer channel is closed");
                break;
            }
        };

        let tag = delivery.delivery_tag;

        // Verify and decode. A refused message → nack requeue:false (DLQ);
        // the refusal is already audited.
        let msg: OutboundMailMessage = match open_mail_delivery(
            &delivery.data,
            &gate,
            &audit_repo,
            chrono::Utc::now(),
            delivery.redelivered,
        )
        .await
        {
            Some(m) => m,
            None => {
                warn!(delivery_tag = tag, "Mail message refused, nacking");
                let _ = delivery
                    .acker
                    .nack(BasicNackOptions {
                        requeue: false,
                        ..BasicNackOptions::default()
                    })
                    .await;
                continue;
            }
        };

        let outcome = send_with_retry_and_audit(
            &msg,
            &egress,
            &email_config_repo,
            &audit_repo,
            &user_repo,
            &template_repo,
            &tenant_repo,
            &org_repo,
            &notice_repo,
        )
        .await;

        match outcome {
            Ok(SendOutcome::Delivered) => {
                if let Err(e) = delivery.acker.ack(BasicAckOptions::default()).await {
                    error!(error = %e, delivery_tag = tag, "Failed to ack mail delivery");
                }
            }
            Ok(SendOutcome::RetryNeeded { .. }) => {
                // Re-publish with incremented attempt_count for backoff.
                let mut retry_msg = msg.clone();
                retry_msg.attempt_count += 1;

                // SECHRD-08 / D-05d: wait an in-process exponential backoff
                // BEFORE republishing — no zero-delay hot-retry loop against
                // a possibly-down SMTP relay.
                let delay_secs = backoff_delay_secs(retry_msg.attempt_count);
                info!(
                    attempt = retry_msg.attempt_count,
                    delay_secs, "Backing off before mail retry republish"
                );
                tokio::time::sleep(default_retry_delay(retry_msg.attempt_count)).await;

                let queued = match seal_mail(&signer, &retry_msg) {
                    Ok(payload) => {
                        confirm::within_limit(republish_mail(&amqp, &publisher, &payload)).await
                    }
                    Err(e) => Err(AmqpError::Publish(e.to_string())),
                };
                match queued {
                    // Ack the original only now that the retry copy is queued.
                    Ok(()) => {
                        if let Err(e) = delivery.acker.ack(BasicAckOptions::default()).await {
                            error!(error = %e, delivery_tag = tag, "Failed to ack original mail delivery");
                        }
                    }
                    // The original comes again, after the same backoff. If the
                    // copy was queued after all, the mail is sent twice.
                    Err(e) => {
                        error!(error = %e, delivery_tag = tag, "Failed to re-publish mail retry");
                        let _ = delivery
                            .acker
                            .nack(BasicNackOptions {
                                requeue: true,
                                ..BasicNackOptions::default()
                            })
                            .await;
                    }
                }
            }
            Ok(SendOutcome::Exhausted) => {
                // Dead-letter: nack with requeue:false → x-dead-letter-exchange.
                // Audit event already written inside send_with_retry_and_audit.
                let _ = delivery
                    .acker
                    .nack(BasicNackOptions {
                        requeue: false,
                        ..BasicNackOptions::default()
                    })
                    .await;
            }
            Err(e) => {
                // Config/infra error (no email config, disabled, etc.).
                // Nack without requeueing — re-delivery won't fix a config error.
                warn!(
                    error = %e,
                    delivery_tag = tag,
                    mail_type = ?msg.mail_type,
                    "Mail config/infra error — nacking without requeue"
                );
                let _ = delivery
                    .acker
                    .nack(BasicNackOptions {
                        requeue: false,
                        ..BasicNackOptions::default()
                    })
                    .await;
            }
        }
    }

    warn!("Mail AMQP consumer stream ended");
}

// ---------------------------------------------------------------------------
// Tests: retry backoff (SECHRD-08 / D-05d)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod mail_retry_backoff_tests {
    use super::*;

    /// The `RetryNeeded` branch must sleep a nonzero, increasing backoff
    /// delay before `basic_publish` — no zero-delay hot-retry loop.
    #[test]
    fn mail_retry_backoff_is_nonzero_and_increasing() {
        let first = backoff_delay_secs(1);
        let second = backoff_delay_secs(2);
        let third = backoff_delay_secs(3);

        assert!(
            first > 0.0,
            "first retry delay must not be a zero-delay hot-retry (D-05d)"
        );
        assert!(
            second > first,
            "backoff must increase exponentially between attempts"
        );
        assert!(
            third > second,
            "backoff must increase exponentially between attempts"
        );
    }

    /// Backoff must be clamped so a runaway attempt_count can never produce
    /// an unbounded sleep.
    #[test]
    fn mail_retry_backoff_is_clamped() {
        let delay = backoff_delay_secs(1_000);
        assert!(
            delay <= MAIL_RETRY_MAX_DELAY_SECS,
            "backoff delay must be clamped to MAIL_RETRY_MAX_DELAY_SECS, got {delay}"
        );
        assert!(delay >= 0.0, "backoff delay must never be negative");
    }

    /// `attempt_count = 0` (defensive — the retry branch always passes
    /// `attempt_count >= 1`) must not panic or produce a negative delay.
    #[test]
    fn mail_retry_backoff_handles_zero_attempt_defensively() {
        let delay = backoff_delay_secs(0);
        assert!(delay >= 0.0);
    }

    #[test]
    fn template_kind_maps_every_mail_type() {
        assert_eq!(
            template_kind_for(&MailType::PasswordReset),
            TemplateKind::PasswordReset
        );
        assert_eq!(
            template_kind_for(&MailType::EmailVerification),
            TemplateKind::Activation
        );
        assert_eq!(
            template_kind_for(&MailType::Notification),
            TemplateKind::AdminNotification
        );
        assert_eq!(
            template_kind_for(&MailType::DeletionCancel),
            TemplateKind::DeletionScheduled
        );
        assert_eq!(
            template_kind_for(&MailType::ExportReady),
            TemplateKind::ExportReady
        );
        assert_eq!(
            template_kind_for(&MailType::CibaApproval),
            TemplateKind::CibaApproval
        );
        assert_eq!(
            template_kind_for(&MailType::EmailChangeNotice),
            TemplateKind::EmailChangeNotice
        );
        assert_eq!(
            template_kind_for(&MailType::FederationLinked),
            TemplateKind::FederationLinked
        );
        assert_eq!(
            template_kind_for(&MailType::FederationLinkInvitation),
            TemplateKind::FederationLinkInvitation
        );
        assert_eq!(
            template_kind_for(&MailType::FederationUnlinked),
            TemplateKind::FederationUnlinked
        );
        assert_eq!(
            template_kind_for(&MailType::PasswordChanged),
            TemplateKind::PasswordChanged
        );
        // And nothing in `MailType::ALL` is left unmapped.
        for mail_type in MailType::ALL {
            let _ = template_kind_for(mail_type);
        }
    }

    #[test]
    fn build_template_context_handles_string_and_non_string_values() {
        let ctx = serde_json::json!({
            "name": "Alice",
            "count": 5,
            "flag": true,
        });
        let map = build_template_context(&ctx);
        assert_eq!(map.get("name").map(String::as_str), Some("Alice"));
        // Non-string values are stringified.
        assert_eq!(map.get("count").map(String::as_str), Some("5"));
        assert_eq!(map.get("flag").map(String::as_str), Some("true"));
    }

    #[test]
    fn build_template_context_non_object_is_empty() {
        let map = build_template_context(&serde_json::json!("not-an-object"));
        assert!(map.is_empty());
    }

    #[test]
    fn error_class_for_classifies_each_bucket() {
        assert_eq!(error_class_for("Connection timed out"), "timeout");
        assert_eq!(error_class_for("request TIMEOUT"), "timeout");
        assert_eq!(error_class_for("invalid credentials"), "auth_failure");
        assert_eq!(error_class_for("401 unauthorized"), "auth_failure");
        assert_eq!(error_class_for("connection refused"), "connection_error");
        assert_eq!(error_class_for("network unreachable"), "connection_error");
        assert_eq!(error_class_for("rate limit exceeded"), "rate_limited");
        assert_eq!(error_class_for("monthly quota reached"), "rate_limited");
        assert_eq!(error_class_for("some other weird thing"), "provider_error");
    }

    #[test]
    fn send_error_display_prefixes_message() {
        let e = SendError("boom".into());
        assert_eq!(e.to_string(), "mail send error: boom");
    }
}
