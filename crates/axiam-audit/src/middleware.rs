//! Actix-Web middleware that automatically logs HTTP requests to the audit trail.
//!
//! Captures: HTTP method, path, authenticated user, client IP, and response
//! status code. Audit writes are dispatched to a bounded background worker so
//! they don't block the response and backpressure is controlled.
//!
//! Unauthenticated requests are logged with `ActorType::System`, nil UUIDs,
//! and `"authenticated": false` in metadata so they remain distinguishable.
//!
//! The anonymous `401`s and `404`s that record no decision (`Anonymity`)
//! have a queue of their own, so a flood of them costs no other row (TA-32).

use std::future::{Future, Ready, ready};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use actix_web::HttpMessage;
use actix_web::dev::{Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::http::header;
use axiam_core::audit_minimisation::AuditMinimisation;
use axiam_core::forwarded_for::{
    TrustedProxies, configured_trusted_hops, forwarded_for_claimed, forwarded_for_header,
    select_client_ip,
};
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::notification_rule::{NotificationEventType, route_without_mount};
use axiam_core::repository::AuditLogRepository;
use chrono::{DateTime, Utc};
use std::time::{Duration, Instant};

use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::dead_letter::{DeadLetterReason, DeadLetterWriter};
use crate::loss::RequestAuditLoss;

/// Paths that should not generate audit entries.
const SKIP_PATHS: &[&str] = &["/health", "/ready"];

/// Which tenant and organization a request concerns, where the access token
/// does not say: it has none, or it is about something else.
///
/// The middleware normally learns this from the verified JWT. The requests that
/// matter most to a security notification rule — a failed login, a
/// password reset — have no token by definition: the whole point is that the
/// caller did not authenticate. Those entries were therefore written with
/// `ActorType::System` and a **nil** tenant id, which is why a notification rule
/// for `login_failure` could never match one: rules are looked up by tenant.
///
/// A handler that has established which tenant a request is about — `/auth/login`
/// proves the tenant∈organization binding before it touches a credential —
/// inserts one of these into the request extensions. The value comes from the
/// handler's own verified lookup, never from the request body, so it is not a
/// client-supplied tenant id being trusted.
///
/// It wins over a verified token (F-05). A browser sends its cookie with a
/// sign-in to another tenant, so the token can be about somebody else:
///
/// * where the session extractor admitted the token, its subject acted in this
///   tenant (`X-Axiam-Tenant`, M-11). The row names it as the actor, and
///   `metadata.actor_tenant_id` is its home tenant where that is another one;
/// * otherwise nobody is known to have acted: no actor, `authenticated: false`,
///   and `metadata.unrelated_token` says a token came along.
///
/// So insert one only for a tenant the server has proven or accepted, never
/// for one a request merely names.
///
/// # Examples
///
/// ```ignore
/// // Inside an unauthenticated handler, once the tenant is proven:
/// use actix_web::HttpMessage;
/// req.extensions_mut()
///     .insert(AuditAttribution { tenant_id, org_id });
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditAttribution {
    /// The tenant the request concerns.
    pub tenant_id: Uuid,
    /// That tenant's organization.
    pub org_id: Uuid,
}

/// Members a handler adds to the metadata of its own request row (CA-08).
///
/// For a request whose method and path do not say what it did: a webhook
/// update that also replaced the signing secret. Insert it into the request's
/// extensions, as [`AuditAttribution`] is. It cannot replace a member the
/// middleware writes, and it must never hold a secret.
#[derive(Debug, Clone, Default)]
pub struct AuditRequestMetadata(pub serde_json::Map<String, serde_json::Value>);

/// A second audit row a handler asks the middleware to record beside the
/// request row (QR13-1, QR13-2).
///
/// For a response whose status says less than what happened: a password reset
/// or change that stored the new credential and then failed to revoke the
/// account's sessions answers 500, so the request row is a `Failure`, yet the
/// credential change is real and a `password_changed` notification rule must
/// see it. The row is attributed exactly as the request row is (the
/// [`AuditAttribution`], else the verified token's tenant) and goes through the same
/// worker, so it is appended and offered to the notification sink the way every
/// request row is. Ignored on a row the middleware could not place in a tenant.
#[derive(Debug, Clone)]
pub struct AuditSupplementalRow {
    /// The audit action (not a request line).
    pub action: String,
    /// Who acted.
    pub actor_id: Uuid,
    /// What kind of principal acted.
    pub actor_type: ActorType,
    /// The outcome the row records.
    pub outcome: AuditOutcome,
    /// Row metadata; `http_status` and `authenticated` are added.
    pub metadata: serde_json::Value,
}

/// A handler's statement that its request is a sign-in attempt, on a route
/// that also serves other things (`/oauth2/token`): if the request fails, it
/// raises `login_failure`. Routes that only sign in are known by their pattern.
///
/// The event reaches a tenant's rules only if the row does — insert an
/// [`AuditAttribution`] with it.
#[derive(Debug, Clone, Copy)]
pub struct AuditSignInAttempt;

/// Events a handler raises on its request row because the route and status do
/// not say what happened. Inserted through [`raise_notification`].
#[derive(Debug, Clone, Default)]
struct AuditRaisedEvents(Vec<NotificationEventType>);

/// Raise `event` on the row of this request, whatever its status: call it once
/// the thing has happened.
pub fn raise_notification(req: &actix_web::HttpRequest, event: NotificationEventType) {
    let mut extensions = req.extensions_mut();
    let mut raised = extensions.remove::<AuditRaisedEvents>().unwrap_or_default();
    if !raised.0.contains(&event) {
        raised.0.push(event);
    }
    extensions.insert(raised);
}

/// The organization a request the middleware records in the **system**
/// partition (nil tenant) concerns (SA-02, N1).
///
/// For a request with neither a verified token nor an [`AuditAttribution`]:
/// the row stays in the system partition, and records this organization as
/// its `organization_id`, which is what lets `GET /api/v1/audit-logs/system`
/// show it to that organization and to no other. Ignored on a row attributed
/// to a tenant.
///
/// An **optional, handler-side override**, and no production code inserts it
/// today (only tests do). The organization of such a row normally arrives
/// through a [`PendingAuditOrganization`], which
/// `axiam_api_rest::audit_organization` inserts after the handler has run and
/// answers from a lookup of the server's own, off the response path (SR4-3);
/// that module says what counts as resolved. A handler that already holds the
/// organization, proven by the server and never taken from a client-supplied
/// value, may insert this instead: the resolver then starts no lookup, and the
/// middleware records this organization and ignores any pending one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditOrganization {
    /// The organization the request concerns.
    pub org_id: Uuid,
}

/// The organization of a system-partition request row, **still being looked
/// up** when the response leaves (SA-02 review SR4-3).
///
/// The lookup that decides a row's [`AuditOrganization`] may need a datastore
/// read, and a response must not wait on one: it would hold token-less
/// responses on the datastore and let a client time whether the organization
/// or tenant its path names exists. So the resolver inserts this instead,
/// starts the lookup on a task of its own, and sends the answer through it.
/// The middleware carries it beside the row on the channel, and the audit
/// worker waits for the answer — until [`PENDING_ORGANIZATION_WAIT`] after the
/// row was queued — before it appends the row. No answer, or `None`, records
/// no organization.
///
/// Read only where [`AuditOrganization`] is: on a row neither a verified token
/// nor an [`AuditAttribution`] places in a tenant's log, and only when no
/// [`AuditOrganization`] was inserted. A row the channel refuses goes to the
/// dead-letter file at once, without waiting, and so without an organization.
#[derive(Debug)]
pub struct PendingAuditOrganization(oneshot::Receiver<Option<Uuid>>);

impl PendingAuditOrganization {
    /// A pending answer, and the sender the lookup answers through. Dropping
    /// the sender unanswered counts as "no organization".
    pub fn channel() -> (oneshot::Sender<Option<Uuid>>, Self) {
        let (tx, rx) = oneshot::channel();
        (tx, Self(rx))
    }

    /// The answer, waiting no later than `deadline`. Cancel-safe until it
    /// returns; not to be called again afterwards.
    async fn wait_until(&mut self, deadline: tokio::time::Instant) -> Option<Uuid> {
        tokio::time::timeout_at(deadline, &mut self.0)
            .await
            .ok()?
            .ok()?
    }
}

/// How long after a row is queued the audit worker may still wait for its
/// [`PendingAuditOrganization`]; past that it appends the row without one. One
/// point read; a datastore that does not answer within this would not take the
/// append either, and the worker must not stall behind it indefinitely.
///
/// The bound runs from when the row was **queued**, not from when the worker
/// reaches it (QR5-2): rows whose lookups stall together expire together, so N
/// of them hold the worker about one wait in total, not N waits one after
/// another while every row behind them backs up into the dead-letter file.
pub const PENDING_ORGANIZATION_WAIT: Duration = Duration::from_secs(5);

/// One audit entry plus the organization it belongs to.
///
/// `CreateAuditLogEntry` carries a tenant but no organization, and the
/// notification dispatcher needs both: the tenant to find matching rules, the
/// organization to resolve the effective email configuration the mail consumer
/// will send with. Rather than widening the persisted audit row — the
/// organization is derivable from the tenant and storing it would be a second
/// copy that can disagree — it travels beside the entry on the channel and is
/// dropped before the write. (A system-partition row is the exception: its
/// tenant is nil, so nothing derives its organization, and the entry carries
/// it as `organization_id` — see [`AuditOrganization`].)
#[derive(Debug, Clone)]
pub struct AuditEvent {
    /// The entry to append.
    pub entry: CreateAuditLogEntry,
    /// The organization owning `entry.tenant_id`, or nil when unknown.
    pub org_id: Uuid,
    /// For a request row, `"{method} {route pattern}"` as the router matched
    /// it — the pattern empty when nothing matched. Notification events are
    /// decided on this, never on the path in `entry.action`, which is the
    /// client's spelling. `None` for a row that is not a request.
    pub route: Option<String>,
    /// Events the handler raised ([`raise_notification`],
    /// [`AuditSignInAttempt`]), beside those of the route.
    pub raised: Vec<NotificationEventType>,
}

impl AuditEvent {
    /// The notification events this row raises.
    pub fn notification_events(&self) -> Vec<NotificationEventType> {
        let action = self.route.as_deref().unwrap_or(&self.entry.action);
        let mut events =
            NotificationEventType::from_audit_action(action, &format!("{:?}", self.entry.outcome));
        for event in &self.raised {
            if !events.contains(event) {
                events.push(*event);
            }
        }
        events
    }
}

/// Something that reacts to an audit event after it has been recorded.
///
/// Exactly one implementation today — the notification-rule dispatcher, which
/// turns "a certificate was revoked" into email to the addresses an
/// administrator listed. It is a trait rather than a direct call because the
/// dispatcher is generic over its rule repository and its mail publisher, and
/// `AuditMiddleware` is deliberately not generic over anything: it wraps every
/// route in the application, so a type parameter here would spread through the
/// whole server builder.
///
/// Runs **after** the append and never blocks the response. Nor does it block
/// the audit worker (R1W2-01): the worker hands each row the sink
/// [wants](Self::wants) to a bounded queue of the sink's own, read by a task of
/// its own, and a row that finds that queue full loses its notification —
/// counted and logged — never its audit row. An implementation must not
/// propagate errors; audit recording is the guarantee here, and notification is
/// best-effort on top of it.
pub trait AuditEventSink: Send + Sync {
    /// React to `event`. Errors must be logged and swallowed, not returned.
    fn on_event<'a>(
        &'a self,
        event: &'a AuditEvent,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

    /// Whether `event` can concern this sink at all. Asked on the audit worker
    /// for every row, so it must be cheap and do no I/O; a row it declines is
    /// not queued for the sink. Every row, by default.
    fn wants(&self, event: &AuditEvent) -> bool {
        let _ = event;
        true
    }

    /// Write out whatever the sink keeps in memory. Called on the sink's task
    /// every [`SINK_FLUSH_INTERVAL`] and once more when its queue closes.
    /// Nothing, by default.
    fn flush(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
}

/// Default capacity for the audit write channel. The sink's queue has the same
/// capacity.
pub const CHANNEL_CAPACITY: usize = 4096;

/// The free slots of the audit channel that [`AuditMiddleware::try_record`]
/// never takes: a quarter of it, kept for request rows (R101W4-01). With the
/// production [`CHANNEL_CAPACITY`] that is 1 024. A middleware spawned with
/// another capacity keeps a quarter of that (none below four slots).
pub const REQUEST_RESERVE: usize = CHANNEL_CAPACITY / 4;

/// The capacity of the queue of anonymous `401` / `404` rows
/// (`Anonymity`): an eighth of [`CHANNEL_CAPACITY`], and an eighth of
/// whatever capacity a middleware is spawned with (at least one slot).
pub const ANONYMOUS_CHANNEL_CAPACITY: usize = CHANNEL_CAPACITY / 8;

/// The most rows the worker writes in one statement.
///
/// The worker appends whatever is already queued when it is ready for more, up
/// to this many rows, with one [`AuditLogRepository::append_many`] — one round
/// trip — instead of one round trip per row. It never waits to fill a batch, so
/// a quiet server still writes each row as it arrives. 64 is past the knee
/// measured in `claude_dev/db-query-optimization.md`: by then the statement's
/// fixed cost is a few percent of the batch's, and a batch the store refuses is
/// retried row by row, which a smaller batch makes cheaper.
pub const MAX_APPEND_BATCH: usize = 64;

/// How often the sink's task calls [`AuditEventSink::flush`].
pub const SINK_FLUSH_INTERVAL: Duration = Duration::from_secs(10);

/// The least time between two WARN lines about dropped notifications.
const NOTIFICATION_DROP_REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// An entry and the moment the request finished — carried beside it, as the
/// organization is, so a dead-letter line can say when the event happened
/// however long the append then waited (#595).
struct Row {
    event: AuditEvent,
    occurred_at: DateTime<Utc>,
    /// The organization of a system-partition row, when it was still being
    /// looked up as the response left (SR4-3), and the deadline for its
    /// answer: [`PENDING_ORGANIZATION_WAIT`] after the row was queued (QR5-2).
    pending_organization: Option<(PendingAuditOrganization, tokio::time::Instant)>,
}

impl Row {
    fn take_organization(&mut self, organization: Option<Uuid>) {
        self.pending_organization = None;
        let entry = &mut self.event.entry;
        if entry.tenant_id.is_nil() && entry.organization_id.is_none() {
            entry.organization_id = organization;
        }
    }

    /// Wait for the pending organization, if any. Cancel-safe.
    async fn resolve(&mut self) {
        if let Some((pending, deadline)) = self.pending_organization.as_mut() {
            let organization = pending.wait_until(*deadline).await;
            self.take_organization(organization);
        }
    }

    /// As [`Self::resolve`] without waiting; `false` while the answer is due.
    fn try_resolve(&mut self) -> bool {
        let Some((pending, deadline)) = self.pending_organization.as_mut() else {
            return true;
        };
        let organization = match pending.0.try_recv() {
            Ok(organization) => organization,
            Err(oneshot::error::TryRecvError::Closed) => None,
            Err(oneshot::error::TryRecvError::Empty) => {
                if tokio::time::Instant::now() < *deadline {
                    return false;
                }
                None
            }
        };
        self.take_organization(organization);
        true
    }
}

/// What travels on the worker's main channel: a row, or
/// [`AuditMiddleware::drain`]'s barrier, acknowledged once every row queued
/// before it, on either channel, has been through the append.
// Nearly every queued item is a `Row`: boxing it would add an allocation per
// request to save space for the rare `Barrier`.
#[allow(clippy::large_enum_variant)]
enum Queued {
    Event(Row),
    Barrier(oneshot::Sender<()>),
}

/// Whether a request row may be dropped under load (N-009): an anonymous `401`
/// or `404` that records no decision. Both of:
///
/// * nobody and nothing speaks for it: no verified token, no
///   [`AuditAttribution`] or [`AuditOrganization`], no [`AuditSignInAttempt`],
///   no raised event, no supplemental row, no handler metadata, and its route
///   raises no notification event (every sign-in route raises one);
/// * it is a `404` that no route matched, or a `401` on a request with neither
///   an `Authorization` nor a `Cookie` header that no route matched or that an
///   extractor refused before any handler ran. Not a `POST` under `/oauth2`,
///   where a credential can come in the body.
///
/// Everything else — a refused sign-in, a refused token request, a lockout, a
/// refused credential — keeps the main channel.
struct Anonymity<'a> {
    status: u16,
    /// The route pattern the router matched.
    route: Option<&'a str>,
    method: &'a str,
    /// No `Authorization` and no `Cookie` header.
    bare: bool,
    /// The extractor refused the request ([`axiam_auth::carrier::AuthVerdict`]).
    refused: bool,
}

impl Anonymity<'_> {
    fn is_anonymous_noise(&self) -> bool {
        match self.status {
            404 => self.route.is_none(),
            401 => {
                let body_credential = self.method == "POST"
                    && self
                        .route
                        .and_then(route_without_mount)
                        .or(self.route)
                        .is_some_and(|r| r.starts_with("/oauth2/"));
                self.bare && (self.route.is_none() || self.refused) && !body_credential
            }
            _ => false,
        }
    }
}

/// Middleware factory for audit logging.
///
/// Wraps every HTTP request/response pair and emits an audit log entry for
/// each handled request. A bounded channel dispatches entries to a
/// background worker task.
#[derive(Clone)]
pub struct AuditMiddleware {
    tx: mpsc::Sender<Queued>,
    /// The queue of anonymous `401` / `404` rows.
    anonymous_tx: mpsc::Sender<Row>,
    minimisation: AuditMinimisation,
    /// Free slots [`Self::try_record`] leaves for request rows: a quarter of
    /// the channel ([`REQUEST_RESERVE`] at the production capacity).
    request_reserve: usize,
    shutting_down: Arc<AtomicBool>,
    loss: RequestAuditLoss,
    notifications_dropped: Arc<AtomicU64>,
    client_ip_rule: ClientIpRule,
}

/// A sink behind a bounded queue and a task of its own, for a writer that is not
/// a request and must not wait on the notification rules: a row that finds the
/// queue full loses its notification, counted and logged, as a request's does.
pub struct QueuedSink(SinkQueue);

impl QueuedSink {
    /// Spawn the task that hands `sink` what is queued for it.
    pub fn spawn(sink: Arc<dyn AuditEventSink>, capacity: usize) -> Self {
        Self(SinkQueue::spawn(sink, capacity, Arc::default()))
    }
}

impl AuditEventSink for QueuedSink {
    fn on_event<'a>(
        &'a self,
        event: &'a AuditEvent,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        self.0.offer(event.clone());
        Box::pin(async {})
    }

    fn wants(&self, event: &AuditEvent) -> bool {
        self.0.sink.wants(event)
    }
}

/// The way to a sink: its queue, and the count of rows whose notification that
/// queue refused.
struct SinkQueue {
    sink: Arc<dyn AuditEventSink>,
    tx: mpsc::Sender<AuditEvent>,
    dropped: Arc<AtomicU64>,
    /// When a drop was last logged.
    reported: Mutex<Option<Instant>>,
}

impl SinkQueue {
    fn spawn(sink: Arc<dyn AuditEventSink>, capacity: usize, dropped: Arc<AtomicU64>) -> Self {
        let (tx, rx) = mpsc::channel(capacity);
        tokio::spawn(sink_worker(rx, Arc::clone(&sink)));
        Self {
            sink,
            tx,
            dropped,
            reported: Mutex::new(None),
        }
    }

    /// Queue `event` if the sink wants it, without waiting.
    fn offer(&self, event: AuditEvent) {
        if !self.sink.wants(&event) || self.tx.try_send(event).is_ok() {
            return;
        }
        let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
        let mut reported = self
            .reported
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if reported.is_none_or(|t| t.elapsed() >= NOTIFICATION_DROP_REPORT_INTERVAL) {
            *reported = Some(Instant::now());
            tracing::warn!(
                target: "axiam.audit.notification",
                notifications_dropped_total = dropped,
                "the notification queue is full: rows are being recorded without being \
                 offered to the notification rules (logged at most once a minute)"
            );
        }
    }
}

impl AuditMiddleware {
    /// Create the middleware and spawn its background worker.
    ///
    /// The worker reads from a bounded channel and appends entries to the
    /// given `AuditLogRepository`. The channel capacity defaults to
    /// [`CHANNEL_CAPACITY`]; when full, new audit entries are dropped to avoid
    /// blocking request handling. A dropped entry, and one whose append fails,
    /// is counted and logged ([`Self::loss`]) and, when a dead-letter file is
    /// configured, written to it ([`Self::spawn_configured`]).
    ///
    /// No [`AuditEventSink`], so no notification rules fire. Use
    /// [`Self::spawn_with_sink`] in the composition root.
    pub fn spawn<A: AuditLogRepository + 'static>(repo: A) -> Self {
        Self::spawn_with_sink(repo, None)
    }

    /// As [`Self::spawn`], plus a sink that reacts to every recorded event.
    ///
    /// This is how notification rules reach the audit stream. Without a sink
    /// the rules an administrator configures are stored, listed by the API,
    /// shown in the admin UI — and consulted by nothing.
    pub fn spawn_with_sink<A: AuditLogRepository + 'static>(
        repo: A,
        sink: Option<Arc<dyn AuditEventSink>>,
    ) -> Self {
        Self::spawn_configured(repo, sink, DeadLetterWriter::disabled(), CHANNEL_CAPACITY)
    }

    /// As [`Self::spawn_with_sink`], with the dead-letter writer lost rows are
    /// routed to and the capacity of the channel (and of the sink's queue).
    ///
    /// The composition root passes [`DeadLetterWriter::from_env`]; tests pass a
    /// small capacity to fill the channel.
    ///
    /// Anonymous `401` and `404` rows that record no decision go to a second
    /// queue of an eighth of `capacity` ([`ANONYMOUS_CHANNEL_CAPACITY`]); the
    /// one worker takes from it only when the main channel is empty, and a row
    /// it refuses is counted, not dead-lettered (TA-32).
    ///
    /// With a sink, a further task runs it: the worker appends a row and queues
    /// it for the sink without waiting, so a slow sink — a notification rule
    /// whose window is contended across replicas — costs notifications, never
    /// audit rows (R1W2-01).
    pub fn spawn_configured<A: AuditLogRepository + 'static>(
        repo: A,
        sink: Option<Arc<dyn AuditEventSink>>,
        dead_letter: DeadLetterWriter,
        capacity: usize,
    ) -> Self {
        let (tx, rx) = mpsc::channel(capacity);
        let (anonymous_tx, anonymous_rx) = mpsc::channel((capacity / 8).max(1));
        let shutting_down = Arc::new(AtomicBool::new(false));
        let loss = RequestAuditLoss::new(dead_letter);
        let notifications_dropped = Arc::new(AtomicU64::new(0));
        let sink =
            sink.map(|sink| SinkQueue::spawn(sink, capacity, Arc::clone(&notifications_dropped)));
        let writer = Writer {
            repo,
            sink,
            loss: loss.clone(),
            written: 0,
        };
        tokio::spawn(audit_worker(
            rx,
            anonymous_rx,
            writer,
            Arc::clone(&shutting_down),
        ));
        Self {
            tx,
            anonymous_tx,
            minimisation: AuditMinimisation::default(),
            request_reserve: capacity / 4,
            shutting_down,
            loss,
            notifications_dropped,
            client_ip_rule: ClientIpRule::configured(),
        }
    }

    /// This middleware, recording request rows under `rule` instead of the
    /// one the environment configures. The seam tests inject.
    #[must_use]
    pub fn with_client_ip_rule(mut self, rule: ClientIpRule) -> Self {
        self.client_ip_rule = rule;
        self
    }

    /// This middleware, minimising a row as it builds it, so that what it
    /// queues and what it dead-letters hold no more than the datastore gets
    /// (N-108). The composition root passes the repository's own setting.
    #[must_use]
    pub fn with_minimisation(mut self, minimisation: AuditMinimisation) -> Self {
        self.minimisation = minimisation;
        self
    }

    /// Hand `entry` to the audit worker without waiting, from code that is not
    /// an HTTP request and must not write to the datastore on its caller's path
    /// (#596: the in-process outbound dispatcher's refused enqueues).
    ///
    /// The same bounded channel the request rows use, but never its last
    /// quarter (R101W4-01): when the channel's free slots are down to that
    /// reserve ([`REQUEST_RESERVE`] at the production capacity), or the channel
    /// is closed, the row is **shed** — counted in
    /// [`RequestAuditLossSnapshot::outbound_abandoned_dropped`], and neither
    /// counted as a dropped request row nor offered to the dead-letter file
    /// (R101W4-06). A burst of refusals therefore cannot take the request rows'
    /// room in the channel nor their share of the dead-letter file. It is never
    /// awaited and never written on the caller's path. The entry's client-sized
    /// fields are cut as a request row's are. The row carries no organization
    /// (nil), which the notification sink does not need for a row it declines.
    ///
    /// Returns whether the row was queued; `false` means it was shed.
    ///
    /// [`RequestAuditLossSnapshot::outbound_abandoned_dropped`]:
    ///     crate::loss::RequestAuditLossSnapshot::outbound_abandoned_dropped
    pub fn try_record(&self, entry: CreateAuditLogEntry) -> bool {
        if self.tx.capacity() > self.request_reserve {
            let mut entry = entry;
            self.minimisation.apply(&mut entry);
            crate::dead_letter::bound_fields(&mut entry);
            let queued = Queued::Event(Row {
                event: AuditEvent {
                    entry,
                    org_id: Uuid::nil(),
                    route: None,
                    raised: Vec::new(),
                },
                occurred_at: Utc::now(),
                pending_organization: None,
            });
            // Another sender may have taken the last free slots since the
            // check; that refusal is shed like the others.
            if self.tx.try_send(queued).is_ok() {
                return true;
            }
        }
        self.loss.record_outbound_abandoned_dropped();
        false
    }

    /// The counters of request-audit rows that were not recorded (T-108).
    pub fn loss(&self) -> RequestAuditLoss {
        self.loss.clone()
    }

    /// Rows whose notification was dropped, since start, because the sink's
    /// queue was full (R1W2-01). Each of those rows was still appended.
    pub fn notifications_dropped(&self) -> u64 {
        self.notifications_dropped.load(Ordering::Relaxed)
    }

    /// Tell the worker that the channel is about to close on purpose.
    ///
    /// The worker cannot tell the two reasons apart on its own. Its channel
    /// closes when the last sender drops, and at shutdown that is exactly what
    /// a clean teardown does — so every orderly stop logged
    /// `Audit worker channel closed — no more entries will be written` at WARN,
    /// once per boot, describing nothing wrong. A warning that fires on every
    /// healthy run is one operators learn to scroll past, which is precisely
    /// the wrong reflex for the one line that says the audit trail stopped
    /// while the server was still answering requests.
    ///
    /// The composition root calls this immediately before it begins tearing
    /// down. Anything that closes the channel *without* this having been called
    /// keeps the warning, because that case is real: audit entries are being
    /// discarded by a process that is still serving.
    pub fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
    }

    /// Begin the orderly stop and wait, at most `within`, until every entry
    /// queued before this call has been through the worker's append.
    ///
    /// [`Self::begin_shutdown`] alone only changes what the worker *says* when
    /// its channel closes. It does not wait for anything, and the composition
    /// root's teardown is followed by the end of the runtime, which drops the
    /// worker wherever it is — so an entry the middleware had queued, whose
    /// response had already gone out, could be lost on a perfectly orderly
    /// stop. That mattered little while the queue was nearly always empty; it
    /// matters when the stop is *because* the datastore was unreachable, which
    /// is when the queue is full: the minimal profile's lost singleton lease
    /// (T23.8.2, P23W5-A1) is exactly that case.
    ///
    /// The wait is a barrier, not a close: a marker goes through the same FIFO
    /// channel and the worker acknowledges it once it reaches it and has then
    /// written what the anonymous queue held, so this does
    /// not depend on every other sender having been dropped first. Returns
    /// `true` when the barrier was reached, `false` when `within` ran out or
    /// the worker is gone (whatever it still held is lost, and the caller logs
    /// it). Bounded, because a datastore that never answers must not hold the
    /// process up indefinitely.
    pub async fn drain(&self, within: Duration) -> bool {
        self.begin_shutdown();
        let (reached, barrier) = oneshot::channel();
        let wait = async {
            self.tx.send(Queued::Barrier(reached)).await.ok()?;
            barrier.await.ok()?;
            // Rows the worker could not append went to the dead-letter writer
            // on the way; wait for the file to have them too.
            self.loss.dead_letter().flush(within).await.then_some(())
        };
        matches!(tokio::time::timeout(within, wait).await, Ok(Some(())))
    }

    /// Whether [`Self::begin_shutdown`] has been called.
    ///
    /// The worker consults this when its channel closes, to decide whether the
    /// close was the orderly one it was told to expect.
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }
}

/// Queue `row` for the worker without waiting. A row the main channel refuses —
/// full, or closed — is counted and offered to the dead-letter queue, both
/// non-blocking. Returns whether the row was queued.
fn offer(tx: &mpsc::Sender<Queued>, loss: &RequestAuditLoss, row: Row) -> bool {
    let Err(refused) = tx.try_send(Queued::Event(row)) else {
        return true;
    };
    let (reason, queued) = match refused {
        TrySendError::Full(q) => (DeadLetterReason::ChannelFull, q),
        TrySendError::Closed(q) => (DeadLetterReason::ChannelClosed, q),
    };
    if let Queued::Event(row) = queued {
        loss.record_dropped(row.event.entry, row.occurred_at, reason);
    }
    false
}

/// The one writer of both queues. One task, so the row ids it mints, which the
/// audit signing walks, stay in the order the rows are written.
struct Writer<A> {
    repo: A,
    sink: Option<SinkQueue>,
    loss: RequestAuditLoss,
    written: u64,
}

impl<A: AuditLogRepository> Writer<A> {
    /// Append `batch`, and leave it empty. `anonymous` says which queue it came
    /// from. Returns whether every row was taken.
    async fn append(&mut self, batch: &mut Vec<Row>, anonymous: bool) -> bool {
        if batch.is_empty() {
            return true;
        }
        let mut all_taken = true;
        // Append first. The audit record is the guarantee; a notification
        // is best-effort on top of it, and an event nobody was emailed
        // about is a far smaller failure than one that was never recorded.
        //
        // A row the store refused is still offered to the rules (H-125):
        // it is counted and dead-lettered, not gone, and a failing store is
        // no reason to stay silent about a failed sign-in or a new grant.
        // The mail can therefore name an event the audit log does not hold.
        //
        // One result per row, in order: a row the store refused is counted,
        // logged (rate-limited) and dead-lettered on its own, as it was
        // when each row had a round trip of its own — see
        // `RequestAuditLoss` and `AuditLogRepository::append_many`.
        let entries = batch.iter().map(|row| row.event.entry.clone()).collect();
        let mut results = self.repo.append_many(entries).await.into_iter();
        for row in batch.drain(..) {
            // A repository that answered for fewer rows than it was given
            // breaks `append_many`'s contract; a row it said nothing about
            // is treated as not written rather than silently forgotten.
            let result = results.next().unwrap_or_else(|| {
                Err(axiam_core::error::AxiamError::Database(
                    "the audit store reported no outcome for this row".into(),
                ))
            });
            if let Err(e) = result {
                all_taken = false;
                if anonymous {
                    self.loss.record_anonymous_dropped();
                } else {
                    self.loss
                        .record_failed(row.event.entry.clone(), row.occurred_at, &e);
                }
            }

            self.written += 1;

            // Queued, never awaited: the sink's work — a rule read, a
            // window claim that may contend with every other replica's —
            // runs on its own task. A full queue costs this row its
            // notification, not the next row its place in the audit
            // channel (R1W2-01).
            if let Some(ref queue) = self.sink {
                queue.offer(row.event);
            }
        }
        all_taken
    }

    /// Write what the anonymous queue holds now; what arrives meanwhile waits,
    /// so a flood cannot keep a stop from ending. A datastore that refuses a
    /// batch gets no further one: the rest is counted as dropped.
    async fn drain_anonymous(&mut self, held: &mut Option<Row>, rx: &mut mpsc::Receiver<Row>) {
        let mut left = rx.len() + usize::from(held.is_some());
        let mut batch = Vec::new();
        let mut healthy = true;
        while left > 0 {
            let Some(mut row) = held.take().or_else(|| rx.try_recv().ok()) else {
                break;
            };
            left -= 1;
            if !healthy {
                self.loss.record_anonymous_dropped();
                continue;
            }
            row.resolve().await;
            batch.push(row);
            if batch.len() == MAX_APPEND_BATCH || left == 0 {
                healthy = self.append(&mut batch, true).await;
            }
        }
        self.append(&mut batch, true).await;
    }
}

async fn audit_worker<A: AuditLogRepository>(
    mut rx: mpsc::Receiver<Queued>,
    mut anonymous_rx: mpsc::Receiver<Row>,
    mut writer: Writer<A>,
    shutting_down: Arc<AtomicBool>,
) {
    let mut batch: Vec<Row> = Vec::with_capacity(MAX_APPEND_BATCH);
    // The next anonymous row, taken off its queue and perhaps still waiting
    // for its organization. Waited for beside the main channel, never ahead of
    // it.
    let mut held: Option<Row> = None;
    loop {
        tokio::select! {
            // The main channel first, always: an anonymous row is written only
            // while no other row waits.
            biased;
            queued = rx.recv() => {
                let Some(queued) = queued else { break };
                // Take what is already queued, up to `MAX_APPEND_BATCH` rows,
                // without waiting for more: a lone row is written alone and at
                // once, and only a backlog — the case where one row per round
                // trip falls behind — is written several rows to a statement. A
                // barrier ends the batch, and is acknowledged only once every
                // row queued before it has been through the append.
                let mut barrier = None;
                let mut next = Some(queued);
                while let Some(queued) = next.take() {
                    match queued {
                        Queued::Event(mut row) => {
                            // SR4-3: the organization the resolver was still
                            // looking up when the response left. Waited for
                            // here, off the response path.
                            row.resolve().await;
                            batch.push(row);
                        }
                        Queued::Barrier(reached) => {
                            barrier = Some(reached);
                            break;
                        }
                    }
                    if batch.len() < MAX_APPEND_BATCH {
                        next = rx.try_recv().ok();
                    }
                }
                writer.append(&mut batch, false).await;
                if let Some(reached) = barrier {
                    writer.drain_anonymous(&mut held, &mut anonymous_rx).await;
                    // The caller may have given up.
                    let _ = reached.send(());
                }
            }
            () = async {
                if let Some(row) = held.as_mut() {
                    row.resolve().await;
                }
            }, if held.is_some() => {
                let mut anonymous: Vec<Row> = held.take().into_iter().collect();
                while anonymous.len() < MAX_APPEND_BATCH {
                    let Ok(mut row) = anonymous_rx.try_recv() else { break };
                    if !row.try_resolve() {
                        held = Some(row);
                        break;
                    }
                    anonymous.push(row);
                }
                writer.append(&mut anonymous, true).await;
            }
            Some(row) = anonymous_rx.recv(), if held.is_none() => held = Some(row),
        }
    }
    writer.drain_anonymous(&mut held, &mut anonymous_rx).await;
    let written = writer.written;
    if shutting_down.load(Ordering::SeqCst) {
        tracing::info!(
            entries_written = written,
            "audit worker drained and stopped"
        );
    } else {
        tracing::warn!(
            entries_written = written,
            "Audit worker channel closed while the server is still running — no more \
             entries will be written"
        );
    }
}

/// The sink's task: hands it each queued row, and has it flush what it keeps in
/// memory every [`SINK_FLUSH_INTERVAL`] and when the queue closes.
async fn sink_worker(mut rx: mpsc::Receiver<AuditEvent>, sink: Arc<dyn AuditEventSink>) {
    let mut flush = tokio::time::interval(SINK_FLUSH_INTERVAL);
    flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick is immediate; there is nothing to flush yet.
    flush.tick().await;
    loop {
        tokio::select! {
            event = rx.recv() => match event {
                Some(event) => sink.on_event(&event).await,
                None => break,
            },
            _ = flush.tick() => sink.flush().await,
        }
    }
    sink.flush().await;
}

impl<S, B> Transform<S, ServiceRequest> for AuditMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = actix_web::Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = actix_web::Error;
    type Transform = AuditMiddlewareService<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(AuditMiddlewareService {
            service,
            tx: self.tx.clone(),
            anonymous_tx: self.anonymous_tx.clone(),
            minimisation: self.minimisation,
            loss: self.loss.clone(),
            client_ip_rule: self.client_ip_rule.clone(),
        }))
    }
}

/// The rule that picks the address a request row records (#752): the
/// limiters' `TRUSTED_HOPS` and `TRUSTED_PROXIES`.
#[derive(Debug, Clone, Default)]
pub struct ClientIpRule {
    /// `AXIAM__RATE_LIMIT__TRUSTED_HOPS`.
    pub trusted_hops: usize,
    /// `AXIAM__RATE_LIMIT__TRUSTED_PROXIES`.
    pub trusted_proxies: TrustedProxies,
}

impl ClientIpRule {
    /// The rule the environment configures, as every limiter reads it.
    #[must_use]
    pub fn configured() -> Self {
        Self {
            trusted_hops: configured_trusted_hops(),
            trusted_proxies: TrustedProxies::configured(),
        }
    }
}

pub struct AuditMiddlewareService<S> {
    service: S,
    tx: mpsc::Sender<Queued>,
    anonymous_tx: mpsc::Sender<Row>,
    minimisation: AuditMinimisation,
    loss: RequestAuditLoss,
    client_ip_rule: ClientIpRule,
}

impl<S, B> Service<ServiceRequest> for AuditMiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = actix_web::Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = actix_web::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;

    fn poll_ready(
        &self,
        ctx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.service.poll_ready(ctx)
    }

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let path = req.path().to_string();
        // SA-44: the path recorded in the action, with any segment that a
        // `{token}` route parameter matched replaced (the single-use account
        // export handle must not be copied into the audit log).
        let recorded_path = redacted_path(&path, req.match_pattern().as_deref());

        // Skip health/readiness endpoints.
        if SKIP_PATHS.iter().any(|p| path.starts_with(p)) {
            return Box::pin(self.service.call(req));
        }

        let method = req.method().to_string();
        // #752: the address the rate limiters key the request on, not the
        // first `X-Forwarded-For` entry; what the caller wrote, when it
        // differs, is kept beside it as `forwarded_for_claimed`. Every field
        // line is read, not the first (#796).
        let forwarded_for = forwarded_for_header(
            req.headers()
                .get_all("X-Forwarded-For")
                .map(|v| v.as_bytes()),
        );
        let forwarded_for = forwarded_for.as_deref();
        let selected = select_client_ip(
            forwarded_for,
            req.peer_addr().map(|addr| addr.ip()),
            self.client_ip_rule.trusted_hops,
            &self.client_ip_rule.trusted_proxies,
        );
        let ip_address = selected.ip.map(|ip| ip.to_string());
        let claimed = forwarded_for_claimed(forwarded_for, selected.ip);

        let bare = !req.headers().contains_key(header::AUTHORIZATION)
            && !req.headers().contains_key(header::COOKIE);

        // Extract cached claims from extensions (set by middleware or
        // extractor) or try to validate the JWT now and cache the result.
        let user_info = extract_or_cache_user_info(&req);

        // A handler may name the tenant an unauthenticated request concerns —
        // see [`AuditAttribution`]. It can only do so *while running*, so this
        // is read from the response's extensions after the call, not from the
        // request's before it.
        let tx = self.tx.clone();
        let anonymous_tx = self.anonymous_tx.clone();
        let minimisation = self.minimisation;
        let loss = self.loss.clone();
        let fut = self.service.call(req);

        Box::pin(async move {
            let (
                status,
                result,
                attribution,
                verdict,
                system_org,
                pending_org,
                supplement,
                handler_metadata,
                route,
                sign_in,
                raised,
            ) = match fut.await {
                Ok(res) => {
                    let s = res.status().as_u16();
                    let mut extensions = res.request().extensions_mut();
                    let attribution = extensions.get::<AuditAttribution>().copied();
                    let verdict = extensions
                        .get::<axiam_auth::carrier::AuthVerdict>()
                        .copied();
                    let system_org = extensions.get::<AuditOrganization>().copied();
                    let pending_org = extensions.remove::<PendingAuditOrganization>();
                    let supplement = extensions.remove::<AuditSupplementalRow>();
                    let handler_metadata = extensions.remove::<AuditRequestMetadata>();
                    let sign_in = extensions.contains::<AuditSignInAttempt>();
                    let raised = extensions.remove::<AuditRaisedEvents>();
                    drop(extensions);
                    // Read after routing: before it, actix matches the path as
                    // sent, which another spelling of the route fails (V-02).
                    let route = res.request().match_pattern();
                    (
                        s,
                        Ok(res),
                        attribution,
                        verdict,
                        system_org,
                        pending_org,
                        supplement,
                        handler_metadata,
                        route,
                        sign_in,
                        raised.unwrap_or_default().0,
                    )
                }
                Err(err) => {
                    let s = err.as_response_error().status_code().as_u16();
                    // Refused by a middleware: no handler ran.
                    (
                        s,
                        Err(err),
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        false,
                        Vec::new(),
                    )
                }
            };

            let outcome = if status < 400 {
                AuditOutcome::Success
            } else if status == 403 {
                AuditOutcome::Denied
            } else {
                AuditOutcome::Failure
            };

            // `authenticated` is the session extractor's verdict where it ran
            // (D-12, #758 (c)): a token whose signature verified but which the
            // extractor refused (`403` at the device-verification page for a
            // client-minted token, a revoked session) is `false`, with the
            // outcome in `http_status` and `outcome`. On a route that never
            // ran the extractor there is no verdict and it stays what it was:
            // whether the middleware itself verified a token's signature and
            // expiry. The actor is still the token's subject either way,
            // except for a token unrelated to an attributed request.
            //
            // The attribution wins (F-05, see [`AuditAttribution`]). The token
            // is related only if the extractor admitted its subject, which a
            // public route never asks, and in the attributed organization.
            let unrelated = match (&user_info, attribution) {
                (Some((_, _, oid, _)), Some(a)) => {
                    verdict != Some(axiam_auth::carrier::AuthVerdict::Admitted) || *oid != a.org_id
                }
                _ => false,
            };
            let authenticated = user_info.is_some()
                && !unrelated
                && verdict != Some(axiam_auth::carrier::AuthVerdict::Refused);
            // The organization of a system-partition row (SA-02, N1): only a
            // row neither the token nor an attribution places in a tenant's
            // log records one, and only as `AuditOrganization` resolved it —
            // or, still being looked up, as the worker will receive it
            // through the `PendingAuditOrganization` (SR4-3).
            let system_partition = user_info.is_none() && attribution.is_none();
            // Whether anybody speaks for the row (see `Anonymity`).
            let stated = !system_partition
                || system_org.is_some()
                || sign_in
                || !raised.is_empty()
                || supplement.is_some()
                || handler_metadata.is_some();
            // The wait for it is bounded from now, as the row is queued, not
            // from whenever the worker reaches it (QR5-2).
            let pending_organization = pending_org
                .filter(|_| system_partition && system_org.is_none())
                .map(|pending| {
                    (
                        pending,
                        tokio::time::Instant::now() + PENDING_ORGANIZATION_WAIT,
                    )
                });
            let (actor_id, actor_type) = match &user_info {
                Some((uid, _, _, kind)) if !unrelated => (*uid, kind.clone()),
                _ => (Uuid::nil(), ActorType::System),
            };
            let (tenant_id, org_id, organization_id) = match (attribution, &user_info) {
                (Some(a), _) => (a.tenant_id, a.org_id, None),
                (None, Some((_, tid, oid, _))) => (*tid, *oid, None),
                (None, None) => (Uuid::nil(), Uuid::nil(), system_org.map(|o| o.org_id)),
            };

            // When the event happened: the response is complete. Carried to the
            // worker, so the dead-letter line keeps it (#595).
            let occurred_at = Utc::now();
            let mut metadata = serde_json::json!({
                "http_status": status,
                "authenticated": authenticated,
            });
            if let Some(claimed) = claimed {
                metadata["forwarded_for_claimed"] = serde_json::Value::String(claimed);
            }
            if let (Some((uid, tid, oid, _)), Some(a)) = (user_info, attribution) {
                if !unrelated {
                    if tid != a.tenant_id {
                        metadata["actor_tenant_id"] = tid.to_string().into();
                    }
                } else if oid == a.org_id {
                    metadata["unrelated_token"] = serde_json::json!({
                        "same_organization": true,
                        "subject_id": uid.to_string(),
                    });
                } else {
                    // No id of another organization in this tenant's log: its
                    // readers have no business with it, and an erasure there
                    // does not reach here. The operator's log has it.
                    metadata["unrelated_token"] = serde_json::json!({ "same_organization": false });
                    tracing::info!(
                        tenant_id = %a.tenant_id,
                        token_subject = %uid,
                        token_tenant_id = %tid,
                        "a request for this tenant carried a token of another organization"
                    );
                }
            }
            if let (Some(AuditRequestMetadata(members)), Some(map)) =
                (handler_metadata, metadata.as_object_mut())
            {
                for (name, value) in members {
                    map.entry(name).or_insert(value);
                }
            }
            let mut entry = CreateAuditLogEntry {
                tenant_id,
                actor_id,
                actor_type,
                action: format!("{method} {recorded_path}"),
                resource_id: None,
                outcome,
                ip_address,
                metadata: Some(metadata),
                organization_id,
            };
            // Before the row is queued: a dead-letter line is written from
            // here, not from what the repository stores (N-108).
            minimisation.apply(&mut entry);
            // The path and the forwarded address are the client's to size; the
            // row, its dead-letter line and the notification all see them cut
            // to a bound (R1W2-02).
            crate::dead_letter::bound_fields(&mut entry);

            // The handler's second row, placed in the same tenant as the
            // request row; none for a row that has no tenant.
            let supplemental = supplement.filter(|_| !tenant_id.is_nil()).map(|row| {
                let mut extra = row.metadata;
                if let Some(map) = extra.as_object_mut() {
                    map.insert("http_status".into(), status.into());
                    map.insert("authenticated".into(), authenticated.into());
                }
                CreateAuditLogEntry {
                    tenant_id,
                    actor_id: row.actor_id,
                    actor_type: row.actor_type,
                    action: row.action,
                    resource_id: None,
                    outcome: row.outcome,
                    ip_address: entry.ip_address.clone(),
                    metadata: Some(extra),
                    organization_id: None,
                }
            });

            let mut raised = raised;
            if sign_in && matches!(entry.outcome, AuditOutcome::Failure) {
                raised.push(NotificationEventType::LoginFailure);
            }

            // Read before the route is taken into the event.
            let noise = Anonymity {
                status,
                route: route.as_deref(),
                method: &method,
                bare,
                refused: verdict == Some(axiam_auth::carrier::AuthVerdict::Refused),
            }
            .is_anonymous_noise();
            let event = AuditEvent {
                entry,
                org_id,
                route: Some(format!("{method} {}", route.unwrap_or_default())),
                raised,
            };
            // A statement by a handler, or an event to raise, keeps the row
            // out of the anonymous queue.
            let anonymous = noise && !stated && event.notification_events().is_empty();
            let row = Row {
                event,
                occurred_at,
                pending_organization,
            };

            // `try_send`, never `send`: a full channel must not hold the
            // response. A refused row is counted, and offered to the
            // dead-letter queue — also non-blocking — unless it is anonymous
            // noise: a line for each would only move the flood to the disk.
            if anonymous {
                if anonymous_tx.try_send(row).is_err() {
                    loss.record_anonymous_dropped();
                }
            } else {
                offer(&tx, &loss, row);
            }
            if let Some(mut entry) = supplemental {
                minimisation.apply(&mut entry);
                crate::dead_letter::bound_fields(&mut entry);
                let event = AuditEvent {
                    entry,
                    org_id,
                    route: None,
                    raised: Vec::new(),
                };
                offer(
                    &tx,
                    &loss,
                    Row {
                        event,
                        occurred_at,
                        pending_organization: None,
                    },
                );
            }

            result
        })
    }
}

/// What a bearer-value path segment is replaced by in anything recorded.
pub const REDACTED_PATH_SEGMENT: &str = "[redacted]";

/// Route patterns (relative to the API scope) whose final segment is a bearer
/// value: `/account/export/{token}`.
///
/// The single list. Both redaction paths derive from it: a matched request
/// redacts every segment whose placeholder name appears here
/// ([`bearer_parameter_names`]); a request that matched no route redacts the
/// segment that follows the pattern's literal prefix
/// ([`redacted_unmatched_path`]). The audit row (`action`) and the REST tracing
/// span both go through [`redacted_path`], so a route added here is covered in
/// both, and in both the matched and the unmatched spelling. Each pattern is
/// literal segments followed by one `{placeholder}`.
pub const BEARER_ROUTE_PATTERNS: &[&str] = &["/account/export/{token}"];

/// The name inside a `{name}` or `{name:regex}` placeholder, if `segment` is one.
fn placeholder_name(segment: &str) -> Option<&str> {
    segment
        .strip_prefix('{')
        .and_then(|p| p.strip_suffix('}'))
        .map(|p| p.split(':').next().unwrap_or_default())
}

/// Placeholder names of [`BEARER_ROUTE_PATTERNS`].
fn bearer_parameter_names() -> impl Iterator<Item = &'static str> {
    BEARER_ROUTE_PATTERNS
        .iter()
        .flat_map(|pattern| pattern.split('/'))
        .filter_map(placeholder_name)
}

/// The literal segments of `pattern` before its placeholder.
fn bearer_prefix(pattern: &str) -> Vec<&str> {
    pattern
        .split('/')
        .filter(|segment| !segment.is_empty())
        .take_while(|segment| placeholder_name(segment).is_none())
        .collect()
}

/// `path` with every segment that `pattern` (the matched route) marks with a
/// [`BEARER_ROUTE_PATTERNS`] placeholder replaced by [`REDACTED_PATH_SEGMENT`].
///
/// Fails **closed for the routes in [`BEARER_ROUTE_PATTERNS`]**. A request
/// shaped wrongly for its route (a trailing `/`, a doubled `//`) matches no
/// pattern, so the router answers 404 without ever consuming the single-use
/// handle in it; the handle is still valid, and copying it verbatim into an
/// append-only audit row would hand it to every reader of the log. With no
/// usable pattern, the segment that follows a pattern's literal prefix
/// (ignoring empty segments) is redacted instead. This covers only the routes
/// listed there: a bearer value in a route that is not listed is recorded
/// as-is, matched or not.
pub fn redacted_path(path: &str, pattern: Option<&str>) -> String {
    let segments: Vec<&str> = path.split('/').collect();
    let Some(placeholders) = pattern
        .map(|pattern| pattern.split('/').collect::<Vec<_>>())
        .filter(|placeholders| placeholders.len() == segments.len())
    else {
        return redacted_unmatched_path(&segments);
    };
    segments
        .iter()
        .zip(placeholders)
        .map(
            |(segment, placeholder)| match placeholder_name(placeholder) {
                Some(name) if bearer_parameter_names().any(|n| n == name) => REDACTED_PATH_SEGMENT,
                _ => segment,
            },
        )
        .collect::<Vec<_>>()
        .join("/")
}

/// Percent-decode `segment` leniently and fold it to ASCII lower case.
///
/// Lenient is the fail-closed direction: a `%` that is not followed by two hex
/// digits is kept as the literal character, so a malformed escape can neither
/// abort the comparison nor hide a prefix. Bytes that are not UTF-8 decode
/// lossily; the result is only ever compared, never recorded.
fn decoded_folded(segment: &str) -> String {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).to_ascii_lowercase()
}

/// Decode `segment` repeatedly until it stops changing, at most
/// [`MAX_DECODE_PASSES`] times, folding to ASCII lower case.
///
/// actix keeps `%25` encoded, so `expor%2574` reaches a handler as the literal
/// `expor%74` and matches nothing; it is still the spelling of a bearer route
/// that a lenient downstream could resolve, so on an unmatched path it is
/// treated as `export`. Over-redaction there is acceptable.
fn decoded_to_fixpoint(segment: &str) -> String {
    let mut current = decoded_folded(segment);
    for _ in 1..MAX_DECODE_PASSES {
        let next = decoded_folded(&current);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

/// Bound on [`decoded_to_fixpoint`] passes (original + two re-decodes).
const MAX_DECODE_PASSES: usize = 3;

/// Whether the tail of `stack` equals one of `prefixes`.
fn ends_with_prefix(stack: &[String], prefixes: &[Vec<String>]) -> bool {
    prefixes.iter().any(|prefix| {
        stack.len() >= prefix.len() && stack[stack.len() - prefix.len()..].iter().eq(prefix.iter())
    })
}

/// [`redacted_path`] for a request with no usable route pattern.
///
/// Empty segments (`//`, a trailing `/`) are skipped when matching a prefix, so
/// `/account/export//<token>` is recognised like `/account/export/<token>`.
/// Segments are compared percent-decoded (repeatedly, up to
/// [`MAX_DECODE_PASSES`] times, so `expor%2574` counts as `export`) and
/// ASCII-case-folded, so `/Account/expor%74//<token>` is recognised too; the
/// pattern prefixes are folded the same way. A segment whose decoded form
/// contains `/` (`%2F`) counts as several; if any of them follows the prefix
/// the whole raw segment is redacted. `.` segments are skipped, and `..` is
/// matched under both readings (it pops the previous segment, and it is kept
/// as a literal segment), so `account/./export/<token>` and
/// `account/x/../export/<token>` are redacted. None of these spellings routes
/// (actix does not normalise dot segments), so the handle is unconsumed and
/// would otherwise be logged verbatim. Over-redaction is acceptable here;
/// matched routes never come through this function.
fn redacted_unmatched_path_for(segments: &[&str], patterns: &[&str]) -> String {
    let prefixes: Vec<Vec<String>> = patterns
        .iter()
        .map(|pattern| {
            bearer_prefix(pattern)
                .into_iter()
                .map(str::to_ascii_lowercase)
                .collect()
        })
        .collect();
    // `popped` resolves `..`; `literal` keeps it as an ordinary segment.
    let mut popped: Vec<String> = Vec::new();
    let mut literal: Vec<String> = Vec::new();
    segments
        .iter()
        .map(|segment| {
            if segment.is_empty() {
                return *segment;
            }
            let mut redact = false;
            for piece in decoded_to_fixpoint(segment)
                .split('/')
                .filter(|p| !p.is_empty() && *p != ".")
            {
                redact |=
                    ends_with_prefix(&popped, &prefixes) || ends_with_prefix(&literal, &prefixes);
                if piece == ".." {
                    popped.pop();
                } else {
                    popped.push(piece.to_owned());
                }
                literal.push(piece.to_owned());
            }
            if redact {
                REDACTED_PATH_SEGMENT
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// [`redacted_unmatched_path_for`] over [`BEARER_ROUTE_PATTERNS`].
fn redacted_unmatched_path(segments: &[&str]) -> String {
    redacted_unmatched_path_for(segments, BEARER_ROUTE_PATTERNS)
}

/// Extract `(subject_id, tenant_id, org_id, actor_type)` from cached
/// extensions, or validate the JWT and cache it.
///
/// The organization is returned as well as the tenant because the notification
/// dispatcher needs it to resolve the effective email configuration — it was
/// already being parsed here for the cache and then thrown away.
fn extract_or_cache_user_info(req: &ServiceRequest) -> Option<(Uuid, Uuid, Uuid, ActorType)> {
    use actix_web::web;
    use axiam_auth::config::AuthConfig;
    use axiam_auth::token::{CachedUserIdentity, validate_access_token};

    // Check cache first.
    if let Some(cached) = req.extensions().get::<Arc<CachedUserIdentity>>() {
        return Some((
            cached.user_id,
            cached.tenant_id,
            cached.org_id,
            actor_type_of(&cached.claims),
        ));
    }

    let config = req.app_data::<web::Data<AuthConfig>>()?;

    // One carrier rule shared with the REST extractors (#751): the
    // `axiam_access` cookie first, then `Authorization: Bearer|DPoP`. A header
    // that is not a token carrier (`Basic`, a proxy credential) does not shadow
    // the cookie, so the row names the same user the extractor admitted.
    //
    // Caching the identity is safe: the signature and expiry are facts about the
    // token, and every reader that admits a request from the cache
    // (`cached_identity` in the REST extractors) enforces the `cnf` sender
    // constraint against that request's own proof; the rate-limit key reads
    // `sender_constrained` and keys such a token on `(ip, principal)`. A request
    // with no proof is still refused there.
    let cookie = req.cookie_0_18(axiam_auth::carrier::ACCESS_COOKIE);
    let authorization = req
        .headers()
        .get("Authorization")
        .and_then(|h| h.to_str().ok());
    let (_, credentials) = axiam_auth::carrier::access_token_carrier(
        cookie.as_ref().map(|c| c.value()),
        authorization,
    )?;
    let credentials = credentials.to_owned();

    let validated = validate_access_token(&credentials, config).ok()?;
    let user_id = Uuid::parse_str(&validated.0.sub).ok()?;
    let tenant_id = Uuid::parse_str(&validated.0.tenant_id).ok()?;
    let org_id = Uuid::parse_str(&validated.0.org_id).ok()?;

    let identity = Arc::new(CachedUserIdentity {
        user_id,
        tenant_id,
        org_id,
        claims: validated,
        // Carried, not re-derived downstream: the extractor that consumes this
        // must enforce the `cnf` sender constraint, which this middleware
        // deliberately does not, and a DPoP proof binds to the token's hash.
        token: credentials,
    });

    let actor_type = actor_type_of(&identity.claims);
    req.extensions_mut().insert(identity);

    Some((user_id, tenant_id, org_id, actor_type))
}

/// Which kind of principal a validated token names, for the audit record.
///
/// Read from the signed `sub_kind` claim. Before S-9 every authenticated entry
/// was recorded as [`ActorType::User`], which was accurate while no management
/// route admitted a machine; once service accounts can write roles,
/// certificates and webhooks, a write they make must be told apart from one a
/// person makes, or the audit trail answers "who did this" wrongly for exactly
/// the automated changes an investigator most needs to separate out.
///
/// An OAuth2 client's `sub` is its `oa_…` client id, not a UUID, so its request
/// is recorded before this is reached as [`ActorType::System`] with a nil
/// actor, as it always was; the arm below says the same thing for the day that
/// stops being true.
fn actor_type_of(claims: &axiam_auth::token::ValidatedClaims) -> ActorType {
    use axiam_auth::token::SubjectKind;
    match claims.0.sub_kind {
        SubjectKind::User => ActorType::User,
        SubjectKind::ServiceAccount => ActorType::ServiceAccount,
        SubjectKind::OAuth2Client => ActorType::System,
    }
}

#[cfg(test)]
mod redaction_tests {
    use super::*;

    /// QR2-4: every `{placeholder}` in the pattern list is a bearer parameter
    /// and has a literal prefix to match when no route matches.
    #[test]
    fn every_bearer_pattern_has_a_prefix_and_one_trailing_placeholder() {
        for pattern in BEARER_ROUTE_PATTERNS {
            let segments: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
            let (last, literals) = segments.split_last().expect("non-empty pattern");
            assert!(
                placeholder_name(last).is_some(),
                "{pattern}: no placeholder"
            );
            assert!(!literals.is_empty(), "{pattern}: no literal prefix");
            assert!(
                literals.iter().all(|s| placeholder_name(s).is_none()),
                "{pattern}: placeholders must come last"
            );
            assert_eq!(bearer_prefix(pattern), literals);
        }
        assert!(bearer_parameter_names().any(|n| n == "token"));
    }

    /// Round 2: the prefixes are folded like the path pieces, so a pattern
    /// written with an upper-case literal still redacts.
    #[test]
    fn mixed_case_pattern_literals_are_still_redacted() {
        let patterns = ["/oauth2/deviceCode/{token}"];
        for path in [
            "/oauth2/deviceCode//H",
            "/oauth2/devicecode//H",
            "/OAUTH2/DEVICECODE//H",
        ] {
            let segments: Vec<&str> = path.split('/').collect();
            let out = redacted_unmatched_path_for(&segments, &patterns);
            assert!(!out.split('/').any(|s| s == "H"), "{path} -> {out}");
            assert!(out.contains(REDACTED_PATH_SEGMENT), "{path} -> {out}");
        }
    }

    #[test]
    fn unmatched_spellings_are_redacted() {
        for path in [
            "/api/v1/account/export/H",
            "/api/v1/account/export//H",
            "/api/v1/account/export///H",
            "/api/v1/account//export/H",
            "/api/v1/account/export/H/",
            "/api/v1/account/export//H/extra",
        ] {
            let out = redacted_path(path, None);
            assert!(!out.contains('H') || out.contains("[redacted]"), "{out}");
            assert!(!out.split('/').any(|s| s == "H"), "{path} -> {out}");
        }
        assert_eq!(redacted_path("/api/v1/users/H", None), "/api/v1/users/H");
    }

    /// #889 review gate: the prefix is matched on the decoded, case-folded
    /// segments, so an encoded or differently-cased spelling of a bearer route
    /// that matches no route still has its handle redacted.
    #[test]
    fn encoded_and_case_folded_spellings_are_redacted() {
        for path in [
            "/api/v1/account/expor%74//H",
            "/api/v1/Account/export//H",
            "/api/v1/ACCOUNT/EXPORT/H",
            "/api/v1/%61ccount/%45xport//H",
            "/api/v1/account//expor%74//H",
            "/api/v1/account/export%2F/H",
            "/api/v1/account%2fexport%2fH",
            "/api/v1/account/export/%48",
            "/api/v1/account/export//%zzH",
            "/api/v1/account/export//H%",
            // Round 2: double encoding and dot segments.
            "/api/v1/account/expor%2574//H",
            "/api/v1/account/%2565xport//H",
            "/api/v1/account%252fexport%252fH",
            "/api/v1/account/./export/H",
            "/api/v1/account/export/./H",
            "/api/v1/account/%2e/export/H",
            "/api/v1/account/%252e/export/H",
            "/api/v1/account/x/../export/H",
            "/api/v1/./account/export/H",
            "/api/v1/account/export/../export/H",
        ] {
            let out = redacted_path(path, None);
            assert!(
                !out.contains('H') && !out.contains("%48"),
                "{path} -> {out}"
            );
            assert!(out.contains(REDACTED_PATH_SEGMENT), "{path} -> {out}");
        }
        assert_eq!(redacted_path("/api/v1/users/H", None), "/api/v1/users/H");
        assert_eq!(
            redacted_path("/api/v1/Users/%48", None),
            "/api/v1/Users/%48"
        );
        assert_eq!(
            redacted_path("/api/v1/users/./%2548", None),
            "/api/v1/users/./%2548"
        );
        // Degenerate input must not panic.
        for path in [
            "",
            "/",
            "..",
            "/../../..",
            "%",
            "%%25%2",
            "/./.",
            "%252e%252e",
        ] {
            let _ = redacted_path(path, None);
        }
    }
}
