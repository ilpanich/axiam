//! RabbitMQ connection management.

use std::sync::Arc;

use lapin::options::{
    BasicQosOptions, ConfirmSelectOptions, ExchangeDeclareOptions, QueueBindOptions,
    QueueDeclareOptions,
};
use lapin::tcp::{OwnedIdentity, OwnedTLSConfig};
use lapin::types::FieldTable;
use lapin::uri::AMQPUri;
use lapin::{Channel, Connection, ConnectionProperties, ExchangeKind};
use tracing::{error, info, warn};

use crate::config::{AmqpConfig, redact_amqp_url};
use crate::error::AmqpError;
use crate::outbound::OutboundTopology;
use axiam_core::outbound::OutboundKind;

/// Read the configured TLS material off disk into lapin's owned TLS config
/// (A6).
///
/// Every read failure is reported with the path and the reason. A broker
/// connection that fails because a mount is missing looks identical to one
/// that fails because the broker is down, unless the error says which — and an
/// operator debugging a cert mount at 3am is exactly who this message is for.
///
/// # No protocol-version floor is set here, and none can be (SEC-106)
///
/// CLAUDE.md's standard is "TLS 1.3 minimum for all external communication",
/// and this connection crosses a service boundary by design. It is **not**
/// pinned to 1.3, and that is a limitation of the dependency rather than a
/// choice: lapin 4.10's only TLS-carrying entry point is
/// `Connection::connect_with_config(uri, props, OwnedTLSConfig, runtime)`, and
/// `OwnedTLSConfig` (`tcp-stream 0.34`) has exactly two fields — `identity`
/// and `cert_chain`. There is no seam for a rustls `ClientConfig`, so a client
/// -side floor would mean reimplementing `AMQPUriTcpExt::connect_with_config`
/// against `tcp_stream::TcpStream::into_rustls` and owning lapin's handshake
/// sequencing. rustls 0.23's default version set is TLS 1.2 + 1.3, so a broker
/// offering only 1.2 is currently accepted.
///
/// **Enforce the floor on the broker**, which is where it is enforceable for
/// this link and where it also covers every other AMQP client:
///
/// ```erlang
/// %% rabbitmq.conf / advanced.config
/// ssl_options.versions.1 = tlsv1.3
/// ```
///
/// `docs/deployment/README.md` states this as a MUST-level deployment
/// requirement. Revisit here if lapin gains a connector hook.
fn build_tls_config(config: &AmqpConfig) -> Result<OwnedTLSConfig, AmqpError> {
    let cert_chain = match &config.tls.ca_cert_path {
        Some(path) => Some(std::fs::read_to_string(path).map_err(|e| {
            AmqpError::Config(format!(
                "AMQP TLS: cannot read CA bundle at {path:?}: {e}. The broker certificate \
                 cannot be verified without it; connecting insecurely is not an option."
            ))
        })?),
        // System roots. Correct for a publicly-issued broker certificate, and
        // the reason a CA bundle is optional rather than required.
        None => None,
    };

    let identity = match (&config.tls.client_cert_path, &config.tls.client_key_path) {
        (Some(cert_path), Some(key_path)) => {
            let pem = std::fs::read(cert_path).map_err(|e| {
                AmqpError::Config(format!(
                    "AMQP TLS: cannot read client certificate at {cert_path:?}: {e}"
                ))
            })?;
            let key = std::fs::read(key_path).map_err(|e| {
                AmqpError::Config(format!(
                    "AMQP TLS: cannot read client key at {key_path:?}: {e}"
                ))
            })?;
            Some(OwnedIdentity::PKCS8 { pem, key })
        }
        // The mismatched cases are rejected by `AmqpTlsConfig::validate`,
        // which `validate_transport_security` runs before we get here.
        _ => None,
    };

    Ok(OwnedTLSConfig {
        identity,
        cert_chain,
    })
}

/// Install the process-level rustls [`CryptoProvider`] the `amqps://`
/// handshake resolves, if nothing has installed one yet (A6 / REQ-15 AC-1).
///
/// # Why a library does this at all
///
/// rustls 0.23 refuses to pick a default provider when a process links more
/// than one, and this workspace links two: `aws-lc-rs` (the TLS provider since
/// PQ-KEX) and `ring` (transitively — reqwest 0.12's `rustls-tls`). Any code
/// that resolves the *default* provider then panics with "Could not automatically determine the
/// process-level CryptoProvider from Rustls crate features".
///
/// `axiam-server`'s `main()` already installs a default for exactly this reason,
/// and until A6 that was enough, because the only rustls consumers were
/// server-side listeners inside that binary. The `amqps://` client is not:
/// lapin reaches rustls through `tcp-stream` → `rustls-connector` →
/// `ClientConfig::builder()`, which resolves the process default. So every
/// process that dials AXIAM's broker without being `axiam-server` — every
/// integration-test binary, and any downstream embedder of this crate — hit
/// the panic.
///
/// # Why the failure was a hang rather than a crash
///
/// The panic happens on lapin's `lapin-io-loop` thread, not on the caller's
/// task. The caller is awaiting a future that thread was going to resolve, and
/// once it is gone nothing ever does: `Connection::connect_with_config` stays
/// pending forever, [`AmqpManager::connect_with_retry`]'s budget never fires
/// because there is no error to retry, and the process produces one panic line
/// on a thread nobody is reading and then silence. In CI that is a job killed
/// at its step timeout with no failing assertion to point at; the
/// `connect_timeout_ms` bound in [`AmqpManager::connect`] exists so that shape
/// of fault is at least reported, whatever causes it next time.
///
/// The provider is `axiam_core::tls::outbound_crypto_provider()` with its
/// default order — the one `axiam-server` installs too, unless
/// `AXIAM__OUTBOUND_TLS__PREFER_STRONGEST_KEX` changes the order — so the broker link offers
/// the hybrid `X25519MLKEM768` group first and falls back to X25519 (PQ-KEX).
/// Idempotent — `false` means someone (usually that `main()`) got there first,
/// which is the intended outcome and not a problem.
fn ensure_crypto_provider() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        if !axiam_core::tls::install_process_default() {
            tracing::debug!("rustls default CryptoProvider was already installed");
        }
    });
}

/// The `ConnectionProperties` every AXIAM AMQP connection is dialled with.
///
/// # Why `enable_auto_recover` rather than `default()`
///
/// Every long-lived consumer in `axiam-server` is supervised by the same shape
/// of loop: on failure, call [`AmqpManager::create_channel`] on the shared
/// manager and start again. The cache-invalidation consumer (§4.2), the
/// webhook consumer (CORR-03) and the X1 reactor transport's reply session all
/// do exactly this, and every one of them rebuilds a **channel** on an
/// existing **connection**.
///
/// That is the right recovery for the failure those loops were written for — a
/// channel-level exception closes one channel and leaves the connection up. It
/// does nothing at all for a broker restart. Under
/// `ConnectionProperties::default()` lapin does **not** reconnect (auto
/// recovery is off) and its TCP reconnect backoff is *zero retries*, so the
/// `Connection` stays dead, `create_channel` fails forever, and every
/// supervisor in the process spins until someone restarts it. Measured, not
/// argued: `tests/amqp_recovery_test.rs` polled a shared manager for 60 s
/// after a `docker restart` and it never became usable again.
///
/// The symptom that produces is the expensive kind, because the server keeps
/// serving. HTTP stays up, the decision cache goes permanently UNTRUSTED,
/// webhooks stop, and — since R2.4 — the reactor transport reports itself down
/// forever, which makes every `fail_closed` registration deny every login for
/// its tenant. Nothing in that picture points at the broker having bounced
/// hours earlier.
///
/// `enable_auto_recover` makes the IO loop reconnect transparently and replay
/// the exchange/queue/binding/consumer topology on the new connection, and
/// raises the TCP backoff to 16 attempts. The existing supervisors are
/// unaffected and still correct: they keep handling channel-level faults, and
/// they now do so on a connection that can actually come back.
///
/// Recovery applies to *recoverable* errors only — a deliberate
/// client-side `Connection::close` is still final, which is what
/// `reactor_containerized_test.rs`'s teardown test relies on.
fn connection_properties() -> ConnectionProperties {
    ConnectionProperties::default().enable_auto_recover()
}

/// Well-known queue names used by AXIAM.
pub mod queues {
    /// Inbound async authorization check requests.
    pub const AUTHZ_REQUEST: &str = "axiam.authz.request";
    /// Outbound authorization decision responses.
    pub const AUTHZ_RESPONSE: &str = "axiam.authz.response";
    /// Dead-letter queue for [`AUTHZ_REQUEST`] poison messages (CQ-B05).
    pub const AUTHZ_REQUEST_DLQ: &str = "axiam.authz.request.dlq";
    /// Inbound audit events from external services.
    pub const AUDIT_EVENTS: &str = "axiam.audit.events";
    /// Dead-letter queue for [`AUDIT_EVENTS`] poison messages (CQ-B05).
    pub const AUDIT_EVENTS_DLQ: &str = "axiam.audit.events.dlq";
    /// Outbound real-time event notifications.
    pub const NOTIFICATIONS: &str = "axiam.notifications";
    /// Outbound async mail delivery queue (D-14).
    ///
    /// The broker drops what the consumer rejects: see [`MAIL_OUTBOUND_DLQ`].
    pub const MAIL_OUTBOUND: &str = "axiam.mail.outbound";
    /// Stays empty: no exchange leads to it, on purpose. See
    /// [`AmqpManager::declare_queues`](super::AmqpManager::declare_queues).
    pub const MAIL_OUTBOUND_DLQ: &str = "axiam.mail.outbound.dlq";
    /// Where mail waits that the consumer cannot take yet, because its tenant
    /// already has enough in hand (V-01, T-582). No consumer: a message expires
    /// after [`MAIL_DEFER_TTL_MS`](super::MAIL_DEFER_TTL_MS) and goes back to
    /// [`MAIL_OUTBOUND`].
    pub const MAIL_OUTBOUND_DEFERRED: &str = "axiam.mail.outbound.deferred";
    /// Primary webhook delivery queue (CORR-03/D-07).
    ///
    /// A terminal nack (requeue=false, attempts exhausted) dead-letters to
    /// [`WEBHOOK_DLQ`]. Declared and consumed via [`AmqpManager::declare_webhook_topology`].
    pub const WEBHOOK: &str = "axiam.webhook";
    /// Webhook retry-delay queue (CORR-03/D-07). No consumer is ever
    /// attached to this queue — a message published here with a per-message
    /// TTL (`x-message-ttl`/`BasicProperties::with_expiration`) dead-letters
    /// back to [`WEBHOOK`] via the default exchange once the TTL expires,
    /// giving RabbitMQ-native delayed retry without an in-process sleep
    /// tying up a consumer slot (D-07/Pitfall 5).
    pub const WEBHOOK_RETRY: &str = "axiam.webhook.retry";
    /// Terminal dead-letter queue for exhausted webhook deliveries
    /// (CORR-03/D-07). Messages here are real and replayable — not silently
    /// dropped (see the DLX-wiring note on [`WEBHOOK`]/[`WEBHOOK_RETRY`]).
    pub const WEBHOOK_DLQ: &str = "axiam.webhook.dlq";
}

/// Well-known exchange names used by AXIAM.
pub mod exchanges {
    /// **Fanout** exchange carrying cross-replica authorization
    /// decision-cache invalidations (§4.2).
    ///
    /// Fanout, not a work queue: every replica binds its **own** exclusive
    /// auto-delete queue (`<this>.<replica_uuid>`) so every replica receives
    /// every invalidation. A shared queue would deliver each message to
    /// exactly one consumer and leave the rest serving stale allows. See
    /// [`crate::cache_invalidation`].
    pub const AUTHZ_CACHE_INVALIDATE: &str = "axiam.authz.cache.invalidate";

    /// **Fanout** exchange telling every replica to re-read its mTLS trust
    /// anchors from the database (H-140). Each replica binds its own exclusive
    /// queue, as above. Its own exchange, not the one above: a replica of an
    /// earlier release never sees the message, and this one does not depend on
    /// the decision-cache broadcast being on. See
    /// [`crate::trust_anchor_reload`].
    pub const MTLS_TRUST_ANCHORS_RELOAD: &str = "axiam.mtls.trust_anchors.reload";
}

/// Queues declared via the plain durable loop (no special arguments).
///
/// These are declared first so that the DLQ targets already exist when the
/// primary queues with `x-dead-letter-exchange` are declared below.
const ALL_QUEUES: &[&str] = &[
    queues::AUTHZ_RESPONSE,
    queues::NOTIFICATIONS,
    // DLQs are plain-durable (no DLQ args of their own).
    queues::AUDIT_EVENTS_DLQ,
    queues::AUTHZ_REQUEST_DLQ,
    queues::MAIL_OUTBOUND_DLQ,
    // Primary queues with DLX are declared separately below.
];

// Declarations on a given channel, so that a queue deleted at run time is
// declared again with exactly the arguments it got at boot (another set would be
// refused with `PRECONDITION_FAILED` wherever the queue still exists).

async fn declare_durable(
    channel: &Channel,
    queue: &str,
    arguments: FieldTable,
) -> Result<(), AmqpError> {
    let options = QueueDeclareOptions {
        durable: true,
        ..QueueDeclareOptions::default()
    };
    channel
        .queue_declare(queue.into(), options, arguments)
        .await
        .map(|_| ())
        .map_err(AmqpError::Declaration)
}

fn dead_letter_args(dlq: &str) -> FieldTable {
    let mut args = FieldTable::default();
    args.insert(
        "x-dead-letter-exchange".into(),
        lapin::types::AMQPValue::LongString(dlq.into()),
    );
    args
}

/// A queue and the arguments it is declared with.
pub(crate) type QueueDeclaration = (String, FieldTable);

/// [`queues::AUTHZ_RESPONSE`], the shared response queue.
pub(crate) fn response_queue() -> Vec<QueueDeclaration> {
    vec![(queues::AUTHZ_RESPONSE.to_owned(), FieldTable::default())]
}

/// How long a deferred mail stays on [`queues::MAIL_OUTBOUND_DEFERRED`].
pub const MAIL_DEFER_TTL_MS: u32 = 5_000;

/// The TTL, and the way back to the mail queue through the default exchange.
fn mail_deferred_args() -> FieldTable {
    let mut args = FieldTable::default();
    args.insert(
        "x-message-ttl".into(),
        lapin::types::AMQPValue::LongUInt(MAIL_DEFER_TTL_MS),
    );
    args.insert(
        "x-dead-letter-exchange".into(),
        lapin::types::AMQPValue::LongString("".into()),
    );
    args.insert(
        "x-dead-letter-routing-key".into(),
        lapin::types::AMQPValue::LongString(queues::MAIL_OUTBOUND.into()),
    );
    args
}

/// [`queues::MAIL_OUTBOUND`], its dead-letter queue and its deferral queue.
pub(crate) fn mail_queues() -> Vec<QueueDeclaration> {
    let dlq = queues::MAIL_OUTBOUND_DLQ;
    vec![
        (dlq.to_owned(), FieldTable::default()),
        (queues::MAIL_OUTBOUND.to_owned(), dead_letter_args(dlq)),
        (
            queues::MAIL_OUTBOUND_DEFERRED.to_owned(),
            mail_deferred_args(),
        ),
    ]
}

/// The three queues of `kind`, in [`OutboundTopology::queue_specs`] order.
pub(crate) fn outbound_queues(kind: OutboundKind) -> Vec<QueueDeclaration> {
    OutboundTopology::for_kind(kind)
        .queue_specs()
        .map(|spec| (spec.name.clone(), spec.arguments()))
        .into()
}

/// [`outbound_queues`] at start, where a refusal is final.
async fn declare_outbound_queues(channel: &Channel, kind: OutboundKind) -> Result<(), AmqpError> {
    for spec in OutboundTopology::for_kind(kind).queue_specs() {
        declare_durable(channel, &spec.name, spec.arguments()).await?;
        info!(
            %kind,
            queue = %spec.name,
            dead_letter_routing_key = spec.dead_letter_routing_key.as_deref().unwrap_or("-"),
            "Declared outbound queue"
        );
    }
    Ok(())
}

/// Run `work` to its end, also if the caller stops waiting for it.
///
/// A channel whose request is still unanswered cannot be closed: if the
/// connection is lost meanwhile, lapin opens the channel again and keeps it.
pub(crate) async fn to_the_end<T: Send + 'static>(
    work: impl Future<Output = Result<T, AmqpError>> + Send + 'static,
) -> Result<T, AmqpError> {
    tokio::spawn(work)
        .await
        .unwrap_or_else(|e| Err(AmqpError::Publish(e.to_string())))
}

/// A channel that is closed when this is dropped.
///
/// lapin closes a dropped channel only while it is connected. One that is
/// dropped while the connection is being restored would be opened again and
/// stay, until no channel number is left; that one is dropped afterwards.
pub(crate) struct TemporaryChannel(Option<Channel>);

impl TemporaryChannel {
    /// The channel, no longer temporary.
    pub(crate) fn keep(mut self) -> Channel {
        self.0.take().expect("only `keep` and `drop` take it")
    }
}

impl From<Channel> for TemporaryChannel {
    fn from(channel: Channel) -> Self {
        Self(Some(channel))
    }
}

impl std::ops::Deref for TemporaryChannel {
    type Target = Channel;

    fn deref(&self) -> &Channel {
        self.0.as_ref().expect("only `keep` and `drop` take it")
    }
}

impl Drop for TemporaryChannel {
    fn drop(&mut self) {
        const LOOK_AGAIN: std::time::Duration = std::time::Duration::from_millis(500);
        if let Some(channel) = self.0.take()
            && channel.status().reconnecting()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move {
                while channel.status().reconnecting() {
                    tokio::time::sleep(LOOK_AGAIN).await;
                }
            });
        }
    }
}

/// Manages a RabbitMQ connection and channel.
pub struct AmqpManager {
    connection: Connection,
    channel: Channel,
    prefetch_count: u16,
    /// How long one dial of lapin may take.
    dial_timeout: std::time::Duration,
}

impl AmqpManager {
    /// Establish a connection to RabbitMQ and create a channel.
    ///
    /// # Transport security (A6)
    ///
    /// AMQP is TLS-only, and the posture is enforced **before** any socket is
    /// opened ([`AmqpConfig::validate_transport_security`]): any scheme but
    /// `amqps://`, or half a client identity, fails here rather than at connect
    /// time with a lapin error nobody can act on.
    ///
    /// There is exactly one connect path below, and that is deliberate. While
    /// there were two, the plaintext one was reachable from configuration —
    /// which is how four of this project's own stacks came to use it. An
    /// `amqps://` URL whose CA bundle is missing, whose certificate is expired,
    /// or whose hostname does not match returns an error; there is no longer a
    /// second path for it to fall back to even in principle.
    pub async fn connect(config: &AmqpConfig) -> Result<Self, AmqpError> {
        config
            .validate_transport_security()
            .map_err(|e| AmqpError::Config(e.to_string()))?;

        info!(tls = true, "Connecting to RabbitMQ");

        // Before anything touches rustls — see `ensure_crypto_provider`.
        ensure_crypto_provider();

        let tls_config = build_tls_config(config)?;
        // `connect_with_config` is the only entry point that takes TLS
        // material, and it also requires an explicit runtime — so resolve
        // the same default runtime `Connection::connect` would have picked
        // rather than introducing a second runtime story.
        let runtime = lapin::runtime::default_runtime().map_err(AmqpError::Connection)?;
        let mut uri: AMQPUri = (config.url.parse())
            .map_err(|e: String| AmqpError::Connection(std::io::Error::other(e).into()))?;
        // lapin's own dials after a lost connection are bounded by this only.
        let dial_timeout_ms = *uri
            .query
            .connection_timeout
            .get_or_insert(config.connect_timeout_ms);
        // Bounded, because lapin's is not: see `AmqpConfig::connect_timeout_ms`
        // for what an unbounded dial costs.
        let connection = tokio::time::timeout(
            std::time::Duration::from_millis(config.connect_timeout_ms),
            Connection::connect_uri_with_config(uri, connection_properties(), tls_config, runtime),
        )
        .await
        .map_err(|_| AmqpError::ConnectTimeout {
            url: redact_amqp_url(&config.url),
            timeout_ms: config.connect_timeout_ms,
        })?
        .map_err(AmqpError::Connection)?;

        let channel = connection
            .create_channel()
            .await
            .map_err(AmqpError::Channel)?;

        channel
            .basic_qos(config.prefetch_count, BasicQosOptions::default())
            .await
            .map_err(AmqpError::Channel)?;

        info!("Successfully connected to RabbitMQ");

        Ok(Self {
            connection,
            channel,
            prefetch_count: config.prefetch_count,
            dial_timeout: std::time::Duration::from_millis(dial_timeout_ms),
        })
    }

    /// Calls `dead`, once and on a thread of its own, when the AMQP client
    /// library no longer answers: nothing reports that, and nothing but a new
    /// process repairs it. See [`crate::watchdog`].
    pub fn watch_library(
        self: &Arc<Self>,
        dead: impl FnOnce() + Send + 'static,
    ) -> std::io::Result<()> {
        crate::watchdog::spawn(self, self.dial_timeout, dead)
    }

    /// Connect with automatic retry on failure.
    ///
    /// Always attempts at least once. `max_retries` controls how many
    /// additional attempts are made after the first failure.
    pub async fn connect_with_retry(config: &AmqpConfig) -> Result<Self, AmqpError> {
        let total_attempts = config.max_retries.saturating_add(1);
        for attempt in 1..=total_attempts {
            match Self::connect(config).await {
                Ok(manager) => return Ok(manager),
                // A6: a configuration fault is not a transient one. Retrying a
                // missing CA mount or a plaintext `amqp://` URL
                // `max_retries` times only delays the same error by
                // `max_retries × reconnect_delay_ms` and buries the actionable
                // message under identical warnings.
                Err(e @ AmqpError::Config(_)) => {
                    tracing::error!(error = %e, "RabbitMQ connection refused before dialling");
                    return Err(e);
                }
                Err(e) => {
                    if attempt == total_attempts {
                        // A timeout carries no lapin error to wrap — there is
                        // none, which is exactly what it reports — so it is
                        // returned as itself rather than flattened into
                        // `MaxRetriesExhausted`, whose message would then have
                        // to invent a cause.
                        if let AmqpError::ConnectTimeout { .. } = e {
                            tracing::error!(
                                error = %e,
                                attempts = total_attempts,
                                "Failed to connect to RabbitMQ after all retries"
                            );
                            return Err(e);
                        }
                        let lapin_err = e.into_lapin_error();
                        tracing::error!(
                            error = %lapin_err,
                            attempts = total_attempts,
                            "Failed to connect to RabbitMQ after all retries"
                        );
                        return Err(AmqpError::MaxRetriesExhausted(lapin_err));
                    }
                    warn!(
                        error = %e,
                        attempt,
                        max_retries = config.max_retries,
                        delay_ms = config.reconnect_delay_ms,
                        "RabbitMQ connection failed, retrying"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(config.reconnect_delay_ms))
                        .await;
                }
            }
        }
        unreachable!("loop always returns")
    }

    /// Declare all AXIAM queues as durable.
    ///
    /// DLQ queues are declared first (plain durable, no DLQ args of their own),
    /// then the primary queues with `x-dead-letter-exchange`, then the exchanges
    /// that argument names.
    ///
    /// What a consumer rejects:
    /// - `AUDIT_EVENTS`  → `AUDIT_EVENTS_DLQ`   (CQ-B05 / REQ-14 AC-5)
    /// - `AUTHZ_REQUEST` → `AUTHZ_REQUEST_DLQ`   (CQ-B05 / REQ-14 AC-5)
    /// - `MAIL_OUTBOUND` → dropped by the broker. Its argument names an exchange
    ///   that does not exist, on purpose: a failed mail holds an address and
    ///   often a link that still works. The audit log has the failure.
    pub async fn declare_queues(&self) -> Result<(), AmqpError> {
        // Declare plain-durable queues (DLQs and non-primary queues) first.
        for queue in ALL_QUEUES {
            declare_durable(&self.channel, queue, FieldTable::default()).await?;
            info!(queue, "Declared queue");
        }

        // Then the primary queues with dead-letter routing (CQ-B05, D-14).
        for (queue, dlq) in [
            (queues::AUDIT_EVENTS, queues::AUDIT_EVENTS_DLQ),
            (queues::AUTHZ_REQUEST, queues::AUTHZ_REQUEST_DLQ),
            (queues::MAIL_OUTBOUND, queues::MAIL_OUTBOUND_DLQ),
        ] {
            declare_durable(&self.channel, queue, dead_letter_args(dlq)).await?;
            info!(queue, "Declared queue (with dead-letter routing)");
        }
        let deferred = queues::MAIL_OUTBOUND_DEFERRED;
        declare_durable(&self.channel, deferred, mail_deferred_args()).await?;
        info!(queue = deferred, "Declared queue (deferred mail)");

        // Not a condition for the start: releases before 1.9 did without.
        for dlq in [queues::AUDIT_EVENTS_DLQ, queues::AUTHZ_REQUEST_DLQ] {
            if let Err(e) = self.bind_dead_letter_queue(dlq).await {
                error!(
                    exchange = dlq,
                    error = %e,
                    "Refused messages will be DROPPED, not kept in the dead-letter queue: its \
                     exchange could not be declared or bound. The broker account needs the \
                     rights `configure`, `write` and `read` on this name, and no other \
                     exchange may have it"
                );
            }
        }

        Ok(())
    }

    /// Declare the exchange `dlq` and bind the queue of that name to it.
    ///
    /// `x-dead-letter-exchange` of the primary queue holds the queue's name, and
    /// the argument of a queue that exists cannot change; so an exchange gets
    /// that name. On a channel of its own, which a refusal closes.
    async fn bind_dead_letter_queue(&self, dlq: &str) -> Result<(), AmqpError> {
        let channel = TemporaryChannel::from(self.create_channel().await?);
        let options = ExchangeDeclareOptions {
            durable: true,
            ..ExchangeDeclareOptions::default()
        };
        // Fanout: a dead letter keeps the routing key it was published with.
        channel
            .exchange_declare(
                dlq.into(),
                ExchangeKind::Fanout,
                options,
                FieldTable::default(),
            )
            .await
            .map_err(AmqpError::Declaration)?;
        channel
            .queue_bind(
                dlq.into(),
                dlq.into(),
                "".into(),
                QueueBindOptions::default(),
                FieldTable::default(),
            )
            .await
            .map_err(AmqpError::Declaration)
    }

    /// Declare the durable outbound-dispatcher topology for `kind`: a primary
    /// queue, a retry-delay queue and a terminal DLQ (CORR-03/D-07, generalised
    /// per kind by D-36).
    ///
    /// Names and arguments come from [`OutboundTopology::for_kind`]; for
    /// [`OutboundKind::Webhook`] they are exactly the queues and arguments that
    /// existed before the extraction (`axiam.webhook`, `.retry`, `.dlq`). Each
    /// further kind gets a disjoint sibling trio from this same function.
    ///
    /// **DLX form (Pitfall 4):** this topology uses the default (nameless, `""`)
    /// exchange plus an explicit `x-dead-letter-routing-key` for both
    /// dead-letter hops, so it needs no exchange of its own, unlike the queues
    /// of [`Self::declare_queues`].
    ///
    /// Declaration order (the dead-letter target first, same discipline as
    /// [`Self::declare_queues`]'s `ALL_QUEUES` convention):
    /// 1. the DLQ: terminal, plain durable, no DLX of its own.
    /// 2. the primary: a terminal nack (`requeue=false`, attempts exhausted per
    ///    the kind's `AXIAM__<SLUG>__MAX_ATTEMPTS`) dead-letters to the DLQ.
    /// 3. the retry queue: no consumer ever attached; a message published here
    ///    with a per-message TTL dead-letters back to the primary once the TTL
    ///    expires, so RabbitMQ (not an in-process `tokio::time::sleep`)
    ///    schedules the delay (D-07/Pitfall 5).
    pub async fn declare_outbound_topology(&self, kind: OutboundKind) -> Result<(), AmqpError> {
        declare_outbound_queues(&self.channel, kind).await
    }

    /// Declare the durable webhook AMQP topology (primary + retry + DLQ,
    /// CORR-03/D-07). Equivalent to
    /// `declare_outbound_topology(OutboundKind::Webhook)`; kept under its
    /// original name so the existing call sites and tests are unchanged.
    pub async fn declare_webhook_topology(&self) -> Result<(), AmqpError> {
        self.declare_outbound_topology(OutboundKind::Webhook).await
    }

    /// Returns a reference to the underlying AMQP channel.
    pub fn channel(&self) -> &Channel {
        &self.channel
    }

    /// Create a new channel on the existing connection with QoS applied.
    pub async fn create_channel(&self) -> Result<Channel, AmqpError> {
        let channel: TemporaryChannel = self
            .connection
            .create_channel()
            .await
            .map_err(AmqpError::Channel)?
            .into();
        channel
            .basic_qos(self.prefetch_count, BasicQosOptions::default())
            .await
            .map_err(AmqpError::Channel)?;
        Ok(channel.keep())
    }

    /// Create a new channel with QoS and publisher confirms enabled.
    ///
    /// Use this for channels that will publish messages and need broker
    /// acknowledgement (`Confirmation::Ack`/`Nack` instead of `NotRequested`).
    pub async fn create_publisher_channel(&self) -> Result<Channel, AmqpError> {
        let channel = TemporaryChannel::from(self.create_channel().await?);
        channel
            .confirm_select(ConfirmSelectOptions::default())
            .await
            .map_err(AmqpError::Channel)?;
        Ok(channel.keep())
    }

    /// Declare queues that are gone, with the arguments they had.
    ///
    /// Each on a channel of its own: the broker closes the channel of a refused
    /// declaration, and one refusal must not keep the other queues away. A
    /// refusal is logged; whether a queue is there is what the next publish or
    /// consume tells.
    pub(crate) async fn restore_queues(self: &Arc<Self>, queues: Vec<QueueDeclaration>) {
        for (queue, arguments) in queues {
            let (amqp, name) = (Arc::clone(self), queue.clone());
            let restored = to_the_end(async move {
                let channel = TemporaryChannel::from(amqp.create_channel().await?);
                declare_durable(&channel, &name, arguments).await
            });
            if let Err(e) = restored.await {
                warn!(%queue, error = %e, "Could not declare the queue again");
            }
        }
    }

    /// Whether the broker has `queue`. Needs no right to declare it; `false`
    /// also if the broker cannot be asked.
    pub(crate) async fn has_queue(self: &Arc<Self>, queue: &str) -> bool {
        let (amqp, queue) = (Arc::clone(self), queue.to_owned());
        to_the_end(async move {
            let channel = TemporaryChannel::from(amqp.create_channel().await?);
            let look = QueueDeclareOptions {
                passive: true,
                ..QueueDeclareOptions::default()
            };
            channel
                .queue_declare(queue.into(), look, FieldTable::default())
                .await
                .map_err(AmqpError::Declaration)
        })
        .await
        .is_ok()
    }

    /// Returns a reference to the underlying AMQP connection.
    pub fn connection(&self) -> &Connection {
        &self.connection
    }
}

/// Lets [`crate::cache_invalidation::CacheInvalidationPublisher`] reopen its
/// channel after a channel-level exception (§13.4 observation 2) instead of
/// holding one channel for the process lifetime.
impl crate::cache_invalidation::PublisherChannelFactory for AmqpManager {
    fn open<'a>(
        &'a self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Channel, AmqpError>> + Send + 'a>>
    {
        Box::pin(self.create_publisher_channel())
    }
}
