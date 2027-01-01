//! Cross-replica authorization **decision-cache invalidation** over RabbitMQ
//! (§4.2 — closes the multi-replica stale-allow residual / threat-model
//! `T-88`).
//!
//! The `axiam-authz` decision cache invalidates process-locally. On a replica
//! that did not handle the mutation, a revoked grant could stay `Allow` until
//! its entry TTL-expired (default 5 s). This module is the transport that
//! makes an invalidation reach **every** replica, built on the AMQP
//! infrastructure and the §8 signed-message scheme this crate already has,
//! rather than a parallel mechanism.
//!
//! # 1. Fan-out, not a work queue — the decision everything else rests on
//!
//! Invalidation must reach *every* replica. A work queue (many consumers on
//! one shared queue) delivers each message to exactly **one** consumer, so all
//! but one replica would stay stale — worse than no channel at all, because
//! operators would believe the gap was closed. The topology is therefore:
//!
//! ```text
//!                       ┌──────────────────────────────────────────┐
//!   mutation on         │ exchange axiam.authz.cache.invalidate     │
//!   replica A  ────────▶│ type: FANOUT, durable                     │
//!                       └───┬──────────────┬───────────────┬────────┘
//!                           │              │               │
//!            queue …invalidate.<A>   …invalidate.<B>  …invalidate.<C>
//!            exclusive, auto-delete, non-durable, one per replica
//!                           │              │               │
//!                     (self-echo:      apply to        apply to
//!                      no-op)          B's cache       C's cache
//! ```
//!
//! Every replica declares **its own** queue, named after its process-unique
//! replica id, and binds it to the fanout exchange. `exclusive` means no other
//! connection can steal from it; `auto_delete` means it disappears with the
//! replica rather than accumulating messages for a pod that will never return.
//! Nothing is durable on the queue side and messages are published transient:
//! a replica that was down has an **empty** cache when it comes back, so
//! invalidations it missed are meaningless to it.
//!
//! # 2. What happens when AMQP is unavailable — the crux
//!
//! Hard-failing every authorization check when the broker is down would be a
//! catastrophic availability regression; silently continuing to serve a cache
//! that can no longer be invalidated is the security hole this exists to
//! close. The two sides are resolved **differently**, because their failures
//! mean different things:
//!
//! * **Publish side → fail the mutation.** [`CacheInvalidationPublisher`]
//!   publishes with publisher confirms and returns `Err` unless the broker
//!   acked. `AuthorizationEngine::invalidate_*` propagates that, and the REST
//!   mutation handler returns **503**. The operator asked for a revocation;
//!   the database write is durable but the fan-out did not happen, and saying
//!   "done" would be a lie. The local cache is always invalidated *before* the
//!   publish is attempted, so the failure never leaves the mutating replica
//!   itself stale, and every one of these mutations is idempotent in the
//!   narrowing direction, so a retry is safe.
//! * **Consume side → stop trusting the local cache.** When a replica's
//!   consumer is not subscribed (startup, subscribe failure, stream end, task
//!   cancellation) or the broker connection was lost under it, it calls `DecisionCache::set_trusted(false)`: the cache is
//!   flushed and every check falls back to full database evaluation — correct,
//!   just slower — instead of serving allows it can no longer invalidate.
//!   Availability is preserved; only throughput degrades. The transition is
//!   logged at ERROR and counted in `DecisionCacheStats::bypassed`, so the
//!   degraded mode is loud rather than silent.
//!
//! **A subscription does not outlive its connection.** lapin restores a lost
//! connection, and on it the queue, the binding and the consumer, without
//! telling the consumer. The queue is a new one all the same: what was sent to
//! the others in between is lost. [`ConnectionWatch`] notices the loss, however
//! short; the consumer then ends, its channel is closed, and a new subscription
//! starts from an empty cache.
//!
//! **No inbound message can revoke trust.** Otherwise one message now and then,
//! from whoever may publish to the exchange, would keep every replica's cache
//! off. What a message says is never worth more than the entries it empties:
//!
//! * **Signed but stale** → applied. It can only empty, and refusing it would
//!   leave a revoked allow in the cache of every replica whose clock differs
//!   from the sender's (#1176). Its nonce is kept for one freshness window more,
//!   so that a captured message empties its tenant at most once in each.
//! * **Not verifiable** → the cache empties itself (`Doubt`). It may be a
//!   genuine revocation from a replica with another signing key, and nothing
//!   tells which entries it meant. At once for the first message, then at most
//!   once in [`EMPTY_AT_MOST_EVERY`]: no revocation is hidden for longer than
//!   that, and a flood shortens the life of cached decisions to it, no further.
//!
//! Both are logged as alerts, at most once a minute each.
//!
//! ## 2a. Binding liveness — the heartbeat (§13.4 observation 1)
//!
//! Consumer liveness alone is not sufficient evidence, and this was a real gap.
//! A party with broker **configure** rights can `queue.unbind` a replica's queue
//! from the fanout exchange. Nothing visibly breaks: the consumer stays
//! subscribed to a queue nothing routes to any more, so trust stays `true` and
//! the replica keeps serving cached allows it will never be told to invalidate.
//! The publisher cannot see it either — `mandatory` is off, so the broker acks
//! an unroutable message. Invalidations are silently suppressed, bounded only by
//! `decision_cache_ttl_secs`.
//!
//! Each replica therefore publishes a **self-addressed heartbeat** on an
//! interval ([`build_signed_heartbeat`]) and watches for its own to come back.
//! That round trip is the smallest thing that actually exercises the property in
//! question — publish → exchange → binding → queue → consumer — so an unbound
//! queue breaks it immediately. After
//! [`HEARTBEAT_MISS_THRESHOLD`] consecutive missed intervals, the watchdog calls
//! `set_trusted(false)` ([`InvalidationLiveness`]) and the consumer subscribes
//! again, which also declares the binding again.
//!
//! Three properties make this safe rather than a new lever:
//!
//! * **The watchdog can only revoke, never grant.** Only the consumer grants
//!   trust, and only on a new subscription ([`TrustGate`]). After a silence the
//!   subscription alone is not enough: a heartbeat must have come back over it
//!   as well. Otherwise a binding that does not work would have trust granted
//!   and revoked in turns.
//! * **Only our OWN heartbeat counts.** Another replica's heartbeat proves that
//!   replica can publish, which says nothing about *our* binding.
//! * **Heartbeats never touch the cache and never enter the nonce guard.** They
//!   are separated out before any [`InvalidationEvent`] is constructed, so a
//!   heartbeat has no path to `apply`; and since they arrive on a fixed interval
//!   from every replica, letting them consume the bounded nonce-guard capacity
//!   would evict real invalidation nonces and weaken replay protection.
//!
//! * **A replayed heartbeat does not count** (§15.2). Bypassing the nonce guard
//!   left a narrow path: a party with broker rights who captured one signed
//!   heartbeat could replay it inside the freshness window to keep this
//!   replica's watchdog satisfied while its queue was unbound. Acceptance is
//!   therefore bound to nonces *this* replica published and has not yet seen
//!   back ([`InvalidationLiveness::record_sent_heartbeat`]), which closes the
//!   replay without spending the shared guard's bounded capacity.
//!
//! Heartbeats **cannot be disabled** while broadcast is on. An earlier revision
//! accepted an interval of `0` as "off", which meant this whole mitigation could
//! be removed with one environment variable and only a warning — leaving the TTL
//! as the sole bound, which is the state it exists to escape. The TTL is itself
//! now clamped (`MAX_DECISION_CACHE_TTL_SECS`), so neither half of the bound is
//! operator-removable.
//!
//! # 3. Authenticity
//!
//! An invalidation is a control-plane instruction, so it is signed
//! ([`CacheInvalidationMessage`]) with a key only the server can derive
//! ([`CACHE_INVALIDATION_PURPOSE`]), and carries `key_version >= 2`, a
//! per-message `nonce` and an `issued_at`. The subkey a tenant's own producers
//! hold does not sign one (H-035). Broker ACLs are not the only thing standing
//! between an attacker with publish rights and everyone's cache.
//!
//! The nonce is deduplicated **per replica, in memory** ([`NonceGuard`]) — see
//! [`CacheInvalidationMessage::nonce`] for why the shared durable nonce store
//! used by the authz consumer would be exactly wrong on a fanout.
//!
//! # 4. Self-echo
//!
//! A fanout delivers the message back to the publisher. The publisher stamps
//! its own `origin_id`; a consumer seeing its own id treats the delivery as a
//! **no-op** (it already invalidated locally, before publishing). It cannot
//! loop: [`InvalidationEvent::apply`] talks to the `DecisionCache` directly and
//! has no reachable path to a publish, so nothing a consumer does can emit a
//! message.
//!
//! # 5. Opt-in, default-off
//!
//! Nothing here runs unless **both** `AXIAM__AUTHZ__DECISION_CACHE_ENABLED`
//! and `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED` are true. With the
//! channel off, the decision cache behaves exactly as documented before §4.2:
//! process-local invalidation, TTL-bounded cross-replica staleness, no AMQP
//! dependency acquired by enabling the cache.

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use axiam_authz::decision_cache::DecisionCache;
use axiam_authz::invalidation::{InvalidationBroadcaster, InvalidationEvent};
use axiam_core::error::{AxiamError, AxiamResult};
use chrono::{DateTime, Utc};
use futures_lite::{Stream, StreamExt};
use lapin::options::{
    BasicAckOptions, BasicConsumeOptions, BasicNackOptions, BasicPublishOptions,
    ExchangeDeclareOptions, QueueBindOptions, QueueDeclareOptions,
};
use lapin::types::FieldTable;
use lapin::{
    BasicProperties, Channel, Confirmation, Connection, ConnectionStatus, Event, ExchangeKind,
};
use tokio::sync::Mutex as TokioMutex;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::confirm::within_limit;
use crate::connection::{AmqpManager, TemporaryChannel, exchanges, to_the_end};
use crate::error::AmqpError;
use crate::internal_envelope::derive_internal_key;
use crate::messages::{
    CURRENT_KEY_VERSION, CacheInvalidationMessage, MAX_INBOUND_BODY_BYTES,
    MIN_ACCEPTED_KEY_VERSION, derive_tenant_key, is_fresh, sign_payload, verify_payload,
    verify_tenant_signature,
};
use crate::reconnect::ReconnectBackoff;

/// Upper bound on nonces retained by a replica's [`NonceGuard`].
///
/// The guard only has to cover the freshness window (default 30 s), so this is
/// generous: 20 000 invalidations in 30 s is ~660 mutations/second sustained,
/// far beyond any realistic administrative mutation rate. If the bound is ever
/// hit, the oldest nonces are dropped first — a replay older than the retained
/// set is still bounded by the freshness gate, and the worst outcome remains a
/// redundant cache flush.
const NONCE_GUARD_CAPACITY: usize = 20_000;

/// The purpose mixed into the server-only key of the invalidations and
/// heartbeats, so that no other internal message can pass for one.
pub const CACHE_INVALIDATION_PURPOSE: &str = "authz.cache.invalidate";

/// How often messages that cannot be verified may empty the cache (see
/// the module docs). Below the 5 s a decision is cached by default, so that a flood
/// leaves the cache useful.
pub const EMPTY_AT_MOST_EVERY: chrono::Duration = chrono::Duration::seconds(1);

/// How often one kind of alert about inbound messages is logged.
const ALERT_AT_MOST_EVERY: chrono::Duration = chrono::Duration::seconds(60);

// ---------------------------------------------------------------------------
// Topology
// ---------------------------------------------------------------------------

/// Exchange kind for [`exchanges::AUTHZ_CACHE_INVALIDATE`].
///
/// **Fanout, deliberately.** Exposed as a function rather than inlined so the
/// choice is assertable by a test: this is the single most important decision
/// in the module, and a future refactor that turned it into a direct/topic
/// exchange with a shared queue would silently reintroduce the stale-allow
/// residual on every replica but one.
pub fn invalidation_exchange_kind() -> ExchangeKind {
    ExchangeKind::Fanout
}

/// Per-replica queue name. One queue **per replica**, never a shared one.
pub fn invalidation_queue_name(replica_id: Uuid) -> String {
    format!("{}.{}", exchanges::AUTHZ_CACHE_INVALIDATE, replica_id)
}

/// Declaration options for a replica's own invalidation queue.
///
/// * `exclusive` — only this connection may consume it, so no other process
///   can take deliveries meant for this replica.
/// * `auto_delete` — it vanishes with the replica instead of accumulating
///   messages for a pod that is never coming back.
/// * not `durable` — a replica that was down has an empty cache when it
///   returns, so invalidations it missed are meaningless to it.
pub fn invalidation_queue_options() -> QueueDeclareOptions {
    QueueDeclareOptions {
        exclusive: true,
        auto_delete: true,
        durable: false,
        ..QueueDeclareOptions::default()
    }
}

/// Declare the fanout exchange, this replica's exclusive auto-delete queue, and
/// the binding between them. Returns the queue name.
pub async fn declare_cache_invalidation_topology(
    channel: &Channel,
    replica_id: Uuid,
) -> Result<String, AmqpError> {
    channel
        .exchange_declare(
            exchanges::AUTHZ_CACHE_INVALIDATE.into(),
            invalidation_exchange_kind(),
            ExchangeDeclareOptions {
                durable: true,
                ..ExchangeDeclareOptions::default()
            },
            FieldTable::default(),
        )
        .await
        .map_err(AmqpError::Declaration)?;

    let queue = invalidation_queue_name(replica_id);
    channel
        .queue_declare(
            queue.as_str().into(),
            invalidation_queue_options(),
            FieldTable::default(),
        )
        .await
        .map_err(AmqpError::Declaration)?;

    // Fanout ignores the routing key; bind with the empty one.
    channel
        .queue_bind(
            queue.as_str().into(),
            exchanges::AUTHZ_CACHE_INVALIDATE.into(),
            "".into(),
            QueueBindOptions::default(),
            FieldTable::default(),
        )
        .await
        .map_err(AmqpError::Declaration)?;

    info!(
        exchange = exchanges::AUTHZ_CACHE_INVALIDATE,
        queue = %queue,
        "Declared authz decision-cache invalidation topology (fanout, per-replica queue)"
    );
    Ok(queue)
}

// ---------------------------------------------------------------------------
// Signing (publisher-side, broker-free)
// ---------------------------------------------------------------------------

/// Build the signed wire bytes for one invalidation broadcast.
///
/// Broker-free seam so the whole envelope — canonical form, both signatures,
/// nonce, `issued_at` — is unit-testable without RabbitMQ, mirroring
/// `process_authz_request`'s separation of decode/verify from channel I/O.
pub fn build_signed_invalidation(
    master_key: &[u8],
    origin_id: Uuid,
    event: InvalidationEvent,
    now: DateTime<Utc>,
) -> Result<Vec<u8>, AmqpError> {
    sign_message(
        master_key,
        CacheInvalidationMessage {
            origin_id,
            tenant_id: event.tenant_id(),
            subject_id: event.subject_id(),
            key_version: CURRENT_KEY_VERSION,
            nonce: Uuid::new_v4(),
            issued_at: now,
            heartbeat: false,
            server_signature: None,
            hmac_signature: None,
        },
    )
}

/// Tenant id stamped on a liveness heartbeat.
///
/// Heartbeats are not tenant-scoped — they carry no cache effect at all — but
/// the field is part of the message, and the signature for 1.9.0 replicas takes
/// its subkey from it, so it must hold *something*. The nil UUID is used deliberately: it is not a real
/// tenant, so even if a heartbeat were somehow mistaken for an invalidation it
/// could only ever flush a tenant that does not exist. The consumer's heartbeat
/// branch runs before any event is constructed, so that path is unreachable —
/// this is the second line of defence, not the first.
pub const HEARTBEAT_TENANT_ID: Uuid = Uuid::nil();

/// Build the signed wire bytes for one liveness heartbeat (§13.4 observation 1).
///
/// Same envelope, same signing, same freshness and replay gates as an
/// invalidation — a heartbeat is not a privileged message type, it simply
/// carries no cache effect.
/// Returns the wire bytes **and the nonce**; the caller registers the nonce as
/// outstanding so the echo can be told apart from a replay (§15.2 gap 3).
pub fn build_signed_heartbeat(
    master_key: &[u8],
    origin_id: Uuid,
    now: DateTime<Utc>,
) -> Result<(Vec<u8>, Uuid), AmqpError> {
    let nonce = Uuid::new_v4();
    let payload = sign_message(
        master_key,
        CacheInvalidationMessage {
            origin_id,
            tenant_id: HEARTBEAT_TENANT_ID,
            subject_id: None,
            key_version: CURRENT_KEY_VERSION,
            nonce,
            issued_at: now,
            heartbeat: true,
            server_signature: None,
            hmac_signature: None,
        },
    )?;
    Ok((payload, nonce))
}

/// Canonicalize, sign, and serialize one message. Shared by the invalidation and
/// heartbeat builders so the two can never drift into signing different shapes.
fn sign_message(
    master_key: &[u8],
    mut message: CacheInvalidationMessage,
) -> Result<Vec<u8>, AmqpError> {
    // Canonical body = the message with both signatures absent.
    let canonical = serde_json::to_vec(&message)
        .map_err(|e| AmqpError::Publish(format!("canonicalize invalidation: {e}")))?;
    let key = derive_internal_key(master_key, message.key_version, CACHE_INVALIDATION_PURPOSE);
    message.server_signature = Some(sign_payload(&key, &canonical));
    let subkey = derive_tenant_key(master_key, message.tenant_id, message.key_version);
    message.hmac_signature = Some(sign_payload(&subkey, &canonical));

    serde_json::to_vec(&message)
        .map_err(|e| AmqpError::Publish(format!("serialize invalidation: {e}")))
}

// ---------------------------------------------------------------------------
// Per-replica replay guard
// ---------------------------------------------------------------------------

/// Bounded in-memory nonce store for one replica's invalidation consumer.
///
/// Deliberately **not** the shared durable `AmqpNonceRepository` the authz
/// consumer uses: on a fanout every replica receives the same nonce, so a
/// shared store would let exactly one replica record it and make every other
/// replica reject the invalidation as a replay — silently reintroducing the
/// stale-allow hole on all but one replica. Per-replica memory is the correct
/// scope for a broadcast.
pub struct NonceGuard {
    inner: Mutex<NonceGuardInner>,
}

#[derive(Default)]
struct NonceGuardInner {
    seen: HashSet<Uuid>,
    /// `(expiry, nonce)` in insertion order; insertion order is expiry order
    /// because every entry uses the same window.
    order: VecDeque<(DateTime<Utc>, Uuid)>,
}

impl Default for NonceGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl NonceGuard {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(NonceGuardInner::default()),
        }
    }

    /// Record `nonce`, returning `true` when it is **new** (accept the message)
    /// and `false` when it has already been seen within the window (replay).
    ///
    /// Entries are dropped once `expires_at` has passed and the set is hard-capped at
    /// [`NONCE_GUARD_CAPACITY`].
    pub fn check_and_record(
        &self,
        nonce: Uuid,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        while let Some(&(expiry, old)) = inner.order.front() {
            if expiry > now && inner.order.len() <= NONCE_GUARD_CAPACITY {
                break;
            }
            inner.order.pop_front();
            inner.seen.remove(&old);
        }
        if !inner.seen.insert(nonce) {
            return false;
        }
        inner.order.push_back((expires_at, nonce));
        true
    }

    /// Number of retained nonces (observability / tests).
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .seen
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ---------------------------------------------------------------------------
// Consumer-side processing (broker-free)
// ---------------------------------------------------------------------------

/// Why a delivery was refused. Every variant is a *drop*, never a requeue: a
/// broadcast has no second consumer to hand it to, and requeueing would
/// hot-loop against ourselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidationReject {
    /// Payload did not deserialize.
    Malformed,
    /// Unsigned, or the HMAC did not verify under the server-only key.
    BadSignature,
    /// Signed only with the tenant's subkey: by a replica of 1.9.0, or by any
    /// producer of that tenant.
    TenantKey,
    /// `key_version` below [`MIN_ACCEPTED_KEY_VERSION`] (pre-replay-protection).
    KeyVersion,
    /// A heartbeat with `issued_at` outside the freshness window. It proves
    /// nothing about the binding as it is now.
    Stale,
    /// This exact nonce was already applied on this replica.
    Replay,
}

impl InvalidationReject {
    /// Whether the message may have been a genuine invalidation, whose content
    /// this replica cannot know.
    fn hides_an_invalidation(self) -> bool {
        match self {
            Self::Malformed | Self::BadSignature | Self::TenantKey | Self::KeyVersion => true,
            Self::Stale | Self::Replay => false,
        }
    }
}

/// Outcome of processing one invalidation delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidationOutcome {
    /// Verified and fresh — the caller must apply this event to the cache.
    Applied(InvalidationEvent),
    /// Verified, but issued outside the freshness window. To be applied all the
    /// same: an invalidation only empties (#1176).
    AppliedStale(InvalidationEvent),
    /// The replica's own broadcast, echoed back by the fanout. **No-op**: the
    /// publisher already invalidated locally before publishing, so re-applying
    /// would be redundant work on the exact code path the cache exists to make
    /// fast.
    SelfEcho,
    /// A liveness heartbeat (§13.4 observation 1). Never touches the cache.
    /// `own` distinguishes this replica's own heartbeat — the only one that
    /// carries information, since observing it proves *our* binding is intact —
    /// from another replica's, which is simply ignored. `nonce` lets the caller
    /// tell a genuine echo from a replay (§15.2 gap 3).
    Heartbeat { own: bool, nonce: Uuid },
    /// Refused; see [`InvalidationReject`].
    Rejected(InvalidationReject),
}

/// Decode, verify, freshness-check, self-echo-check and replay-check one
/// invalidation payload. **Pure** — no broker, no cache, `now` injected — so
/// every branch is unit-testable, mirroring `process_authz_request`.
///
/// Order is deliberate: signature first (nothing unauthenticated influences
/// any later step), then the version floor, then self-echo (skipping before the
/// nonce guard so our own broadcasts do not consume its capacity), then replay.
pub fn process_invalidation(
    raw: &[u8],
    master_key: &[u8],
    local_origin: Uuid,
    guard: &NonceGuard,
    skew: chrono::Duration,
    now: DateTime<Utc>,
) -> InvalidationOutcome {
    if raw.len() > MAX_INBOUND_BODY_BYTES {
        return InvalidationOutcome::Rejected(InvalidationReject::Malformed);
    }
    let mut message: CacheInvalidationMessage = match serde_json::from_slice(raw) {
        Ok(m) => m,
        Err(e) => {
            debug!(error = %e, "Invalid cache-invalidation payload — dropping");
            return InvalidationOutcome::Rejected(InvalidationReject::Malformed);
        }
    };

    // Verify the server-only HMAC over the canonical body (both signature
    // fields absent). No fail-open path — an unsigned message is rejected
    // exactly like a badly-signed one.
    let server_sig = message.server_signature.take();
    let tenant_sig = message.hmac_signature.take();
    let tenant_id = message.tenant_id;
    let key_version = message.key_version;
    let canonical = match serde_json::to_vec(&message) {
        Ok(c) => c,
        Err(e) => {
            debug!(error = %e, "Cache-invalidation canonicalization failed — dropping");
            return InvalidationOutcome::Rejected(InvalidationReject::Malformed);
        }
    };
    let key = derive_internal_key(master_key, key_version, CACHE_INVALIDATION_PURPOSE);
    if !server_sig.is_some_and(|sig| verify_payload(&key, &canonical, &sig)) {
        // Told apart for the alert only: the tenant's key proves nothing here.
        let tenant_key = verify_tenant_signature(
            master_key,
            tenant_id,
            key_version,
            &canonical,
            tenant_sig.as_deref(),
        );
        return InvalidationOutcome::Rejected(if tenant_key {
            InvalidationReject::TenantKey
        } else {
            InvalidationReject::BadSignature
        });
    }

    if key_version < MIN_ACCEPTED_KEY_VERSION {
        return InvalidationOutcome::Rejected(InvalidationReject::KeyVersion);
    }

    let fresh = is_fresh(message.issued_at, now, skew);

    // Heartbeats are separated out BEFORE the nonce guard and before any event
    // is constructed. Two reasons, both deliberate: a heartbeat must never be
    // able to reach `InvalidationEvent::apply` (so it cannot flush anything),
    // and heartbeats arrive on a fixed interval from every replica, so letting
    // them consume the bounded nonce-guard capacity would evict real
    // invalidation nonces and weaken replay protection on a busy cluster.
    if message.heartbeat {
        if !fresh {
            return InvalidationOutcome::Rejected(InvalidationReject::Stale);
        }
        let own = message.origin_id == local_origin;
        debug!(own, "Cache-invalidation liveness heartbeat");
        return InvalidationOutcome::Heartbeat {
            own,
            nonce: message.nonce,
        };
    }

    if message.origin_id == local_origin {
        debug!(tenant_id = %tenant_id, "Cache-invalidation self-echo — no-op");
        return InvalidationOutcome::SelfEcho;
    }

    // From now, not from `issued_at`: that may be long past.
    if !guard.check_and_record(message.nonce, now + skew, now) {
        return InvalidationOutcome::Rejected(InvalidationReject::Replay);
    }

    let event = match message.subject_id {
        Some(subject_id) => InvalidationEvent::Subject {
            tenant_id,
            subject_id,
        },
        None => InvalidationEvent::Tenant { tenant_id },
    };
    if fresh {
        InvalidationOutcome::Applied(event)
    } else {
        InvalidationOutcome::AppliedStale(event)
    }
}

/// Whether at least `interval` has passed since `last`. Also when the clock was
/// set back since: nothing may wait for it to catch up.
fn passed(last: Option<DateTime<Utc>>, interval: chrono::Duration, now: DateTime<Utc>) -> bool {
    last.is_none_or(|last| now < last || now - last >= interval)
}

/// Empties the cache on account of messages that could not be verified: at once
/// for the first, then at most once in [`EMPTY_AT_MOST_EVERY`]. An emptying that
/// is not due yet is not forgotten, so that no later message is needed for it.
#[derive(Debug, Default)]
struct Doubt {
    pending: bool,
    emptied_at: Option<DateTime<Utc>>,
}

impl Doubt {
    fn empty_if_due(&mut self, cache: &DecisionCache, now: DateTime<Utc>) {
        if self.pending && passed(self.emptied_at, EMPTY_AT_MOST_EVERY, now) {
            cache.invalidate_all();
            self.pending = false;
            self.emptied_at = Some(now);
        }
    }
}

/// Keeps one kind of alert from filling the log: whoever may publish to the
/// exchange can send as many messages as they like.
#[derive(Debug, Default)]
struct Alert {
    logged_at: Option<DateTime<Utc>>,
    count: u64,
}

impl Alert {
    /// Count one message. `Some` when a line is due, with the messages it
    /// stands for.
    fn due(&mut self, now: DateTime<Utc>) -> Option<u64> {
        self.count += 1;
        passed(self.logged_at, ALERT_AT_MOST_EVERY, now).then(|| {
            self.logged_at = Some(now);
            std::mem::take(&mut self.count)
        })
    }
}

/// What one subscription remembers about the messages it received.
#[derive(Default)]
pub struct Inbox {
    pub guard: NonceGuard,
    doubt: Doubt,
    unverified: Alert,
    stale: Alert,
    replayed: Alert,
}

impl Inbox {
    /// Empty the cache if a message that could not be verified still asks for
    /// it. To be called regularly, not only when a message arrives.
    pub fn empty_if_due(&mut self, cache: &DecisionCache, now: DateTime<Utc>) {
        self.doubt.empty_if_due(cache, now);
    }

    /// Nothing from the message itself is logged: it may be anybody's.
    fn alert(&mut self, outcome: InvalidationOutcome, now: DateTime<Utc>) {
        match outcome {
            InvalidationOutcome::Rejected(reason) if reason.hides_an_invalidation() => {
                if let Some(count) = self.unverified.due(now) {
                    error!(
                        ?reason,
                        count,
                        "AuthZ cache invalidation NOT VERIFIED — it may have been a revocation, \
                         so this replica empties its decision cache, at most once a second while \
                         such messages arrive. TenantKey: a replica of 1.9.0 is still running, or \
                         a tenant's producer sends these. Otherwise the signing keys of the \
                         replicas differ, or somebody else publishes to the exchange"
                    );
                }
            }
            InvalidationOutcome::AppliedStale(_)
            | InvalidationOutcome::Rejected(InvalidationReject::Stale) => {
                if let Some(count) = self.stale.due(now) {
                    warn!(
                        count,
                        "AuthZ cache-invalidation messages are outside the freshness window; \
                         invalidations among them were applied. Check that the clocks of the \
                         replicas agree"
                    );
                }
            }
            InvalidationOutcome::Rejected(_) => self.alert_replay(now),
            InvalidationOutcome::Applied(_)
            | InvalidationOutcome::SelfEcho
            | InvalidationOutcome::Heartbeat { .. } => {}
        }
    }

    fn alert_replay(&mut self, now: DateTime<Utc>) {
        if let Some(count) = self.replayed.due(now) {
            warn!(
                count,
                "AuthZ cache-invalidation messages or heartbeats arrived a second time — ignored"
            );
        }
    }
}

/// [`process_invalidation`] plus what follows from it for the cache of
/// `replica`, and the alert.
///
/// The only place a received message touches state. It calls
/// [`InvalidationEvent::apply`], which talks to the `DecisionCache` directly —
/// there is no path from here back to a publish, so an echo cannot loop.
pub fn handle_invalidation(
    raw: &[u8],
    replica: &CacheReplica,
    inbox: &mut Inbox,
    now: DateTime<Utc>,
) -> InvalidationOutcome {
    let outcome = process_invalidation(
        raw,
        &replica.master_key,
        replica.replica_id,
        &inbox.guard,
        replica.skew,
        now,
    );
    match outcome {
        InvalidationOutcome::Applied(event) | InvalidationOutcome::AppliedStale(event) => {
            event.apply(&replica.cache);
        }
        InvalidationOutcome::Rejected(reason) if reason.hides_an_invalidation() => {
            inbox.doubt.pending = true;
            inbox.empty_if_due(&replica.cache, now);
        }
        _ => {}
    }
    inbox.alert(outcome, now);
    outcome
}

// ---------------------------------------------------------------------------
// Liveness (§13.4 observation 1)
// ---------------------------------------------------------------------------

/// How many heartbeat intervals may pass with no self-echo before this replica
/// stops trusting its cache.
///
/// Three, not one: a single missed heartbeat is far more likely to be a broker
/// hiccup or a scheduling delay than a broken binding, and revoking trust on it
/// would make every transient blip a latency cliff. Three consecutive misses is
/// long enough to be a real signal and still bounded well below any interval an
/// operator would find acceptable for a stale allow.
pub const HEARTBEAT_MISS_THRESHOLD: u32 = 3;

/// Tracks whether this replica is still *receiving* its own broadcasts.
///
/// The gap this closes (§13.4 observation 1): the cache's trust flag follows
/// **consumer liveness** — it is set when `basic_consume` succeeds and cleared
/// when the consumer exits. But a party with broker *configure* rights can
/// `queue.unbind` a replica's queue from the fanout exchange. The consumer stays
/// happily subscribed to a queue nothing is routed to any more, trust stays
/// `true`, and the replica keeps serving cached allows it will never be told to
/// invalidate. The publisher sees nothing either: with `mandatory` off, the
/// broker acks an unroutable message.
///
/// A self-addressed heartbeat is the smallest thing that actually tests the
/// property in question, because it exercises the *entire* loop — publish →
/// exchange → binding → queue → consumer. An unbound queue breaks it
/// immediately.
///
/// **This type can only ever revoke trust, never grant it.** Trust is granted
/// by the consumer alone, on a new subscription ([`TrustGate`]). A watchdog that
/// could also grant it would be able to resurrect trust on a replica whose
/// consumer had died — turning a fail-safe into a fail-open.
pub struct InvalidationLiveness {
    /// When we last saw our own broadcast come back. `None` = not subscribed.
    last_own_echo: Mutex<Option<DateTime<Utc>>>,
    /// Nonces of heartbeats this replica has published and not yet seen return
    /// (§15.2 gap 3).
    ///
    /// Heartbeats deliberately bypass the [`NonceGuard`] — they arrive on a
    /// fixed interval from every replica and would evict real invalidation
    /// nonces from its bounded capacity. But that left a narrow suppression
    /// path: a party with broker rights who captured one signed heartbeat could
    /// replay it inside the freshness window to keep this replica's watchdog
    /// satisfied while its queue was unbound — the exact adversary Obs 1 is
    /// about.
    ///
    /// Binding acceptance to nonces *we* generated closes that without touching
    /// the shared guard: a replayed heartbeat carries a nonce that was already
    /// consumed (or never issued here), so it is ignored. This is strictly
    /// cheaper than a general replay guard because the set only ever holds the
    /// handful of heartbeats currently in flight.
    outstanding: Mutex<VecDeque<Uuid>>,
    /// The heartbeats of this subscription stopped coming back. Kept until the
    /// next one, so that a late heartbeat cannot hide it from the consumer.
    silent: AtomicBool,
}

/// Cap on [`InvalidationLiveness::outstanding`].
///
/// Only heartbeats still in flight matter, and a heartbeat that has not come
/// back within a few intervals is already a miss. A small ring keeps this
/// bounded regardless of broker behaviour — an unbound queue means every
/// published nonce goes unanswered, and the set must not grow for as long as
/// that lasts.
const MAX_OUTSTANDING_HEARTBEATS: usize = 8;

impl Default for InvalidationLiveness {
    fn default() -> Self {
        Self::new()
    }
}

impl InvalidationLiveness {
    pub fn new() -> Self {
        Self {
            last_own_echo: Mutex::new(None),
            outstanding: Mutex::new(VecDeque::new()),
            silent: AtomicBool::new(false),
        }
    }

    /// Record a heartbeat nonce this replica is about to publish (§15.2 gap 3).
    pub fn record_sent_heartbeat(&self, nonce: Uuid) {
        let mut q = self
            .outstanding
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if q.len() >= MAX_OUTSTANDING_HEARTBEATS {
            q.pop_front();
        }
        q.push_back(nonce);
    }

    /// Consume `nonce` if this replica published it and has not seen it back.
    ///
    /// Returns `false` for a nonce we never issued or already consumed — i.e.
    /// for a replayed heartbeat, which must not refresh the liveness clock.
    fn consume_outstanding(&self, nonce: Uuid) -> bool {
        let mut q = self
            .outstanding
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match q.iter().position(|n| *n == nonce) {
            Some(i) => {
                q.remove(i);
                true
            }
            None => false,
        }
    }

    /// Called by the consumer immediately after it subscribes. Starts the clock:
    /// without this, a freshly-subscribed replica would look infinitely stale
    /// and the watchdog would revoke trust before the first heartbeat round.
    pub fn mark_subscribed(&self, now: DateTime<Utc>) {
        *self.lock() = Some(now);
        self.silent.store(false, Ordering::Release);
    }

    /// Called by the watchdog once it has revoked trust: the consumer must
    /// subscribe again.
    fn mark_silent(&self) {
        self.silent.store(true, Ordering::Release);
    }

    fn is_silent(&self) -> bool {
        self.silent.load(Ordering::Acquire)
    }

    /// Called by the consumer when it observes its **own** heartbeat.
    ///
    /// Refreshes the liveness clock **only** for a nonce this replica actually
    /// published and has not already seen back (§15.2 gap 3), so a replayed
    /// heartbeat cannot hold the watchdog open. Returns whether it counted.
    pub fn record_own_heartbeat(&self, nonce: Uuid, now: DateTime<Utc>) -> bool {
        if !self.consume_outstanding(nonce) {
            return false;
        }
        *self.lock() = Some(now);
        true
    }

    /// Called when the consumer stops, so a reconnecting consumer cannot inherit
    /// a stale "recently alive" timestamp from its predecessor.
    pub fn mark_unsubscribed(&self) {
        *self.lock() = None;
        // A reconnecting consumer must not be able to satisfy its watchdog with
        // a heartbeat its predecessor published.
        self.outstanding
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    /// The last observation, if any.
    pub fn last_own_echo(&self) -> Option<DateTime<Utc>> {
        *self.lock()
    }

    /// Has the loop been silent for longer than `interval * HEARTBEAT_MISS_THRESHOLD`?
    ///
    /// `None` (not subscribed) is **not** stale: the consumer's own exit path
    /// already marked the cache untrusted, and reporting staleness here would
    /// only produce a duplicate revocation and a misleading log line.
    pub fn is_stale(&self, now: DateTime<Utc>, interval: chrono::Duration) -> bool {
        match *self.lock() {
            Some(last) => now - last > interval * (HEARTBEAT_MISS_THRESHOLD as i32),
            None => false,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<DateTime<Utc>>> {
        self.last_own_echo
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

// ---------------------------------------------------------------------------
// Publisher
// ---------------------------------------------------------------------------

/// Publishes signed invalidation broadcasts to the fanout exchange.
///
/// Attached to every `AuthorizationEngine` as an
/// [`InvalidationBroadcaster`] when the channel is enabled.
pub struct CacheInvalidationPublisher {
    /// Opens publisher-confirm channels on demand.
    ///
    /// Publisher confirms are mandatory: without them the broker returns
    /// `Confirmation::NotRequested` and this publisher would report success for
    /// a message the broker never accepted, which is precisely the silent
    /// failure §4.2 exists to remove.
    channels: Arc<dyn PublisherChannelFactory>,
    /// The channel currently in use, if one is open and healthy.
    ///
    /// §13.4 observation 2: this used to be a single `Channel` created once at
    /// startup and never replaced. A channel is closed by the broker on any
    /// channel-level exception, and the consumer side is fully supervised with
    /// backoff while this side was not — so one exception made **every**
    /// access-narrowing mutation return 503 for the rest of the process
    /// lifetime. Fail-closed, so not a security hole, but a permanent
    /// availability defect that only a restart cleared.
    ///
    /// `tokio::sync::Mutex`, not `std::sync::Mutex`: the guard is held across
    /// the `.await` on the broker's confirm.
    ///
    /// Paired with a **generation counter**, bumped every time the slot is
    /// filled. §17.1 recorded that the compare-before-clear below originally
    /// tested `Channel::id()`, which in lapin is the AMQP channel *number*
    /// (`u16`) — the broker recycles it after a close, so it identifies a slot
    /// on the connection rather than a particular handle. Two channels that
    /// are genuinely different could therefore compare equal (a reopen that
    /// happened to be assigned the same number), and the clear would discard a
    /// healthy replacement. The generation is monotonic and process-local, so
    /// the comparison is exact and does not rest on a lapin invariant.
    channel: Arc<TokioMutex<Option<(u64, Channel)>>>,
    /// Source of the generation stamps above. Every increment happens while
    /// the `channel` lock is held, which supplies all the ordering that
    /// matters; the counter is atomic purely so the slot's type stays simple.
    next_generation: Arc<AtomicU64>,
    master_key: Vec<u8>,
    origin_id: Uuid,
}

/// Opens a publisher-confirm channel. Implemented by `AmqpManager`; a trait so
/// this module stays testable without a broker and does not depend on the
/// connection layer's concrete type.
pub trait PublisherChannelFactory: Send + Sync {
    fn open<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<Channel, AmqpError>> + Send + 'a>>;
}

impl CacheInvalidationPublisher {
    pub fn new(
        channels: Arc<dyn PublisherChannelFactory>,
        master_key: Vec<u8>,
        origin_id: Uuid,
    ) -> Self {
        Self {
            channels,
            channel: Arc::default(),
            next_generation: Arc::default(),
            master_key,
            origin_id,
        }
    }

    /// This replica's id, as stamped into every broadcast for self-echo
    /// suppression. The consumer must be given the *same* value.
    pub fn origin_id(&self) -> Uuid {
        self.origin_id
    }

    /// Publish one invalidation and wait for the broker's confirm.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the publish fails, is nacked, or is not confirmed —
    /// i.e. whenever the fan-out demonstrably did not happen. An unroutable
    /// message (no replica queues bound yet) is *not* an error: `mandatory` is
    /// off, so the broker acks and drops it, which is correct — a replica with
    /// no queue has no cache to invalidate.
    pub async fn publish_event(&self, event: InvalidationEvent) -> Result<(), AmqpError> {
        let payload =
            build_signed_invalidation(&self.master_key, self.origin_id, event, Utc::now())?;
        self.publish_payload(&payload).await
    }

    /// Publish one liveness heartbeat (§13.4 observation 1).
    ///
    /// Deliberately shares `publish_payload` with invalidations: the heartbeat
    /// must traverse the exact same path it is meant to be evidence about. A
    /// heartbeat sent over a different channel, exchange or routing key would
    /// prove something other than what the invalidations depend on.
    pub async fn publish_heartbeat(
        &self,
        liveness: &InvalidationLiveness,
    ) -> Result<(), AmqpError> {
        let (payload, nonce) =
            build_signed_heartbeat(&self.master_key, self.origin_id, Utc::now())?;
        // Registered BEFORE the publish: the fanout can deliver the echo before
        // the confirm returns, and a nonce registered afterwards could lose that
        // race and be discarded as a replay.
        liveness.record_sent_heartbeat(nonce);
        self.publish_payload(&payload).await
    }

    /// Acquire a healthy channel, publish, and await the confirm — reopening the
    /// channel if the one we hold has been closed.
    /// The lock covers only channel *acquisition*, never the broker round-trip
    /// (§15.3.4).
    ///
    /// Holding it across the confirm serialised every access-narrowing mutation
    /// in the process behind one network round-trip, with the heartbeat task
    /// contending on the same lock — a throughput cliff under a slow broker,
    /// and a regression against the pre-§13.4 code, which shared the channel
    /// with no lock at all. `lapin::Channel` is a cheap handle over shared
    /// state, so cloning it out of the slot and releasing the guard keeps the
    /// reopen logic single-threaded while letting publishes proceed
    /// concurrently — which is what the AMQP channel already supports.
    ///
    /// The time limit covers both: the error of a mutation whose invalidation
    /// was not confirmed says that the change was written and asks for a retry.
    async fn publish_payload(&self, payload: &[u8]) -> Result<(), AmqpError> {
        within_limit(self.publish_payload_unlimited(payload)).await
    }

    async fn publish_payload_unlimited(&self, payload: &[u8]) -> Result<(), AmqpError> {
        let mut slot = Arc::clone(&self.channel).lock_owned().await;
        let (channels, generations) = (
            Arc::clone(&self.channels),
            Arc::clone(&self.next_generation),
        );
        // To its end, with the lock: if every caller that gives up left a
        // half-open channel behind, the channel numbers would run out.
        let (generation, channel) = to_the_end(async move {
            // lapin opens this channel again with the connection, whether or
            // not it is still wanted; so it is kept.
            if slot
                .as_ref()
                .is_some_and(|(_, c)| c.status().reconnecting())
            {
                return Err(AmqpError::Publish(
                    "the broker connection is being restored".into(),
                ));
            }
            // Drop a channel the broker has already closed, so the next block
            // opens a fresh one instead of publishing into a dead handle.
            if slot.as_ref().is_some_and(|(_, c)| !c.status().connected()) {
                warn!("Cache-invalidation publisher channel is closed — reopening");
                *slot = None;
            }
            if slot.is_none() {
                let opened = channels.open().await?;
                *slot = Some((generations.fetch_add(1, Ordering::Relaxed), opened));
            }
            let (generation, channel) = slot.as_ref().expect("channel opened above");
            Ok((*generation, channel.clone()))
            // Guard dropped here — the confirm below is awaited unlocked.
        })
        .await?;

        match Self::publish_on(&channel, payload).await {
            Ok(()) => Ok(()),
            Err(e) => {
                // Any failure may have been the channel dying under us. Discard
                // it so the *next* mutation reopens rather than inheriting a
                // broken handle — the whole point of observation 2. The error is
                // still returned: this mutation genuinely did not fan out, and
                // silently retrying here would hide a broker refusing the
                // message for a reason that will recur.
                //
                // Compare-before-clear: between releasing the guard and
                // re-acquiring it, a concurrent publisher may already have
                // replaced the slot with a healthy channel. Clearing
                // unconditionally would discard that one too, and a burst of
                // failures could then thrash the slot indefinitely.
                //
                // The comparison is on the generation stamp, not on
                // `Channel::id()`: the latter is the broker's channel *number*
                // and is recycled after a close, so a reopened channel could
                // wear the same id as the dead one this call was holding and
                // be cleared in its place (§17.1). Generations are monotonic
                // and never reused, so `==` here means "still the very handle
                // that failed" and nothing else.
                let mut slot = self.channel.lock().await;
                if slot.as_ref().is_some_and(|(g, _)| *g == generation) {
                    *slot = None;
                }
                drop(TemporaryChannel::from(channel));
                Err(e)
            }
        }
    }

    async fn publish_on(channel: &Channel, payload: &[u8]) -> Result<(), AmqpError> {
        let confirm = channel
            .basic_publish(
                exchanges::AUTHZ_CACHE_INVALIDATE.into(),
                // Fanout ignores the routing key.
                "".into(),
                BasicPublishOptions::default(),
                payload,
                BasicProperties::default()
                    .with_content_type("application/json".into())
                    // Transient (1), not persistent: an invalidation is only
                    // meaningful to a live replica, and a replica that
                    // restarts comes back with an empty cache.
                    .with_delivery_mode(1),
            )
            .await
            .map_err(|e| AmqpError::Publish(format!("cache invalidation publish failed: {e}")))?;

        match confirm.await {
            Ok(Confirmation::Ack(_)) => Ok(()),
            Ok(Confirmation::NotRequested) => Err(AmqpError::Publish(
                "the cache invalidation channel has no publisher confirms".to_string(),
            )),
            Ok(Confirmation::Nack(_)) => Err(AmqpError::Publish(
                "cache invalidation broadcast was nacked by the broker".to_string(),
            )),
            Err(e) => Err(AmqpError::Publish(format!(
                "cache invalidation broadcast not confirmed by the broker: {e}"
            ))),
        }
    }
}

impl InvalidationBroadcaster for CacheInvalidationPublisher {
    fn broadcast<'a>(
        &'a self,
        event: InvalidationEvent,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
        Box::pin(async move {
            self.publish_event(event).await.map_err(|e| {
                error!(
                    error = %e,
                    tenant_id = %event.tenant_id(),
                    "Cross-replica cache invalidation could NOT be broadcast: the database \
                     write is durable but other replicas were not told, so the revocation has \
                     not fully taken effect. The mutation answers 503; the broadcast is retried."
                );
                AxiamError::ServiceUnavailable(format!(
                    "authorization cache invalidation could not be broadcast to other replicas: \
                     {e}. The change was written but has not fully taken effect — retry."
                ))
            })
        })
    }
}

// ---------------------------------------------------------------------------
// Consumer
// ---------------------------------------------------------------------------

/// Marks the cache untrusted whenever the consumer is not running — on every
/// exit path including an error return, a panic, or the task being dropped
/// mid-await. Making this a `Drop` guard rather than a line at the end of the
/// function is what stops a future edit from introducing an early `return`
/// that leaves the cache trusted with no consumer behind it.
struct TrustGuard(Arc<DecisionCache>, Option<Arc<InvalidationLiveness>>);

impl Drop for TrustGuard {
    fn drop(&mut self) {
        self.0.set_trusted(false);
        // Clear the liveness clock too, so a reconnecting consumer cannot
        // inherit its predecessor's "recently alive" timestamp and look healthy
        // before it has actually observed anything.
        if let Some(liveness) = &self.1 {
            liveness.mark_unsubscribed();
        }
    }
}

/// How often a running consumer looks whether its subscription still counts.
pub(crate) const LOOK_EVERY: Duration = Duration::from_millis(250);

/// Notices that the broker connection was lost, also when lapin has restored it
/// in the meantime.
pub struct ConnectionWatch {
    events: Pin<Box<dyn Stream<Item = Event> + Send>>,
    status: ConnectionStatus,
    lost: bool,
}

impl ConnectionWatch {
    /// Watch `connection` from now on.
    pub fn new(connection: &Connection) -> Self {
        let mut watch = Self {
            events: Box::pin(connection.events_listener()),
            status: connection.status().clone(),
            lost: false,
        };
        // To a new listener, lapin reports a connection that is already up.
        watch.reconnected();
        watch
    }

    fn reconnected(&mut self) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        let mut reconnected = false;
        while let Poll::Ready(Some(event)) = self.events.as_mut().poll_next(&mut cx) {
            reconnected |= matches!(event, Event::Connected);
        }
        reconnected
    }

    /// Whether the connection is down, or was at any time since [`Self::new`].
    pub fn lost(&mut self) -> bool {
        self.lost |= self.reconnected() || !self.status.connected();
        self.lost
    }
}

/// When the consumer may have the cache trusted: on a new subscription, and
/// after a silence only once a heartbeat came back over the new one too.
///
/// It lives as long as the replica, longer than any subscription.
#[derive(Debug, Default)]
pub struct TrustGate {
    subscribed: bool,
    /// The last subscription went silent, and no heartbeat came back since.
    unproven: bool,
}

impl TrustGate {
    /// The consumer has subscribed. Whether to trust the cache now.
    fn subscribed(&mut self) -> bool {
        self.subscribed = true;
        !self.unproven
    }

    /// This replica's own heartbeat came back. Whether to trust the cache now.
    fn own_heartbeat(&mut self) -> bool {
        let proven = self.subscribed && self.unproven;
        if proven {
            self.unproven = false;
        }
        proven
    }

    /// The consumer has ended.
    fn ended(&mut self, silent: bool) {
        self.subscribed = false;
        self.unproven |= silent;
    }
}

/// Why a consumer that had subscribed ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// The broker connection was lost. It may be up again.
    ConnectionLost,
    /// This replica's heartbeats stopped coming back.
    Silent,
    /// The broker closed the channel or cancelled the consumer.
    Closed,
}

/// The replica a consumer keeps the decision cache of.
pub struct CacheReplica {
    pub cache: Arc<DecisionCache>,
    pub master_key: Vec<u8>,
    pub replica_id: Uuid,
    pub skew: chrono::Duration,
    pub liveness: Option<Arc<InvalidationLiveness>>,
}

/// Close the channel of a consumer that ended, so that it is gone before the
/// next one starts: two on one queue would share the invalidations between them.
///
/// lapin opens the channel again with the connection, consumer included, so
/// this waits for that first.
async fn retire(channel: Channel) {
    loop {
        while channel.status().reconnecting() {
            tokio::time::sleep(LOOK_EVERY).await;
        }
        if !channel.status().connected() {
            return;
        }
        if let Err(e) = channel.close(200, "resubscribing".into()).await {
            debug!(error = %e, "the old cache-invalidation channel was not closed");
            tokio::time::sleep(LOOK_EVERY).await;
        }
    }
}

/// Keep [`run_cache_invalidation_consumer`] running: whenever it ends, close its
/// channel, open another and start it again, after a wait that grows until the
/// cache is trusted. Never returns.
///
/// A replica that cannot hear invalidations falls back to full DB evaluation
/// (correct, slower) instead of serving allows it can no longer invalidate. It
/// must NOT take the process down: that would turn a broker blip into an
/// availability outage, which is precisely the trade §4.2 refuses to make.
pub async fn keep_cache_invalidation_consumer(
    amqp: Arc<AmqpManager>,
    cache: Arc<DecisionCache>,
    master_key: Vec<u8>,
    replica_id: Uuid,
    skew: chrono::Duration,
    liveness: Option<Arc<InvalidationLiveness>>,
) {
    let replica = CacheReplica {
        cache,
        master_key,
        replica_id,
        skew,
        liveness,
    };
    let mut gate = TrustGate::default();
    let mut backoff = ReconnectBackoff::new();
    loop {
        // A channel opened now would only be opened again with the connection.
        while amqp.connection().status().reconnecting() {
            tokio::time::sleep(LOOK_EVERY).await;
        }
        let mut watch = ConnectionWatch::new(amqp.connection());
        match amqp.create_publisher_channel().await {
            Ok(channel) => {
                let ended = run_cache_invalidation_consumer(
                    &channel,
                    &mut watch,
                    &mut gate,
                    &replica,
                    || backoff.subscribed(),
                )
                .await;
                gate.ended(matches!(ended, Ok(Ended::Silent)));
                match ended {
                    Ok(why) => error!(
                        ?why,
                        "AuthZ cache-invalidation consumer ended — the decision cache is now \
                         UNTRUSTED on this replica; subscribing again"
                    ),
                    Err(e) => error!(
                        error = %e,
                        "AuthZ cache-invalidation consumer failed — the decision cache is now \
                         UNTRUSTED on this replica; subscribing again"
                    ),
                }
                retire(channel).await;
            }
            Err(e) => {
                error!(
                    error = %e,
                    "Failed to (re)create the AuthZ cache-invalidation channel — the decision \
                     cache stays UNTRUSTED on this replica; retrying"
                );
            }
        }
        // Belt and braces: the consumer's own Drop guard already did this, but a
        // failure to even open a channel never reached it.
        replica.cache.set_trusted(false);
        tokio::time::sleep(backoff.wait()).await;
    }
}

/// Send this replica's heartbeat every `interval`, and take the cache's trust
/// away when its own heartbeats stop coming back, which is what a queue that is
/// no longer bound to the exchange looks like from here. Never returns.
///
/// It only revokes, and has the consumer subscribe again. It cannot restore
/// trust on a replica whose consumer has died.
pub async fn keep_cache_invalidation_heartbeat(
    publisher: Arc<CacheInvalidationPublisher>,
    cache: Arc<DecisionCache>,
    liveness: Arc<InvalidationLiveness>,
    interval: Duration,
) {
    let allowed = chrono::Duration::from_std(interval).unwrap_or(chrono::Duration::MAX);
    loop {
        tokio::time::sleep(interval).await;

        // Not itself a reason to distrust: a heartbeat that was not sent does
        // not come back either, and the check below notices that.
        if let Err(e) = publisher.publish_heartbeat(&liveness).await {
            warn!(error = %e, "AuthZ cache-invalidation heartbeat could not be published");
        }

        if !liveness.is_stale(Utc::now(), allowed) {
            continue;
        }
        let was_trusted = cache.set_trusted(false);
        // After the revocation: a consumer that sees this has not granted trust
        // since, or grants it again after one more subscription.
        liveness.mark_silent();
        if was_trusted {
            error!(
                replica_id = %publisher.origin_id(),
                interval_secs = interval.as_secs(),
                misses = HEARTBEAT_MISS_THRESHOLD,
                "AuthZ cache-invalidation heartbeats stopped returning — this replica's queue is \
                 subscribed but appears no longer bound to the fanout exchange, so invalidations \
                 would be silently dropped. The decision cache is now UNTRUSTED here (uncached \
                 evaluation: correct, slower) until a new subscription is proven by a heartbeat. \
                 Check the broker bindings for the exchange."
            );
        }
    }
}

/// Run this replica's invalidation consumer until its subscription no longer
/// counts.
///
/// Declares the topology, subscribes, marks the cache **trusted** as `gate`
/// allows, then applies every verified broadcast. On any exit — subscribe
/// failure, lost connection, silence, cancellation — the cache is marked
/// **untrusted** again, so the replica falls back to uncached (correct, slower)
/// evaluation instead of serving allows it can no longer invalidate.
///
/// [`keep_cache_invalidation_consumer`] supervises this. `watch` must be older
/// than `channel`. `on_trusted` is called when the cache is marked trusted.
pub async fn run_cache_invalidation_consumer(
    channel: &Channel,
    watch: &mut ConnectionWatch,
    gate: &mut TrustGate,
    replica: &CacheReplica,
    mut on_trusted: impl FnMut() + Send,
) -> Result<Ended, AmqpError> {
    let CacheReplica {
        cache,
        replica_id,
        liveness,
        ..
    } = replica;
    let replica_id = *replica_id;

    // Armed before anything can fail: from here on, every exit path leaves the
    // cache untrusted.
    let _trust = TrustGuard(Arc::clone(cache), liveness.clone());
    // Empties the cache: invalidations may have passed by since it was filled.
    let mut trust = || {
        cache.set_trusted(true);
        on_trusted();
    };

    let queue = declare_cache_invalidation_topology(channel, replica_id).await?;

    let mut consumer = channel
        .basic_consume(
            queue.as_str().into(),
            format!("axiam-cache-invalidation-{replica_id}")
                .as_str()
                .into(),
            BasicConsumeOptions::default(),
            FieldTable::default(),
        )
        .await
        .map_err(AmqpError::Channel)?;

    // A loss after this is seen by the first look below.
    if watch.lost() {
        return Ok(Ended::ConnectionLost);
    }
    if let Some(liveness) = liveness {
        // Start the clock here rather than at the first heartbeat: otherwise a
        // freshly-subscribed replica looks infinitely stale and the watchdog
        // would revoke trust before the first heartbeat round completes.
        //
        // Before the grant: it forgets the last silence, and must not forget one
        // that takes this trust away.
        liveness.mark_subscribed(Utc::now());
    }
    // Only now — subscribed and receiving — may this replica serve from cache.
    if gate.subscribed() {
        trust();
    }
    info!(
        queue = %queue,
        replica_id = %replica_id,
        "AuthZ decision-cache invalidation consumer subscribed (cross-replica fan-out live)"
    );

    let mut inbox = Inbox::default();

    let mut look = tokio::time::interval(LOOK_EVERY);
    look.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let delivery = tokio::select! {
            biased; // a busy queue must not keep the look away
            _ = look.tick() => {
                if watch.lost() {
                    return Ok(Ended::ConnectionLost);
                }
                if liveness.as_ref().is_some_and(|l| l.is_silent()) {
                    return Ok(Ended::Silent);
                }
                inbox.empty_if_due(cache, Utc::now());
                continue;
            }
            delivery = consumer.next() => match delivery {
                Some(Ok(delivery)) => delivery,
                Some(Err(e)) => {
                    // lapin reports a closed channel once and then nothing.
                    error!(error = %e, "Cache-invalidation consumer channel is closed");
                    return Ok(Ended::Closed);
                }
                None => {
                    warn!("AuthZ decision-cache invalidation consumer stream ended");
                    return Ok(Ended::Closed);
                }
            },
        };

        let outcome = handle_invalidation(&delivery.data, replica, &mut inbox, Utc::now());

        match outcome {
            InvalidationOutcome::Applied(event) | InvalidationOutcome::AppliedStale(event) => {
                debug!(
                    tenant_id = %event.tenant_id(),
                    subject_id = ?event.subject_id(),
                    "Applied cross-replica cache invalidation"
                );
                let _ = delivery.acker.ack(BasicAckOptions::default()).await;
            }
            InvalidationOutcome::SelfEcho => {
                let _ = delivery.acker.ack(BasicAckOptions::default()).await;
            }
            InvalidationOutcome::Heartbeat { own, nonce } => {
                // Only our OWN heartbeat is evidence: it is the one that proves
                // *this* replica's queue is still bound to the exchange. Another
                // replica's heartbeat proves only that the other replica can
                // publish, which says nothing about our binding.
                if let Some(liveness) = liveness
                    && own
                {
                    if liveness.record_own_heartbeat(nonce, Utc::now()) {
                        if watch.lost() {
                            return Ok(Ended::ConnectionLost);
                        }
                        if gate.own_heartbeat() {
                            trust();
                        }
                    } else {
                        // A correctly-signed, fresh heartbeat carrying our origin id
                        // but a nonce we did not issue (or already saw) is a replay.
                        // It must not refresh the liveness clock — that is the
                        // suppression path §15.2 gap 3 names — and it is worth a log
                        // line, because in normal operation it cannot happen.
                        inbox.alert_replay(Utc::now());
                    }
                }
                let _ = delivery.acker.ack(BasicAckOptions::default()).await;
            }
            InvalidationOutcome::Rejected(reason) => {
                // Drop, never requeue: a broadcast has no other consumer to
                // hand it to, so requeueing would hot-loop against ourselves.
                debug!(?reason, "Rejected cache-invalidation delivery");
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exchange_is_fanout_not_a_work_queue() {
        // The single most important decision in this module. A direct/topic
        // exchange feeding one shared queue would deliver each invalidation to
        // exactly ONE replica and leave every other replica stale.
        assert_eq!(invalidation_exchange_kind(), ExchangeKind::Fanout);
    }

    #[test]
    fn each_replica_gets_its_own_exclusive_auto_delete_queue() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        assert_ne!(
            invalidation_queue_name(a),
            invalidation_queue_name(b),
            "replicas must not share a queue — a shared queue is a work queue"
        );
        let opts = invalidation_queue_options();
        assert!(opts.exclusive, "no other connection may steal deliveries");
        assert!(opts.auto_delete, "queue must vanish with the replica");
        assert!(
            !opts.durable,
            "a restarted replica has an empty cache; missed invalidations are meaningless"
        );
    }

    #[test]
    fn nonce_guard_accepts_once_and_rejects_the_replay() {
        let guard = NonceGuard::new();
        let now = Utc::now();
        let n = Uuid::new_v4();
        assert!(guard.check_and_record(n, now + chrono::Duration::seconds(30), now));
        assert!(!guard.check_and_record(n, now + chrono::Duration::seconds(30), now));
        assert!(
            guard.check_and_record(Uuid::new_v4(), now + chrono::Duration::seconds(30), now),
            "a different nonce is unaffected"
        );
    }

    #[test]
    fn nonce_guard_expires_entries_and_stays_bounded() {
        let guard = NonceGuard::new();
        let t0 = Utc::now();
        let n = Uuid::new_v4();
        assert!(guard.check_and_record(n, t0 + chrono::Duration::seconds(30), t0));
        assert_eq!(guard.len(), 1);

        // Past the window: the entry is reaped, so the same nonce is accepted
        // again — harmless, because the freshness gate rejects the message
        // before the guard is ever consulted.
        let later = t0 + chrono::Duration::seconds(31);
        assert!(guard.check_and_record(
            Uuid::new_v4(),
            later + chrono::Duration::seconds(30),
            later
        ));
        assert_eq!(guard.len(), 1, "expired nonce reaped");

        for _ in 0..(NONCE_GUARD_CAPACITY + 500) {
            guard.check_and_record(Uuid::new_v4(), later + chrono::Duration::seconds(30), later);
        }
        assert!(
            guard.len() <= NONCE_GUARD_CAPACITY + 1,
            "guard must stay bounded, got {}",
            guard.len()
        );
    }

    /// Every order of events the consumer can report, played against the rule:
    /// no trust without a new subscription, and none after a silence until a
    /// heartbeat came back over the new one.
    #[test]
    fn trust_needs_a_new_subscription_and_after_a_silence_a_heartbeat_over_it() {
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Step {
            Subscribed,
            Heartbeat,
            Lost,
            Silent,
        }
        use Step::{Heartbeat, Lost, Silent, Subscribed};
        const STEPS: [Step; 4] = [Subscribed, Heartbeat, Lost, Silent];
        const LENGTH: u32 = 7;

        for mut number in 0..4usize.pow(LENGTH) {
            let mut gate = TrustGate::default();
            let mut played = Vec::new();
            for _ in 0..LENGTH {
                let step = STEPS[number % 4];
                number /= 4;
                let grants = match step {
                    Subscribed => gate.subscribed(),
                    Heartbeat => gate.own_heartbeat(),
                    Lost | Silent => {
                        gate.ended(step == Silent);
                        false
                    }
                };
                played.push(step);
                if !grants {
                    continue;
                }
                // One slice per subscription since the last silence.
                let silence = played.iter().rposition(|s| *s == Silent);
                let since: Vec<&[Step]> = played[silence.map_or(0, |i| i + 1)..]
                    .split(|s| *s == Lost)
                    .collect();
                assert!(
                    since.last().is_some_and(|now| now.contains(&Subscribed)),
                    "no subscription: {played:?}"
                );
                let proven = since.iter().any(|subscription| {
                    subscription
                        .iter()
                        .position(|s| *s == Subscribed)
                        .is_some_and(|i| subscription[i..].contains(&Heartbeat))
                });
                assert!(
                    silence.is_none() || proven,
                    "a silence, and no heartbeat over a subscription since: {played:?}"
                );
            }
        }
    }

    #[test]
    fn the_cache_is_trusted_again_after_a_loss_and_after_a_silence() {
        let mut gate = TrustGate::default();
        assert!(gate.subscribed(), "the first subscription");
        assert!(!gate.own_heartbeat(), "trusted already");

        gate.ended(false);
        assert!(gate.subscribed(), "after a lost connection");

        gate.ended(true);
        assert!(!gate.own_heartbeat(), "one from before the subscription");
        assert!(!gate.subscribed(), "the binding may still be missing");
        gate.ended(false);
        assert!(!gate.subscribed(), "a lost connection proves nothing");
        assert!(gate.own_heartbeat(), "proven");
        assert!(!gate.own_heartbeat(), "once");

        gate.ended(false);
        assert!(gate.subscribed(), "the silence is over");
    }

    #[test]
    fn a_late_heartbeat_does_not_hide_a_silence_from_the_consumer() {
        let liveness = InvalidationLiveness::new();
        let (nonce, now) = (Uuid::new_v4(), Utc::now());
        liveness.mark_subscribed(now);
        liveness.record_sent_heartbeat(nonce);
        liveness.mark_silent();
        assert!(liveness.record_own_heartbeat(nonce, now));
        assert!(liveness.is_silent());
        liveness.mark_subscribed(now);
        assert!(!liveness.is_silent(), "a new subscription starts afresh");
    }

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap() + chrono::Duration::seconds(seconds)
    }

    #[test]
    fn a_flood_of_unverifiable_messages_is_one_alert_a_minute() {
        let mut alert = Alert::default();
        assert_eq!(alert.due(at(0)), Some(1), "the first at once");
        for _ in 0..1_000 {
            assert_eq!(alert.due(at(59)), None);
        }
        assert_eq!(alert.due(at(60)), Some(1_001), "none is uncounted");
        assert_eq!(alert.due(at(-10)), Some(1), "the clock was set back");
    }
}
