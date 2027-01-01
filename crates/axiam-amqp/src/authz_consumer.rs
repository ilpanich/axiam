//! AMQP consumer for async authorization requests.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axiam_authz::AuthorizationEngine;
use axiam_authz::types::{AccessDecision, AccessRequest, SubjectScope};
use axiam_core::error::AxiamError;
use axiam_core::models::tenant::TenantAdmission;
use axiam_core::repository::{
    AmqpNonceRepository, GroupRepository, PermissionRepository, ResourceRepository, RoleRepository,
    ScopeRepository,
};
use chrono::Utc;
use futures_lite::StreamExt;
use lapin::options::{BasicAckOptions, BasicConsumeOptions, BasicNackOptions};
use lapin::types::FieldTable;
use lapin::{BasicProperties, Channel};
use tracing::{error, info, warn};

use crate::confirm::{CHANNELS, PUBLISH_TIMEOUT, PublishChannels, Published};
use crate::connection::{AmqpManager, queues, response_queue, to_the_end};
use crate::error::{AmqpError, Explained};
use crate::messages::{
    AuthzRequest, AuthzResponse, MAX_INBOUND_BODY_BYTES, MIN_ACCEPTED_KEY_VERSION, is_fresh,
    verify_tenant_signature,
};
use crate::reply_queue::{RefusalWarnings, ReplyQueues, ReplyRoute};

/// How long an answer nobody asked for on `axiam.authz.response` stays there.
const UNREAD_ANSWER_TTL_MS: &str = "60000";

/// The properties of an answer. One that is on the shared queue only because its
/// `reply_to` was not honoured expires (S5 review B5): the requester does not
/// read that queue, and the queue is durable and has no limit of its own. The
/// queue's declaration stays as it is, because a broker refuses another one for
/// a queue that exists.
fn answer_properties(route: &ReplyRoute<'_>) -> BasicProperties {
    let properties = BasicProperties::default()
        .with_content_type("application/json".into())
        .with_delivery_mode(2);
    match route {
        ReplyRoute::Refused(_) => properties.with_expiration(UNREAD_ANSWER_TTL_MS.into()),
        ReplyRoute::Requested(_) | ReplyRoute::Shared => properties,
    }
}

/// Outcome of processing a single AMQP authorization-request delivery.
///
/// This is the return type of the broker-free [`process_authz_request`] seam:
/// the pure decode/verify/replay/evaluate logic decides what should happen to
/// the delivery, and the thin consumer loop translates that decision into
/// channel I/O (publish + ack/nack). Keeping the decision separate from the
/// `lapin::Channel`/`Acker` I/O makes every rejection and evaluation branch
/// unit-testable without a live RabbitMQ broker.
#[derive(Debug)]
pub enum AuthzOutcome {
    /// The delivery must be rejected with `nack(requeue: false)` — malformed
    /// payload, unsigned/invalid signature, key_version below the minimum,
    /// stale/future `issued_at`, a replayed nonce, a nonce-store error, or a
    /// (practically unreachable) response-serialization failure. Every one of
    /// these mapped to the same `requeue: false` nack in the original loop, so
    /// they collapse to a single outcome here without changing behavior.
    NackDrop,
    /// The request was accepted and evaluated; the caller must publish this
    /// serialized, signed [`AuthzResponse`] payload to the queue
    /// [`ReplyQueues::route`] names for the delivery's `reply_to`, then ack
    /// the original delivery once the broker confirms the publish.
    Publish(Vec<u8>),
}

/// Decode, verify, replay-check, and evaluate a single serialized
/// [`AuthzRequest`], returning the [`AuthzOutcome`] the consumer loop should
/// enact. This is a behavior-preserving extraction of the per-message body of
/// [`start_authz_consumer`]'s `while let` loop — the loop now only performs
/// channel I/O (consume, publish, ack/nack) around this function.
///
/// `now` is injected (the loop passes `Utc::now()`) so the NEW-4 freshness gate
/// is deterministically testable. All rejection paths return
/// [`AuthzOutcome::NackDrop`], matching the original `nack(requeue: false)`
/// (and the two `nack(BasicNackOptions::default())`, whose `requeue` also
/// defaults to `false`) branches exactly.
///
/// SA-13 (N16, D-3): `tenants` answers whether the request's tenant still
/// admits its principals. A verified, fresh request for a suspended tenant is
/// answered — published, so the caller is not left waiting for a timeout — as a
/// denial with `reason_code` `tenant_suspended`, and the engine is not asked.
#[allow(clippy::too_many_arguments)]
pub async fn process_authz_request<R, P, Res, S, G, N, T>(
    raw: &[u8],
    engine: &AuthorizationEngine<R, P, Res, S, G>,
    master_signing_key: &[u8],
    nonce_repo: &N,
    tenants: &T,
    replay_skew: chrono::Duration,
    now: chrono::DateTime<Utc>,
) -> AuthzOutcome
where
    R: RoleRepository,
    P: PermissionRepository,
    Res: ResourceRepository,
    S: ScopeRepository,
    G: GroupRepository,
    N: AmqpNonceRepository,
    T: TenantAdmission + ?Sized,
{
    process_authz_delivery(
        raw,
        engine,
        master_signing_key,
        nonce_repo,
        tenants,
        replay_skew,
        now,
        false,
    )
    .await
}

/// [`process_authz_request`] for a delivery the broker may mark `redelivered`.
///
/// Such a request was handed out before and never settled: its consumer lost
/// the connection, perhaps after it had recorded the nonce. It is evaluated
/// again rather than refused as a replay of itself; every other check stays.
/// Only the broker sets the mark: a copy somebody publishes arrives without it.
#[allow(clippy::too_many_arguments)]
pub async fn process_authz_delivery<R, P, Res, S, G, N, T>(
    raw: &[u8],
    engine: &AuthorizationEngine<R, P, Res, S, G>,
    master_signing_key: &[u8],
    nonce_repo: &N,
    tenants: &T,
    replay_skew: chrono::Duration,
    now: chrono::DateTime<Utc>,
    redelivered: bool,
) -> AuthzOutcome
where
    R: RoleRepository,
    P: PermissionRepository,
    Res: ResourceRepository,
    S: ScopeRepository,
    G: GroupRepository,
    N: AmqpNonceRepository,
    T: TenantAdmission + ?Sized,
{
    if raw.len() > MAX_INBOUND_BODY_BYTES {
        warn!(len = raw.len(), "Authz request body too large, nacking");
        return AuthzOutcome::NackDrop;
    }

    // Deserialize request. Bad payload → nack requeue:false (not re-deliverable).
    let mut request: AuthzRequest = match serde_json::from_slice(raw) {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "Invalid authz request payload, nacking");
            return AuthzOutcome::NackDrop;
        }
    };

    // SEC-022/SECHRD-08: Verify the per-tenant derived HMAC signature.
    // Unsigned or invalid-signature messages are always rejected —
    // there is no fail-open path (D-05c, T-25-20).
    // Extract the signature before building the canonical form (signature = None).
    let received_sig = request.hmac_signature.take();
    let tenant_id = request.tenant_id;
    let key_version = request.key_version;

    // Canonical payload has hmac_signature = None to reproduce what was signed.
    let canonical_bytes = serde_json::to_vec(&request).unwrap_or_else(|_| raw.to_vec());

    let valid = verify_tenant_signature(
        master_signing_key,
        tenant_id,
        key_version,
        &canonical_bytes,
        received_sig.as_deref(),
    );

    if !valid {
        warn!(
            tenant_id = %tenant_id,
            "AuthzRequest unsigned or HMAC verification failed — rejecting (SEC-022/SECHRD-08)"
        );
        return AuthzOutcome::NackDrop;
    }

    // NEW-4 (hard cutover): reject pre-v2 messages that predate the
    // mandatory nonce/issued_at replay-protection fields.
    if key_version < MIN_ACCEPTED_KEY_VERSION {
        warn!(
            tenant_id = %tenant_id,
            key_version,
            "AuthzRequest key_version below minimum — rejecting (NEW-4 replay protection)"
        );
        return AuthzOutcome::NackDrop;
    }

    // NEW-4: reject stale/future messages outside the freshness window.
    if !is_fresh(request.issued_at, now, replay_skew) {
        warn!(
            tenant_id = %tenant_id,
            issued_at = %request.issued_at,
            "AuthzRequest issued_at outside freshness window — rejecting (NEW-4)"
        );
        return AuthzOutcome::NackDrop;
    }

    // NEW-4: durable nonce dedup. Insert-or-conflict; a ReplayDetected
    // conflict means this exact signed message was already consumed. The
    // nonce only needs to outlive the freshness window (issued_at + skew).
    let nonce_expires_at = request.issued_at + replay_skew;
    match nonce_repo
        .insert_nonce(tenant_id, request.nonce, nonce_expires_at)
        .await
    {
        Ok(()) => {}
        Err(AxiamError::ReplayDetected) if redelivered => {
            info!(%tenant_id, "Evaluating a redelivered authz request again");
        }
        Err(AxiamError::ReplayDetected) => {
            warn!(
                tenant_id = %tenant_id,
                nonce = %request.nonce,
                "AuthzRequest nonce replay detected — rejecting (NEW-4)"
            );
            return AuthzOutcome::NackDrop;
        }
        Err(e) => {
            error!(
                error = %e,
                tenant_id = %tenant_id,
                "Failed to record AuthzRequest nonce — rejecting (dead-letter, NEW-4)"
            );
            return AuthzOutcome::NackDrop;
        }
    }

    let correlation_id = request.correlation_id;
    // SA-15 (N2): every response names its tenant and echoes this nonce.
    let nonce = request.nonce;

    // SA-13 (N16, D-3): a suspended tenant's principals are refused at every
    // door, this one included (and, SB-03, a deleted tenant's) — after the signature, freshness and replay
    // checks (an unverified message learns nothing), before the engine.
    match tenants.admit(tenant_id).await {
        Ok(()) => {}
        Err(AxiamError::TenantSuspended) => {
            warn!(
                tenant_id = %tenant_id,
                correlation_id = %correlation_id,
                "AuthzRequest for a suspended tenant — denying (SA-13)"
            );
            let response = AuthzResponse {
                correlation_id,
                allowed: false,
                reason: Some(AxiamError::TenantSuspended.to_string()),
                reason_code: Some("tenant_suspended".to_string()),
                tenant_id,
                nonce,
                hmac_signature: None,
            };
            return publish_signed(response, master_signing_key, key_version);
        }
        Err(e @ AxiamError::AuthenticationFailed { .. }) => {
            // SB-03 (C3): the tenant is not stored — deleted, or never
            // created — and admits nobody. Denied, not dead-lettered: the
            // message verified, and its caller is waiting for an answer.
            warn!(
                tenant_id = %tenant_id,
                correlation_id = %correlation_id,
                "AuthzRequest for a tenant that no longer exists — denying (SB-03)"
            );
            let response = AuthzResponse {
                correlation_id,
                allowed: false,
                reason: Some(e.to_string()),
                reason_code: None,
                tenant_id,
                nonce,
                hmac_signature: None,
            };
            return publish_signed(response, master_signing_key, key_version);
        }
        Err(e) => {
            // The tenant could not be read: refused as an engine error is,
            // since "I could not tell" must not read as an allow.
            error!(
                error = %e,
                correlation_id = %correlation_id,
                "Could not read the tenant of an authz request"
            );
            let response = AuthzResponse {
                correlation_id,
                allowed: false,
                reason: Some("internal error".to_string()),
                reason_code: None,
                tenant_id,
                nonce,
                hmac_signature: None,
            };
            return publish_signed(response, master_signing_key, key_version);
        }
    }

    // Build access request and evaluate.
    let access_request = AccessRequest {
        tenant_id: request.tenant_id,
        subject_scope: SubjectScope::Tenant,
        subject_id: request.subject_id,
        action: request.action,
        resource_id: request.resource_id,
        scope: request.scope,
    };

    let response = match engine.check_access(&access_request).await {
        // B1: `reason_code` distinguishes "nothing granted this" from "an
        // explicit deny rule refuses it" — see AccessDecision's docs. Matched
        // on the decision itself rather than reconstructed from `allowed`, so
        // the async path cannot drift from the REST and gRPC ones.
        Ok(
            decision @ (AccessDecision::Allow
            | AccessDecision::Deny(_)
            | AccessDecision::DeniedByRule(_)),
        ) => AuthzResponse {
            correlation_id,
            allowed: decision.is_allowed(),
            reason: match &decision {
                AccessDecision::Allow => None,
                _ => Some(decision.reason().to_string()),
            },
            reason_code: Some(decision.reason_code().to_string()),
            tenant_id,
            nonce,
            hmac_signature: None,
        },
        // The request itself is wrong (an over-long name): say so.
        Err(e @ AxiamError::Validation { .. }) => {
            warn!(error = %e, correlation_id = %correlation_id, "AuthzRequest refused");
            AuthzResponse {
                correlation_id,
                allowed: false,
                reason: Some(e.to_string()),
                reason_code: None,
                tenant_id,
                nonce,
                hmac_signature: None,
            }
        }
        Err(e) => {
            error!(
                error = %e,
                correlation_id = %correlation_id,
                "Authorization engine error"
            );
            AuthzResponse {
                correlation_id,
                allowed: false,
                reason: Some("internal error".to_string()),
                // Deliberately no reason_code: an engine error is not an
                // authorization outcome, and labelling it `no_grant` would tell
                // the caller to go ask an admin for access they may already have.
                reason_code: None,
                tenant_id,
                nonce,
                hmac_signature: None,
            }
        }
    };

    publish_signed(response, master_signing_key, key_version)
}

/// SA-15 (N2): sign `response` with the request's per-tenant subkey and
/// serialize it. (Serializing an `AuthzResponse` is effectively infallible; a
/// failure maps to the same requeue:false nack as before.)
fn publish_signed(
    mut response: AuthzResponse,
    master_signing_key: &[u8],
    key_version: u8,
) -> AuthzOutcome {
    response.sign(master_signing_key, key_version);
    match serde_json::to_vec(&response) {
        Ok(p) => AuthzOutcome::Publish(p),
        Err(e) => {
            error!(error = %e, "Failed to serialize authz response");
            AuthzOutcome::NackDrop
        }
    }
}

/// Publish to the shared response queue, declaring it again if it is gone.
async fn publish_shared_response(
    amqp: &Arc<AmqpManager>,
    publisher: &PublishChannels,
    payload: &[u8],
    properties: BasicProperties,
) -> Result<Published, AmqpError> {
    let queue = queues::AUTHZ_RESPONSE;
    let published = publisher
        .publish(queue, payload, properties.clone())
        .await?;
    if published != Published::Unroutable {
        return Ok(published);
    }
    warn!("Shared authz response queue is gone - declaring it again");
    amqp.restore_queues(response_queue()).await;
    publisher.publish(queue, payload, properties).await
}

/// The wait for a confirm while a queue already fails to confirm.
const WAIT_WHILE_UNCONFIRMED: Duration = Duration::from_secs(1);

/// Answers to the queues requesters named.
///
/// The consumer handles one request at a time, for all tenants, and such a queue
/// may never confirm (its node is down, say). So the wait has a limit, and an
/// answer that passed it counts as given: it was sent once and may still arrive,
/// and the requester has a time limit of its own.
struct RequesterAnswers {
    /// Not shared with the common queue's answers: an unconfirmed publish keeps
    /// its channel and its turn.
    publisher: PublishChannels,
    /// The queues with an answer the broker has not confirmed yet: at most one
    /// each, and at most [`CHANNELS`] queues, so a publish never waits for a turn.
    unconfirmed: Arc<Mutex<HashSet<String>>>,
}

impl RequesterAnswers {
    fn new(amqp: Arc<AmqpManager>) -> Self {
        Self {
            publisher: PublishChannels::of(amqp),
            unconfirmed: Arc::default(),
        }
    }

    /// Publish once. `Queued` also if nobody confirmed it in time, or if it was
    /// not sent because the queue, or [`CHANNELS`] others, do not confirm.
    async fn publish(
        &self,
        queue: &str,
        payload: Vec<u8>,
        properties: BasicProperties,
    ) -> Result<Published, AmqpError> {
        let limit = {
            let mut unconfirmed = lock(&self.unconfirmed);
            if unconfirmed.contains(queue) || unconfirmed.len() >= CHANNELS {
                warn!(
                    queue,
                    unconfirmed_queues = unconfirmed.len(),
                    "Authz answer not sent: earlier answers to requesters' queues are unconfirmed"
                );
                return Ok(Published::Queued);
            }
            let limit = if unconfirmed.is_empty() {
                PUBLISH_TIMEOUT
            } else {
                WAIT_WHILE_UNCONFIRMED
            };
            unconfirmed.insert(queue.to_owned());
            limit
        };
        let (publisher, unconfirmed) = (self.publisher.clone(), Arc::clone(&self.unconfirmed));
        let name = queue.to_owned();
        let publish = to_the_end(async move {
            let published = publisher
                .publish_if_there(&name, &payload, properties)
                .await;
            lock(&unconfirmed).remove(&name);
            published
        });
        tokio::time::timeout(limit, publish)
            .await
            .unwrap_or_else(|_| {
                warn!(
                    queue,
                    waited_secs = limit.as_secs(),
                    "Authz answer to a requester's queue not confirmed in time; it may still arrive"
                );
                Ok(Published::Queued)
            })
    }
}

fn lock(queues: &Mutex<HashSet<String>>) -> MutexGuard<'_, HashSet<String>> {
    queues.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Start consuming authorization requests from the `axiam.authz.request` queue.
///
/// Each message is deserialized, evaluated through the authorization engine,
/// and the result is published — signed with the request's tenant subkey and
/// bound to its `nonce` (SA-15, N2) — to the request's AMQP `reply_to` queue
/// when `reply_queues` honours it (H-034), else to `axiam.authz.response`.
/// Messages are acknowledged on success or nacked on failure.
///
/// SEC-022/SECHRD-08: Every `AuthzRequest` is verified before processing —
/// the per-tenant subkey is derived from `master_signing_key` + the
/// message's `tenant_id` + `key_version`, then the `hmac_signature` is
/// checked against it. Messages with an invalid or missing signature are
/// nacked and never processed; there is no fail-open path (D-05c).
///
/// NEW-4 (hard cutover): after a valid signature, the message is additionally
/// rejected (nack, requeue:false) when its `key_version` is below
/// [`MIN_ACCEPTED_KEY_VERSION`], its `issued_at` is outside the ±`replay_skew`
/// freshness window, or its `nonce` has already been consumed (a duplicate in
/// the durable `nonce_repo` store is a replay, unless the broker marks the
/// delivery as redelivered: [`process_authz_delivery`]). There is no v1 grace
/// path.
///
/// `channel` only consumes. The answers are published on other channels of
/// `amqp`, so that a refused publish or declaration does not end the consumer.
///
/// SA-13 (N16): `tenants` is the tenant lifecycle check
/// [`process_authz_request`] applies to every verified request.
pub async fn start_authz_consumer<R, P, Res, S, G, N, T>(
    amqp: Arc<AmqpManager>,
    channel: Channel,
    engine: AuthorizationEngine<R, P, Res, S, G>,
    master_signing_key: Vec<u8>,
    nonce_repo: N,
    tenants: T,
    replay_skew: chrono::Duration,
    reply_queues: ReplyQueues,
) where
    R: RoleRepository + 'static,
    P: PermissionRepository + 'static,
    Res: ResourceRepository + 'static,
    S: ScopeRepository + 'static,
    G: GroupRepository + 'static,
    N: AmqpNonceRepository + 'static,
    T: TenantAdmission + 'static,
{
    info!("Starting authorization AMQP consumer");

    let mut consumer = match channel
        .basic_consume(
            queues::AUTHZ_REQUEST.into(),
            "axiam-authz-consumer".into(),
            BasicConsumeOptions::default(),
            FieldTable::default(),
        )
        .await
    {
        Ok(c) => c,
        Err(e) => {
            error!(error = %Explained(&e), "Failed to start authz consumer");
            return;
        }
    };

    let publisher = PublishChannels::of(Arc::clone(&amqp));
    let requester_answers = RequesterAnswers::new(Arc::clone(&amqp));
    let mut refusals = RefusalWarnings::default();
    while let Some(delivery_result) = consumer.next().await {
        let delivery = match delivery_result {
            Ok(d) => d,
            Err(e) => {
                // lapin reports a closed channel once and then nothing.
                error!(error = %e, "Authorization consumer channel is closed");
                break;
            }
        };

        let tag = delivery.delivery_tag;

        // Decode/verify/replay-check/evaluate off the channel (broker-free,
        // unit-tested via `process_authz_delivery`). The loop only translates
        // the returned outcome into channel I/O below.
        let payload = match process_authz_delivery(
            &delivery.data,
            &engine,
            &master_signing_key,
            &nonce_repo,
            &tenants,
            replay_skew,
            Utc::now(),
            delivery.redelivered,
        )
        .await
        {
            AuthzOutcome::Publish(payload) => payload,
            AuthzOutcome::NackDrop => {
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

        // SA-15 (N2): answer on the request's `reply_to` queue when it names
        // one that is honoured (H-034), otherwise on the shared response queue.
        let reply_to = delivery
            .properties
            .reply_to()
            .as_ref()
            .map(|queue| queue.as_str().to_owned());
        let route = reply_queues.route(reply_to.as_deref());
        if let ReplyRoute::Refused(queue) = route {
            // Only a verified request gets here, so its tenant is proven.
            let tenant_id = serde_json::from_slice::<AuthzRequest>(&delivery.data)
                .map(|request| request.tenant_id)
                .unwrap_or_default();
            refusals.record(tenant_id, queue);
        }
        let properties = answer_properties(&route);
        let published = match route {
            // Without a time limit: a request whose answer may still arrive is
            // not to be refused.
            ReplyRoute::Refused(_) | ReplyRoute::Shared => {
                publish_shared_response(&amqp, &publisher, &payload, properties).await
            }
            // A requester's own queue: it is gone with the requester, and
            // there is nothing to keep the decision for.
            ReplyRoute::Requested(queue) => {
                requester_answers.publish(queue, payload, properties).await
            }
        };

        let confirmed = match published {
            Ok(Published::Queued) => true,
            Ok(other) => {
                warn!(
                    delivery_tag = tag,
                    outcome = ?other,
                    "Authz response publish was not accepted by broker"
                );
                false
            }
            Err(e) => {
                error!(
                    error = %e,
                    delivery_tag = tag,
                    "Authz response publish not confirmed by broker"
                );
                false
            }
        };

        if confirmed {
            if let Err(e) = delivery.acker.ack(BasicAckOptions::default()).await {
                error!(error = %e, delivery_tag = tag, "Failed to ack delivery");
            }
        } else {
            // requeue: false — dead-letter the poison message instead of
            // hot-looping (CQ-B05 / REQ-14 AC-5). After a lost connection
            // this has no effect: the broker delivers the request again.
            let _ = delivery
                .acker
                .nack(BasicNackOptions {
                    requeue: false,
                    ..BasicNackOptions::default()
                })
                .await;
        }
    }

    warn!("Authorization AMQP consumer stream ended");
}
