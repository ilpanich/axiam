//! Webhook delivery service — split into a publish-only `emit()` and a
//! single-attempt `deliver_once()` (CORR-03/D-06/D-07).
//!
//! The old `deliver()` was a detached `tokio::spawn` running an in-process
//! `tokio::time::sleep` exponential-backoff retry loop with ZERO call
//! sites — it died on process restart and never actually ran (CORR-03).
//! `emit()` now only enqueues one webhook-kind `axiam_core::outbound::OutboundMessage`
//! per matching webhook onto the durable `axiam.webhook` AMQP topology (declared
//! via `axiam_amqp::connection::AmqpManager::declare_webhook_topology`);
//! `deliver_once()` is the single-attempt HTTP delivery the generic outbound
//! consumer (`axiam_amqp::outbound`, D-36) drives per (re)delivery through this
//! type's `OutboundDeliverer` implementation. Retry scheduling is now owned by RabbitMQ's
//! native per-message TTL + dead-letter-exchange pair on the retry queue,
//! not by an in-process sleep (D-07).
//!
//! SEC-019/SECHRD-02: Delivery is routed through the shared
//! `axiam_federation::ssrf::guarded_fetch_no_redirect` guard, which resolves
//! the host fresh on every attempt, rejects private/loopback/link-local
//! resolved addresses (DNS-rebinding defence), and — critically — pins the
//! exact validated `IpAddr` into the connection via a fresh single-use client,
//! so `reqwest` cannot independently re-resolve DNS between the SSRF check and
//! the actual send (D-01c; this closes the pin gap the previous
//! `resolve_and_validate_host` + separate `client.post()` pair left open).
//!
//! P23W5-10 (T-112): **a redirect is never followed.** The guard used to be
//! `guarded_fetch`, which follows a `3xx` (each hop SSRF-checked) and re-sends
//! the HMAC-signed request and its body — personal data in an event — to the
//! `Location`, so a receiver's operator could forward deliveries to a host the
//! tenant never registered. A `3xx` is now returned as a response and is a
//! retry, as for the SSF, SCIM and CIBA ping deliverers; a receiver behind a
//! redirect must be registered with its final URL.
//! SEC-031: The webhook secret is stored AES-256-GCM encrypted; it is decrypted
//! in memory for HMAC computation and never serialised in API responses.
//!
//! D-10: signatures use the Stripe-style signed-timestamp scheme rather than a
//! body-only HMAC, so a receiver can enforce a replay window and a forged
//! signature can't be produced from the body alone (T-26-03-01). `v1` covers
//! the timestamp and the body; `v2` (H-131) also the delivery id and the event
//! type, which travel in headers of their own. While a replaced secret is in
//! its grace window (CA-08) both secrets sign, the current one first. The
//! formulas are in [`signature_header`]; every SDK verifies them, against the
//! vectors of `sdks/webhook-signature-vectors.json`.

use axiam_core::at_rest::{AtRestKeyring, Location};
use axiam_core::id::new_id;
use axiam_core::models::webhook::Webhook;
use axiam_core::outbound::{
    DeliveryOutcome, OutboundDeliverer, OutboundError, OutboundFuture, OutboundKind,
    OutboundMessage, OutboundPublisher,
};
use axiam_core::repository::WebhookRepository;
use axiam_federation::ssrf::{self, SsrfError};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use reqwest::StatusCode;
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

/// The longest event type a delivery may carry, in bytes.
const MAX_EVENT_TYPE_BYTES: usize = 255;

/// Error type for webhook delivery helper operations.
#[derive(Debug, thiserror::Error)]
pub enum WebhookError {
    #[error("invalid URL")]
    InvalidUrl,
    #[error("failed to resolve host")]
    ResolveFailed,
    /// The host resolved to an address AXIAM may send to, and the attempt
    /// failed afterwards. The text is the kind of failure and holds no URL.
    #[error("the request failed: {0}")]
    RequestFailed(String),
    #[error("SSRF blocked: resolved IP is private/loopback/link-local")]
    SsrfBlocked,
    #[error("secret decrypt failed: {0}")]
    SecretDecrypt(String),
    #[error("secret encrypt failed: {0}")]
    SecretEncrypt(String),
    #[error("webhook encryption key is not configured (AXIAM__AUTH__PKI_ENCRYPTION_KEY unset)")]
    EncryptionKeyMissing,
    /// The webhook row could not be fetched (not found, or a repository
    /// error) when `deliver_once` tried to resolve it by ID. Distinct from
    /// the crypto-flavored variants above so a consumer (26-07) can tell a
    /// missing/deleted webhook apart from a decrypt failure.
    #[error("webhook lookup failed: {0}")]
    WebhookLookupFailed(String),
    /// SA-14 (N3): the webhook is disabled, so nothing is sent. Terminal:
    /// the deliverer dead-letters rather than retries it.
    #[error("webhook is disabled")]
    Disabled,
    /// SA-14 (N3): the webhook does not subscribe to the message's event, so
    /// nothing is sent. Terminal, as [`Self::Disabled`].
    #[error("webhook is not subscribed to this event")]
    NotSubscribed,
    /// H-131: the event type cannot be sent as a header and signed without
    /// ambiguity (it is not 1 to 255 bytes of visible ASCII), so nothing is
    /// sent. Terminal, as [`Self::Disabled`].
    #[error("the event type is not 1 to 255 bytes of visible ASCII")]
    InvalidEventType,
}

impl WebhookError {
    /// Whether retrying cannot change the answer: the webhook, as stored, does
    /// not accept this delivery.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Disabled | Self::NotSubscribed | Self::InvalidEventType
        )
    }
}

impl From<WebhookError> for crate::error::AxiamApiError {
    fn from(err: WebhookError) -> Self {
        match err {
            // D-01/SEC-059: fail-closed, not an internal 500 — the caller can
            // retry once an operator configures the key. Never leaks crypto
            // internals, just states the subsystem is unavailable.
            WebhookError::EncryptionKeyMissing => {
                axiam_core::error::AxiamError::ServiceUnavailable(
                    "webhook subsystem unavailable: encryption key not configured".to_string(),
                )
                .into()
            }
            WebhookError::WebhookLookupFailed(msg) => {
                axiam_core::error::AxiamError::WebhookDelivery(msg).into()
            }
            e @ (WebhookError::Disabled
            | WebhookError::NotSubscribed
            | WebhookError::InvalidEventType) => {
                axiam_core::error::AxiamError::WebhookDelivery(e.to_string()).into()
            }
            other => axiam_core::error::AxiamError::Crypto(other.to_string()).into(),
        }
    }
}

/// Maps the shared guard's error type onto `WebhookError` so a blocked or
/// unresolvable delivery target flows through the existing fail-closed
/// `From<WebhookError> for AxiamApiError` mapping — never a panic or a raw
/// 500 (D-01a: single shared guard, single error-mapping style).
impl From<SsrfError> for WebhookError {
    fn from(err: SsrfError) -> Self {
        match err {
            SsrfError::InvalidUrl => WebhookError::InvalidUrl,
            SsrfError::ResolveFailed => WebhookError::ResolveFailed,
            SsrfError::Blocked => WebhookError::SsrfBlocked,
            // SEC-069: a non-HTTPS target is treated as a blocked delivery
            // (webhooks must be HTTPS); an over-large response is also a
            // fail-closed rejection.
            SsrfError::InsecureScheme => WebhookError::SsrfBlocked,
            // A request/client-build/redirect/oversize failure at send time is
            // not itself an SSRF verdict, and not a failed lookup either.
            SsrfError::RequestFailed(kind) => WebhookError::RequestFailed(kind),
            e @ (SsrfError::ClientBuildFailed
            | SsrfError::TooManyRedirects
            | SsrfError::ResponseTooLarge(_)) => WebhookError::RequestFailed(e.to_string()),
        }
    }
}

/// Webhook delivery service.
///
/// `emit()` publishes matching-webhook delivery messages onto the durable
/// `axiam.webhook` AMQP topology; `deliver_once()` performs a single
/// SSRF-guarded HTTP attempt for the AMQP consumer (26-07) to drive per
/// (re)delivery.
#[derive(Clone)]
pub struct WebhookDeliveryService<W> {
    repo: W,
    /// The keys that seal and open webhook secrets stored at rest. Corresponds to `AXIAM__AUTH__PKI_ENCRYPTION_KEY` (SEC-031/SEC-059).
    /// `None` when the env var is unset — the server still boots (this is
    /// an optional subsystem), but registration (`encrypt_secret`) and
    /// delivery (`deliver_once`) both refuse to operate rather than falling
    /// back to an all-zero/constant key.
    encryption_key: Option<AtRestKeyring>,
    /// The guarded fetch's `allow_private`. **Always `false`** except for the
    /// integration tests' loopback receiver, which turn it on through
    /// [`Self::admitting_private_networks_for_tests`] and nothing else — the
    /// same seam, with the same name, as the SSF push deliverer's.
    allow_private: bool,
}

impl<W: WebhookRepository + Clone + 'static> WebhookDeliveryService<W> {
    pub fn new(repo: W, encryption_key: Option<AtRestKeyring>) -> Self {
        // No `reqwest::Client` is stored here any more: `ssrf::guarded_fetch_no_redirect`
        // (D-01c) builds a fresh, single-use, IP-pinned client per delivery
        // attempt, so a long-lived pooled client here would sit unused for
        // sends and only invite drift back toward the un-pinned pre-25-02
        // behavior.
        Self {
            repo,
            encryption_key,
            allow_private: false,
        }
    }

    /// Let a delivery reach a loopback / private-network `http://` receiver.
    ///
    /// Test-only: turns the first hop's address rule and the HTTPS requirement
    /// off, exactly like the guarded fetch's own `allow_private` seam. The
    /// composition root's tests that deliver to a loopback receiver call it
    /// (through `ServeOptions`); production never does.
    #[doc(hidden)]
    #[must_use]
    pub fn admitting_private_networks_for_tests(mut self) -> Self {
        self.allow_private = true;
        self
    }

    /// Encrypt a plaintext webhook secret with AES-256-GCM for storage
    /// (SEC-031/D-02). Fail-closed: returns `WebhookError::EncryptionKeyMissing`
    /// when no encryption key is configured, rather than storing the secret
    /// in plaintext or falling back to a constant key.
    ///
    /// The result can be stored only in the webhook `webhook_id` of `tenant_id`.
    pub fn encrypt_secret(
        &self,
        tenant_id: Uuid,
        webhook_id: Uuid,
        plaintext: &str,
    ) -> Result<String, WebhookError> {
        self.encryption_key
            .as_ref()
            .ok_or(WebhookError::EncryptionKeyMissing)?
            .seal_text(
                &Location::webhook_secret(tenant_id, webhook_id),
                plaintext.as_bytes(),
            )
            .map_err(|e| WebhookError::SecretEncrypt(e.to_string()))
    }

    /// Whether `plaintext` is the current secret of `webhook`, compared in
    /// constant time (CA-08). A value that cannot be decrypted is no known
    /// secret, so it is not equal to any.
    pub fn is_stored_secret(&self, webhook: &Webhook, plaintext: &str) -> bool {
        self.decrypt_secret(webhook, &webhook.secret)
            .is_ok_and(|current| current.as_bytes().ct_eq(plaintext.as_bytes()).into())
    }

    /// SEC-031: decrypt a stored secret of `webhook`, the current or the previous
    /// one, for the HMAC computation.
    fn decrypt_secret(&self, webhook: &Webhook, stored: &str) -> Result<String, WebhookError> {
        let bytes = self
            .encryption_key
            .as_ref()
            .ok_or(WebhookError::EncryptionKeyMissing)?
            .open(
                &Location::webhook_secret(webhook.tenant_id, webhook.id),
                stored,
            )
            .map_err(|e| WebhookError::SecretDecrypt(e.to_string()))?;
        std::str::from_utf8(&bytes)
            .map(str::to_owned)
            .map_err(|e| WebhookError::SecretDecrypt(format!("secret not valid UTF-8: {e}")))
    }

    /// The secrets that sign a delivery at `now`: the current one and, while
    /// its grace window is open, the one it replaced (CA-08). A previous secret
    /// that cannot be decrypted is logged and left out; the delivery goes on.
    fn signing_secrets(
        &self,
        webhook: &Webhook,
        now: DateTime<Utc>,
    ) -> Result<Vec<String>, WebhookError> {
        let mut secrets = vec![self.decrypt_secret(webhook, &webhook.secret)?];
        if let Some((previous, _)) = webhook.active_previous_secret(now) {
            match self.decrypt_secret(webhook, previous) {
                Ok(secret) => secrets.push(secret),
                Err(e) => tracing::error!(
                    webhook_id = %webhook.id,
                    tenant_id = %webhook.tenant_id,
                    error = %e,
                    "the webhook's previous secret cannot be read; signing with the current one"
                ),
            }
        }
        Ok(secrets)
    }

    /// Publish-only replacement for the old `deliver()` (D-06): fetches the
    /// webhooks matching `event_type` for `tenant_id` and enqueues ONE
    /// webhook-kind `OutboundMessage` per webhook via the injected
    /// `OutboundPublisher` (on the wire: the same `WebhookMessage` JSON on
    /// `axiam.webhook` as before). Performs no HTTP call and does not spawn a
    /// detached task; the AMQP consumer drives `deliver_once` per
    /// (re)delivery.
    pub async fn emit(
        &self,
        publisher: &dyn OutboundPublisher,
        tenant_id: Uuid,
        event_type: String,
        payload: serde_json::Value,
    ) {
        let webhooks = match self.repo.get_by_event(tenant_id, &event_type).await {
            Ok(w) => w,
            Err(e) => {
                tracing::error!(
                    %tenant_id, %event_type,
                    "failed to fetch webhooks for emit: {e}"
                );
                return;
            }
        };

        for webhook in webhooks {
            let msg = OutboundMessage {
                kind: OutboundKind::Webhook,
                tenant_id,
                target_id: webhook.id,
                delivery_id: new_id(),
                event_type: event_type.clone(),
                payload: payload.clone(),
                attempt: 0,
            };

            if let Err(e) = publisher.enqueue(&msg).await {
                tracing::error!(
                    webhook_id = %webhook.id,
                    %tenant_id, %event_type,
                    "failed to publish webhook delivery message: {e}"
                );
            }
        }
    }

    /// Single-attempt webhook delivery (D-06/D-07). Decrypts the stored
    /// secret, computes the signature header (D-10, H-131),
    /// and performs exactly one `ssrf::guarded_fetch_no_redirect` POST. Contains NO
    /// retry loop and NO in-process delay — AMQP TTL+DLX (declared via
    /// `axiam_amqp::connection::AmqpManager::declare_webhook_topology`) now
    /// owns retry scheduling. Returns `Ok(StatusCode)` (which may be a
    /// non-2xx status) or `Err(WebhookError)` and leaves the ack/nack/
    /// republish-to-retry-queue decision to the caller (the AMQP consumer,
    /// wired in 26-07).
    ///
    /// `tenant_id` scopes the webhook lookup — `WebhookRepository::get_by_id`
    /// is tenant-scoped per AXIAM's multi-tenant data-isolation model. The
    /// caller resolves it from the `WebhookMessage.tenant_id` field this
    /// plan adds to the DTO (not present in the original plan sketch, which
    /// omitted it — added here because tenant-scoping the lookup is a
    /// correctness/data-isolation requirement, not optional).
    pub async fn deliver_once(
        &self,
        tenant_id: Uuid,
        webhook_id: Uuid,
        delivery_id: Uuid,
        event_type: &str,
        payload: &serde_json::Value,
    ) -> Result<StatusCode, WebhookError> {
        // D-01/SEC-059: refuse delivery (fail-closed) when no encryption key
        // is configured — never decrypt stored secrets with a
        // placeholder/all-zero key.
        if self.encryption_key.is_none() {
            return Err(WebhookError::EncryptionKeyMissing);
        }

        let webhook = self
            .repo
            .get_by_id(tenant_id, webhook_id)
            .await
            .map_err(|e| WebhookError::WebhookLookupFailed(e.to_string()))?;

        // SA-14 (N3): this is the sink of every queued delivery, so it enforces
        // what `emit` filters on — a message already queued when the webhook
        // was disabled or its subscription changed, or one written onto the
        // queue by anyone else, is not POSTed. Exact match, as `get_by_event`.
        if !webhook.enabled {
            return Err(WebhookError::Disabled);
        }
        if !webhook.events.iter().any(|e| e == event_type) {
            return Err(WebhookError::NotSubscribed);
        }
        if !is_signable_event_type(event_type) {
            return Err(WebhookError::InvalidEventType);
        }

        let body = serde_json::to_string(payload).unwrap_or_default();

        let now = Utc::now();
        let secrets = self.signing_secrets(&webhook, now)?;
        let timestamp = now.timestamp();
        let delivery_id_header = delivery_id.to_string();
        let signature = signature_header(
            &secrets,
            timestamp,
            &delivery_id_header,
            event_type,
            body.as_bytes(),
        );

        // SEC-019/SECHRD-02: `guarded_fetch_no_redirect` resolves the host fresh
        // on this attempt, rejects a private/loopback/link-local resolved address,
        // and pins the exact validated IpAddr into a fresh single-use client
        // for the POST — no separate, independently-resolving `client.post()`
        // call remains, so `reqwest` cannot re-resolve DNS between the check
        // and the send (D-01c). One hop: a `3xx` comes back as a response and
        // is never followed (P23W5-10, T-112). `allow_private=false`: this is
        // the production delivery path, never the test seam
        // (`self.allow_private` is `false` unless a test turned it on).
        let body_for_send = body.clone();
        let timestamp_header = timestamp.to_string();
        let signature_header = signature.clone();
        let event_type_header = event_type.to_string();
        let result =
            ssrf::guarded_fetch_no_redirect(&webhook.url, self.allow_private, move |c, u| {
                c.post(u)
                    .header("Content-Type", "application/json")
                    .header("X-Axiam-Timestamp", &timestamp_header)
                    .header("X-Axiam-Signature", &signature_header)
                    .header("X-Axiam-Event", &event_type_header)
                    .header("X-Axiam-Delivery", &delivery_id_header)
                    .body(body_for_send.clone())
            })
            .await;

        match result {
            Ok(resp) => {
                let status = resp.status();
                tracing::info!(
                    webhook_id = %webhook_id,
                    %delivery_id,
                    %event_type,
                    %status,
                    "webhook delivery attempt completed"
                );
                Ok(status)
            }
            Err(e) => {
                let webhook_err: WebhookError = e.into();
                tracing::warn!(
                    webhook_id = %webhook_id,
                    %delivery_id,
                    %event_type,
                    error = %webhook_err,
                    "webhook delivery attempt failed"
                );
                Err(webhook_err)
            }
        }
    }
}

/// The webhook kind's deliverer (D-36): one `deliver_once` attempt, classified
/// for the generic consume loop.
///
/// * 2xx: `Delivered`, carrying the status for the success audit record.
/// * a `3xx`: `Retry` with a fixed reason; the `Location` is never followed
///   (P23W5-10, T-112), so the receiver's operator can fix the registered URL.
/// * any other status: `Retry` with reason `non-2xx status: <code>`.
/// * `WebhookError::Disabled` / `NotSubscribed` (SA-14) / `InvalidEventType`
///   (H-131): `DeadLetter`.
/// * any other `WebhookError` (SSRF-blocked, secret-decrypt failure, lookup
///   failure, ...): `Retry` with the error's text. Today's behaviour retries every failure up to
///   `AXIAM__WEBHOOK__MAX_ATTEMPTS`; this classification keeps that.
impl<W: WebhookRepository + Clone + 'static> OutboundDeliverer for WebhookDeliveryService<W> {
    fn kind(&self) -> OutboundKind {
        OutboundKind::Webhook
    }

    fn deliver_attempt<'a>(
        &'a self,
        msg: &'a OutboundMessage,
    ) -> OutboundFuture<'a, Result<DeliveryOutcome, OutboundError>> {
        Box::pin(async move {
            if msg.kind != OutboundKind::Webhook {
                return Ok(DeliveryOutcome::DeadLetter {
                    reason: format!("not a webhook message: {}", msg.kind),
                });
            }
            let result = self
                .deliver_once(
                    msg.tenant_id,
                    msg.target_id,
                    msg.delivery_id,
                    &msg.event_type,
                    &msg.payload,
                )
                .await;
            Ok(match result {
                Ok(status) if status.is_success() => DeliveryOutcome::Delivered {
                    response_status: Some(status.as_u16()),
                },
                // Never followed: the body is signed for the registered URL.
                Ok(status) if status.is_redirection() => DeliveryOutcome::Retry {
                    reason: "the receiver answered with a redirect, which is not followed".into(),
                },
                Ok(status) => DeliveryOutcome::Retry {
                    reason: format!("non-2xx status: {}", status.as_u16()),
                },
                // SA-14: a disabled or unsubscribed webhook stays that way,
                // and so does an event type that cannot be signed (H-131).
                Err(e) if e.is_terminal() => DeliveryOutcome::DeadLetter {
                    reason: e.to_string(),
                },
                Err(e) => DeliveryOutcome::Retry {
                    reason: e.to_string(),
                },
            })
        })
    }
}

/// Whether `event_type` is 1 to 255 bytes of visible ASCII (0x21 to 0x7E), so
/// that it goes into a header as it is and holds no line feed, the separator of
/// the `v2` input (H-131).
fn is_signable_event_type(event_type: &str) -> bool {
    (1..=MAX_EVENT_TYPE_BYTES).contains(&event_type.len())
        && event_type.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// The `X-Axiam-Signature` value:
/// `t=<timestamp>,v1=<hex>[,v1=<hex>],v2=<hex>[,v2=<hex>]`, one value of each
/// version per secret, in the order of `secrets`.
///
/// * `v1 = HMAC-SHA256(secret, "<timestamp>.<body>")` (D-10): binding the
///   timestamp lets a receiver enforce a replay window.
/// * `v2 = HMAC-SHA-512(secret, "axiam-webhook-v2\n<timestamp>\n<delivery_id>\n<event_type>\n<body>")`
///   (H-131): the three values before the body cannot hold a line feed, so the
///   signed text splits in one way only.
///
/// Both are lowercase hex. The delivery id and the event type are what
/// `X-Axiam-Delivery` and `X-Axiam-Event` carry, byte for byte.
fn signature_header(
    secrets: &[String],
    timestamp: i64,
    delivery_id: &str,
    event_type: &str,
    body: &[u8],
) -> String {
    let v1_prefix = format!("{timestamp}.");
    let v2_prefix = format!("axiam-webhook-v2\n{timestamp}\n{delivery_id}\n{event_type}\n");
    let v1 = secrets.iter().map(|secret| {
        let mut mac =
            <HmacSha256 as hmac::KeyInit>::new_from_slice(secret.as_bytes()).expect("HMAC key");
        mac.update(v1_prefix.as_bytes());
        mac.update(body);
        format!("v1={}", hex::encode(mac.finalize().into_bytes()))
    });
    let v2 = secrets.iter().map(|secret| {
        let mut mac =
            <HmacSha512 as hmac::KeyInit>::new_from_slice(secret.as_bytes()).expect("HMAC key");
        mac.update(v2_prefix.as_bytes());
        mac.update(body);
        format!("v2={}", hex::encode(mac.finalize().into_bytes()))
    });
    std::iter::once(format!("t={timestamp}"))
        .chain(v1)
        .chain(v2)
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    /// The delivery's only way out is the one-hop guard (P23W5-10, T-112):
    /// pinned against the source so a redirect-following `guarded_fetch` cannot
    /// come back beside it without this test saying so.
    #[test]
    fn delivery_goes_through_the_no_redirect_guarded_fetch_and_nothing_else() {
        let source = include_str!("webhook.rs");
        let production = source
            .split("#[cfg(test)]")
            .next()
            .expect("the production half of the file");
        assert_eq!(production.matches("guarded_fetch_no_redirect(").count(), 1);
        assert_eq!(production.matches("guarded_fetch(").count(), 0);
        assert_eq!(production.matches("guarded_fetch_with_cap(").count(), 0);
    }

    /// The case `name` of the vectors every SDK verifies
    /// (`scripts/gen-webhook-vectors.py`, an independent computation).
    fn vector(name: &str) -> serde_json::Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../sdks/webhook-signature-vectors.json"
        );
        let file: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("the vectors"))
                .expect("JSON");
        file["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .find(|case| case["name"] == name)
            .unwrap_or_else(|| panic!("no vector {name}"))
            .clone()
    }

    /// The header this server makes for a vector's inputs.
    fn header_for(case: &serde_json::Value, secrets: &[&str]) -> String {
        let text = |key: &str| case[key].as_str().expect("a string").to_owned();
        let secrets: Vec<String> = secrets.iter().map(|s| (*s).to_owned()).collect();
        signature_header(
            &secrets,
            case["now"].as_i64().expect("a timestamp"),
            &text("delivery_header"),
            &text("event_header"),
            &hex::decode(text("body_hex")).expect("hex"),
        )
    }

    #[test]
    fn the_signature_header_is_the_published_vector() {
        for name in ["mixed", "empty_body", "utf8_body"] {
            let case = vector(name);
            let secret = case["secret"].as_str().expect("a secret").to_owned();
            assert_eq!(
                header_for(&case, &[&secret]),
                case["signature_header"].as_str().expect("a header"),
                "{name}"
            );
        }
    }

    /// CA-08: `v1,v1,v2,v2`, the current secret first in each pair.
    #[test]
    fn two_secrets_sign_in_the_order_of_the_published_vector() {
        let case = vector("rotation_receiver_new_secret");
        let old = vector("rotation_receiver_old_secret");
        let secrets = [
            case["secret"].as_str().expect("new"),
            old["secret"].as_str().expect("old"),
        ];
        let header = header_for(&case, &secrets);
        assert_eq!(header, case["signature_header"].as_str().expect("a header"));
        let keys: Vec<&str> = header
            .split(',')
            .map(|element| element.split_once('=').expect("key=value").0)
            .collect();
        assert_eq!(keys, ["t", "v1", "v1", "v2", "v2"]);
    }

    /// H-131: only visible ASCII, so neither a line feed nor anything a header
    /// would alter can be in the signed event type.
    #[test]
    fn only_a_visible_ascii_event_type_is_signed() {
        for good in ["user.created", "!", "~", &"e".repeat(255)] {
            assert!(is_signable_event_type(good), "{good:?}");
        }
        for bad in [
            "",
            "user created",
            "a\nb",
            "a\r",
            "a\t",
            "a\0",
            "a\u{7f}",
            "caf\u{e9}",
            &"e".repeat(256),
        ] {
            assert!(!is_signable_event_type(bad), "{bad:?}");
        }
    }

    // ---- SSRF protection tests (SEC-019/SECHRD-02) ----
    //
    // These exercise the shared `axiam_federation::ssrf` guard directly
    // (rather than a local duplicate) to prove webhook.rs genuinely forwards
    // to it and no byte-identical copy of the classification logic remains
    // (D-01a). Guard-internal edge cases already have their own coverage in
    // `axiam_federation::ssrf`'s test module (25-01).

    #[test]
    fn webhook_ssrf_loopback_v4_blocked() {
        let ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        assert!(ssrf::is_disallowed_ip(ip), "127.0.0.1 must be blocked");
    }

    #[test]
    fn webhook_ssrf_rfc1918_10x_blocked() {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert!(ssrf::is_disallowed_ip(ip), "10.x must be blocked");
    }

    #[test]
    fn webhook_ssrf_rfc1918_172_blocked() {
        let ip = IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1));
        assert!(ssrf::is_disallowed_ip(ip), "172.16.x must be blocked");
    }

    #[test]
    fn webhook_ssrf_rfc1918_192168_blocked() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        assert!(ssrf::is_disallowed_ip(ip), "192.168.x must be blocked");
    }

    #[test]
    fn webhook_ssrf_link_local_blocked() {
        let ip = IpAddr::V4(Ipv4Addr::new(169, 254, 0, 1));
        assert!(
            ssrf::is_disallowed_ip(ip),
            "169.254.x link-local must be blocked"
        );
    }

    #[test]
    fn webhook_ssrf_broadcast_blocked() {
        let ip = IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255));
        assert!(ssrf::is_disallowed_ip(ip), "broadcast must be blocked");
    }

    #[test]
    fn webhook_ssrf_loopback_v6_blocked() {
        let ip = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1));
        assert!(ssrf::is_disallowed_ip(ip), "::1 must be blocked");
    }

    #[test]
    fn webhook_ssrf_link_local_v6_blocked() {
        // fe80::1
        let ip = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        assert!(
            ssrf::is_disallowed_ip(ip),
            "fe80:: link-local must be blocked"
        );
    }

    /// SEC-094: the four blocked-v4 assertions above all passed while
    /// `::ffff:10.0.0.1` sailed through — which is exactly why the bypass
    /// survived review. A tenant admin's webhook host only has to publish an
    /// `AAAA` record for the mapped form. These are the same four addresses,
    /// in the encoding the old predicate missed.
    #[test]
    fn webhook_ssrf_ipv4_mapped_ipv6_blocked() {
        for literal in [
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:172.16.0.1",
            "::ffff:192.168.1.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
        ] {
            let ip: IpAddr = literal.parse().expect("literal parses");
            assert!(
                ssrf::is_disallowed_ip(ip),
                "{literal} must be blocked (SEC-094)"
            );
        }
    }

    #[test]
    fn webhook_ssrf_public_ipv4_allowed() {
        let ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)); // example.com
        assert!(!ssrf::is_disallowed_ip(ip), "public IP must be allowed");
    }

    #[test]
    fn webhook_ssrf_invalid_url_rejected() {
        // Synchronous check — just verify parsing fails
        let result = url::Url::parse("not-a-url");
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn webhook_ssrf_resolve_loopback_url_blocked() {
        // 127.0.0.1 resolves directly to loopback
        let result = ssrf::resolve_and_pick("127.0.0.1", 443, false).await;
        assert!(
            matches!(result, Err(SsrfError::Blocked)),
            "127.0.0.1 must be SSRF-blocked, got: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn webhook_ssrf_resolve_rfc1918_url_blocked() {
        let result = ssrf::resolve_and_pick("10.0.0.1", 443, false).await;
        assert!(
            matches!(result, Err(SsrfError::Blocked)),
            "10.x must be SSRF-blocked, got: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn webhook_ssrf_resolve_192168_blocked() {
        let result = ssrf::resolve_and_pick("192.168.1.1", 443, false).await;
        assert!(
            matches!(result, Err(SsrfError::Blocked)),
            "192.168.x must be blocked"
        );
    }

    /// SECHRD-02: a blocked target must map through `WebhookError::SsrfBlocked`
    /// (and therefore the existing fail-closed `AxiamApiError` mapping), not a
    /// panic or a generic error — proving the `From<SsrfError> for WebhookError`
    /// bridge added in this plan.
    #[test]
    fn ssrf_error_blocked_maps_to_webhook_error_ssrf_blocked() {
        let err: WebhookError = SsrfError::Blocked.into();
        assert!(matches!(err, WebhookError::SsrfBlocked));
    }

    // ---- Remaining `From<SsrfError> for WebhookError` arms (D-01a) ----

    #[test]
    fn ssrf_error_invalid_url_maps_to_webhook_error_invalid_url() {
        let err: WebhookError = SsrfError::InvalidUrl.into();
        assert!(matches!(err, WebhookError::InvalidUrl));
    }

    #[test]
    fn ssrf_error_resolve_failed_maps_to_webhook_error_resolve_failed() {
        let err: WebhookError = SsrfError::ResolveFailed.into();
        assert!(matches!(err, WebhookError::ResolveFailed));
    }

    #[test]
    fn ssrf_error_insecure_scheme_maps_to_webhook_error_ssrf_blocked() {
        // SEC-069: a non-HTTPS target is treated as a blocked delivery.
        let err: WebhookError = SsrfError::InsecureScheme.into();
        assert!(matches!(err, WebhookError::SsrfBlocked));
    }

    /// The receiver may well have been reached, so the log must not blame the
    /// name lookup.
    #[test]
    fn a_send_that_failed_is_not_reported_as_a_resolution_failure() {
        for (guard, text) in [
            (
                SsrfError::RequestFailed("TLS handshake failed".into()),
                "the request failed: TLS handshake failed",
            ),
            (
                SsrfError::ClientBuildFailed,
                "the request failed: failed to build HTTP client",
            ),
            (
                SsrfError::TooManyRedirects,
                "the request failed: too many redirects",
            ),
            (
                SsrfError::ResponseTooLarge(1),
                "the request failed: SSRF blocked: response body exceeds the 1-byte cap",
            ),
        ] {
            assert_eq!(WebhookError::from(guard).to_string(), text);
        }
    }

    // ---- `From<WebhookError> for AxiamApiError` status-code mapping ----
    //
    // `deliver_once`'s `Err(WebhookError)` is only ever converted through
    // this `From` impl by a caller that turns it into an HTTP response (no
    // existing test does so directly — the AMQP consumer only calls
    // `.to_string()` on it, and the direct `deliver_once` tests just assert
    // `is_err()`). These prove the mapping itself, independent of any
    // particular caller.

    #[test]
    fn webhook_error_encryption_key_missing_maps_to_503() {
        use actix_web::ResponseError;
        use actix_web::http::StatusCode;
        let api_err: crate::error::AxiamApiError = WebhookError::EncryptionKeyMissing.into();
        assert_eq!(api_err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn webhook_error_lookup_failed_maps_to_500() {
        use actix_web::ResponseError;
        use actix_web::http::StatusCode;
        let api_err: crate::error::AxiamApiError =
            WebhookError::WebhookLookupFailed("not found".into()).into();
        assert_eq!(api_err.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn webhook_error_other_variants_map_to_500() {
        use actix_web::ResponseError;
        use actix_web::http::StatusCode;
        for err in [
            WebhookError::InvalidUrl,
            WebhookError::ResolveFailed,
            WebhookError::SsrfBlocked,
            WebhookError::SecretDecrypt("bad ciphertext".into()),
            WebhookError::SecretEncrypt("key rejected".into()),
        ] {
            let api_err: crate::error::AxiamApiError = err.into();
            assert_eq!(api_err.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        }
    }
}

/// This file and the registry agree (CA-05).
#[cfg(test)]
mod crypto_policy_tests {
    use super::*;
    use axiam_core::crypto_policy::{Alg, find};

    fn mac(id: &str, key: &[u8], input: &[u8]) -> String {
        match find(id).unwrap().current {
            Alg::HmacSha256 => {
                let mut mac = <HmacSha256 as hmac::KeyInit>::new_from_slice(key).unwrap();
                mac.update(input);
                hex::encode(mac.finalize().into_bytes())
            }
            Alg::HmacSha512 => {
                let mut mac = <HmacSha512 as hmac::KeyInit>::new_from_slice(key).unwrap();
                mac.update(input);
                hex::encode(mac.finalize().into_bytes())
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_delivery_is_signed_as_the_registry_says() {
        let secret = Uuid::new_v4().to_string();
        let v1 = mac("webhook-signature-v1", secret.as_bytes(), b"7.{}");
        let v2 = mac(
            "webhook-signature-v2",
            secret.as_bytes(),
            b"axiam-webhook-v2\n7\nd\ne\n{}",
        );
        assert!(signature_header(&[secret], 7, "d", "e", b"{}") == format!("t=7,v1={v1},v2={v2}"));
    }
}
