//! AMQP message types for serialization/deserialization.
//!
//! `MailType` and `OutboundMailMessage` are defined in `axiam-core::models::mail`
//! so that crates which cannot depend on `axiam-amqp` (e.g. `axiam-audit`) can
//! still build outbound mail messages.  They are re-exported here for convenience.
//!
//! SEC-022/055: `AuthzRequest` and `AuditEventMessage` carry an HMAC-SHA256
//! signature over the serialized payload body. Publishers set it; consumers
//! verify it. The signing key is a per-tenant AMQP signing secret.
//!
//! SEC-055: The `to_address` field in `OutboundMailMessage` is treated as
//! advisory; the actual recipient is always resolved server-side from
//! `user_id` + `tenant_id` to prevent recipient hijacking.

use chrono::{DateTime, Utc};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;

pub use axiam_core::models::mail::{MailType, OutboundMailMessage};

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// HKDF per-tenant key derivation (SECHRD-08 / D-05a/b)
// ---------------------------------------------------------------------------

/// Fixed application-level salt for HKDF tenant-key derivation. HKDF salts
/// are not secret; domain separation comes from the `info` parameter below.
pub(crate) const APP_SALT: &[u8] = b"axiam-amqp-hkdf-salt-v1";

/// Fixed domain-separation tag mixed into HKDF's `info` parameter so a
/// derived AMQP signing subkey can never collide with a subkey derived for
/// any other purpose from the same master key.
const DOMAIN_TAG: &[u8] = b"axiam-amqp-v1";

/// Current message envelope key version (SECHRD-08 / D-05b, NEW-4). Bump this
/// when rotating the master signing key OR when changing the signed envelope
/// shape; `key_version` travels on the wire so a verifier always derives the
/// subkey the publisher actually used.
///
/// NEW-4 (v2): the signed body now MUST carry a `nonce` + `issued_at` for
/// replay protection. Consumers **reject** (nack, requeue:false) any message
/// with `key_version < 2` — this is a hard cutover, there is no v1 grace path.
pub const CURRENT_KEY_VERSION: u8 = 2;

/// Minimum accepted envelope key version (NEW-4 hard cutover). Any message
/// with `key_version` below this is rejected outright — it predates the
/// mandatory `nonce`/`issued_at` replay-protection fields.
pub const MIN_ACCEPTED_KEY_VERSION: u8 = 2;

/// Default freshness skew for the `issued_at` acceptance window (NEW-4).
/// A message is accepted only when its `issued_at` lies within ±5 minutes of
/// the consumer's current clock. This bounds both clock drift and how long a
/// captured message stays replay-eligible before the freshness gate rejects it.
pub const DEFAULT_FRESHNESS_SKEW_SECS: i64 = 300;

fn default_key_version() -> u8 {
    CURRENT_KEY_VERSION
}

/// Serde default for `nonce` (NEW-4). A v1 message lacks this field; it
/// deserializes to the nil UUID and is then rejected by the `key_version < 2`
/// gate before the nonce is ever consulted, so the concrete value is inert.
fn default_nonce() -> Uuid {
    Uuid::nil()
}

/// Serde default for `issued_at` (NEW-4). A v1 message lacks this field; it
/// deserializes to the Unix epoch — far outside any freshness window — so a
/// message that somehow bypassed the `key_version` gate would still fail the
/// freshness check. `from_timestamp(0, 0)` is infallible for a constant.
fn default_issued_at() -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(0, 0).expect("epoch is a valid timestamp")
}

/// Return `true` when `issued_at` lies within `±skew` of `now` (NEW-4).
///
/// This is the freshness gate for AMQP replay protection: a captured message
/// can only be replayed successfully inside this window, and the durable
/// nonce store rejects duplicates within it. `skew` bounds legitimate clock
/// drift between producer and consumer; [`DEFAULT_FRESHNESS_SKEW_SECS`] is the
/// default.
pub fn is_fresh(issued_at: DateTime<Utc>, now: DateTime<Utc>, skew: chrono::Duration) -> bool {
    now.signed_duration_since(issued_at).abs() <= skew
}

/// The trailing member every signed message the server writes ends with.
const SIGNATURE_MEMBER: &[u8] = b",\"hmac_signature\":\"";

/// Split a signed JSON message **as received** into the bytes its HMAC covers
/// and the signature: `raw` with its trailing `,"hmac_signature":"<hex>"`
/// member removed, and the hex (QR1-9, SR1-6).
///
/// Verifying over these bytes, rather than over a re-serialization of the
/// parsed message, is what makes the check independent of how a JSON library
/// prints what it parsed: serde_json's default float parsing is best-effort,
/// and encoders in other languages escape strings differently. `None` when
/// `raw` does not end in exactly that member with a hex value (a message the
/// server did not write, or one re-encoded on the way): the caller refuses it.
pub fn split_trailing_signature(raw: &[u8]) -> Option<(Vec<u8>, &str)> {
    let start = raw
        .windows(SIGNATURE_MEMBER.len())
        .rposition(|w| w == SIGNATURE_MEMBER)?;
    let rest = &raw[start + SIGNATURE_MEMBER.len()..];
    let end = rest.iter().position(|&b| b == b'"')?;
    if &rest[end..] != b"\"}" {
        return None;
    }
    let signature = std::str::from_utf8(&rest[..end]).ok()?;
    if signature.is_empty() || !signature.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut canonical = Vec::with_capacity(start + 1);
    canonical.extend_from_slice(&raw[..start]);
    canonical.push(b'}');
    Some((canonical, signature))
}

/// Derive a per-tenant AMQP signing subkey from the shared master key
/// (SECHRD-08 / D-05a/b, T-25-19).
///
/// Uses HKDF-SHA256 (`hkdf::Hkdf<Sha256>`) — never hand-rolled concatenation
/// hashing. The `info` parameter is domain-separated (fixed tag) and
/// versioned (`key_version`) then tenant-scoped (`tenant_id`), so:
/// - A signature produced with tenant A's subkey never verifies under
///   tenant B's subkey, even though both derive from the same master key.
/// - Bumping `key_version` (master key rotation) yields an entirely
///   different subkey for the same tenant, without breaking in-flight
///   messages signed under the prior version (D-05b).
pub fn derive_tenant_key(master: &[u8], tenant_id: Uuid, key_version: u8) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(APP_SALT), master);
    let mut info = Vec::with_capacity(DOMAIN_TAG.len() + 1 + 16);
    info.extend_from_slice(DOMAIN_TAG);
    info.push(key_version);
    info.extend_from_slice(tenant_id.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(&info, &mut okm)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    okm
}

// ---------------------------------------------------------------------------
// HMAC helpers (SEC-022)
// ---------------------------------------------------------------------------

/// Compute HMAC-SHA256 of the JSON-serialized message payload.
///
/// The `hmac_signature` field must be set to `None` (or absent) before
/// serializing `payload_json` — otherwise the signature is over a message
/// that includes a placeholder signature, making verification impossible.
/// Use [`sign_payload`] to produce the canonical JSON before signing.
pub fn sign_payload(key: &[u8], payload_json: &[u8]) -> String {
    let mut mac =
        <HmacSha256 as hmac::KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(payload_json);
    hex::encode(mac.finalize().into_bytes())
}

/// Verify an HMAC-SHA256 signature over the canonical payload bytes.
///
/// Returns `true` if the signature matches. Uses constant-time comparison
/// internally (via the `hmac` crate's `verify_slice`).
pub fn verify_payload(key: &[u8], payload_json: &[u8], signature_hex: &str) -> bool {
    let mut mac =
        <HmacSha256 as hmac::KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(payload_json);
    let expected = hex::decode(signature_hex).unwrap_or_default();
    mac.verify_slice(&expected).is_ok()
}

/// Verify a signed AMQP envelope against its per-tenant derived subkey
/// (SECHRD-08 / D-05a/b/c).
///
/// Derives the tenant's subkey from `master_key` + `tenant_id` +
/// `key_version`, then verifies `signature` over `canonical_bytes`.
///
/// Returns `false` when `signature` is `None` (unsigned) OR the signature
/// does not verify — there is no accept-when-absent code path. Consumers
/// MUST reject (nack, never process) whenever this returns `false`
/// (T-25-20).
pub fn verify_tenant_signature(
    master_key: &[u8],
    tenant_id: Uuid,
    key_version: u8,
    canonical_bytes: &[u8],
    signature: Option<&str>,
) -> bool {
    let subkey = derive_tenant_key(master_key, tenant_id, key_version);
    signature.is_some_and(|sig| verify_payload(&subkey, canonical_bytes, sig))
}

// ---------------------------------------------------------------------------
// Message types
// ---------------------------------------------------------------------------

/// The largest authorization request or audit event a consumer reads; a larger
/// body is dead-lettered before it is parsed or its signature computed (H-113).
pub const MAX_INBOUND_BODY_BYTES: usize = 64 * 1024;

/// Authorization check request received from `axiam.authz.request`.
#[derive(Debug, Deserialize, Serialize)]
pub struct AuthzRequest {
    /// Caller-provided ID to correlate request with response.
    pub correlation_id: Uuid,
    pub tenant_id: Uuid,
    pub subject_id: Uuid,
    pub action: String,
    pub resource_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// HKDF master-key rotation version (SECHRD-08 / D-05b). Selects which
    /// per-tenant subkey derivation the signature was produced with.
    #[serde(default = "default_key_version")]
    pub key_version: u8,
    /// Per-message unique nonce for replay protection (NEW-4). ALWAYS emitted
    /// (no `skip_serializing_if`) so it is inside the signed HMAC body. The
    /// consumer records it in the durable `amqp_nonce_replay` store; a
    /// duplicate within the freshness window is a replay and is rejected.
    #[serde(default = "default_nonce")]
    pub nonce: Uuid,
    /// Producer-side send time for the freshness gate (NEW-4). ALWAYS emitted
    /// (no `skip_serializing_if`) so it is inside the signed HMAC body. The
    /// consumer rejects the message if this lies outside ±skew of its clock.
    #[serde(default = "default_issued_at")]
    pub issued_at: DateTime<Utc>,
    /// HMAC-SHA256 of the JSON-serialized message body (this field set to null).
    /// Computed with the per-tenant subkey derived via [`derive_tenant_key`]
    /// (SECHRD-08 / D-05a/b). Mandatory — the consumer rejects both unsigned
    /// and invalid-signature messages; there is no fail-open path (D-05c).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_signature: Option<String>,
}

/// Authorization decision published in answer to an [`AuthzRequest`]: to the
/// request's AMQP `reply_to` queue when it names one, otherwise to the shared
/// `axiam.authz.response` queue.
///
/// SA-15 (N2): the response is bound to the request and signed. It carries the
/// request's `tenant_id` and `nonce`, and an `hmac_signature` computed with the
/// same per-tenant subkey (the request's `tenant_id` and `key_version`, see
/// [`derive_tenant_key`]) over the **canonical form**: this struct serialized
/// as JSON with `hmac_signature` absent, fields in declaration order —
/// `correlation_id, allowed, reason?, reason_code?, tenant_id, nonce` — the
/// optional members omitted when absent. A requester verifies the signature
/// with its own tenant's subkey at the `key_version` it sent, and accepts the
/// response only when `tenant_id`, `correlation_id` and `nonce` match a request
/// it still has outstanding. The new members are additive: `allowed`, `reason`
/// and `reason_code` keep their meaning.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AuthzResponse {
    pub correlation_id: Uuid,
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// B1: machine-readable decision reason — `allowed`, `no_grant`, or
    /// `denied_by_rule` (SDK contract §11).
    ///
    /// `no_grant` and `denied_by_rule` are both refusals, but they mean
    /// opposite things to the caller: one says "ask an admin for access", the
    /// other says "an admin has already decided". A consumer that only reads
    /// `allowed` behaves exactly as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    /// SA-15 (N2): the tenant of the request this answers. ALWAYS emitted, so
    /// it is inside the signed body; it also names the subkey that signed it.
    pub tenant_id: Uuid,
    /// SA-15 (N2): the request's `nonce`, echoed. ALWAYS emitted, so it is
    /// inside the signed body: it binds the decision to one signed request.
    pub nonce: Uuid,
    /// SA-15 (N2): HMAC-SHA256 (hex) of the canonical form — this struct with
    /// this field absent — under the per-tenant subkey derived from the
    /// request's `tenant_id` and `key_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_signature: Option<String>,
}

impl AuthzResponse {
    /// The canonical bytes the signature covers: the JSON serialization with
    /// `hmac_signature` absent.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let unsigned = AuthzResponse {
            hmac_signature: None,
            ..self.clone()
        };
        serde_json::to_vec(&unsigned).expect("an AuthzResponse always serializes")
    }

    /// Sign this response with the per-tenant subkey derived from
    /// `master_key`, `self.tenant_id` and `key_version` (the request's), and
    /// set `hmac_signature`.
    pub fn sign(&mut self, master_key: &[u8], key_version: u8) {
        let subkey = derive_tenant_key(master_key, self.tenant_id, key_version);
        self.hmac_signature = Some(sign_payload(&subkey, &self.canonical_bytes()));
    }

    /// Verify `hmac_signature` against the canonical form under the subkey of
    /// `self.tenant_id` at `key_version`. `false` when unsigned.
    pub fn verify(&self, master_key: &[u8], key_version: u8) -> bool {
        verify_tenant_signature(
            master_key,
            self.tenant_id,
            key_version,
            &self.canonical_bytes(),
            self.hmac_signature.as_deref(),
        )
    }
}

/// Audit event received from external services via `axiam.audit.events`.
///
/// Maps directly to `CreateAuditLogEntry` from `axiam-core`.
#[derive(Debug, Deserialize, Serialize)]
pub struct AuditEventMessage {
    pub tenant_id: Uuid,
    pub actor_id: Uuid,
    pub actor_type: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<Uuid>,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    /// HKDF master-key rotation version (SECHRD-08 / D-05b). Selects which
    /// per-tenant subkey derivation the signature was produced with.
    #[serde(default = "default_key_version")]
    pub key_version: u8,
    /// Per-message unique nonce for replay protection (NEW-4). ALWAYS emitted
    /// (no `skip_serializing_if`) so it is inside the signed HMAC body. The
    /// consumer records it in the durable `amqp_nonce_replay` store; a
    /// duplicate within the freshness window is a replay and is rejected.
    #[serde(default = "default_nonce")]
    pub nonce: Uuid,
    /// Producer-side send time for the freshness gate (NEW-4). ALWAYS emitted
    /// (no `skip_serializing_if`) so it is inside the signed HMAC body. The
    /// consumer rejects the message if this lies outside ±skew of its clock.
    #[serde(default = "default_issued_at")]
    pub issued_at: DateTime<Utc>,
    /// HMAC-SHA256 of the JSON-serialized message body (SEC-022/055).
    /// Computed with the per-tenant subkey derived via [`derive_tenant_key`]
    /// (SECHRD-08 / D-05a/b). Mandatory — the consumer rejects both unsigned
    /// and invalid-signature messages; there is no fail-open path (D-05c).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_signature: Option<String>,
}

/// Notification event published to `axiam.notifications`.
///
/// Carries event type, tenant context, and event-specific payload.
#[derive(Debug, Clone, Serialize)]
pub struct NotificationEvent {
    pub event_type: String,
    pub tenant_id: Uuid,
    pub actor_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<Uuid>,
    pub timestamp: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

/// Cross-replica authorization **decision-cache invalidation** broadcast
/// (§4.2), carried on the `axiam.authz.cache.invalidate` **fanout** exchange.
///
/// This is a control-plane instruction, not data: it tells every replica to
/// drop cached authorization decisions for a tenant (or for one subject within
/// a tenant) so a revocation takes effect everywhere instead of only on the
/// replica that handled the mutation. It therefore carries the members of the
/// §8 envelope (`key_version >= 2`, `nonce`, `issued_at`) and a signature,
/// rather than trusting the broker's ACLs alone. The threat is not
/// escalation (the worst a verified message can do is evict entries) but a
/// cheap cache-eviction / thundering-herd lever, and, if the payload is ever
/// extended, worse.
///
/// **Two signatures.** `server_signature` is the one that counts: its key is
/// server-only, so the subkey a tenant's producers hold cannot sign an
/// invalidation (H-035). `hmac_signature` is made with that subkey, as until
/// 1.9.0, and only replicas of 1.9.0 read it. Both cover the same bytes, this
/// struct without either, which are also the bytes a 1.9.0 replica verifies: it
/// ignores the member it does not know. So during a rolling upgrade it still
/// hears the others. The old signature can go once 1.9.0 no longer runs beside
/// the release that drops it.
///
/// **Wire order is load-bearing** (the HMAC is over these bytes in declaration
/// order, exactly as for `AuthzRequest`):
/// `origin_id, tenant_id, subject_id?, key_version, nonce, issued_at,
/// heartbeat?, server_signature?, hmac_signature?`.
///
/// `origin_id` identifies the **publishing replica** and exists solely for
/// self-echo suppression: a fanout exchange delivers the message back to the
/// publisher's own queue, and re-applying an invalidation the publisher
/// already applied locally is pure waste. It is not a security boundary —
/// claiming someone else's `origin_id` can only suppress your *own* message.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CacheInvalidationMessage {
    /// Publishing replica's process-unique id (self-echo suppression).
    pub origin_id: Uuid,
    /// Tenant whose cached decisions are invalidated.
    pub tenant_id: Uuid,
    /// Subject to narrow the invalidation to. Absent = flush the whole tenant.
    /// These are the only two granularities the decision cache supports; no
    /// finer key is invented here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<Uuid>,
    /// HKDF master-key rotation version (SECHRD-08 / D-05b).
    #[serde(default = "default_key_version")]
    pub key_version: u8,
    /// Per-message unique nonce for replay protection (NEW-4). ALWAYS emitted
    /// so it is inside the signed HMAC body. Deduplicated **per replica, in
    /// memory** — never against the shared durable nonce store, which would be
    /// catastrophic here: on a fanout every replica sees the same nonce, so a
    /// shared store would let exactly one replica win and make all the others
    /// reject the invalidation as a replay.
    #[serde(default = "default_nonce")]
    pub nonce: Uuid,
    /// Producer-side send time for the freshness gate (NEW-4). ALWAYS emitted
    /// so it is inside the signed HMAC body.
    #[serde(default = "default_issued_at")]
    pub issued_at: DateTime<Utc>,
    /// Marks this message as a **liveness heartbeat**, not an invalidation
    /// (§13.4 observation 1). A heartbeat is published by a replica to itself:
    /// receiving its own back proves the whole publish → exchange → binding →
    /// queue → consumer loop is intact, which plain consumer liveness does not.
    /// A heartbeat NEVER touches the cache, in either direction.
    ///
    /// `skip_serializing_if` is load-bearing, not tidiness. The signature is
    /// computed over this struct with `hmac_signature` absent, so any field that
    /// serialized unconditionally would change the canonical bytes and break
    /// verification of messages produced by a replica running the previous
    /// version. Omitting `false` keeps an ordinary invalidation byte-identical
    /// to what pre-heartbeat replicas sign and verify, so a rolling upgrade is
    /// safe in both directions.
    #[serde(default, skip_serializing_if = "is_false")]
    pub heartbeat: bool,
    /// HMAC-SHA256 over the JSON body without the two signatures, under the
    /// server-only key
    /// [`derive_internal_key`](crate::internal_envelope::derive_internal_key)
    /// derives for the cache invalidations. Mandatory; no fail-open path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_signature: Option<String>,
    /// The same bytes under the per-tenant subkey from [`derive_tenant_key`],
    /// for replicas of 1.9.0. Proves nothing to this release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_signature: Option<String>,
}

/// `skip_serializing_if` predicate for [`CacheInvalidationMessage::heartbeat`].
fn is_false(value: &bool) -> bool {
    !*value
}

/// Webhook delivery message carried on the `axiam.webhook` /
/// `axiam.webhook.retry` queues (CORR-03/D-07).
///
/// Produced by `WebhookDeliveryService::emit` (`axiam-api-rest`), consumed
/// by the webhook AMQP consumer (wired in 26-07) which drives
/// `WebhookDeliveryService::deliver_once` per (re)delivery. `attempt` is
/// incremented by the consumer on each republish to the retry queue and
/// checked against `AXIAM__WEBHOOK__MAX_ATTEMPTS` before a terminal nack
/// routes the message to `WEBHOOK_DLQ` (D-07).
///
/// `tenant_id` is not in the plan's original DTO sketch, but is required
/// for `deliver_once` to resolve the webhook via the tenant-scoped
/// `WebhookRepository::get_by_id` without a cross-tenant lookup — AXIAM's
/// multi-tenant data-isolation model requires every domain-entity lookup to
/// be tenant-scoped.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookMessage {
    pub webhook_id: Uuid,
    pub delivery_id: Uuid,
    pub tenant_id: Uuid,
    pub event_type: String,
    pub payload: serde_json::Value,
    pub attempt: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn sample_message(mail_type: MailType) -> OutboundMailMessage {
        OutboundMailMessage {
            mail_type,
            tenant_id: Uuid::nil(),
            org_id: Uuid::nil(),
            user_id: Uuid::nil(),
            to_address: "user@example.com".to_string(),
            template_context: serde_json::json!({"key": "value"}),
            attempt_count: 0,
            enqueued_at: Utc.with_ymd_and_hms(2026, 6, 2, 0, 0, 0).unwrap(),
        }
    }

    #[test]
    fn outbound_mail_message_serde_round_trip() {
        let variants = [
            MailType::PasswordReset,
            MailType::EmailVerification,
            MailType::Notification,
            MailType::DeletionCancel,
            MailType::ExportReady,
            MailType::CibaApproval,
            MailType::EmailChangeNotice,
            MailType::FederationLinked,
            MailType::FederationLinkInvitation,
            MailType::FederationUnlinked,
            MailType::PasswordChanged,
            MailType::SignInFactorChanged,
        ];

        for variant in variants {
            let msg = sample_message(variant);
            let json = serde_json::to_string(&msg).expect("serialize");
            let decoded: OutboundMailMessage = serde_json::from_str(&json).expect("deserialize");

            // Verify structural fields survive round-trip
            assert_eq!(decoded.to_address, "user@example.com");
            assert_eq!(decoded.attempt_count, 0);
            assert_eq!(decoded.tenant_id, Uuid::nil());
        }
    }

    #[test]
    fn mail_type_snake_case_serialization() {
        assert_eq!(
            serde_json::to_string(&MailType::PasswordReset).unwrap(),
            r#""password_reset""#
        );
        assert_eq!(
            serde_json::to_string(&MailType::EmailVerification).unwrap(),
            r#""email_verification""#
        );
        assert_eq!(
            serde_json::to_string(&MailType::Notification).unwrap(),
            r#""notification""#
        );
        assert_eq!(
            serde_json::to_string(&MailType::DeletionCancel).unwrap(),
            r#""deletion_cancel""#
        );
        assert_eq!(
            serde_json::to_string(&MailType::ExportReady).unwrap(),
            r#""export_ready""#
        );
        assert_eq!(
            serde_json::to_string(&MailType::CibaApproval).unwrap(),
            r#""ciba_approval""#
        );
        assert_eq!(
            serde_json::to_string(&MailType::EmailChangeNotice).unwrap(),
            r#""email_change_notice""#
        );
    }

    // SEC-022: HMAC sign/verify round-trip
    #[test]
    fn amqp_hmac_sign_verify_round_trip() {
        let key = b"test-amqp-signing-key";
        let payload = b"{\"tenant_id\":\"...\",\"action\":\"read\"}";
        let sig = sign_payload(key, payload);
        assert!(!sig.is_empty());
        assert!(
            verify_payload(key, payload, &sig),
            "valid signature must verify"
        );
    }

    #[test]
    fn amqp_hmac_wrong_key_fails_verify() {
        let key1 = b"key-one";
        let key2 = b"key-two";
        let payload = b"some-payload";
        let sig = sign_payload(key1, payload);
        assert!(
            !verify_payload(key2, payload, &sig),
            "wrong key must not verify"
        );
    }

    #[test]
    fn amqp_hmac_tampered_payload_fails_verify() {
        let key = b"hmac-key";
        let payload = b"original-payload";
        let tampered = b"tampered-payload";
        let sig = sign_payload(key, payload);
        assert!(
            !verify_payload(key, tampered, &sig),
            "tampered payload must not verify"
        );
    }

    // SEC-022: AuthzRequest carries hmac_signature field
    #[test]
    fn authz_request_hmac_signature_serializes_when_present() {
        let req = AuthzRequest {
            correlation_id: Uuid::nil(),
            tenant_id: Uuid::nil(),
            subject_id: Uuid::nil(),
            action: "read".into(),
            resource_id: Uuid::nil(),
            scope: None,
            key_version: CURRENT_KEY_VERSION,
            nonce: Uuid::nil(),
            issued_at: Utc.with_ymd_and_hms(2026, 7, 10, 0, 0, 0).unwrap(),
            hmac_signature: Some("abc123".into()),
        };
        let json = serde_json::to_string(&req).expect("serialize");
        assert!(
            json.contains("hmac_signature"),
            "hmac_signature must be in JSON when Some"
        );
        // NEW-4: nonce + issued_at are always emitted (inside the signed body).
        assert!(json.contains("nonce"), "nonce must always be serialized");
        assert!(
            json.contains("issued_at"),
            "issued_at must always be serialized"
        );
    }

    #[test]
    fn authz_request_hmac_signature_omitted_when_none() {
        let req = AuthzRequest {
            correlation_id: Uuid::nil(),
            tenant_id: Uuid::nil(),
            subject_id: Uuid::nil(),
            action: "read".into(),
            resource_id: Uuid::nil(),
            scope: None,
            key_version: CURRENT_KEY_VERSION,
            nonce: Uuid::nil(),
            issued_at: Utc.with_ymd_and_hms(2026, 7, 10, 0, 0, 0).unwrap(),
            hmac_signature: None,
        };
        let json = serde_json::to_string(&req).expect("serialize");
        assert!(
            !json.contains("hmac_signature"),
            "hmac_signature must be omitted when None"
        );
    }

    // NEW-4: field/wire order of the signed AuthzRequest body is
    // correlation_id, tenant_id, subject_id, action, resource_id,
    // scope?, key_version, nonce, issued_at, hmac_signature? — this order is
    // load-bearing (the HMAC is computed over these bytes) and the SDKs
    // reproduce it byte-for-byte.
    #[test]
    fn authz_request_canonical_field_order() {
        let req = AuthzRequest {
            correlation_id: Uuid::nil(),
            tenant_id: Uuid::nil(),
            subject_id: Uuid::nil(),
            action: "read".into(),
            resource_id: Uuid::nil(),
            scope: Some("s".into()),
            key_version: CURRENT_KEY_VERSION,
            nonce: Uuid::nil(),
            issued_at: Utc.with_ymd_and_hms(2026, 7, 10, 0, 0, 0).unwrap(),
            hmac_signature: None,
        };
        let json = serde_json::to_string(&req).expect("serialize");
        let expected = [
            "correlation_id",
            "tenant_id",
            "subject_id",
            "action",
            "resource_id",
            "scope",
            "key_version",
            "nonce",
            "issued_at",
        ];
        let positions: Vec<usize> = expected
            .iter()
            .map(|f| json.find(&format!("\"{f}\"")).expect("field present"))
            .collect();
        let mut sorted = positions.clone();
        sorted.sort_unstable();
        assert_eq!(
            positions, sorted,
            "AuthzRequest fields must serialize in declaration order (NEW-4 wire order)"
        );
    }

    #[test]
    fn is_fresh_accepts_within_and_rejects_outside_skew() {
        let now = Utc.with_ymd_and_hms(2026, 7, 10, 12, 0, 0).unwrap();
        let skew = chrono::Duration::seconds(DEFAULT_FRESHNESS_SKEW_SECS);
        assert!(is_fresh(now, now, skew), "exact-now must be fresh");
        assert!(
            is_fresh(now - chrono::Duration::seconds(299), now, skew),
            "within skew (past) must be fresh"
        );
        assert!(
            is_fresh(now + chrono::Duration::seconds(299), now, skew),
            "within skew (future clock drift) must be fresh"
        );
        assert!(
            !is_fresh(now - chrono::Duration::seconds(301), now, skew),
            "stale past must be rejected"
        );
        assert!(
            !is_fresh(now + chrono::Duration::seconds(301), now, skew),
            "too-far-future must be rejected"
        );
    }

    // SECHRD-08 / D-05a/b: HKDF per-tenant key derivation.
    #[test]
    fn derive_tenant_key_is_deterministic_and_versioned() {
        let master = b"shared-amqp-master-key";
        let tenant = Uuid::new_v4();

        let k1 = derive_tenant_key(master, tenant, 1);
        let k2 = derive_tenant_key(master, tenant, 1);
        assert_eq!(k1, k2, "same inputs must derive the same key");

        let k_v2 = derive_tenant_key(master, tenant, 2);
        assert_ne!(
            k1, k_v2,
            "a different key_version must derive a different key"
        );
    }

    // SECHRD-08 / T-25-19 (SC #5a): a tenant-A signature must not validate
    // under tenant-B's derived subkey, even from the same master key.
    #[test]
    fn per_tenant_signature_cross_tenant_rejected() {
        let master = b"shared-amqp-master-key";
        let tenant_a = Uuid::new_v4();
        let tenant_b = Uuid::new_v4();
        let key_version = 1;

        let subkey_a = derive_tenant_key(master, tenant_a, key_version);
        let subkey_b = derive_tenant_key(master, tenant_b, key_version);
        assert_ne!(
            subkey_a, subkey_b,
            "different tenants must derive different subkeys"
        );

        let payload = b"{\"tenant_id\":\"a\",\"action\":\"read\"}";
        let sig = sign_payload(&subkey_a, payload);

        assert!(
            verify_payload(&subkey_a, payload, &sig),
            "tenant A's own signature must verify under tenant A's subkey"
        );
        assert!(
            !verify_payload(&subkey_b, payload, &sig),
            "tenant A's signature must NOT verify under tenant B's subkey (T-25-19)"
        );

        // Exercise via the consumer-facing wrapper too.
        assert!(verify_tenant_signature(
            master,
            tenant_a,
            key_version,
            payload,
            Some(&sig)
        ));
        assert!(!verify_tenant_signature(
            master,
            tenant_b,
            key_version,
            payload,
            Some(&sig)
        ));
    }

    // SECHRD-08 / T-25-20: unsigned messages must be rejected — no fail-open
    // "accept when absent" branch.
    #[test]
    fn verify_tenant_signature_rejects_unsigned_message() {
        let master = b"shared-amqp-master-key";
        let tenant = Uuid::new_v4();
        let payload = b"unsigned-audit-event";

        assert!(
            !verify_tenant_signature(master, tenant, CURRENT_KEY_VERSION, payload, None),
            "absent signature must be rejected — no fail-open path (SECHRD-08 / T-25-20)"
        );
    }

    #[test]
    fn verify_tenant_signature_rejects_tampered_payload() {
        let master = b"shared-amqp-master-key";
        let tenant = Uuid::new_v4();
        let payload = b"original-authz-request";
        let tampered = b"tampered-authz-request";
        let subkey = derive_tenant_key(master, tenant, CURRENT_KEY_VERSION);
        let sig = sign_payload(&subkey, payload);

        assert!(
            !verify_tenant_signature(master, tenant, CURRENT_KEY_VERSION, tampered, Some(&sig)),
            "tampered payload must not verify"
        );
    }

    #[test]
    fn verify_tenant_signature_rejects_invalid_hex_signature() {
        let master = b"shared-amqp-master-key";
        let tenant = Uuid::new_v4();
        let payload = b"some-audit-event";

        assert!(
            !verify_tenant_signature(
                master,
                tenant,
                CURRENT_KEY_VERSION,
                payload,
                Some("not-valid-hex!!")
            ),
            "malformed signature hex must not verify"
        );
    }

    /// A v1 message lacks the replay-protection fields. They deserialize to
    /// the current key version, the nil nonce and the Unix epoch (far outside
    /// any freshness window, so the freshness gate rejects it), on every signed
    /// message type.
    #[test]
    fn a_v1_message_deserializes_to_values_the_gates_reject() {
        let id = Uuid::nil();
        let authz: AuthzRequest = serde_json::from_value(serde_json::json!({
            "correlation_id": id, "tenant_id": id, "subject_id": id,
            "action": "read", "resource_id": id,
        }))
        .unwrap();
        let audit: AuditEventMessage = serde_json::from_value(serde_json::json!({
            "tenant_id": id, "actor_id": id, "actor_type": "User",
            "action": "login", "outcome": "Success",
        }))
        .unwrap();
        let invalidation: CacheInvalidationMessage = serde_json::from_value(serde_json::json!({
            "origin_id": id, "tenant_id": id,
        }))
        .unwrap();

        let epoch = DateTime::<Utc>::from_timestamp(0, 0).unwrap();
        for (key_version, nonce, issued_at) in [
            (authz.key_version, authz.nonce, authz.issued_at),
            (audit.key_version, audit.nonce, audit.issued_at),
            (
                invalidation.key_version,
                invalidation.nonce,
                invalidation.issued_at,
            ),
        ] {
            assert_eq!(key_version, CURRENT_KEY_VERSION);
            assert_eq!(nonce, Uuid::nil());
            assert_eq!(issued_at, epoch);
            assert!(
                !is_fresh(
                    issued_at,
                    Utc::now(),
                    chrono::Duration::seconds(DEFAULT_FRESHNESS_SKEW_SECS)
                ),
                "the epoch is outside the freshness window"
            );
        }
        assert!(!invalidation.heartbeat, "an absent heartbeat is false");
    }

    /// `heartbeat: false` is omitted so an ordinary invalidation stays
    /// byte-identical to what a pre-heartbeat replica signs; `true` is emitted.
    #[test]
    fn only_a_true_heartbeat_is_serialized() {
        let message = |heartbeat| CacheInvalidationMessage {
            origin_id: Uuid::nil(),
            tenant_id: Uuid::nil(),
            subject_id: None,
            key_version: CURRENT_KEY_VERSION,
            nonce: Uuid::nil(),
            issued_at: DateTime::<Utc>::from_timestamp(0, 0).unwrap(),
            heartbeat,
            server_signature: None,
            hmac_signature: None,
        };
        let plain = serde_json::to_value(message(false)).unwrap();
        assert!(plain.get("heartbeat").is_none(), "{plain}");
        let beat = serde_json::to_value(message(true)).unwrap();
        assert_eq!(beat["heartbeat"], true);
    }
}

/// This file and the registry agree (CA-05).
#[cfg(test)]
mod crypto_policy_tests {
    use super::*;
    use axiam_core::crypto_policy::{Alg, find};

    #[test]
    fn a_message_is_signed_as_the_registry_says() {
        let key: [u8; 32] = *Uuid::new_v4().as_bytes().repeat(2).first_chunk().unwrap();
        let mut mac = match find("amqp-signature").unwrap().current {
            Alg::HmacSha256 => <HmacSha256 as hmac::KeyInit>::new_from_slice(&key).unwrap(),
            other => panic!("{other:?}"),
        };
        mac.update(b"{}");
        assert!(sign_payload(&key, b"{}") == hex::encode(mac.finalize().into_bytes()));
    }

    #[test]
    fn a_tenant_key_is_derived_as_the_registry_says() {
        let (master, tenant) = (Uuid::new_v4(), Uuid::new_v4());
        let entry = find("amqp-key-derivation").unwrap();
        let mut key = vec![0; entry.parameter("output_bytes").unwrap() as usize];
        let info = [DOMAIN_TAG, &[2], tenant.as_bytes()].concat();
        match entry.current {
            Alg::HkdfSha256 => Hkdf::<Sha256>::new(Some(APP_SALT), master.as_bytes())
                .expand(&info, &mut key)
                .unwrap(),
            other => panic!("{other:?}"),
        }
        assert!(derive_tenant_key(master.as_bytes(), tenant, 2).to_vec() == key);
    }
}
