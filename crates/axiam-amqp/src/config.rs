//! AMQP configuration.

use axiam_core::error::AxiamError;
use serde::Deserialize;

use crate::error::AmqpError;
use crate::reply_queue::ReplyQueues;

/// Documented dev/test-only default AMQP master signing key (SECHRD-08 /
/// D-05c). Used ONLY as a fallback in debug builds (`cfg!(debug_assertions)`
/// — i.e. never in the `cargo build --release` binary that ships in the
/// production container image, see `docker/Dockerfile.server`) when
/// `AXIAM__AMQP__SIGNING_KEY` is unset, so local dev/test runs work without
/// extra setup. This key MUST NOT be used in production — see
/// [`AmqpConfig::resolve_signing_key`], which fails closed instead of
/// falling back to this constant in a release build.
const DEV_DEFAULT_SIGNING_KEY: &[u8] = b"axiam-dev-only-amqp-signing-key-DO-NOT-USE-IN-PROD";

/// TLS material for an `amqps://` broker connection (A6).
///
/// Every field is optional: with none set, an `amqps://` URL still connects,
/// verifying the broker against the **system** root store. The fields exist for
/// the two cases the system store cannot serve — a privately-issued broker
/// certificate, and mutual TLS toward the broker.
///
/// # There is deliberately no `verify_peer: false`
///
/// Not as an oversight, and not as something to add later behind a scary name.
/// A verification-skip switch is the single most reliably misused TLS option
/// there is: it appears in a dev compose file, it works, and it travels
/// unchanged into production, where it turns TLS into an expensive no-op
/// against exactly the attacker TLS exists to stop. `ca_cert_path` covers the
/// legitimate reason people reach for it (a self-signed or private-CA broker
/// certificate) without also covering the illegitimate ones.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AmqpTlsConfig {
    /// PEM bundle of the CA(s) that issued the broker's certificate.
    ///
    /// Unset = verify against the platform root store. Set this when the broker
    /// certificate is issued by a private CA — including one issued by AXIAM's
    /// own `axiam-pki` org CA, which is the recommended dogfooding path.
    ///
    /// # This ADDS a root; it does not replace the platform store (SEC-106)
    ///
    /// Setting this does **not** narrow the trust set to your CA. lapin hands
    /// the bundle to `tcp-stream`, whose rustls backend calls
    /// `RustlsConnectorConfig::add_parsable_certificates` on top of the
    /// platform verifier's existing roots
    /// (`tcp-stream-0.34/src/rustls_impl.rs`). So after setting it, a
    /// certificate for the broker's hostname issued by *any* publicly trusted
    /// CA is still accepted — the trust set got wider, not narrower, which is
    /// the opposite of what "pin my private broker CA" is usually meant to
    /// achieve.
    ///
    /// There is no configuration here that changes that: `OwnedTLSConfig`
    /// carries only an identity and a certificate chain, with no hook for a
    /// rustls `ClientConfig`. If you need the trust set actually restricted to
    /// your CA, restrict it at the platform trust store the container image
    /// ships (`/etc/ssl/certs`) and leave this unset, or authenticate the
    /// broker with mutual TLS via [`Self::client_cert_path`], which is a
    /// stronger statement than root pinning anyway.
    pub ca_cert_path: Option<String>,
    /// PEM client certificate, for mutual TLS toward the broker.
    ///
    /// Must be set together with [`Self::client_key_path`]; one without the
    /// other is a misconfiguration and fails closed rather than silently
    /// connecting without a client certificate.
    pub client_cert_path: Option<String>,
    /// PEM client private key matching [`Self::client_cert_path`].
    pub client_key_path: Option<String>,
}

impl AmqpTlsConfig {
    /// Whether any TLS material is configured at all.
    pub fn is_empty(&self) -> bool {
        self.ca_cert_path.is_none()
            && self.client_cert_path.is_none()
            && self.client_key_path.is_none()
    }

    /// Validate the combination, without touching the filesystem.
    ///
    /// The one rule: a client certificate and its key travel together. Half a
    /// client identity is never what an operator meant, and connecting anyway
    /// would silently drop the mutual half of mutual TLS.
    pub fn validate(&self) -> Result<(), AxiamError> {
        match (&self.client_cert_path, &self.client_key_path) {
            (Some(_), None) => Err(AxiamError::ServiceUnavailable(
                "AXIAM__AMQP__TLS__CLIENT_CERT_PATH is set without \
                 AXIAM__AMQP__TLS__CLIENT_KEY_PATH — a client certificate without its \
                 key cannot authenticate; set both or neither"
                    .into(),
            )),
            (None, Some(_)) => Err(AxiamError::ServiceUnavailable(
                "AXIAM__AMQP__TLS__CLIENT_KEY_PATH is set without \
                 AXIAM__AMQP__TLS__CLIENT_CERT_PATH; set both or neither"
                    .into(),
            )),
            _ => Ok(()),
        }
    }
}

/// Configuration for connecting to RabbitMQ.
///
/// `Debug` is hand-written and redacts (T-132's follow-up, R-5). Two fields
/// carry credentials: `url`, which embeds the broker username and password
/// inline by the AMQP URI's own design, and `signing_key`. A derived `Debug`
/// on this type puts both into any log line, panic message or error chain that
/// renders a configuration — which is the shape of the three CodeQL findings
/// T-260 closed, in the one struct that most invites it.
#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct AmqpConfig {
    /// Whether the broker is used at all (G-8, D-59). `AXIAM__AMQP__ENABLED`,
    /// default `true`.
    ///
    /// `false` selects the **minimal profile**: no connection, no topology, and
    /// neither [`Self::url`] nor [`Self::signing_key`] is required. The
    /// asynchronous authorization consumer, the external audit-ingestion
    /// consumer, the reactor transport and the cross-replica cache-invalidation
    /// machinery are not started; the outbound kinds (webhook, SSF push, SCIM
    /// push, CIBA ping) and transactional mail run on in-process bounded
    /// channels instead. The profile is single-instance by definition, which the
    /// server enforces at boot with a datastore lease. With `true` (the default)
    /// the SECHRD-08 refusal of a missing signing key stands unchanged.
    pub enabled: bool,
    /// AMQP connection URI. **Must** be `amqps://host:5671` (A6).
    ///
    /// There is no plaintext option: see
    /// [`AmqpConfig::validate_transport_security`], which refuses every scheme
    /// but `amqps://` in every build profile.
    pub url: String,
    /// TLS material for the `amqps://` connection (A6).
    #[serde(default)]
    pub tls: AmqpTlsConfig,
    /// Channel prefetch count for consumers.
    pub prefetch_count: u16,
    /// Delay between reconnection attempts in milliseconds.
    pub reconnect_delay_ms: u64,
    /// Maximum number of connection retries before giving up.
    pub max_retries: u32,
    /// How long a single connection attempt may take before it is abandoned,
    /// in milliseconds (A6).
    ///
    /// lapin has no connect timeout of its own, and the `amqps://` handshake
    /// gave that omission teeth: a broker whose port is published but whose
    /// TLS listener never answers — or a client-side fault in the handshake
    /// itself — leaves `Connection::connect_with_config` pending forever.
    /// [`AmqpManager::connect_with_retry`]'s budget cannot help there, because
    /// the future it would retry has not resolved; the process simply stops,
    /// with no error and no log line. Bounding each attempt turns that into a
    /// [`AmqpError::ConnectTimeout`] the retry loop can act on and an operator
    /// can read.
    ///
    /// [`AmqpManager::connect_with_retry`]: crate::AmqpManager::connect_with_retry
    /// [`AmqpError::ConnectTimeout`]: crate::AmqpError::ConnectTimeout
    pub connect_timeout_ms: u64,
    /// HMAC-SHA256 master signing key for authenticating AMQP message
    /// payloads (SEC-022/055, SECHRD-08). Set via
    /// `AXIAM__AMQP__SIGNING_KEY` (hex-encoded key). Signing is mandatory —
    /// there is no unsigned code path (D-05c). Use
    /// [`AmqpConfig::resolve_signing_key`] to resolve this to the mandatory
    /// key that consumers/producers must use: a debug-build-only dev
    /// default is used when unset in development, but a release build
    /// fails closed (`AxiamError::ServiceUnavailable`) if unset.
    #[serde(default)]
    pub signing_key: Option<String>,
    /// Freshness skew window (seconds) for AMQP replay protection (NEW-4). An
    /// `AuthzRequest`/`AuditEventMessage` is accepted only when its `issued_at`
    /// lies within ±this many seconds of the consumer's clock. Set via
    /// `AXIAM__AMQP__REPLAY_SKEW_SECS`; defaults to
    /// [`crate::messages::DEFAULT_FRESHNESS_SKEW_SECS`] (5 minutes).
    #[serde(default = "default_replay_skew_secs")]
    pub replay_skew_secs: u64,
    /// The server-internal queues' signed envelope (SA-14, N3):
    /// `AXIAM__AMQP__INTERNAL_QUEUES__*`.
    #[serde(default)]
    pub internal_queues: InternalQueuesConfig,
    /// The named queues an authorization request may ask its answer on, beside
    /// those the broker names (H-034). `AXIAM__AMQP__AUTHZ_REPLY_QUEUES`:
    /// separated by commas, each an exact name or a prefix ending in `*`; empty
    /// by default. Read through [`AmqpConfig::authz_reply_queues`], whose error
    /// stops the server at start.
    pub authz_reply_queues: String,
}

/// The server-internal queues (`axiam.mail.outbound` and the outbound kinds'
/// queues) carry a signed envelope ([`crate::internal_envelope`]). Their
/// consumers always verify an envelope; this decides what they do with a
/// message in the pre-SA-14, unsigned shape.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct InternalQueuesConfig {
    /// `true` (the default): an unsigned message is rejected, dead-lettered
    /// and audited. `false`: it is accepted with a warning — for one rolling
    /// deployment while replicas of an earlier version still publish, never
    /// as a steady state. `AXIAM__AMQP__INTERNAL_QUEUES__REQUIRE_SIGNATURE`.
    pub require_signature: bool,
    /// How long (seconds) a signed message may wait in these queues before
    /// it is refused as stale, and how long its nonce is kept
    /// (`AXIAM__AMQP__INTERNAL_QUEUES__MAX_AGE_SECS`; QR1-2, SR1-2).
    ///
    /// Not the 5-minute replay skew: these are durable work queues, and a
    /// message waits in them through a consumer outage, a backlog, or
    /// head-of-line blocking in a `.retry` queue. The default,
    /// [`DEFAULT_INTERNAL_QUEUE_MAX_AGE_SECS`], covers the longest outbound
    /// retry TTL (the 1 h backoff ceiling) twice over for head-of-line
    /// blocking, the mail consumer's in-process backoff (at most 20 s per
    /// failing message ahead in the queue), and a consumer outage of most of
    /// a day. A future-dated `issued_at` is still bounded by the replay skew.
    pub max_age_secs: u64,
}

/// The default of [`InternalQueuesConfig::max_age_secs`]: 24 hours.
pub const DEFAULT_INTERNAL_QUEUE_MAX_AGE_SECS: u64 = 86_400;

impl Default for InternalQueuesConfig {
    fn default() -> Self {
        Self {
            require_signature: true,
            max_age_secs: DEFAULT_INTERNAL_QUEUE_MAX_AGE_SECS,
        }
    }
}

impl std::fmt::Debug for AmqpConfig {
    /// Everything except the two fields that carry credentials.
    ///
    /// `url` renders as scheme + host + port with the userinfo removed rather
    /// than as a blanket `<redacted>`: the commonest reason to print this
    /// struct is a connection failure, and "which broker" is the fact that
    /// answers it while "which password" is never the fact anybody needed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AmqpConfig")
            .field("enabled", &self.enabled)
            .field("url", &redact_amqp_url(&self.url))
            .field("tls", &self.tls)
            .field("prefetch_count", &self.prefetch_count)
            .field("reconnect_delay_ms", &self.reconnect_delay_ms)
            .field("max_retries", &self.max_retries)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("internal_queues", &self.internal_queues)
            .field("authz_reply_queues", &self.authz_reply_queues)
            .field(
                "signing_key",
                &self.signing_key.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

/// An AMQP URL with its userinfo removed.
///
/// Deliberately string surgery rather than a URL parser: this runs on an error
/// path, and a value that fails to parse is exactly the value most likely to be
/// being logged. An unparseable input must still redact — so anything with an
/// `@` before the first `/` of the authority loses everything up to it,
/// whatever else is wrong with it.
fn redact_amqp_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        // Not a URL at all. It may still be a credential somebody pasted into
        // the wrong variable, so it does not get printed.
        return "<unparseable>".to_owned();
    };
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(authority_end);
    match authority.rsplit_once('@') {
        Some((_userinfo, host)) => format!("{scheme}://<redacted>@{host}{path}"),
        None => format!("{scheme}://{authority}{path}"),
    }
}

fn default_replay_skew_secs() -> u64 {
    crate::messages::DEFAULT_FRESHNESS_SKEW_SECS as u64
}

impl Default for AmqpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            url: "amqps://localhost:5671".into(),
            tls: AmqpTlsConfig::default(),
            prefetch_count: 10,
            reconnect_delay_ms: 5000,
            max_retries: 5,
            // Generous enough that a loaded broker or a slow TLS handshake is
            // never mistaken for a stall, short enough that five attempts plus
            // their backoff stay inside any sensible startup budget.
            connect_timeout_ms: 30_000,
            signing_key: None,
            replay_skew_secs: default_replay_skew_secs(),
            internal_queues: InternalQueuesConfig::default(),
            authz_reply_queues: String::new(),
        }
    }
}

impl AmqpConfig {
    /// The reply queues the authorization consumer honours (H-034).
    ///
    /// # Errors
    ///
    /// [`AmqpError::Config`] when an entry is not a queue name or prefix that
    /// may be listed; see [`ReplyQueues::parse`].
    pub fn authz_reply_queues(&self) -> Result<ReplyQueues, AmqpError> {
        ReplyQueues::parse(&self.authz_reply_queues)
    }

    /// Resolve the configured signing key to a mandatory master key
    /// (SECHRD-08 / D-05c).
    ///
    /// - If `signing_key` is set, hex-decode and return it (an invalid hex
    ///   value is a misconfiguration and fails closed).
    /// - If unset in a debug build (`cfg!(debug_assertions)` — dev/test),
    ///   fall back to the documented [`DEV_DEFAULT_SIGNING_KEY`] so local
    ///   runs work without extra setup.
    /// - If unset in a release build (the production container image builds
    ///   with `cargo build --release`), fail closed: return
    ///   `AxiamError::ServiceUnavailable` — AMQP signing is mandatory in
    ///   production, there is no unsigned/zero-key code path.
    pub fn resolve_signing_key(&self) -> Result<Vec<u8>, AxiamError> {
        match &self.signing_key {
            Some(hex_key) => hex::decode(hex_key).map_err(|e| {
                AxiamError::ServiceUnavailable(format!(
                    "AXIAM__AMQP__SIGNING_KEY is not valid hex: {e}"
                ))
            }),
            None if cfg!(debug_assertions) => {
                tracing::warn!(
                    "AXIAM__AMQP__SIGNING_KEY not set — using dev-only default AMQP signing key \
                     (NOT valid in a release/production build, SECHRD-08 / D-05c)"
                );
                Ok(DEV_DEFAULT_SIGNING_KEY.to_vec())
            }
            None => Err(AxiamError::ServiceUnavailable(
                "AMQP signing key not configured (AXIAM__AMQP__SIGNING_KEY) — mandatory in \
                 production (SECHRD-08 / D-05c)"
                    .to_string(),
            )),
        }
    }

    /// Whether [`Self::url`] names the one accepted transport (A6).
    ///
    /// Scheme-based, case-insensitive, and deliberately strict about the
    /// separator: only `amqps://` is TLS, and everything else —
    /// `amqp://` included — is not, so
    /// [`Self::validate_transport_security`] refuses it rather than guessing.
    /// Matching on `amqps` without the `://` would classify a hypothetical
    /// `amqpsomething://` as TLS.
    pub fn is_tls(&self) -> bool {
        self.url.trim().to_ascii_lowercase().starts_with("amqps://")
    }

    /// Enforce the transport-security posture before any connection is
    /// attempted (A6).
    ///
    /// Two rules, and neither has an exception:
    ///
    /// 1. The URL scheme **must** be `amqps://`. Every other scheme — plaintext
    ///    `amqp://` included — is refused, in a debug build exactly as in a
    ///    release one.
    /// 2. TLS material that is internally inconsistent fails
    ///    ([`AmqpTlsConfig::validate`]).
    ///
    /// # Why there is no plaintext escape hatch any more
    ///
    /// There used to be one: `AXIAM__AMQP__ALLOW_PLAINTEXT` permitted `amqp://`
    /// in a release build, and a debug build permitted it unconditionally. Both
    /// are gone, because the flag did what an escape hatch does. Four of the
    /// project's own stacks reached for it — dev compose, e2e compose, the
    /// benchmark target and CI — and every one of them recorded a locally sound
    /// reason (throwaway data, an ephemeral CI broker, a hop the benchmark is
    /// trying to measure). Sound reasons are what an exception collects; the net
    /// effect was that "AMQP is TLS-only" described no deployment artifact in
    /// the repository except the production compose file and the k8s manifests.
    ///
    /// The project standard is "TLS 1.3 minimum for all external
    /// communication", and broker traffic carries authorization requests, audit
    /// events and outbound mail payloads across service boundaries by design.
    /// HMAC signing (§8) gives those authenticity and replay protection but
    /// **not** confidentiality. Failing closed here — with no build profile and
    /// no environment variable that changes the answer — is what makes the
    /// standard true of the broker rather than aspirational about it, and it is
    /// the same posture the SDK reactor dialers already enforce on the other end
    /// of the same link (CONTRACT.md §8b rules 1 and 5).
    ///
    /// The cost is real and was accepted deliberately: every stack now needs
    /// broker TLS material before it boots. `scripts/gen-broker-tls.sh` mints
    /// it, `just dev-up` and `just e2e-up` call that script, and
    /// `docs/deployment/README.md` documents bringing your own certificate
    /// instead.
    pub fn validate_transport_security(&self) -> Result<(), AxiamError> {
        if !self.is_tls() {
            return Err(AxiamError::ServiceUnavailable(format!(
                "AXIAM__AMQP__URL must use amqps:// (port 5671) — got {:?}. AMQP is \
                 TLS-only: broker traffic carries authorization requests, audit events \
                 and mail payloads across service boundaries, and HMAC signing protects \
                 their authenticity but not their confidentiality. There is no plaintext \
                 option and no build profile in which one exists; run \
                 `scripts/gen-broker-tls.sh` to mint broker TLS material, or point \
                 AXIAM__AMQP__TLS__CA_CERT_PATH at your own CA bundle.",
                self.url
            )));
        }

        self.tls.validate()
    }

    /// Resolve the configured freshness skew to a `chrono::Duration` for the
    /// AMQP replay-protection gate (NEW-4).
    pub fn replay_skew(&self) -> chrono::Duration {
        chrono::Duration::seconds(self.replay_skew_secs as i64)
    }

    /// The maximum age of a message on the server-internal queues
    /// (`internal_queues.max_age_secs`), never below [`Self::replay_skew`].
    pub fn internal_queue_max_age(&self) -> chrono::Duration {
        chrono::Duration::seconds(
            self.internal_queues
                .max_age_secs
                .max(self.replay_skew_secs)
                .min(i64::MAX as u64) as i64,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// G-8 (D-59): the broker is on unless an operator turns it off, and an
    /// absent key in a config file does not turn it off.
    #[test]
    fn enabled_defaults_to_true_and_deserialises_false() {
        assert!(AmqpConfig::default().enabled);
        let empty: AmqpConfig = serde_json::from_str("{}").unwrap();
        assert!(empty.enabled, "an absent `enabled` key keeps the broker on");
        let off: AmqpConfig = serde_json::from_str(r#"{"enabled": false}"#).unwrap();
        assert!(!off.enabled);
        // The Debug rendering states the profile (the boot log prints it).
        assert!(format!("{off:?}").contains("enabled: false"));
    }

    /// SA-14: the internal queues require a signature unless an operator says
    /// otherwise, and an absent section keeps it required.
    #[test]
    fn internal_queues_require_a_signature_by_default() {
        assert!(AmqpConfig::default().internal_queues.require_signature);
        let empty: AmqpConfig = serde_json::from_str("{}").unwrap();
        assert!(empty.internal_queues.require_signature);
        let partial: AmqpConfig = serde_json::from_str(r#"{"internal_queues": {}}"#).unwrap();
        assert!(partial.internal_queues.require_signature);
        let off: AmqpConfig =
            serde_json::from_str(r#"{"internal_queues": {"require_signature": false}}"#).unwrap();
        assert!(!off.internal_queues.require_signature);
    }

    /// QR1-2 / SR1-2: the internal queues' maximum message age defaults to a
    /// day, is settable, and is never below the replay skew.
    #[test]
    fn internal_queue_max_age_defaults_to_a_day_and_is_at_least_the_skew() {
        let empty: AmqpConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(empty.internal_queues.max_age_secs, 86_400);
        assert_eq!(empty.internal_queue_max_age(), chrono::Duration::hours(24));
        let set: AmqpConfig =
            serde_json::from_str(r#"{"internal_queues": {"max_age_secs": 7200}}"#).unwrap();
        assert!(set.internal_queues.require_signature);
        assert_eq!(set.internal_queue_max_age(), chrono::Duration::hours(2));
        let low: AmqpConfig =
            serde_json::from_str(r#"{"internal_queues": {"max_age_secs": 10}}"#).unwrap();
        assert_eq!(low.internal_queue_max_age(), low.replay_skew());
    }

    #[test]
    fn resolve_signing_key_decodes_configured_hex() {
        let cfg = AmqpConfig {
            signing_key: Some(hex::encode(b"a-32-byte-ish-test-signing-key!")),
            ..AmqpConfig::default()
        };
        let key = cfg
            .resolve_signing_key()
            .expect("valid hex key must resolve");
        assert_eq!(key, b"a-32-byte-ish-test-signing-key!".to_vec());
    }

    #[test]
    fn resolve_signing_key_rejects_invalid_hex() {
        let cfg = AmqpConfig {
            signing_key: Some("not-valid-hex!!".to_string()),
            ..AmqpConfig::default()
        };
        assert!(
            cfg.resolve_signing_key().is_err(),
            "invalid hex signing key must fail closed, not silently ignore"
        );
    }

    #[test]
    fn resolve_signing_key_falls_back_to_dev_default_when_unset_in_debug_build() {
        let cfg = AmqpConfig {
            signing_key: None,
            ..AmqpConfig::default()
        };
        // This test itself only runs in a debug build (`cargo test`), so the
        // dev-default fallback branch applies here.
        if cfg!(debug_assertions) {
            let key = cfg
                .resolve_signing_key()
                .expect("debug build must fall back to the documented dev default");
            assert_eq!(key, DEV_DEFAULT_SIGNING_KEY.to_vec());
        }
    }

    // -----------------------------------------------------------------
    // A6 — transport security
    // -----------------------------------------------------------------

    fn plaintext() -> AmqpConfig {
        AmqpConfig {
            url: "amqp://localhost:5672".into(),
            ..AmqpConfig::default()
        }
    }

    fn tls() -> AmqpConfig {
        AmqpConfig {
            url: "amqps://broker.internal:5671".into(),
            ..AmqpConfig::default()
        }
    }

    /// The default must be usable as-is only over TLS: a config nobody
    /// configured is the one most likely to reach a deployment by accident.
    #[test]
    fn the_default_url_is_tls() {
        assert!(AmqpConfig::default().is_tls());
        AmqpConfig::default()
            .validate_transport_security()
            .expect("the default config must satisfy the transport rule it enforces");
    }

    #[test]
    fn scheme_selects_the_transport() {
        assert!(tls().is_tls());
        assert!(!plaintext().is_tls());
        // Case-insensitive: an operator writing AMQPS:// meant TLS.
        assert!(
            AmqpConfig {
                url: "AMQPS://broker:5671".into(),
                ..AmqpConfig::default()
            }
            .is_tls()
        );
        // ...but the separator is load-bearing: a scheme that merely STARTS
        // with "amqps" is not amqps.
        assert!(
            !AmqpConfig {
                url: "amqpsomething://broker:5671".into(),
                ..AmqpConfig::default()
            }
            .is_tls()
        );
    }

    /// Everything that is not `amqps://` is refused, and the error names the
    /// scheme the operator should have used — an error that only says "no" is
    /// an error someone reads twice.
    #[test]
    fn every_scheme_but_amqps_is_rejected() {
        for url in [
            "http://broker:5672",
            "amqp://broker:5672",
            // A scheme that merely STARTS with "amqps" is not amqps: the `://`
            // separator is load-bearing.
            "amqpsomething://broker:5671",
            "broker:5671",
            "",
        ] {
            let cfg = AmqpConfig {
                url: url.into(),
                ..AmqpConfig::default()
            };
            let err = cfg.validate_transport_security().unwrap_err();
            assert!(
                format!("{err}").contains("amqps://"),
                "the error for {url:?} must name the scheme to use, got: {err}"
            );
        }
    }

    #[test]
    fn tls_url_is_always_accepted() {
        tls()
            .validate_transport_security()
            .expect("amqps:// with system roots needs no extra configuration");
    }

    #[test]
    fn tls_material_is_optional_but_must_be_internally_consistent() {
        assert!(AmqpTlsConfig::default().validate().is_ok());
        assert!(
            AmqpTlsConfig {
                ca_cert_path: Some("/etc/axiam/broker-ca.pem".into()),
                ..Default::default()
            }
            .validate()
            .is_ok(),
            "a CA bundle alone is the common private-CA case"
        );

        let cert_only = AmqpTlsConfig {
            client_cert_path: Some("/etc/axiam/client.pem".into()),
            ..Default::default()
        };
        let err = cert_only
            .validate()
            .expect_err("half a client identity must fail closed");
        assert!(format!("{err}").contains("CLIENT_KEY_PATH"), "got: {err}");

        let key_only = AmqpTlsConfig {
            client_key_path: Some("/etc/axiam/client.key".into()),
            ..Default::default()
        };
        assert!(key_only.validate().is_err(), "…and so must the mirror case");
    }

    /// The rule the whole section exists for: plaintext is refused in **every**
    /// build profile, not merely in a release one.
    ///
    /// This test runs in a debug build (`cargo test` always does), which is
    /// precisely the profile that used to permit plaintext — so it asserts the
    /// half of the old behaviour that actually changed. There is no `cfg!`
    /// branch left for the two profiles to disagree about.
    #[test]
    fn plaintext_is_refused_in_every_build_profile() {
        let err = plaintext()
            .validate_transport_security()
            .expect_err("plaintext must be refused, debug build included");
        assert!(
            format!("{err}").contains("TLS-only"),
            "the error must say the transport is TLS-only rather than merely \
             discouraged, got: {err}"
        );
    }

    /// A tripwire on the config surface: the plaintext escape hatch is gone and
    /// must not grow back under another name. Re-adding a field here would fail
    /// this test, which is the point.
    #[test]
    fn there_is_no_plaintext_escape_hatch() {
        let rendered = format!("{:?}", AmqpConfig::default()).to_ascii_lowercase();
        for forbidden in ["plaintext", "allow_insecure", "insecure"] {
            assert!(
                !rendered.contains(forbidden),
                "AmqpConfig must not grow a {forbidden:?}-shaped field: four of this \
                 project's own stacks reached for the last one, each with a locally \
                 sound reason, and between them they left `AMQP is TLS-only` true of \
                 almost no deployment artifact in the repository"
            );
        }
    }

    /// A malformed client identity must fail even on a TLS URL — this is the
    /// path where it would otherwise silently drop the mutual half of mTLS.
    #[test]
    fn inconsistent_client_identity_fails_on_a_tls_url_too() {
        let cfg = AmqpConfig {
            tls: AmqpTlsConfig {
                client_cert_path: Some("/etc/axiam/client.pem".into()),
                ..Default::default()
            },
            ..tls()
        };
        assert!(cfg.validate_transport_security().is_err());
    }

    /// There must be no way to ask for TLS without verification. This test is
    /// a tripwire on the config surface itself: adding such a field would make
    /// it fail, which is the point.
    #[test]
    fn there_is_no_verification_skip_option() {
        let rendered = format!("{:?}", AmqpTlsConfig::default());
        for forbidden in ["verify", "insecure", "skip", "danger"] {
            assert!(
                !rendered.to_ascii_lowercase().contains(forbidden),
                "AmqpTlsConfig must not grow a {forbidden:?}-shaped field: a \
                 verification-skip switch travels from a dev compose file into \
                 production and turns TLS into an expensive no-op"
            );
        }
    }
}

#[cfg(test)]
mod redaction_tests {
    use super::*;

    fn config_with(url: &str) -> AmqpConfig {
        AmqpConfig {
            url: url.to_owned(),
            signing_key: Some("deadbeef".repeat(8)),
            ..AmqpConfig::default()
        }
    }

    /// T-132's follow-up: the broker URL embeds the credential inline, so a
    /// derived `Debug` on this struct is a password in every log line that
    /// renders a configuration.
    ///
    /// The password comes from `axiam_test_support::test_password` rather than
    /// a literal, for the same reason the datastore twin in
    /// `axiam-db`'s `connection.rs` does: a literal broker password is
    /// indistinguishable, to a secret scanner, from a real one, and the
    /// assertion is stronger without it — it holds for whatever the helper
    /// produces rather than for one string.
    #[test]
    fn the_debug_never_renders_the_broker_password() {
        let password = axiam_test_support::test_password();
        let rendered = format!(
            "{:?}",
            config_with(&format!(
                "amqps://axiam:{password}@rabbit.internal:5671/axiam"
            ))
        );
        assert!(!rendered.contains(&password));
        assert!(!rendered.contains("deadbeef"));
        // And it still answers the question a connection failure asks.
        assert!(rendered.contains("rabbit.internal:5671"));
        assert!(rendered.contains("/axiam"));
    }

    /// A URL with no userinfo has nothing to hide and is shown whole — the
    /// dev and E2E stacks use one, and blanket-redacting it would make every
    /// local debugging session worse for no gain.
    #[test]
    fn a_url_with_no_credential_is_shown() {
        assert_eq!(
            redact_amqp_url("amqps://rabbit.internal:5671/axiam"),
            "amqps://rabbit.internal:5671/axiam"
        );
    }

    /// The case that matters most: a value that is not a URL is the value most
    /// likely to be a credential pasted into the wrong variable, and it is
    /// exactly what an error path prints. It must not be echoed.
    #[test]
    fn an_unparseable_value_is_not_echoed_at_all() {
        for bad in ["s3cr3t", "", "axiam:password", "amqps:/broken"] {
            let rendered = redact_amqp_url(bad);
            assert_eq!(rendered, "<unparseable>", "{bad:?} must not be echoed");
        }
    }

    /// A password containing an `@` or a `:` still redacts: the split is on
    /// the LAST `@` of the authority, so userinfo that itself contains one
    /// cannot walk the boundary backwards.
    #[test]
    fn a_password_containing_an_at_sign_still_redacts() {
        let rendered = redact_amqp_url("amqps://user:p@ss@rabbit.internal:5671/axiam");
        assert!(!rendered.contains("p@ss"));
        assert_eq!(rendered, "amqps://<redacted>@rabbit.internal:5671/axiam");
    }
}
