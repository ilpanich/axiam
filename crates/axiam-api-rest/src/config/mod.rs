//! REST API server configuration.

use std::path::PathBuf;

use serde::Deserialize;

pub mod rate_limit;

pub use rate_limit::{RateLimitConfig, RateLimitPosture, RateLimitProfile};

/// Configuration for the Actix-Web REST API server.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Bind address (default: "127.0.0.1").
    pub host: String,
    /// Bind port (default: 8090).
    pub port: u16,
    /// Allowed CORS origins. Empty disables cross-origin requests (restrictive).
    /// `AXIAM__SERVER__CORS_ALLOWED_ORIGINS`: origins separated by commas, or a
    /// TOML array.
    #[serde(deserialize_with = "axiam_core::string_list::comma_separated")]
    pub cors_allowed_origins: Vec<String>,
    /// Optional direct-TLS termination. Disabled by default — the recommended
    /// deployment terminates TLS at the proxy/load-balancer layer (ASVS V9.1.x,
    /// D-06). When enabled, the server binds with rustls restricted to TLS 1.3
    /// (see `axiam-server`).
    pub tls: TlsConfig,
    /// Set `TCP_NODELAY` (disable Nagle's algorithm) on accepted connections.
    ///
    /// **Default: `true`.** Override with
    /// `AXIAM__SERVER__TCP_NODELAY=false`.
    ///
    /// # Why this exists and why the default is `true` (I5)
    ///
    /// actix-web 4.14 exposes `HttpServer::tcp_nodelay` but leaves it *unset*
    /// by default, and an unset value means "never call `set_nodelay`"
    /// (`actix-http-3.13.1 src/service.rs:28-35`, `src/h2/service.rs:29-35`:
    /// `fn desired_nodelay(tcp_nodelay: Option<bool>) -> Option<bool> {
    /// tcp_nodelay }`). The kernel default therefore applied and Nagle stayed
    /// **on** for every REST connection — while the gRPC listener has had it
    /// off all along, because tonic's `Server` defaults `tcp_nodelay` to `true`
    /// (`tonic .../transport/server/mod.rs:132`).
    ///
    /// Nagle only costs anything when a response reaches the socket as more
    /// than one write and the last write is a partial segment: the kernel holds
    /// that final fragment until the peer acknowledges the previous one, and
    /// Linux's delayed-ACK timer is **40 ms** (`TCP_DELACK_MIN`). A response
    /// emitted as a single `sendmsg` is immune (`tcp_push` sets
    /// `TCP_NAGLE_PUSH` on the tail), which is why an HTTP/1.1 plaintext bind
    /// can look clean while the h2-over-TLS bind — where the `h2` crate emits
    /// HEADERS and DATA frames through separate `poll_write`s into
    /// `tokio-rustls`, each becoming its own TLS record — is exposed.
    ///
    /// That is the leading hypothesis for the run-4 TLS client-credentials
    /// plateau: 1 180 req/s at a flat p50/p95/p99 of 42.6/43.9/44.8 ms with
    /// nothing saturated, i.e. ~40 ms of pure timer plus ~2.6 ms of work, on
    /// the one endpoint whose response happened to straddle a segment boundary.
    /// It is a *hypothesis*, not a measured result: run 5 must A/B this knob
    /// (see the run-5 runbook). Keeping it configurable is what makes that A/B
    /// possible; `false` reproduces the pre-I5 behaviour exactly.
    ///
    /// Setting `TCP_NODELAY` is standard for request/response HTTP servers and
    /// has no security implication.
    pub tcp_nodelay: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: 8090,
            cors_allowed_origins: Vec::new(),
            tls: TlsConfig::default(),
            tcp_nodelay: true,
        }
    }
}

/// Native client-certificate (mTLS) authentication policy for the direct-TLS
/// listener (D3).
///
/// When client auth is enabled, rustls verifies the presented client
/// certificate against the CA bundle at [`TlsConfig::client_ca_path`] during
/// the TLS handshake, and the *verified* leaf certificate is exposed to request
/// handlers via the connection extensions — the certificate-auth flow then
/// consumes that verified cert rather than a spoofable proxy header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientAuth {
    /// No client certificate requested (server-auth only). Backward-compatible
    /// default — the rustls config is built with `with_no_client_auth()`.
    #[default]
    Off,
    /// Request a client certificate but allow anonymous clients. A presented
    /// certificate is still verified against the CA bundle; connections without
    /// one are accepted (`WebPkiClientVerifier::builder(..).allow_unauthenticated()`).
    Optional,
    /// Require a client certificate verified against the CA bundle. The TLS
    /// handshake is rejected if the client presents no certificate or an
    /// unverifiable one (`WebPkiClientVerifier::builder(..).build()`).
    Required,
    /// Like [`Self::Optional`], **plus** accept a client certificate that
    /// chains to no configured anchor at all — RFC 8705 §2.2
    /// (`self_signed_tls_client_auth`) and nothing else.
    ///
    /// The configuration value is `optional_self_signed`:
    ///
    /// ```text
    /// AXIAM__SERVER__TLS__CLIENT_AUTH=optional_self_signed
    /// ```
    ///
    /// Spelled with an explicit `#[serde(rename)]` because this enum's
    /// `rename_all = "lowercase"` would otherwise have made it
    /// `optionalselfsigned`, which is not a word and would be transcribed
    /// wrongly by roughly everyone who had to type it once.
    ///
    /// # Why a fourth variant rather than a flag on `Optional`
    ///
    /// A `self_signed_tls_client_auth` client cannot complete a TLS handshake
    /// with a chain-building verifier: its certificate is self-signed *by
    /// design*, so webpki returns an error and rustls sends `bad_certificate`
    /// before AXIAM sees a request. Fixing that inside `Optional` would change
    /// what every existing mTLS deployment accepts. This variant is a value no
    /// deployment sets today, which is what makes the change non-regressive
    /// rather than merely tested: [`Self::Off`], [`Self::Optional`] and
    /// [`Self::Required`] are byte-for-byte unaffected.
    ///
    /// # What accepting an unchained certificate does and does not grant
    ///
    /// It grants exactly one thing: the ability to authenticate as an OAuth2
    /// client whose SHA-256 thumbprint an administrator registered. TLS 1.3's
    /// `CertificateVerify` still proves the peer holds the private key, so the
    /// certificate is not anonymous — it simply carries no CA's opinion of who
    /// its holder is. Every other consumer of a peer certificate (device/IoT
    /// authentication, RFC 8705 §2.1 `tls_client_auth`) refuses it; see
    /// [`axiam_core::models::certificate::CertTrust`].
    ///
    /// Client authentication stays **optional** in the handshake, never
    /// mandatory, for the same reason [`Self::Optional`] exists: one listener
    /// serves both the certificate-authenticating clients and the ones that
    /// present no certificate at all.
    #[serde(rename = "optional_self_signed")]
    OptionalSelfSigned,
}

impl ClientAuth {
    /// Whether this policy makes the listener request a client certificate.
    ///
    /// True for everything except [`Self::Off`]. The call sites that used to
    /// spell this `!= ClientAuth::Off` would each have had to grow the new
    /// variant by hand, and one of them is "read the client-CA bundle at
    /// startup" — the failure mode of forgetting it there is a listener that
    /// silently trusts no anchors.
    pub fn requests_client_certificate(self) -> bool {
        !matches!(self, Self::Off)
    }

    /// Whether an unchained (self-signed) client certificate may complete the
    /// handshake — RFC 8705 §2.2.
    pub fn accepts_self_asserted(self) -> bool {
        matches!(self, Self::OptionalSelfSigned)
    }
}

/// Default [`TlsConfig::trust_anchor_reload_interval_secs`]: one minute, the
/// longest a replica that missed the broadcast keeps trusting a CA that was
/// un-flagged or revoked. One small query a minute buys it.
pub const DEFAULT_TRUST_ANCHOR_RELOAD_INTERVAL_SECS: u64 = 60;

/// The range [`TlsConfig::trust_anchor_reload_interval`] keeps the setting in.
pub const TRUST_ANCHOR_RELOAD_INTERVAL_RANGE_SECS: std::ops::RangeInclusive<u64> = 5..=3600;

/// Default [`TlsConfig::reload_interval_secs`]: one hour.
///
/// Chosen against the renewal cadence it exists to catch, not against how fast
/// a change could be noticed. Let's Encrypt issues for 90 days and ACME clients
/// renew at 60, so the window between "a new certificate is on disk" and "the
/// old one stops being accepted" is thirty days. An hourly poll closes it with
/// four orders of magnitude to spare, and is rare enough that the `stat` never
/// shows up anywhere.
pub const DEFAULT_TLS_RELOAD_INTERVAL_SECS: u64 = 3600;

/// Direct-TLS configuration for the REST API listener.
///
/// TLS is **opt-in**: the default (`enabled = false`) preserves the plaintext
/// bind used behind a TLS-terminating proxy. When `enabled = true`, both
/// `cert_path` and `key_path` must point at readable PEM files; the server
/// negotiates TLS 1.3 only (ASVS V9.1.2), whose cipher suites are all
/// ASVS-approved (V9.1.3).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct TlsConfig {
    /// Enable direct TLS termination in the server process.
    pub enabled: bool,
    /// Path to the PEM-encoded certificate chain (leaf first).
    pub cert_path: Option<PathBuf>,
    /// Path to the PEM-encoded private key (PKCS#8, PKCS#1, or SEC1).
    pub key_path: Option<PathBuf>,
    /// Offer HTTP/2 (`h2`) over ALPN alongside `http/1.1`. Default `true`
    /// (backward-compatible; matches what the actix-web rustls bind advertises).
    ///
    /// Set `false` to build the rustls listener advertising `http/1.1` only —
    /// used to run the p2 benchmark apples-to-apples with the plaintext p0
    /// listener (which is HTTP/1.1), isolating the h2-vs-h1.1 throughput effect
    /// (B2). See `axiam-server`'s `tls` module for the important caveat that the
    /// actix-web `HttpServer` bind re-adds `h2` to ALPN regardless.
    pub http2: bool,
    /// Native client-certificate (mTLS) policy (D3). Default `off` keeps the
    /// server-auth-only behaviour. `optional`/`required` build the rustls config
    /// with a `WebPkiClientVerifier` over [`Self::client_ca_path`];
    /// `optional_self_signed` additionally accepts a certificate that chains to
    /// nothing, for RFC 8705 §2.2 clients (see [`ClientAuth`]).
    pub client_auth: ClientAuth,
    /// Path to the PEM CA bundle used to verify client certificates. Required
    /// (and must be readable) when `client_auth` is `optional` or `required`;
    /// ignored when `off`.
    pub client_ca_path: Option<PathBuf>,
    /// Where to write the client-CA bundle built from the organization CAs an
    /// operator flagged as mTLS trust anchors.
    ///
    /// The flag lives on the CA
    /// ([`axiam_core::models::certificate::CaCertificate::mtls_trust_anchor`]),
    /// set through the admin UI or the API. At startup the server collects every
    /// flagged CA's **public** certificate, writes them here as one PEM bundle,
    /// and — only if the operator has not set [`Self::client_auth`] and
    /// [`Self::client_ca_path`] themselves — points client-certificate
    /// verification at it in `optional` mode.
    ///
    /// A deployment that flags no CA never writes this file and is unaffected.
    /// An operator who configures `client_auth` and `client_ca_path` explicitly
    /// keeps exactly what they configured: a value someone typed is a decision,
    /// and quietly overriding it is how a trust store ends up containing
    /// something nobody chose.
    ///
    /// Defaults to `client-ca-bundle.pem` beside the server's other TLS
    /// material when `cert_path` is set, and is otherwise required for the
    /// feature to do anything.
    pub client_ca_bundle_path: Option<PathBuf>,
    /// How often, in seconds, to re-read [`Self::cert_path`] and
    /// [`Self::key_path`] and install the leaf certificate when it differs from
    /// the one being served. `0` disables polling. Default `3600`.
    ///
    /// The comparison is on the parsed DER chain, not on file metadata: an
    /// mtime can change without the certificate changing (a `touch`, a
    /// re-render of an identical file) and — worse — can fail to change when
    /// the content does. Comparing what will actually be served costs one file
    /// read an hour and cannot be fooled either way.
    ///
    /// # Why this exists
    ///
    /// rustls resolves the server's certificate per handshake, but the pair is
    /// read from disk exactly once unless something re-reads it. An ACME client
    /// renewing a 90-day Let's Encrypt certificate at day 60 therefore has no
    /// effect on a running server, and the listener serves an expired
    /// certificate on day 90.
    ///
    /// `SIGHUP` is the primary, immediate trigger and is what an ACME deploy
    /// hook should send. This poll is the safety net for the case that actually
    /// happens in the field: the hook was never wired up, or the process runs
    /// under something that does not forward signals, and nobody finds out
    /// until the certificate expires. Reading two small files an hour costs
    /// nothing.
    ///
    /// A poll can observe a half-updated pair — certbot writes the chain and
    /// the key as two operations — so a reload that fails to produce a matching
    /// pair leaves the previous certificate serving and is retried on the next
    /// tick. See `axiam_server::tls::reload_leaf_certificate`.
    pub reload_interval_secs: u64,
    /// How often, in seconds, this replica re-reads from the database which CAs
    /// are flagged as mTLS trust anchors (H-140). Default 60.
    ///
    /// A change made on another replica normally arrives as a broadcast. This
    /// read is what brings it when the message was lost or there is no broker.
    /// It cannot be turned off: it bounds how long an un-flagged or revoked CA
    /// stays trusted. Values outside 5 to 3600 are brought into that range; read
    /// it through [`Self::trust_anchor_reload_interval`].
    pub trust_anchor_reload_interval_secs: u64,
}

impl TlsConfig {
    /// The interval of the trust-anchor re-read, within
    /// [`TRUST_ANCHOR_RELOAD_INTERVAL_RANGE_SECS`].
    pub fn trust_anchor_reload_interval(&self) -> std::time::Duration {
        let range = TRUST_ANCHOR_RELOAD_INTERVAL_RANGE_SECS;
        let configured = self.trust_anchor_reload_interval_secs;
        let secs = configured.clamp(*range.start(), *range.end());
        if secs != configured {
            tracing::warn!(
                configured,
                applied = secs,
                "AXIAM__SERVER__TLS__TRUST_ANCHOR_RELOAD_INTERVAL_SECS is outside 5 to 3600; \
                 the trust-anchor re-read cannot be turned off"
            );
        }
        std::time::Duration::from_secs(secs)
    }
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cert_path: None,
            key_path: None,
            http2: true,
            client_auth: ClientAuth::Off,
            client_ca_path: None,
            client_ca_bundle_path: None,
            reload_interval_secs: DEFAULT_TLS_RELOAD_INTERVAL_SECS,
            trust_anchor_reload_interval_secs: DEFAULT_TRUST_ANCHOR_RELOAD_INTERVAL_SECS,
        }
    }
}

impl ServerConfig {
    /// Returns the socket bind address as "host:port".
    pub fn bind_address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// H-140: the trust-anchor re-read has a default and bounds, and 0 does not
    /// turn it off.
    #[test]
    fn the_trust_anchor_re_read_cannot_be_turned_off() {
        let applied = |secs| {
            TlsConfig {
                trust_anchor_reload_interval_secs: secs,
                ..TlsConfig::default()
            }
            .trust_anchor_reload_interval()
            .as_secs()
        };
        assert_eq!(
            TlsConfig::default()
                .trust_anchor_reload_interval()
                .as_secs(),
            60
        );
        assert_eq!(applied(300), 300);
        assert_eq!(applied(0), 5);
        assert_eq!(applied(u64::MAX), 3600);
    }

    /// I5: the whole point of the knob is that the socket option is now set
    /// *explicitly*. If this default ever flips to `false`, the REST listener
    /// silently goes back to running with Nagle enabled while gRPC does not.
    #[test]
    fn tcp_nodelay_defaults_to_enabled() {
        assert!(
            ServerConfig::default().tcp_nodelay,
            "TCP_NODELAY must default to enabled — actix-web leaves the socket \
             option untouched when unset, which means Nagle stays on"
        );
    }

    /// The knob must be reachable from configuration, since the run-5
    /// measurement plan depends on being able to turn it off.
    #[test]
    fn tcp_nodelay_can_be_disabled_from_config() {
        let parsed: ServerConfig = serde_json::from_str(r#"{"tcp_nodelay": false}"#)
            .expect("a partial server config must deserialize");
        assert!(!parsed.tcp_nodelay);
        // Everything else still falls back to the defaults.
        assert_eq!(parsed.port, ServerConfig::default().port);
    }

    #[test]
    fn client_auth_defaults_to_off() {
        assert_eq!(ClientAuth::default(), ClientAuth::Off);
        assert_eq!(TlsConfig::default().client_auth, ClientAuth::Off);
        assert!(TlsConfig::default().client_ca_path.is_none());
    }

    /// The four values an operator may write, spelled exactly as the
    /// documentation tells them to.
    ///
    /// Hard-coded strings rather than a serde round trip: the point is what an
    /// operator has to type into
    /// `AXIAM__SERVER__TLS__CLIENT_AUTH`, and a round trip would agree with
    /// whatever the server happens to emit — including
    /// `optionalselfsigned`, which `rename_all = "lowercase"` would have
    /// produced and which nobody would guess.
    #[test]
    fn client_auth_parses_all_four_documented_values() {
        for (raw, expected) in [
            ("\"off\"", ClientAuth::Off),
            ("\"optional\"", ClientAuth::Optional),
            ("\"required\"", ClientAuth::Required),
            ("\"optional_self_signed\"", ClientAuth::OptionalSelfSigned),
        ] {
            let parsed: ClientAuth =
                serde_json::from_str(raw).unwrap_or_else(|e| panic!("{raw} must parse: {e}"));
            assert_eq!(parsed, expected, "{raw}");
        }
    }

    /// The three pre-existing policies must not have acquired the new
    /// behaviour, and the new one must not have acquired `required`'s.
    ///
    /// This is the whole non-regression claim, stated as one table: a
    /// deployment that never changes its configuration cannot reach any of the
    /// new code, because `accepts_self_asserted()` is what every new branch is
    /// gated on.
    #[test]
    fn only_the_new_variant_accepts_a_self_asserted_certificate() {
        for (policy, requests_cert, accepts_self_asserted) in [
            (ClientAuth::Off, false, false),
            (ClientAuth::Optional, true, false),
            (ClientAuth::Required, true, false),
            (ClientAuth::OptionalSelfSigned, true, true),
        ] {
            assert_eq!(
                policy.requests_client_certificate(),
                requests_cert,
                "{policy:?}.requests_client_certificate()"
            );
            assert_eq!(
                policy.accepts_self_asserted(),
                accepts_self_asserted,
                "{policy:?}.accepts_self_asserted()"
            );
        }
    }

    #[test]
    fn client_auth_rejects_invalid_value() {
        let err = serde_json::from_str::<ClientAuth>("\"enabled\"");
        assert!(err.is_err(), "unknown client_auth value must be rejected");
    }

    #[test]
    fn tls_config_deserializes_client_auth_fields() {
        let cfg: TlsConfig = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "cert_path": "/etc/axiam/server.crt",
            "key_path": "/etc/axiam/server.key",
            "client_auth": "required",
            "client_ca_path": "/etc/axiam/ca.crt",
        }))
        .expect("TlsConfig with client-auth fields must deserialize");
        assert_eq!(cfg.client_auth, ClientAuth::Required);
        assert_eq!(
            cfg.client_ca_path.as_deref(),
            Some(std::path::Path::new("/etc/axiam/ca.crt"))
        );
    }
}
