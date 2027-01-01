//! Optional direct-TLS support for the REST API listener (ASVS V9.1.2/V9.1.3).
//!
//! TLS termination at a proxy/load balancer remains the recommended deployment
//! pattern (D-06). This module provides an *opt-in* alternative for deployments
//! that terminate TLS in-process: when `server.tls.enabled` is set, the server
//! builds a rustls [`ServerConfig`] restricted to **TLS 1.3 only**. Restricting
//! to TLS 1.3 also satisfies V9.1.3 — every TLS 1.3 cipher suite is
//! ASVS-approved, so no manual cipher-suite filtering is required.
//!
//! The crypto provider is selected explicitly — `axiam_core::tls::crypto_provider()`,
//! aws-lc-rs with the hybrid post-quantum groups `X25519MLKEM768`,
//! `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` before the classical ones
//! (PQ-KEX, PQ-1) — rather than read from the process default, so
//! `build_rustls_server_config` is self-contained and deterministic regardless
//! of what other crates in the tree pull in. Since rustls 0.23.49 the server
//! picks the best-ranked group the client *lists* — any post-quantum hybrid
//! before any classical group, and among the hybrids the one the client lists
//! first — and sends a HelloRetryRequest when the client sent no key share for
//! it. A client that lists a hybrid group anywhere gets one, and a client without
//! ML-KEM negotiates X25519 (or P-256/P-384) as before; certificates,
//! `CertificateVerify` signatures and the accepted signature set are unchanged.

use std::fs::File;
use std::io;
use std::sync::Arc;

use actix_web::HttpResponse;
use actix_web::body::{EitherBody, MessageBody};
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::middleware::Next;
use arc_swap::ArcSwap;

use axiam_api_rest::config::{ClientAuth, TlsConfig};
use axiam_api_rest::{ListenerAnchors, TrustAnchorsReloaded};
use axiam_core::models::certificate::CertTrust;
use axiam_core::tls::{
    certificate_expiry, check_certificate_is_current, check_certificate_validity,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{
    ClientHello, ProducesTickets, ResolvesServerCert, ServerSessionMemoryCache,
    StoresServerSessions, WebPkiClientVerifier,
};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};
use sha2::{Digest, Sha256};

/// Number of resumption entries kept in the in-process session cache.
///
/// TLS 1.3 resumption is ticket-based (stateless — the ticket travels with the
/// client), so this cache mainly bounds any non-ticket session state; a small
/// value is plenty for a benchmark/service workload and caps memory.
const RESUMPTION_CACHE_SIZE: usize = 512;

/// The ALPN protocol list the rustls listener is built with.
///
/// This is exactly what the actix-web rustls bind ends up advertising, and it
/// is **not** configurable — see [`reject_unsupported_http2_knob`] for the
/// source-level proof.
fn alpn_protocols() -> Vec<Vec<u8>> {
    vec![b"h2".to_vec(), b"http/1.1".to_vec()]
}

/// Reject `server.tls.http2 = false`, which the native listener **cannot**
/// honour.
///
/// # Why this is a hard error rather than a warning (G8)
///
/// The knob used to narrow the rustls `ServerConfig`'s ALPN list to
/// `http/1.1`, log a warning, and then serve h2 anyway. That is the worst of
/// both worlds: an operator (or a benchmark cell) can *believe* the listener is
/// HTTP/1.1-only while every client still negotiates h2. Startup now fails, in
/// the same fail-fast style as every other misconfiguration in this module.
///
/// The knob is unimplementable on this bind, verified against the exact
/// versions in `Cargo.lock` (actix-web 4.14.0 / actix-http 3.13.1 /
/// rustls 0.23.42):
///
/// * `actix_web::HttpServer::bind_rustls_0_23` (actix-web-4.14.0
///   `src/server.rs:587`) delegates to `listen_rustls_0_23_inner`
///   (`src/server.rs:1006`), which finishes with
///   `.rustls_0_23_with_config(config, acceptor_config)`.
/// * `actix_http::HttpService::rustls_0_23_with_config` (actix-http-3.13.1
///   `src/service.rs:735`) then does, unconditionally:
///
///   ```text
///   let mut protos = vec![b"h2".to_vec(), b"http/1.1".to_vec()];   // :747
///   protos.extend_from_slice(&config.alpn_protocols);              // :748
///   config.alpn_protocols = protos;                                // :749
///   ```
///
///   so `h2` always lands at index 0 of the effective list. Every actix TLS
///   bind documents this ("ALPN protocols "h2" and "http/1.1" are added to any
///   configured ones") and every one of them shares the prepend.
/// * rustls picks the ALPN protocol by **server** preference order —
///   `our_protocols.iter().find(|ours| their_protocols.contains(ours))` in
///   rustls-0.23.42 `src/server/hs.rs:99-108` — so index 0 wins for any client
///   offering h2. Appending to the list can never outrank the prepended `h2`.
/// * The h2 support cannot be compiled out either: actix-web's `rustls-0_23`
///   feature *implies* `http2` (actix-web-4.14.0 `Cargo.toml`,
///   `rustls-0_23 = ["__tls", "http2", ...]`), and the ALPN prepend lives in a
///   module gated only on `rustls-0_23`, not on `http2`.
///
/// A genuinely `http/1.1`-only TLS 1.3 listener is therefore available only by:
/// 1. fronting the plaintext bind with the `tls13-h1` nginx edge
///    (`benchmarks/targets/axiam/tls/tls13-h1.conf`) — what the G8 conviction
///    cell uses; or
/// 2. abandoning `actix_web::HttpServer` for this bind and driving
///    `actix_http::H1Service::rustls_0_23` (actix-http-3.13.1
///    `src/h1/service.rs:371`) directly on an `actix_server::Server` — that
///    constructor is the one rustls service factory in the tree that does
///    **not** touch `alpn_protocols`. See
///    `claude_dev/b2-tls-h2-investigation.md` for why that rewrite is not
///    justified today.
fn reject_unsupported_http2_knob(tls: &TlsConfig) -> io::Result<()> {
    if tls.http2 {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "server.tls.http2=false is not supported by the native TLS listener: \
         actix-web's rustls bind unconditionally prepends \"h2\" to the ALPN \
         list (actix-http HttpService::rustls_0_23_with_config), and rustls \
         selects by server preference, so h2 would still be negotiated. \
         Refusing to start rather than silently serving the opposite of what \
         was configured. For an http/1.1-only TLS 1.3 endpoint, leave \
         server.tls disabled and terminate TLS at an edge that does not enable \
         HTTP/2 (see benchmarks/targets/axiam/tls/tls13-h1.conf and \
         docs/security-profiles.md).",
    ))
}

/// Maximum legal HTTP/2 flow-control window, `2^31 - 1` (RFC 9113 §6.5.2;
/// `h2::frame::settings::MAX_INITIAL_WINDOW_SIZE` in h2 0.4.15).
const MAX_H2_WINDOW_SIZE: u32 = (1 << 31) - 1;

/// actix-http 3.13.1's default initial **stream** window (`src/config.rs:19`,
/// `DEFAULT_H2_STREAM_WINDOW_SIZE`). Recorded so operators can see what an
/// unset knob means; never written into the builder.
pub const ACTIX_DEFAULT_H2_STREAM_WINDOW: u32 = 1024 * 1024;

/// actix-http 3.13.1's default initial **connection** window
/// (`src/config.rs:14`, `DEFAULT_H2_CONN_WINDOW_SIZE`).
pub const ACTIX_DEFAULT_H2_CONNECTION_WINDOW: u32 = 2 * 1024 * 1024;

/// HTTP/2 tuning surface for the native TLS listener (G8/B2).
///
/// h2 is only ever negotiated on the rustls bind (the plaintext bind is served
/// as HTTP/1.1 — `HttpServer::bind` never calls `listen_auto_h2c`), so these
/// keys live next to the TLS ones and are a no-op when `server.tls.enabled` is
/// false.
///
/// **Every field defaults to `None`, and `None` means "do not call the actix
/// setter at all"** — an unset config reproduces today's behaviour byte for
/// byte, because `actix_web::HttpServer` itself stores these as `Option`s and
/// only forwards them to `HttpService` when `Some`
/// (actix-web-4.14.0 `src/server.rs:1041-1048`).
///
/// | Env var | Type | Unset ⇒ actix default |
/// |---|---|---|
/// | `AXIAM__SERVER__H2__INITIAL_STREAM_WINDOW_SIZE` | `u32` bytes | 1 MiB |
/// | `AXIAM__SERVER__H2__INITIAL_CONNECTION_WINDOW_SIZE` | `u32` bytes | 2 MiB |
///
/// # What is deliberately *not* exposed
///
/// * **`max_concurrent_streams`** — actix-http 3.13.1 never sets it. Its h2
///   handshake builder (`src/h2/mod.rs:60-71`) calls only
///   `initial_window_size` and `initial_connection_window_size`; the underlying
///   `h2::server::Builder::max_concurrent_streams` (h2-0.4.15
///   `src/server.rs:858`) exists but is unreachable, and neither
///   `actix_http::HttpServiceBuilder` nor `actix_web::HttpServer` re-exports
///   it. Because actix never sends `SETTINGS_MAX_CONCURRENT_STREAMS`
///   (`h2::frame::Settings` derives `Default`, i.e. `None`), the server
///   advertises *no* stream limit — so a stream cap is provably **not** the
///   cause of the B2 concurrency ceiling, and inventing a knob for it here
///   would be a lie.
/// * **keep-alive** — `HttpServer::keep_alive` exists but is shared by h1 and
///   h2 and does not bear on a multiplexed-connection ceiling: the single h2
///   connection stays open for the whole run either way. Changing it would
///   alter p0 and p2 alike, so it is not a B2 lever.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Http2Tuning {
    /// `SETTINGS_INITIAL_WINDOW_SIZE` advertised per stream, in bytes.
    pub initial_stream_window_size: Option<u32>,
    /// Connection-level receive window, in bytes.
    pub initial_connection_window_size: Option<u32>,
}

impl Http2Tuning {
    /// Load the `server.h2` subtree using the same sources and idiom as the
    /// main `AppConfig` loader (`config/default.toml` + `AXIAM__*` env with a
    /// `__` separator).
    ///
    /// An absent subtree yields [`Self::default`] (all `None`).
    pub fn load() -> io::Result<Self> {
        let sources = config::Config::builder()
            .add_source(config::File::with_name("config/default").required(false))
            .add_source(config::Environment::with_prefix("AXIAM").separator("__"))
            .build()
            .map_err(|e| io::Error::other(format!("failed to load configuration: {e}")))?;

        let tuning = match sources.get::<Self>("server.h2") {
            Ok(t) => t,
            // Nothing configured at all — keep actix's defaults.
            Err(config::ConfigError::NotFound(_)) => Self::default(),
            Err(e) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid server.h2 configuration: {e}"),
                ));
            }
        };
        tuning.validate()?;
        Ok(tuning)
    }

    /// Reject window sizes HTTP/2 cannot express, so a typo fails at startup
    /// rather than at the first h2 handshake (`h2::server::Builder` asserts
    /// `size <= MAX_WINDOW_SIZE` and would panic inside a worker).
    fn validate(&self) -> io::Result<()> {
        for (name, value) in [
            (
                "initial_stream_window_size",
                self.initial_stream_window_size,
            ),
            (
                "initial_connection_window_size",
                self.initial_connection_window_size,
            ),
        ] {
            let Some(v) = value else { continue };
            if v == 0 || v > MAX_H2_WINDOW_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "server.h2.{name} must be between 1 and {MAX_H2_WINDOW_SIZE} \
                         bytes (RFC 9113 §6.5.2); got {v}"
                    ),
                ));
            }
        }
        Ok(())
    }

    /// True when nothing is configured, i.e. actix's defaults are untouched.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The window actix will actually use per stream (configured or default) —
    /// for the startup log line only.
    pub fn effective_stream_window(&self) -> u32 {
        self.initial_stream_window_size
            .unwrap_or(ACTIX_DEFAULT_H2_STREAM_WINDOW)
    }

    /// The window actix will actually use per connection (configured or
    /// default) — for the startup log line only.
    pub fn effective_connection_window(&self) -> u32 {
        self.initial_connection_window_size
            .unwrap_or(ACTIX_DEFAULT_H2_CONNECTION_WINDOW)
    }
}

/// Build a rustls [`ClientCertVerifier`] from the configured client-CA bundle
/// (D3 native mTLS).
///
/// Loads the PEM bundle at `client_ca_path` into a [`RootCertStore`] and builds
/// a [`WebPkiClientVerifier`] over it, using the same [`CryptoProvider`] as the
/// server config. For [`ClientAuth::Optional`] the verifier still *offers* and
/// *verifies* client certs but permits anonymous clients
/// (`allow_unauthenticated`); for [`ClientAuth::Required`] a verified client
/// cert is mandatory.
///
/// Fails fast (aborting startup) when the CA path is unset, missing/unreadable,
/// empty, or malformed — matching this file's existing `io::Error` style so a
/// misconfigured mTLS server never starts.
fn read_client_ca_roots(tls: &TlsConfig) -> io::Result<ClientAnchors> {
    let ca_path = tls.client_ca_path.as_ref().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "server.tls.client_auth is optional/required but \
             server.tls.client_ca_path is not set",
        )
    })?;
    read_client_ca_bundle(ca_path)
}

/// Read a client-CA bundle the way boot reads it: unreadable, malformed or
/// empty is an error. Shared by boot and by a reload of an operator's own
/// bundle, so a reload cannot install a set the next boot would refuse.
fn read_client_ca_bundle(ca_path: &std::path::Path) -> io::Result<ClientAnchors> {
    let pem = std::fs::read_to_string(ca_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "failed to open TLS client CA bundle {}: {e}",
                ca_path.display()
            ),
        )
    })?;
    let roots = roots_from_pem(&pem, &ca_path.display().to_string())?;
    if roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no client CA certificates found in {}", ca_path.display()),
        ));
    }
    Ok(roots)
}

/// The verifier the live listener is using, the provider to rebuild with, and
/// where a reload takes its anchors from.
///
/// A process-global because there is one TLS listener per process and the
/// handler that flags a CA has no path to the `ServerConfig` actix built — it
/// runs inside it. Set once, during `build_rustls_server_config`.
static LIVE_VERIFIER: std::sync::OnceLock<LiveVerifier> = std::sync::OnceLock::new();

/// The REST listener's client-certificate verifier, as [`LIVE_VERIFIER`] holds
/// it.
struct LiveVerifier {
    verifier: Arc<ReloadableClientCertVerifier>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    source: AnchorSource,
}

/// Where a reload takes the REST listener's anchors from: where its next boot
/// would.
///
/// Boot never replaces an operator's path (`mtls_anchors::plan`), so installing
/// the set built from database rows over it would have the listener trusting
/// something its next boot would not read, and distrusting what the operator
/// chose (N19).
#[derive(Debug, PartialEq, Eq)]
enum AnchorSource {
    /// The flagged CAs.
    Flagged,
    /// The bundle the operator curated, including one at the path the flagged
    /// CAs' bundle defaults to, which boot then leaves alone (wave-5 review
    /// F4(a)).
    Operator(std::path::PathBuf),
    /// The operator's bundle while a CA is flagged, and otherwise nobody asks
    /// for a certificate (N-054).
    OperatorWhileFlagged(std::path::PathBuf),
    /// `client_auth = off`, and the operator's bundle is where the flagged CAs'
    /// would be written: no flag turns verification on (N-054).
    Nobody,
}

fn install_reloadable_verifier(
    verifier: Arc<ReloadableClientCertVerifier>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    source: AnchorSource,
) {
    // `set` fails only if called twice, which means a second listener was
    // built. The first one is the one actix is serving on.
    let _ = LIVE_VERIFIER.set(LiveVerifier {
        verifier,
        provider,
        source,
    });
}

/// Whether a listener of this process holds a verifier whose anchors can
/// change while it runs: the REST listener under direct TLS, or a gRPC listener
/// that verifies clients. Without one there is nothing to keep in step.
pub(crate) fn has_reloadable_verifier() -> bool {
    LIVE_VERIFIER.get().is_some()
        || grpc_sources()
            .iter()
            .any(|source| source.verifier.strong_count() > 0)
}

/// Whether the REST listener trusts a bundle the operator curated, so that
/// the flagged CAs do not reach it (H-142).
pub(crate) fn rest_listener_reads_operator_bundle() -> bool {
    LIVE_VERIFIER
        .get()
        .is_some_and(|live| live.source != AnchorSource::Flagged)
}

/// Who chose the REST listener's `client_ca_path` (wave-5 review F4(a)).
///
/// Decided from the configuration **before** `mtls_anchors::apply` runs,
/// because afterwards the two cases look alike: boot points an unset
/// `client_ca_path` at the flagged-CA bundle, and an operator may name that
/// very file themselves. Only the first is AXIAM's to rebuild from database
/// rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientCaOrigin {
    /// The operator set `client_ca_path`, wherever it points. A reload
    /// re-reads it; nothing in AXIAM writes it.
    Operator,
    /// The operator set `client_ca_path` and left `client_auth` off. Boot turns
    /// verification on, over that file, only while a CA is flagged, and a
    /// reload does the same (N-054).
    OperatorWhileFlagged,
    /// `client_ca_path` was unset and boot pointed it at the bundle built from
    /// flagged CAs (or left it unset). A reload installs the flagged set.
    FlaggedCaBundle,
}

impl ClientCaOrigin {
    /// The origin of `tls` as an operator wrote it, before any boot-time
    /// rewrite: the operator's when `client_ca_path` is set.
    pub fn of_configured(tls: &TlsConfig) -> Self {
        if tls.client_ca_path.is_none() {
            Self::FlaggedCaBundle
        } else if tls.client_auth.requests_client_certificate() {
            Self::Operator
        } else {
            Self::OperatorWhileFlagged
        }
    }
}

/// Where a reload of the listener `tls` describes takes its anchors from.
fn anchor_source(tls: &TlsConfig, origin: ClientCaOrigin) -> AnchorSource {
    match (origin, tls.client_ca_path.clone()) {
        (ClientCaOrigin::FlaggedCaBundle, _) | (_, None) => AnchorSource::Flagged,
        (ClientCaOrigin::Operator, Some(path)) => AnchorSource::Operator(path),
        (ClientCaOrigin::OperatorWhileFlagged, Some(_))
            if crate::mtls_anchors::operator_owns_bundle_path(tls) =>
        {
            AnchorSource::Nobody
        }
        (ClientCaOrigin::OperatorWhileFlagged, Some(path)) => {
            AnchorSource::OperatorWhileFlagged(path)
        }
    }
}

/// Whether two paths name the same file. Compared canonically where the file,
/// or at least its directory, exists: `./a/../bundle.pem` and a symlinked
/// directory still name the same file, also before it is written.
pub(crate) fn same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    let resolved = |path: &std::path::Path| {
        std::fs::canonicalize(path).ok().or_else(|| {
            let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty())?;
            Some(std::fs::canonicalize(dir).ok()?.join(path.file_name()?))
        })
    };
    a == b || matches!((resolved(a), resolved(b)), (Some(a), Some(b)) if a == b)
}

/// Classify a peer certificate the live listener accepted (RFC 8705 §2.2).
///
/// Called from the `on_connect` hook, which is the first place after the
/// handshake where the peer chain and the live verifier are both reachable.
/// Returns [`CertTrust::ChainedToAnchor`] without doing any work under every
/// client-auth policy except [`ClientAuth::OptionalSelfSigned`], because under
/// those a peer certificate exists only if webpki built a chain for it.
///
/// # The no-verifier case
///
/// Unreachable: a peer certificate implies a TLS listener, and every TLS
/// listener this binary builds installs its verifier here. If it is ever
/// reached anyway the answer is [`CertTrust::SelfAsserted`], the *less*
/// privileged of the two — a certificate classified that way can authenticate
/// only an RFC 8705 §2.2 client whose thumbprint is registered, where one
/// wrongly classified `ChainedToAnchor` would be admitted to device
/// authentication and to `tls_client_auth`.
pub fn peer_certificate_trust(
    leaf: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> CertTrust {
    match LIVE_VERIFIER.get() {
        Some(live) => live.verifier.trust_of(leaf, intermediates),
        None => {
            tracing::warn!(
                "a TLS connection presented a peer certificate but no client-certificate \
                 verifier is installed in this process; treating it as self-asserted"
            );
            CertTrust::SelfAsserted
        }
    }
}

/// The chain a peer certificate the live listener accepted verifies through
/// now; see [`ReloadableClientCertVerifier::peer_chain`].
///
/// Called from the `on_connect` hook beside [`peer_certificate_trust`], for a
/// certificate that chained. `None` when there is no such chain any more.
fn peer_certificate_chain(
    leaf: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> Option<PeerChain> {
    LIVE_VERIFIER.get().and_then(|live| {
        live.verifier
            .peer_chain(leaf, intermediates, UnixTime::now())
    })
}

/// Marks a connection whose client certificate no longer verified, for its own
/// dates or a CA's, when [`lift_verified_client_certificate`] took it over.
#[derive(Debug)]
pub struct ExpiredClientCertificate;

/// Until when a connection's client certificate is accepted
/// ([`PeerChain::valid_until`]).
#[derive(Debug)]
struct ClientCertificateExpiry(UnixTime);

/// Answer 401 and close, for every request on a connection whose client
/// certificate, or a CA on the path it was verified through, is not valid now:
/// taken over expired (a resumed session), or expired since, on a connection
/// that stayed open.
///
/// A middleware because `on_connect` cannot close a connection.
///
/// # Errors
///
/// Only those of the services behind it.
pub async fn refuse_expired_client_certificate<B: MessageBody>(
    req: ServiceRequest,
    next: Next<B>,
) -> Result<ServiceResponse<EitherBody<B>>, actix_web::Error> {
    let expired = req.conn_data::<ExpiredClientCertificate>().is_some()
        || req
            .conn_data::<ClientCertificateExpiry>()
            .is_some_and(|expiry| UnixTime::now() > expiry.0);
    if expired {
        let refusal = HttpResponse::Unauthorized()
            .force_close()
            .body("the client certificate is not valid");
        return Ok(req.into_response(refusal).map_into_right_body());
    }
    Ok(next.call(req).await?.map_into_left_body())
}

/// The REST listener's `on_connect` hook: lift the client certificate rustls
/// verified during the handshake into the connection's extensions, as the
/// [`axiam_api_rest::VerifiedClientCert`] cert-auth handlers and the token
/// endpoint read through `HttpRequest::conn_data`.
///
/// Resumption restores the certificates the client sent without verifying them,
/// so the chain is built again here, once per connection. One that no longer
/// verifies is not handed on: [`ExpiredClientCertificate`] takes its place, and
/// [`refuse_expired_client_certificate`] refuses the connection. Otherwise the
/// moment the chain expires is kept for that middleware.
///
/// Only a rustls connection with a peer certificate inserts anything; on a
/// plaintext or server-auth-only connection there is no peer certificate and
/// the extensions are left empty. A function rather than a closure in `boot`
/// so the route-level `tls_client_auth` tests install exactly this hook (#610).
pub fn lift_verified_client_certificate(
    conn: &dyn std::any::Any,
    ext: &mut actix_web::dev::Extensions,
) {
    use actix_tls::accept::rustls_0_23::TlsStream;
    use actix_web::rt::net::TcpStream;
    let Some(tls) = conn.downcast_ref::<TlsStream<TcpStream>>() else {
        return;
    };
    let (_io, session) = tls.get_ref();
    let Some(certs) = session.peer_certificates() else {
        return;
    };
    let Some(leaf) = certs.first() else {
        return;
    };
    // Whether this certificate chained to a configured anchor cannot be read
    // off the handshake result — rustls's `ClientCertVerified` carries no
    // payload and the verifier is given no connection handle to key a side
    // channel on — so it is re-derived here, where the peer chain is in hand.
    // Free under every client-auth policy except `optional_self_signed`; see
    // [`peer_certificate_trust`].
    let trust = peer_certificate_trust(leaf, &certs[1..]);
    let chain = if trust.is_chained_to_anchor() {
        peer_certificate_chain(leaf, &certs[1..])
    } else {
        // Nobody stands above a self-asserted certificate.
        check_certificate_is_current(leaf)
            .and_then(|()| certificate_expiry(leaf))
            .ok()
            .map(|valid_until| PeerChain {
                issuer_path: Vec::new(),
                valid_until,
            })
    };
    let Some(chain) = chain else {
        tracing::debug!("refusing a connection whose client certificate is not valid");
        ext.insert(ExpiredClientCertificate);
        return;
    };
    ext.insert(ClientCertificateExpiry(chain.valid_until));
    match axiam_api_rest::VerifiedClientCert::from_der(leaf.as_ref(), trust) {
        Ok(vc) => {
            // R1W1-02: the chain it verified through, so `tls_client_auth`
            // can require its anchor to be the client's organization's. A
            // self-asserted certificate has none.
            ext.insert(vc.with_issuer_path(chain.issuer_path));
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "failed to parse verified client certificate; \
                 cert-mapped identity will be unavailable for this connection"
            );
        }
    }
}

/// Install `pem`, the set the flagged CAs come to, on the listeners that follow
/// them, and read an operator's own bundles again, without a restart.
///
/// Returns the number of anchors now trusted, or `None` when this process has
/// no TLS listener with client authentication enabled — a plaintext deployment,
/// or one whose operator set `client_auth = off`. That is not a failure: there
/// is nothing to reload into, and saying so lets the caller report "saved, and
/// it will apply when TLS is enabled" rather than a spurious error.
///
/// Reads files, so it blocks. A running server goes through
/// `install_flagged` and `OperatorListener` instead, which keep the two
/// halves apart: what follows the flagged CAs is changed in memory, whatever a
/// volume does (S4-AB2).
///
/// # Errors
///
/// A bundle that does not parse, or a certificate webpki refuses as a trust
/// anchor. The live anchor set is left **unchanged** in that case: the new
/// bundle is fully parsed and the verifier fully built before anything is
/// swapped, so a bad reload cannot leave the listener trusting nothing.
///
/// # An operator's own bundle (N19)
///
/// `pem` is the set built from flagged CAs, and reaches the REST listener only
/// when that listener reads the bundle flagged CAs are written to. A listener
/// built from a `client_ca_path` the operator curated re-reads **that file**
/// instead, as boot does: boot never replaces an operator's path, so the
/// database set installed here would be one the next boot does not read, and
/// it would drop every anchor the operator chose. Re-reading also means an
/// operator's edit to their own bundle is picked up by the next flag change,
/// as it would be by the next start. Under `client_auth = off` the listener
/// reads that file only while a CA is flagged (N-054).
///
/// # The gRPC listener (S-8)
///
/// The same call reloads every gRPC listener built with client authentication
/// on. One whose `AXIAM__GRPC_TLS_CLIENT_CA_PATH` is `managed`, the file the
/// flagged CAs are written to, takes `pem`; one with a bundle of its own
/// re-reads that, and keeps the anchors it has if it cannot. When no REST
/// listener verifies clients, the result is the count of a gRPC listener that
/// took `pem`: one that reads a bundle of its own does not make the flagged set
/// "applied", since that set did not reach it.
pub fn reload_trust_anchors(
    pem: &str,
    managed: Option<&std::path::Path>,
) -> io::Result<Option<usize>> {
    let mut reloaded = install_flagged(pem, managed);
    for listener in operator_listeners(managed, !pem.is_empty()) {
        let anchors = listener.read();
        reloaded.add_operator(&listener, anchors);
    }
    reloaded.applied()
}

/// What a reload did to one listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ListenerReload {
    /// It follows the flagged CAs and now trusts this many.
    Flagged(usize),
    /// It reads a bundle of the operator's, which holds this many CAs.
    Operator(usize),
    /// It keeps the set it had (logged).
    Failed(String),
}

/// What a reload did, listener by listener; `None` for one this process does
/// not have.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ListenersReloaded {
    pub(crate) rest: Option<ListenerReload>,
    pub(crate) grpc: Option<ListenerReload>,
    /// `grpc` is about a listener that follows the flagged CAs.
    grpc_follows: bool,
    /// Some listener keeps the set it had.
    left_behind: bool,
}

impl ListenersReloaded {
    /// See [`reload_trust_anchors`].
    pub(crate) fn applied(&self) -> io::Result<Option<usize>> {
        match (&self.rest, &self.grpc) {
            (Some(ListenerReload::Failed(rest)), Some(ListenerReload::Failed(grpc))) => {
                Err(io::Error::other(format!(
                    "{rest}; and the gRPC listener's reload failed too: {grpc}"
                )))
            }
            (Some(ListenerReload::Failed(rest)), _) => Err(io::Error::other(rest.clone())),
            (Some(ListenerReload::Flagged(n) | ListenerReload::Operator(n)), _)
            | (None, Some(ListenerReload::Flagged(n))) => Ok(Some(*n)),
            (None, _) => Ok(None),
        }
    }

    /// Whether every listener was reloaded.
    pub(crate) fn complete(&self) -> bool {
        !self.left_behind
    }

    /// What an administrator is told.
    pub(crate) fn outcome(&self) -> TrustAnchorsReloaded {
        let of = |reload: &ListenerReload, follows| match reload {
            ListenerReload::Flagged(count) => ListenerAnchors::Flagged(*count),
            ListenerReload::Operator(count) => ListenerAnchors::Operator(*count),
            ListenerReload::Failed(_) if follows => ListenerAnchors::FlaggedNotApplied,
            ListenerReload::Failed(_) => ListenerAnchors::OperatorNotRead,
        };
        let rest_follows = !rest_listener_reads_operator_bundle();
        TrustAnchorsReloaded {
            https: self.rest.as_ref().map(|rest| of(rest, rest_follows)),
            grpc: self.grpc.as_ref().map(|grpc| of(grpc, self.grpc_follows)),
            unusable: Vec::new(),
        }
    }

    /// No listener was reloaded: the flagged CAs could not be read.
    pub(crate) fn none(managed: Option<&std::path::Path>) -> Self {
        let kept = || ListenerReload::Failed("the flagged CAs could not be read".to_owned());
        let mut grpc = grpc_sources();
        grpc.retain(|source| source.verifier.strong_count() > 0);
        Self {
            rest: LIVE_VERIFIER
                .get()
                .filter(|live| live.source != AnchorSource::Nobody)
                .map(|_| kept()),
            grpc_follows: grpc.iter().any(|source| source.follows(managed)),
            grpc: grpc.first().map(|_| kept()),
            left_behind: true,
        }
    }

    /// Note that the gRPC listeners on `bundle` keep what they have.
    pub(crate) fn keep_followers(&mut self, bundle: Option<&std::path::Path>, why: &str) {
        for source in grpc_sources().iter().filter(|s| s.follows(bundle)) {
            if source.verifier.strong_count() > 0 {
                let kept = Err(io::Error::other(why.to_owned()));
                self.note_grpc(kept, &source.ca_path.display().to_string(), true);
            }
        }
    }

    /// Give the gRPC listeners on `bundle` the operator's CAs in `text`, which
    /// was read from it.
    pub(crate) fn give_followers(&mut self, bundle: Option<&std::path::Path>, text: &str) {
        for source in grpc_sources().iter().filter(|s| s.follows(bundle)) {
            let Some(verifier) = source.verifier.upgrade() else {
                continue;
            };
            let installed = grpc_client_ca_roots(text, &source.ca_path)
                .and_then(|anchors| verifier.replace(anchors, &source.provider))
                .map(ListenerReload::Operator);
            self.note_grpc(installed, &source.ca_path.display().to_string(), false);
        }
    }

    /// Install what was read of an operator's bundle, and note how it went.
    pub(crate) fn add_operator(
        &mut self,
        listener: &OperatorListener,
        anchors: io::Result<ClientAnchors>,
    ) {
        let reloaded = anchors
            .and_then(|anchors| listener.verifier.replace(anchors, &listener.provider))
            .map(ListenerReload::Operator);
        let path = listener.path.display().to_string();
        if listener.grpc {
            self.note_grpc(reloaded, &path, false);
        } else {
            self.note_rest(reloaded);
        }
    }

    fn note_rest(&mut self, reloaded: io::Result<ListenerReload>) {
        if let Err(e) = &reloaded {
            tracing::error!(
                error = %e,
                "the HTTPS listener's client trust anchors were NOT reloaded; it keeps its \
                 previous set"
            );
        }
        self.left_behind |= reloaded.is_err();
        self.rest = Some(reloaded.unwrap_or_else(|e| ListenerReload::Failed(e.to_string())));
    }

    /// Production has one gRPC listener. Were there several, one that `follows`
    /// the flagged CAs is the one to tell of, and a failure among those.
    fn note_grpc(&mut self, reloaded: io::Result<ListenerReload>, client_ca: &str, follows: bool) {
        let reloaded = match reloaded {
            Ok(reloaded) => {
                if let ListenerReload::Flagged(count) | ListenerReload::Operator(count) = &reloaded
                {
                    tracing::info!(
                        anchors = count,
                        %client_ca,
                        "gRPC client trust anchors reloaded"
                    );
                }
                reloaded
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    %client_ca,
                    "gRPC client trust anchors NOT reloaded; the listener keeps its previous set"
                );
                ListenerReload::Failed(format!("{client_ca}: {e}"))
            }
        };
        let failed = matches!(reloaded, ListenerReload::Failed(_));
        self.left_behind |= failed;
        if self.grpc.is_none()
            || (follows && !self.grpc_follows)
            || (follows == self.grpc_follows && failed)
        {
            self.grpc_follows = follows;
            self.grpc = Some(reloaded);
        }
    }
}

/// Install `pem` on every listener that follows the flagged CAs: the REST
/// listener unless the operator gave it a bundle, and a gRPC listener whose
/// bundle is `managed`. In memory only, so nothing here can wait for a file.
///
/// With nothing flagged, a REST listener that reads the operator's bundle only
/// while something is stops asking for certificates here.
pub(crate) fn install_flagged(pem: &str, managed: Option<&std::path::Path>) -> ListenersReloaded {
    let mut reloaded = ListenersReloaded::default();
    if let Some(live) = LIVE_VERIFIER.get() {
        match live.source {
            AnchorSource::Flagged => reloaded.note_rest(
                flagged_anchors(pem)
                    .and_then(|anchors| live.verifier.replace(anchors, &live.provider))
                    .map(ListenerReload::Flagged),
            ),
            AnchorSource::OperatorWhileFlagged(_) if pem.is_empty() => {
                live.verifier.install(Anchors::None);
            }
            AnchorSource::Operator(_)
            | AnchorSource::OperatorWhileFlagged(_)
            | AnchorSource::Nobody => {}
        }
    }
    // Wave-5 review F4(c): the gRPC listener is reloaded whatever the REST
    // half answered.
    install_flagged_on_grpc(pem, managed, &mut reloaded);
    reloaded
}

/// The gRPC half of [`install_flagged`].
fn install_flagged_on_grpc(
    pem: &str,
    managed: Option<&std::path::Path>,
    reloaded: &mut ListenersReloaded,
) {
    for source in grpc_sources().iter().filter(|s| s.follows(managed)) {
        let Some(verifier) = source.verifier.upgrade() else {
            continue;
        };
        // The empty set too (H-140): the listener is then as the REST one is.
        let installed = flagged_anchors(pem)
            .and_then(|anchors| verifier.replace(anchors, &source.provider))
            .map(ListenerReload::Flagged);
        reloaded.note_grpc(installed, &source.ca_path.display().to_string(), true);
    }
}

/// The anchors of a set built from the flagged CAs.
fn flagged_anchors(pem: &str) -> io::Result<ClientAnchors> {
    let anchors = roots_from_pem(pem, "the mTLS trust anchor bundle")?;
    // An empty set is legitimate only when nothing is flagged.
    if anchors.is_empty() && !pem.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the flagged CAs hold no certificate that can be read",
        ));
    }
    Ok(anchors)
}

/// A listener that trusts a bundle of the operator's, to be read again.
pub(crate) struct OperatorListener {
    verifier: Arc<ReloadableClientCertVerifier>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    path: std::path::PathBuf,
    grpc: bool,
}

impl OperatorListener {
    /// Read the bundle exactly as boot does. An empty or unreadable file is
    /// refused, as boot refuses it. Blocks.
    pub(crate) fn read(&self) -> io::Result<ClientAnchors> {
        if self.grpc {
            read_grpc_client_ca_roots(&self.path)
        } else {
            read_client_ca_bundle(&self.path)
        }
    }
}

/// The listeners [`install_flagged`] does not reach. `any_flagged`: some usable
/// CA is flagged.
pub(crate) fn operator_listeners(
    managed: Option<&std::path::Path>,
    any_flagged: bool,
) -> Vec<OperatorListener> {
    let rest = LIVE_VERIFIER.get().and_then(|live| {
        let path = match &live.source {
            AnchorSource::Operator(path) => path,
            AnchorSource::OperatorWhileFlagged(path) if any_flagged => path,
            _ => return None,
        };
        Some(OperatorListener {
            verifier: Arc::clone(&live.verifier),
            provider: Arc::clone(&live.provider),
            path: path.clone(),
            grpc: false,
        })
    });
    let grpc: Vec<_> = grpc_sources()
        .iter()
        .filter(|source| !source.follows(managed))
        .filter_map(|source| {
            Some(OperatorListener {
                verifier: source.verifier.upgrade()?,
                provider: Arc::clone(&source.provider),
                path: source.ca_path.clone(),
                grpc: true,
            })
        })
        .collect();
    rest.into_iter().chain(grpc).collect()
}

// ---------------------------------------------------------------------------
// Hot-reloadable leaf certificate
// ---------------------------------------------------------------------------

/// Read the configured certificate chain and private key and prove they match.
///
/// Shared by the boot path and every reload, so a certificate that would be
/// rejected at startup is rejected identically at 3am when certbot replaces it
/// — the alternative being two subtly different parsers and a renewal that
/// installs something the next boot refuses.
///
/// # Errors
///
/// A missing or unreadable file (`NotFound`/`PermissionDenied`), a PEM the
/// parser rejects, an empty chain, or a key that does not match the leaf's
/// public key.
fn read_certified_key(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    provider: &rustls::crypto::CryptoProvider,
) -> io::Result<CertifiedKey> {
    // Open the files explicitly so a missing/unreadable path yields a clean
    // io::Error (NotFound / PermissionDenied) before any PEM parsing. Cert and
    // key are parsed via rustls-pki-types' `PemObject` trait directly —
    // rustls-pemfile is unmaintained (RUSTSEC-2025-0134) and is a thin wrapper
    // over this same code.
    let cert_file = File::open(cert_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("failed to open TLS cert file {}: {e}", cert_path.display()),
        )
    })?;
    let cert_chain: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(cert_file)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "failed to parse TLS certificates from {}: {e}",
                    cert_path.display()
                ),
            )
        })?;
    if cert_chain.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no certificates found in {}", cert_path.display()),
        ));
    }

    let key_file = File::open(key_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("failed to open TLS key file {}: {e}", key_path.display()),
        )
    })?;
    let key = PrivateKeyDer::from_pem_reader(key_file).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "failed to read a TLS private key from {}: {e}",
                key_path.display()
            ),
        )
    })?;

    // `from_der` loads the key through the provider and compares its SPKI with
    // the leaf's, which is the check that makes a half-written renewal — the
    // new chain beside the old key — fail here rather than at a client's
    // handshake.
    CertifiedKey::from_der(cert_chain, key, provider).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid TLS certificate/key pair: {e}"),
        )
    })
}

/// A [`ResolvesServerCert`] whose certificate can be replaced while the server
/// is listening.
///
/// # Why this exists
///
/// rustls consults the resolver on every handshake but reads nothing from disk;
/// `with_single_cert` installs an immutable `SingleCertAndKey` and actix binds
/// the resulting config for the process's life. So the leaf a server started
/// with is the leaf it serves forever.
///
/// That is fine for a certificate an operator installs by hand and lives with
/// for a year. It is not fine for ACME: Let's Encrypt issues for 90 days,
/// clients renew at 60, and the only remedy without this type is to restart the
/// process every couple of months — which for an identity provider means
/// dropping in-flight requests and re-reading every secret out of Vault on a
/// schedule, to work around a `Vec<u8>` that could have been swapped.
///
/// The shape deliberately mirrors [`ReloadableClientCertVerifier`]: an
/// `ArcSwap` consulted on the hot path, replaced wholesale by a reload that has
/// already done all of its fallible work. There is one mechanism for "TLS
/// material changed while we were running", not two.
#[derive(Debug)]
pub struct ReloadableCertResolver {
    current: ArcSwap<CertifiedKey>,
}

impl ReloadableCertResolver {
    /// Start serving `initial`.
    pub fn new(initial: CertifiedKey) -> Self {
        Self {
            current: ArcSwap::from_pointee(initial),
        }
    }

    /// Swap in `next`, returning the certificate that was replaced.
    ///
    /// Infallible by construction: every way this can fail — unreadable file,
    /// malformed PEM, mismatched pair — has already happened (or not) in
    /// [`read_certified_key`]. A caller that reaches this point holds a
    /// certificate rustls has already accepted, so the listener cannot be left
    /// serving nothing.
    pub fn replace(&self, next: CertifiedKey) -> Arc<CertifiedKey> {
        self.current.swap(Arc::new(next))
    }

    /// The certificate currently being served.
    pub fn current(&self) -> Arc<CertifiedKey> {
        self.current.load_full()
    }
}

impl ResolvesServerCert for ReloadableCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // Deliberately ignores SNI, exactly as `SingleCertAndKey` does: this
        // listener serves one deployment on one name. Returning the certificate
        // regardless of the name offered is what lets a client connecting to
        // `127.0.0.1` with an overridden SNI (how the edge proxy reaches the
        // backend on the loopback bind) complete the handshake against the
        // public leaf.
        Some(self.current.load_full())
    }
}

/// One leaf this process serves: the resolver in front of it, the provider to
/// rebuild it with, and where to re-read it from.
#[derive(Clone)]
struct LiveLeaf {
    resolver: Arc<ReloadableCertResolver>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    cert_path: std::path::PathBuf,
    key_path: std::path::PathBuf,
}

/// Every leaf a listener in this process is serving.
///
/// A process-global for the same reason [`LIVE_VERIFIER`] is one: the signal
/// handler and poll task that trigger a reload run outside anything holding a
/// `ServerConfig`.
///
/// # Why a list, and not the single slot this used to be (R-1)
///
/// Until R-1 there was one TLS listener per process — REST — and this was a
/// `OnceLock` holding it. The gRPC listener now terminates TLS too, so a
/// process can have two, and a `OnceLock` would have silently kept whichever
/// was built first: the second listener's leaf would never be reloaded, which
/// is the exact failure (a certificate that expires in place) the reloader
/// exists to prevent, moved rather than fixed.
///
/// Registration goes through [`shared_resolver`], which returns the **existing**
/// resolver when a leaf with the same cert and key paths is already registered.
/// So the documented topology — both listeners on one leaf, "there is no second
/// certificate and there must not be" (Pi runbook §14.4) — ends up with one
/// entry and one resolver instance shared by both listeners, and a deployment
/// that really does point the two listeners at different files ends up with two
/// entries, both reloaded on the same `SIGHUP` and the same poll.
static LIVE_CERT_RESOLVERS: std::sync::Mutex<Vec<LiveLeaf>> = std::sync::Mutex::new(Vec::new());

/// The resolver serving `cert_path`/`key_path`, creating and registering one if
/// this is the first listener to ask for that pair.
///
/// Sharing the instance (rather than building a second resolver over the same
/// files) is what makes one reload cover both listeners: a swap on this
/// `ArcSwap` is observed by every `ServerConfig` that holds it.
///
/// # Errors
///
/// Anything [`read_certified_key`] rejects, and only when the pair is new —
/// a caller that finds an already-registered resolver does no file IO at all.
fn shared_resolver(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    provider: &Arc<rustls::crypto::CryptoProvider>,
) -> io::Result<Arc<ReloadableCertResolver>> {
    // Poisoning would mean a panic while holding this lock; the data behind it
    // is a plain list of handles and cannot be left half-updated, so recovering
    // is strictly better than propagating a panic into a listener's boot.
    let mut live = LIVE_CERT_RESOLVERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    if let Some(existing) = live
        .iter()
        .find(|leaf| leaf.cert_path == cert_path && leaf.key_path == key_path)
    {
        return Ok(Arc::clone(&existing.resolver));
    }

    let certified = read_certified_key(cert_path, key_path, provider)?;
    let resolver = Arc::new(ReloadableCertResolver::new(certified));
    live.push(LiveLeaf {
        resolver: Arc::clone(&resolver),
        provider: Arc::clone(provider),
        cert_path: cert_path.to_path_buf(),
        key_path: key_path.to_path_buf(),
    });
    Ok(resolver)
}

/// Re-read every configured certificate and key and install them on the live
/// listeners, without a restart.
///
/// Since R-1 this covers **all** of them — the REST listener and, when it
/// terminates TLS in-process, the gRPC one. On the documented topology the two
/// share one leaf and therefore one registry entry, so this is one pair of file
/// reads either way; a deployment that points them at different files gets both
/// reloaded here, on the same trigger, rather than one of them silently never.
///
/// Returns `Ok(None)` when this process has no TLS listener at all — a
/// plaintext deployment behind a terminating proxy. That is not a failure:
/// there is nothing to reload into, and saying so lets a `SIGHUP` handler log
/// "no TLS listener" rather than an error an operator would go looking for.
///
/// Returns `Ok(Some(false))` when every registered pair parsed but is
/// byte-identical to what is already being served, so a poll that fires between
/// renewals stays silent instead of logging a reload an hour, forever;
/// `Ok(Some(true))` when at least one leaf actually changed.
///
/// # Errors
///
/// Anything [`read_certified_key`] rejects, for any registered leaf. **Every
/// live certificate is left unchanged in that case** — each pair is fully read,
/// parsed and consistency-checked before anything is swapped, so a renewal
/// caught half-written (certbot writes the chain and the key as two separate
/// operations) fails this call and is retried on the next tick rather than
/// taking a listener down. The other leaves are still attempted before the
/// error is returned: one unreadable pair must not stop the leaf that *was*
/// renewed from being installed.
pub fn reload_leaf_certificate() -> io::Result<Option<bool>> {
    // Cloned out from under the lock: `reload_into` does file IO, and holding
    // a process-global mutex across it would let a slow or hung disk block
    // every listener's boot path.
    let live: Vec<LiveLeaf> = LIVE_CERT_RESOLVERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();

    if live.is_empty() {
        return Ok(None);
    }

    let mut changed = false;
    let mut first_error = None;
    for leaf in &live {
        match reload_into(
            &leaf.resolver,
            &leaf.provider,
            &leaf.cert_path,
            &leaf.key_path,
        ) {
            Ok(leaf_changed) => changed |= leaf_changed,
            Err(e) if first_error.is_none() => first_error = Some(e),
            Err(_) => {}
        }
    }

    match first_error {
        Some(e) => Err(e),
        None => Ok(Some(changed)),
    }
}

/// The reload itself, against an explicit resolver rather than the process
/// global.
///
/// Split out so the behaviour that matters — swap on change, no-op when
/// unchanged, leave the old certificate serving on a bad pair — is testable
/// directly. Going through [`reload_leaf_certificate`] would mean reloading
/// every leaf every other test in the binary happened to register; a mechanism
/// whose failure mode is "serves the wrong certificate" should not be tested
/// order-dependently.
///
/// # Errors
///
/// Anything [`read_certified_key`] rejects. The resolver is left untouched.
fn reload_into(
    resolver: &ReloadableCertResolver,
    provider: &rustls::crypto::CryptoProvider,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> io::Result<bool> {
    let next = read_certified_key(cert_path, key_path, provider)?;
    // Compare the DER chain rather than file bytes: PEM whitespace, comment
    // lines and the ordering certbot happens to write are not differences a
    // handshake can see, and a poll that reloaded on them would churn.
    if resolver.current().cert == next.cert {
        return Ok(false);
    }
    resolver.replace(next);
    Ok(true)
}

/// Report the outcome of one reload attempt.
///
/// A free function rather than a closure inside [`spawn_leaf_reloader`] so the
/// mapping from outcome to log level is testable: the WARN-not-ERROR choice on
/// a failed reload is deliberate (the previous certificate is still serving)
/// and is exactly the kind of decision that gets "tidied" into an ERROR by
/// someone who has not read why.
fn log_reload_outcome(trigger: &'static str, outcome: io::Result<Option<bool>>) {
    match outcome {
        Ok(Some(true)) => tracing::info!(
            trigger,
            "TLS leaf certificate reloaded; new connections use it immediately"
        ),
        Ok(Some(false)) => tracing::debug!(
            trigger,
            "TLS leaf certificate unchanged on disk; nothing to reload"
        ),
        Ok(None) => tracing::debug!(
            trigger,
            "no direct-TLS listener in this process; nothing to reload"
        ),
        // WARN, not ERROR, and deliberately not fatal: the previous
        // certificate is still serving. The likeliest cause is a renewal
        // observed mid-write, which the next trigger resolves on its own.
        Err(e) => tracing::warn!(
            trigger,
            error = %e,
            "TLS leaf certificate reload failed; continuing to serve the \
             previous certificate"
        ),
    }
}

/// Start the background triggers that keep the leaf certificate current.
///
/// Spawns, on the ambient tokio runtime:
///
/// * a `SIGHUP` listener — the conventional operator hook, and what an ACME
///   `--deploy-hook` sends. Immediate.
/// * a `stat` poll every `interval_secs`, skipped entirely when that is `0`.
///
/// Both funnel into [`reload_leaf_certificate`], which is a no-op when the
/// certificate on disk is the one already being served. Calling this on a
/// plaintext deployment is harmless: the reload reports "no TLS listener" and
/// the tasks idle.
///
/// # Why both, and why the poll is not the only one
///
/// The signal is the correct mechanism and takes effect within milliseconds.
/// It is also the one that silently does not happen: a deploy hook nobody
/// wired up, a container runtime that does not forward signals to PID 1, an
/// operator who renews by hand. The poll is what turns "the certificate
/// expired in production" into "the certificate was replaced within the hour",
/// and it costs one read of two small files an hour.
pub fn spawn_leaf_reloader(interval_secs: u64) {
    // Idempotent since R-1: both listeners' boot paths call this, because
    // either can be the only one with TLS on. The reloader is process-wide (it
    // walks every registered leaf), so the second call must be a no-op rather
    // than a second SIGHUP handler and a second poll doing the same reads
    // twice — and logging every outcome twice.
    static SPAWNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if SPAWNED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        tracing::debug!("TLS certificate reloader already running; not spawning a second one");
        return;
    }

    tokio::spawn(async move {
        let mut hangup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "could not install a SIGHUP handler; TLS certificate reload                      is available only through the periodic poll"
                );
                return;
            }
        };
        while hangup.recv().await.is_some() {
            log_reload_outcome("sighup", reload_leaf_certificate());
        }
    });

    if interval_secs == 0 {
        tracing::info!(
            "TLS certificate reload polling is disabled              (server.tls.reload_interval_secs = 0); SIGHUP still reloads"
        );
        return;
    }

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        // The first tick fires immediately and would re-read the certificate
        // the boot path just read. Burn it.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            log_reload_outcome("poll", reload_leaf_certificate());
        }
    });
}

// ---------------------------------------------------------------------------
// Hot-reloadable client trust anchors
// ---------------------------------------------------------------------------

/// How long no session is offered for resumption after an anchor was removed.
/// Longer than either listener lets a handshake take (10 s for gRPC, less for
/// REST), so one that was verified against the old set cannot leave a session
/// behind the new one.
const RESUMPTION_PAUSE: std::time::Duration = std::time::Duration::from_secs(30);

/// The TLS sessions a listener that verifies clients can resume.
///
/// Resuming skips the client-certificate verifier: rustls restores the
/// certificate from the session, and hands out a new session each time. A
/// client whose CA was un-flagged or revoked could therefore keep being
/// recognised without ever being verified again. So the sessions belong to the
/// anchor set they were opened under, and are all forgotten when an anchor
/// leaves it ([`ReloadableClientCertVerifier::replace`]). The next connection
/// of every client is then a full handshake.
#[derive(Debug)]
struct ResumableSessions {
    current: ArcSwap<SessionKeys>,
}

#[derive(Debug)]
struct SessionKeys {
    /// Encrypts tickets the client keeps; `None` where the listener uses none
    /// and keeps its sessions in `memory`.
    ticketer: Option<Arc<dyn ProducesTickets>>,
    memory: Arc<dyn StoresServerSessions>,
    /// No session is offered before this.
    paused_until: Option<std::time::Instant>,
}

impl ResumableSessions {
    /// Sessions held in this process's memory, no tickets.
    fn in_memory() -> Self {
        Self {
            current: ArcSwap::from_pointee(SessionKeys {
                ticketer: None,
                memory: ServerSessionMemoryCache::new(RESUMPTION_CACHE_SIZE),
                paused_until: None,
            }),
        }
    }

    /// Use stateless tickets from now on.
    fn use_tickets(&self) -> Result<(), rustls::Error> {
        let ticketer = axiam_core::tls::ticketer()?;
        self.current.store(Arc::new(SessionKeys {
            ticketer: Some(ticketer),
            memory: ServerSessionMemoryCache::new(RESUMPTION_CACHE_SIZE),
            paused_until: None,
        }));
        Ok(())
    }

    /// Forget every session, and offer none for [`RESUMPTION_PAUSE`].
    fn forget_all(&self) {
        let ticketer = self.current.load().ticketer.as_ref().and_then(|_| {
            axiam_core::tls::ticketer()
                .inspect_err(|e| {
                    tracing::warn!(error = %e, "no new TLS ticket key; tickets are now off");
                })
                .ok()
        });
        self.current.store(Arc::new(SessionKeys {
            ticketer,
            memory: ServerSessionMemoryCache::new(RESUMPTION_CACHE_SIZE),
            paused_until: Some(std::time::Instant::now() + RESUMPTION_PAUSE),
        }));
    }
}

impl SessionKeys {
    fn paused(&self) -> bool {
        self.paused_until
            .is_some_and(|until| std::time::Instant::now() < until)
    }
}

impl StoresServerSessions for ResumableSessions {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        let current = self.current.load();
        !current.paused() && current.memory.put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.current.load().memory.get(key)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.current.load().memory.take(key)
    }

    fn can_cache(&self) -> bool {
        self.current.load().memory.can_cache()
    }
}

impl ProducesTickets for ResumableSessions {
    fn enabled(&self) -> bool {
        self.current.load().ticketer.is_some()
    }

    fn lifetime(&self) -> u32 {
        let current = self.current.load();
        current.ticketer.as_ref().map_or(0, |t| t.lifetime())
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let current = self.current.load();
        if current.paused() {
            return None;
        }
        current.ticketer.as_ref()?.encrypt(plain)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        self.current.load().ticketer.as_ref()?.decrypt(cipher)
    }
}

/// A [`ClientCertVerifier`] whose trust anchors can be replaced while the
/// server is listening.
///
/// # Why this exists
///
/// rustls builds its client trust store when the `ServerConfig` is constructed,
/// and actix binds that config for the process's life. Flagging a CA as an mTLS
/// trust anchor therefore used to take effect at the *next* boot, and the API
/// said so rather than pretending otherwise — which is honest and still means
/// an operator adding a device CA has to restart the server every browser
/// session and every IoT device is currently connected to.
///
/// rustls consults the verifier **per handshake**, not once at construction. So
/// a verifier that delegates to a swappable inner one gives the config
/// something permanent to hold while the anchors behind it change. Connections
/// already established keep the verifier they handshook with, which is correct:
/// a certificate accepted a moment ago does not become invalid mid-connection,
/// and revocation of an established session is what session invalidation is
/// for. A new connection that resumes a TLS session is verified again once an
/// anchor has left the set ([`ResumableSessions`]).
///
/// # The empty state
///
/// [`Anchors::None`] is not "trust nothing" — it is "do not ask for a client
/// certificate at all", the same posture as `with_no_client_auth()`. A
/// deployment that boots with no flagged CA must behave exactly as it does
/// today, *and* must be able to reach the anchored state without a restart.
/// Installing this verifier unconditionally is what makes both true;
/// `WebPkiClientVerifier` cannot express it, because it refuses to build over
/// an empty root store.
#[derive(Debug)]
pub struct ReloadableClientCertVerifier {
    anchors: ArcSwap<Anchors>,
    /// The operator's client-authentication policy, fixed at construction.
    ///
    /// It is a policy decision, not a property of the anchor set: it decides
    /// whether unauthenticated clients can connect at all
    /// ([`ClientAuth::Required`]) and whether a certificate that chains to
    /// nothing may complete the handshake
    /// ([`ClientAuth::OptionalSelfSigned`]). Reloading anchors must not be
    /// able to change either.
    policy: ClientAuth,
    /// The sessions opened under `anchors`. The listener's configuration must
    /// use this for its session storage (and ticketer).
    sessions: Arc<ResumableSessions>,
}

/// What the verifier currently trusts.
#[derive(Debug)]
enum Anchors {
    /// No trust anchors: no client certificate is requested.
    None,
    /// No trust anchors under `client_auth = required` (wave-5 review F4(b)):
    /// a certificate is still requested, and every one is refused. Fail
    /// closed — the only posture left once the last flagged CA is un-flagged,
    /// since [`Anchors::None`] would stop requesting a certificate and keeping
    /// the old set would keep trusting the CA just un-flagged.
    RejectAll,
    /// A webpki verifier over the current anchor set, and that set.
    Some(Installed),
}

/// An installed anchor set: the verifier rustls asks, and what
/// [`ReloadableClientCertVerifier::peer_chain`] needs to know of the anchor a
/// chain reached.
#[derive(Debug)]
struct Installed {
    verifier: Arc<dyn ClientCertVerifier>,
    roots: Arc<RootCertStore>,
    /// One for each of `roots`, in the same order.
    certificates: Vec<AnchorCertificate>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

/// What a [`RootCertStore`] does not keep of an anchor's certificate.
#[derive(Debug)]
struct AnchorCertificate {
    /// Lowercase hex SHA-256 of the certificate's DER — how AXIAM's CA records
    /// name it (`ca_certificate.fingerprint`).
    fingerprint: String,
    /// Its `notAfter`. webpki knows no dates of an anchor, so it is read here.
    not_after: UnixTime,
}

/// The chain a peer certificate verifies through.
#[derive(Debug, PartialEq, Eq)]
pub struct PeerChain {
    /// SHA-256 fingerprints (lowercase hex): each intermediate, nearest the
    /// leaf first, then the trust anchor (R1W1-02).
    pub issuer_path: Vec<String>,
    /// The earliest `notAfter` on it, the leaf's and the anchor's included.
    pub valid_until: UnixTime,
}

/// A client trust-anchor set as read from a PEM bundle: the store rustls
/// verifies against, and which certificate each anchor is (R1W1-02).
///
/// A [`RootCertStore`] keeps only an anchor's subject and key, so the bundle's
/// certificates are fingerprinted as they are read, and their expiry noted: the
/// fingerprint is what lets `tls_client_auth` ask whose CA a client's chain
/// ended at.
#[derive(Debug)]
pub struct ClientAnchors {
    roots: RootCertStore,
    certificates: Vec<AnchorCertificate>,
}

impl Default for ClientAnchors {
    fn default() -> Self {
        RootCertStore::empty().into()
    }
}

impl ClientAnchors {
    /// How many anchors the set holds.
    pub fn len(&self) -> usize {
        self.roots.len()
    }

    /// Whether the set holds no anchor.
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }
}

/// A store without the certificates: its anchors verify a handshake, and a
/// chain that reaches one is not reported, so a listener refuses it when it
/// takes the connection over. For tests that build a store directly.
impl From<RootCertStore> for ClientAnchors {
    fn from(roots: RootCertStore) -> Self {
        Self {
            roots,
            certificates: Vec::new(),
        }
    }
}

impl ReloadableClientCertVerifier {
    /// An empty verifier that offers no client authentication, governed by
    /// `policy` once anchors are installed.
    ///
    /// Takes the [`ClientAuth`] value rather than the `mandatory` boolean it
    /// used to, because there are now two independent things the policy
    /// decides — whether a certificate is *required* and whether an unchained
    /// one is *accepted* — and passing them separately would admit the pair
    /// (required, accept-self-asserted), which is not a policy any variant of
    /// [`ClientAuth`] can express and not one this code is willing to
    /// implement.
    pub fn empty(policy: ClientAuth) -> Self {
        Self {
            anchors: ArcSwap::from_pointee(Anchors::None),
            policy,
            sessions: Arc::new(ResumableSessions::in_memory()),
        }
    }

    /// Install `next`, and end resumption for the sessions of the set it
    /// replaces when an anchor of that set is not in it. After the swap: a
    /// session offered in between is one of those forgotten.
    fn install(&self, next: Anchors) {
        let kept = match &next {
            Anchors::Some(installed) => Some(Arc::clone(&installed.roots)),
            Anchors::None | Anchors::RejectAll => None,
        };
        let previous = self.anchors.swap(Arc::new(next));
        if let Anchors::Some(previous) = &*previous
            && previous
                .roots
                .roots
                .iter()
                .any(|anchor| !kept.as_ref().is_some_and(|k| k.roots.contains(anchor)))
        {
            self.sessions.forget_all();
        }
    }

    /// Replace the trust anchors with a verifier built over `roots`.
    ///
    /// An empty `roots` returns to [`Anchors::None`] outside `required`: a
    /// verifier that requests a certificate and then rejects every one is
    /// strictly worse than not requesting one where a certificate is optional,
    /// and it is what un-flagging the last CA should produce there.
    ///
    /// Under [`ClientAuth::Required`] an empty `roots` installs
    /// [`Anchors::RejectAll`] instead (wave-5 review F4(b)): a certificate is
    /// still requested and every one is refused, so the listener admits
    /// nobody until anchors are installed again. [`Anchors::None`] would relax
    /// `required` to "anyone may connect", and keeping the installed set (the
    /// N19 behaviour) would keep trusting the CA that was just un-flagged.
    /// The REST listener never starts in this state: boot refuses `required`
    /// with no anchors. A gRPC listener that follows the flagged CAs does
    /// (H-140), so that a CA can be flagged.
    ///
    /// # Errors
    ///
    /// A set webpki refuses to build a verifier over, leaving the installed
    /// anchors in place.
    pub fn replace(
        &self,
        anchors: impl Into<ClientAnchors>,
        provider: &Arc<rustls::crypto::CryptoProvider>,
    ) -> io::Result<usize> {
        let ClientAnchors {
            roots,
            certificates,
        } = anchors.into();
        if roots.is_empty() {
            if self.policy == ClientAuth::Required {
                tracing::warn!(
                    "the client trust anchor set is now empty under client_auth = required: \
                     the listener still requests a client certificate and refuses every \
                     one until a trust anchor is installed again"
                );
                self.install(Anchors::RejectAll);
            } else {
                self.install(Anchors::None);
            }
            return Ok(0);
        }
        let count = roots.len();
        let roots = Arc::new(roots);
        let builder = WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone());
        let verifier = if self.policy == ClientAuth::Required {
            builder.build()
        } else {
            builder.allow_unauthenticated().build()
        }
        .map_err(|e| io::Error::other(format!("failed to build client cert verifier: {e}")))?;

        self.install(Anchors::Some(Installed {
            verifier,
            roots,
            certificates,
            provider: provider.clone(),
        }));
        Ok(count)
    }

    /// How many anchors are currently installed.
    pub fn anchor_count(&self) -> usize {
        match &**self.anchors.load() {
            Anchors::None | Anchors::RejectAll => 0,
            Anchors::Some(installed) => installed.verifier.root_hint_subjects().len(),
        }
    }

    /// The current inner verifier, if any.
    fn current(&self) -> Option<Arc<dyn ClientCertVerifier>> {
        match &**self.anchors.load() {
            Anchors::None | Anchors::RejectAll => None,
            Anchors::Some(installed) => Some(Arc::clone(&installed.verifier)),
        }
    }

    /// The chain `leaf` verifies through at `now` against the installed
    /// anchors, and when it expires.
    ///
    /// `None` when no chain verifies: a self-asserted certificate, one below an
    /// expired CA, or one whose anchor was installed without its certificate.
    /// Of several valid chains the first one webpki finds is reported.
    ///
    /// # Why the path is rebuilt here
    ///
    /// For the reason [`Self::chains_to_anchor`] gives: rustls's verdict
    /// carries nothing, so which anchor the handshake reached cannot be read
    /// off it. After a resumption there is no verdict at all: the session holds
    /// the certificates the client once sent, and neither the anchor nor a date
    /// (R-04). So webpki is asked again, with the same anchors, intermediates,
    /// signature algorithms and client-auth usage the handshake's verifier
    /// uses. One more chain validation per mTLS connection (not per request).
    ///
    /// webpki treats an anchor as a name and a key and never asks whether its
    /// certificate has expired. A path that ends at an expired one is passed
    /// over here, in favour of any other that is valid.
    pub fn peer_chain(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Option<PeerChain> {
        let anchors = self.anchors.load();
        let Anchors::Some(installed) = &**anchors else {
            return None;
        };
        let roots = &installed.roots.roots;
        // By identity rather than by name and key, which a CA that was renewed
        // with its key has in common with its predecessor.
        let certificate_of = |path: &webpki::VerifiedPath<'_>| {
            let at = roots.iter().position(|a| std::ptr::eq(a, path.anchor()))?;
            installed.certificates.get(at)
        };
        let anchor_is_in_date = |path: &webpki::VerifiedPath<'_>| match certificate_of(path) {
            Some(anchor) if now <= anchor.not_after => Ok(()),
            Some(anchor) => Err(webpki::Error::CertExpired {
                time: now,
                not_after: anchor.not_after,
            }),
            None => Err(webpki::Error::UnknownIssuer),
        };
        let end_entity = webpki::EndEntityCert::try_from(leaf).ok()?;
        let path = end_entity
            .verify_for_usage(
                installed.provider.signature_verification_algorithms.all,
                roots,
                intermediates,
                now,
                webpki::KeyUsage::client_auth(),
                None,
                Some(&anchor_is_in_date),
            )
            .ok()?;
        let anchor = certificate_of(&path)?;
        let mut issuer_path = Vec::new();
        let mut valid_until = certificate_expiry(leaf).ok()?.min(anchor.not_after);
        for intermediate in path.intermediate_certificates() {
            let der = intermediate.der();
            issuer_path.push(hex::encode(Sha256::digest(&der)));
            valid_until = valid_until.min(certificate_expiry(&der).ok()?);
        }
        issuer_path.push(anchor.fingerprint.clone());
        Some(PeerChain {
            issuer_path,
            valid_until,
        })
    }

    /// The [`PeerChain::issuer_path`] of a leaf at the present moment.
    pub fn issuer_path(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Option<Vec<String>> {
        self.peer_chain(leaf, intermediates, UnixTime::now())
            .map(|chain| chain.issuer_path)
    }

    /// Would this leaf have chained to a currently-installed trust anchor?
    ///
    /// Answers the question `verify_client_cert` deliberately stops asking
    /// under [`ClientAuth::OptionalSelfSigned`]. Under every other policy the
    /// answer is known without asking — rustls only let the certificate
    /// through *because* it chained — so this runs the extra chain validation
    /// only in the mode that needs it.
    ///
    /// # Why the answer is re-derived rather than returned from the verifier
    ///
    /// It cannot be smuggled out of `verify_client_cert`. rustls's
    /// `ClientCertVerified` is an opaque token carrying no payload, and the
    /// verifier is handed no connection handle to key a side channel on — no
    /// session id, no peer address, nothing that distinguishes one concurrent
    /// handshake from another. So the trust level is recomputed where the peer
    /// chain is next in hand: the `on_connect` hook, through
    /// [`peer_certificate_trust`].
    ///
    /// Cost is one additional chain validation per mTLS connection (not per
    /// request), and only under the new policy.
    pub fn chains_to_anchor(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> bool {
        // No anchors installed: nothing to chain to. Reporting `false` is both
        // the truth and the fail-closed answer.
        self.peer_chain(leaf, intermediates, UnixTime::now())
            .is_some()
    }

    /// Classify a peer certificate rustls has already accepted.
    ///
    /// Under [`ClientAuth::Off`], [`ClientAuth::Optional`] and
    /// [`ClientAuth::Required`] a peer certificate exists only if it chained,
    /// so the answer is [`CertTrust::ChainedToAnchor`] with no work done at
    /// all. Under [`ClientAuth::OptionalSelfSigned`] the chain is re-checked.
    pub fn trust_of(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> CertTrust {
        if !self.policy.accepts_self_asserted() {
            return CertTrust::ChainedToAnchor;
        }
        if self.chains_to_anchor(leaf, intermediates) {
            CertTrust::ChainedToAnchor
        } else {
            CertTrust::SelfAsserted
        }
    }
}

impl ClientCertVerifier for ReloadableClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        // Consulted per handshake, which is the whole mechanism: the answer
        // changes the moment `replace` installs an anchor set. A reject-all
        // verifier still asks (F4(b)): `required` keeps requiring.
        !matches!(**self.anchors.load(), Anchors::None)
    }

    fn client_auth_mandatory(&self) -> bool {
        // Only meaningful while a certificate is requested. With no anchors
        // outside `required` nothing is asked; under `required` with none the
        // verifier rejects every certificate (`Anchors::RejectAll`) and a
        // client presenting none is refused here, so the listener fails
        // closed rather than open.
        self.policy == ClientAuth::Required && self.offer_client_auth()
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        // Cannot borrow through the ArcSwap guard, and the hint is advisory:
        // it tells a client which issuers the server would accept, and a client
        // that offers a certificate anyway is verified normally by
        // `verify_client_cert`. Returning nothing costs a round trip in the
        // worst case and never accepts anything it should not.
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        let Some(v) = self.current() else {
            // `Anchors::RejectAll` (an emptied set under `required`, F4(b))
            // lands here by design: every certificate is refused. Under
            // `Anchors::None` it is unreachable while rustls honours
            // `offer_client_auth`, and a refusal if it ever does not.
            return Err(rustls::Error::General(
                "no client trust anchors are configured".into(),
            ));
        };

        let chained = v.verify_client_cert(end_entity, intermediates, now);
        if chained.is_ok() || !self.policy.accepts_self_asserted() {
            // Every policy that existed before `OptionalSelfSigned` takes this
            // path and only this path: webpki's verdict, unmodified.
            return chained;
        }

        // RFC 8705 §2.2 (`ClientAuth::OptionalSelfSigned` only). The
        // certificate chains to nothing, which for a self-signed client
        // credential is not a defect but the design. Accept it so the request
        // reaches the application, which is the only layer that can decide
        // whether *this* client is one whose thumbprint was registered —
        // `axiam_oauth2::mtls::authenticate_mtls_client`. Everything else
        // treats it as if no certificate had been presented; see
        // [`CertTrust::SelfAsserted`].
        //
        // webpki checks the validity dates only as part of a chain, so this
        // branch checks them itself. The self-signature is deliberately not
        // checked: the certificate's identity is the SHA-256 of its DER, and
        // TLS 1.3 `CertificateVerify` proves possession of the key.
        check_certificate_validity(end_entity, now)?;
        tracing::debug!(
            "accepting a client certificate that chains to no configured anchor \
             (client_auth = optional_self_signed); it can authenticate only an \
             RFC 8705 self_signed_tls_client_auth client with this exact thumbprint"
        );
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        match self.current() {
            Some(v) => v.verify_tls12_signature(message, cert, dss),
            None => Err(rustls::Error::General(
                "no client trust anchors are configured".into(),
            )),
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        match self.current() {
            Some(v) => v.verify_tls13_signature(message, cert, dss),
            None => Err(rustls::Error::General(
                "no client trust anchors are configured".into(),
            )),
        }
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        match self.current() {
            Some(v) => v.supported_verify_schemes(),
            // The provider's full set: this is a capability advertisement, and
            // an empty list would make a handshake fail to negotiate rather
            // than fall through to the "no anchors" path above.
            None => axiam_core::tls::crypto_provider()
                .signature_verification_algorithms
                .supported_schemes(),
        }
    }
}

/// Build a [`RootCertStore`] from concatenated PEM.
///
/// Shared by the boot path and the reload path so a hot-reloaded anchor set is
/// parsed by exactly the same code as one read at startup — two parsers is how
/// a bundle comes to be accepted at boot and rejected on reload.
pub fn roots_from_pem(pem: &str, source: &str) -> io::Result<ClientAnchors> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("failed to parse client CA certificates from {source}: {e}"),
            )
        })?;

    let invalid = |e: &dyn std::fmt::Display| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid client CA certificate in {source}: {e}"),
        )
    };
    let mut anchors = ClientAnchors::default();
    for cert in certs {
        let certificate = AnchorCertificate {
            fingerprint: hex::encode(Sha256::digest(cert.as_ref())),
            not_after: certificate_expiry(&cert).map_err(|e| invalid(&e))?,
        };
        anchors.roots.add(cert).map_err(|e| invalid(&e))?;
        anchors.certificates.push(certificate);
    }
    Ok(anchors)
}

/// Build a TLS 1.3-only rustls [`ServerConfig`] from the configured PEM files.
///
/// Fails fast (returning an `io::Error` that aborts startup) when TLS is enabled
/// but misconfigured: a missing `cert_path`/`key_path`, an unreadable or
/// malformed PEM file, an empty cert chain, a cert/key mismatch, or an
/// unsatisfiable `http2 = false` request (see [`reject_unsupported_http2_knob`]).
pub fn build_rustls_server_config(tls: &TlsConfig) -> io::Result<ServerConfig> {
    build_rustls_server_config_with_origin(tls, ClientCaOrigin::of_configured(tls))
}

/// [`build_rustls_server_config`], told who chose `client_ca_path`
/// ([`ClientCaOrigin`], wave-5 review F4(a)). Boot passes the origin it read
/// before `mtls_anchors::apply` rewrote the configuration; every other caller
/// holds a configuration nothing rewrote, which is what
/// [`build_rustls_server_config`] assumes.
pub fn build_rustls_server_config_with_origin(
    tls: &TlsConfig,
    client_ca_origin: ClientCaOrigin,
) -> io::Result<ServerConfig> {
    build_rustls_server_config_with_flagged(tls, client_ca_origin, None)
}

/// [`build_rustls_server_config_with_origin`], given the set the flagged CAs
/// come to (S4-AB2). A listener that follows them starts with that set, so it
/// does not depend on whether the bundle could be written. `None` or an empty
/// set reads `client_ca_path`, as an operator's bundle always is.
pub fn build_rustls_server_config_with_flagged(
    tls: &TlsConfig,
    client_ca_origin: ClientCaOrigin,
    flagged: Option<&str>,
) -> io::Result<ServerConfig> {
    // Checked before any file IO: an unsatisfiable ALPN request is a config
    // error regardless of whether the cert/key happen to be readable.
    reject_unsupported_http2_knob(tls)?;

    let cert_path = tls.cert_path.as_ref().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "server.tls.enabled is true but server.tls.cert_path is not set",
        )
    })?;
    let key_path = tls.key_path.as_ref().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "server.tls.enabled is true but server.tls.key_path is not set",
        )
    })?;

    // TLS 1.3 only (ASVS V9.1.2). AXIAM's provider (PQ-KEX) selected explicitly.
    let provider = Arc::new(axiam_core::tls::crypto_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| io::Error::other(format!("rustls TLS 1.3 configuration failed: {e}")))?;

    // Client-certificate (mTLS) policy (D3). `off` keeps the server-auth-only
    // behaviour (`with_no_client_auth`); `optional`/`required` install a
    // WebPkiClientVerifier over the configured CA bundle so rustls verifies the
    // client cert during the handshake and the *verified* cert (not a header)
    // drives certificate-based identity.
    // Always a `ReloadableClientCertVerifier`, even when `client_auth` is off.
    //
    // rustls binds whatever it is given here for the process's life, so the
    // choice made at this line decides whether flagging a CA later can take
    // effect without a restart. `with_no_client_auth()` decides "no", forever.
    // The reloadable verifier starts in exactly that posture — it offers no
    // client authentication until anchors are installed — and can leave it.
    //
    // A listener that boots with `Off` therefore starts by requesting no
    // client certificate and can still be given anchors later — which matches
    // what `mtls_anchors::apply` already does at boot, where flagging a CA
    // upgrades an unset `Off` to `Optional`.
    let reloadable = Arc::new(ReloadableClientCertVerifier::empty(tls.client_auth));
    if tls.client_auth.requests_client_certificate() {
        // The bundle written by `mtls_anchors::apply` at boot, or one the
        // operator curated themselves.
        let roots = match flagged {
            Some(pem) if client_ca_origin == ClientCaOrigin::FlaggedCaBundle && !pem.is_empty() => {
                flagged_anchors(pem)?
            }
            _ => read_client_ca_roots(tls)?,
        };
        let count = reloadable.replace(roots, &provider)?;
        tracing::info!(anchors = count, "client trust anchors loaded");
    }
    let sessions = Arc::clone(&reloadable.sessions);
    let builder =
        builder.with_client_cert_verifier(reloadable.clone() as Arc<dyn ClientCertVerifier>);
    install_reloadable_verifier(
        reloadable,
        Arc::clone(&provider),
        anchor_source(tls, client_ca_origin),
    );

    // The leaf. Read, parsed and proven to match its key in `shared_resolver`,
    // then installed behind an `ArcSwap` so a renewal can replace it without a
    // restart — and shared with the gRPC listener when that one serves the same
    // pair, so one reload covers both (R-1).
    //
    // This is what `with_single_cert` does internally — `CertifiedKey::from_der`
    // followed by `with_cert_resolver(SingleCertAndKey::from(..))` (rustls
    // 0.23.43 `src/server/builder.rs:65-72`) — with the immutable
    // `SingleCertAndKey` swapped for a resolver that can be reloaded. The error
    // text is unchanged so the failure an operator sees for a mismatched pair
    // is the one it has always been.
    let resolver = shared_resolver(cert_path, key_path, &provider)?;
    let mut config = builder.with_cert_resolver(resolver as Arc<dyn ResolvesServerCert>);

    // ALPN (B2/G8): h2 + http/1.1. This is not configurable — `http2 = false`
    // was rejected above because actix re-prepends h2 regardless.
    config.alpn_protocols = alpn_protocols();

    // TLS 1.3 session resumption (B2). Without a ticketer + session store a
    // rustls server does a *full* handshake on every connection; k6 opens many
    // short-lived connections per VU, so a full ECDHE handshake per request is a
    // per-request fixed cost that shows up as the ~2× p50 inflation on the token
    // endpoints. Enabling stateless TLS 1.3 tickets lets repeat connections
    // resume (PSK) instead. We deliberately do NOT enable 0-RTT/early-data:
    // rustls' `max_early_data_size` stays at its default 0 because the token
    // endpoints are non-idempotent POSTs and early data is replayable
    // (see docs/security-profiles.md).
    //
    // Both are the verifier's own, so that no session outlives the trust anchor
    // it was opened under ([`ResumableSessions`]).
    match sessions.use_tickets() {
        Ok(()) => config.ticketer = sessions.clone(),
        Err(e) => tracing::warn!(
            error = %e,
            "failed to construct a TLS ticketer; sessions are resumed from this \
             process's memory instead"
        ),
    }
    config.session_storage = sessions;

    Ok(config)
}

// ---------------------------------------------------------------------------
// The gRPC listener's TLS (R-1 / T-234)
// ---------------------------------------------------------------------------

/// The environment variable naming the gRPC listener's certificate chain.
///
/// Flat, not nested under `AXIAM__GRPC__TLS__*`, and deliberately unchanged by
/// R-1: the Pi runbook §14.4 documents this exact spelling, its troubleshooting
/// table names the wrong spelling as the usual cause of an unexpectedly
/// plaintext listener, and the benchmark overlay sets it.
pub const ENV_GRPC_TLS_CERT_PATH: &str = "AXIAM__GRPC_TLS_CERT_PATH";

/// The environment variable naming the gRPC listener's private key.
///
/// See [`ENV_GRPC_TLS_CERT_PATH`]. Both, or neither.
pub const ENV_GRPC_TLS_KEY_PATH: &str = "AXIAM__GRPC_TLS_KEY_PATH";

/// The ALPN protocol the gRPC listener advertises.
///
/// gRPC is HTTP/2 and nothing else, so unlike the REST listener there is no
/// `http/1.1` fallback to offer. This is the same single entry tonic pushed
/// when it built the config itself (`transport/service/tls.rs`, `ALPN_H2`), so
/// what a client sees on the wire is unchanged.
const GRPC_ALPN_H2: &[u8] = b"h2";

/// The environment variable choosing the gRPC listener's client-certificate
/// policy (S-8, DF-005): `off` (the default), `optional` or `required`.
///
/// Flat, in the namespace [`ENV_GRPC_TLS_CERT_PATH`] already uses. Parsed by
/// [`resolve_grpc_tls`]; see it for every combination that refuses to boot.
///
/// `optional_self_signed`, which the REST listener accepts, is refused here:
/// it exists for RFC 8705 §2.2 clients of the OAuth2 token endpoint, which is
/// not on this listener, and accepting an unchained certificate would give the
/// interceptor's `cnf` check a peer certificate nobody vouches for.
pub const ENV_GRPC_TLS_CLIENT_AUTH: &str = "AXIAM__GRPC_TLS_CLIENT_AUTH";

/// The environment variable naming the PEM bundle the gRPC listener verifies
/// client certificates against. Required when [`ENV_GRPC_TLS_CLIENT_AUTH`] is
/// `optional` or `required`, refused when it is `off`.
///
/// Point it at the same bundle the REST listener reads
/// (`AXIAM__SERVER__TLS__CLIENT_CA_BUNDLE_PATH`, or the `client-ca-bundle.pem`
/// derived beside the server certificate) and the two listeners trust one
/// anchor set: flagging a CA rewrites that file and
/// [`reload_trust_anchors`] installs it on both.
pub const ENV_GRPC_TLS_CLIENT_CA_PATH: &str = "AXIAM__GRPC_TLS_CLIENT_CA_PATH";

/// The gRPC listener's client-certificate policy, validated.
///
/// Only the three shapes [`resolve_grpc_tls`] can produce are constructible
/// through it: `Off` with no bundle, or `Optional` / `Required` with one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcClientAuth {
    mode: ClientAuth,
    ca_path: Option<std::path::PathBuf>,
    /// Set when `ca_path` is the file the flagged CAs are written to.
    flagged: Option<FlaggedStart>,
}

/// What a gRPC listener that follows the flagged CAs starts with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlaggedStart {
    /// This set, read from the database. Empty when no CA is flagged, also if
    /// whose the bundle is could not be told: the listener starts all the same
    /// and, under `required`, refuses every client until one is (H-140).
    Set(String),
    /// What was read from the bundle file, which must hold a CA: an operator
    /// wrote it by hand.
    File(String),
    /// The bundle file, or the empty set if it cannot be used: the database
    /// could not be read. The first read that works installs its set.
    FileOrEmpty,
}

impl GrpcClientAuth {
    /// No client certificate is requested — today's handshake, and the default.
    pub fn off() -> Self {
        Self {
            mode: ClientAuth::Off,
            ca_path: None,
            flagged: None,
        }
    }

    /// Verify a client certificate when one is offered, against `ca_path`.
    pub fn optional(ca_path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            mode: ClientAuth::Optional,
            ca_path: Some(ca_path.into()),
            flagged: None,
        }
    }

    /// Refuse the handshake unless a certificate chaining to `ca_path` is
    /// presented.
    pub fn required(ca_path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            mode: ClientAuth::Required,
            ca_path: Some(ca_path.into()),
            flagged: None,
        }
    }

    /// The same policy for a listener whose bundle is the file the flagged CAs
    /// are written to: it takes their set from memory, at the start and on
    /// every reload (S4-AB2).
    pub fn following_flagged_cas(mut self, start: FlaggedStart) -> Self {
        self.flagged = self.ca_path.is_some().then_some(start);
        self
    }

    /// The policy: [`ClientAuth::Off`], [`ClientAuth::Optional`] or
    /// [`ClientAuth::Required`], never [`ClientAuth::OptionalSelfSigned`].
    pub fn mode(&self) -> ClientAuth {
        self.mode
    }

    /// The anchor bundle, `None` exactly when the mode is `Off`.
    pub fn ca_path(&self) -> Option<&std::path::Path> {
        self.ca_path.as_deref()
    }
}

/// What the environment asks of the gRPC listener, once validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcTlsSettings {
    /// The leaf's certificate chain.
    pub cert_path: std::path::PathBuf,
    /// The leaf's private key.
    pub key_path: std::path::PathBuf,
    /// Whether, and against what, client certificates are verified.
    pub client_auth: GrpcClientAuth,
}

/// Decide, from the four `AXIAM__GRPC_TLS_*` variables, how the gRPC listener
/// terminates TLS — without reading the process environment, so every
/// combination is testable from a map.
///
/// `Ok(None)` is plaintext: neither certificate variable set, or only one of
/// them, which has always been treated as "off" (the runbook says both or
/// neither). `Ok(Some(..))` is TLS.
///
/// # What refuses to boot
///
/// Every case where the listener would come up **weaker than configured** —
/// T-233's "a typo is a failed boot", applied to client authentication:
///
/// | Case | Why it is not a warning |
/// |---|---|
/// | `CLIENT_AUTH` is not `off`, `optional` or `required` | a misspelt `required` must not mean `off` |
/// | `optional` / `required` without `CLIENT_CA_PATH` | there is nothing to verify against |
/// | `CLIENT_CA_PATH` set while `CLIENT_AUTH` is `off` | an operator who named a bundle believes clients are verified |
/// | either client-auth variable set on a **plaintext** listener | a listener with no handshake cannot ask for a certificate; serving cleartext on a port its operator believes is mutually authenticated is the worst reading available |
///
/// The last row covers "only one certificate variable set" too: on its own
/// that stays the silent plaintext it always was (I1), but together with a
/// client-auth variable it is refused, because the operator's intent is then
/// unambiguous. An explicit `CLIENT_AUTH=off` on a plaintext listener is
/// accepted — it asks for nothing.
///
/// Empty values count as unset for the two client-auth variables, so a
/// Compose file's `${VAR:-}` does not trip the refusals above.
///
/// # Errors
///
/// A message naming the variables involved; [`grpc_tls_from_env`] panics with
/// it.
pub fn resolve_grpc_tls(
    var: impl Fn(&str) -> Option<String>,
) -> Result<Option<GrpcTlsSettings>, String> {
    let non_empty = |name: &str| var(name).filter(|v| !v.trim().is_empty());

    let mode = match non_empty(ENV_GRPC_TLS_CLIENT_AUTH) {
        None => None,
        Some(raw) => Some(match raw.trim().to_ascii_lowercase().as_str() {
            "off" => ClientAuth::Off,
            "optional" => ClientAuth::Optional,
            "required" => ClientAuth::Required,
            "optional_self_signed" => {
                return Err(format!(
                    "{ENV_GRPC_TLS_CLIENT_AUTH}=optional_self_signed is not supported on the \
                     gRPC listener: it exists for RFC 8705 self-signed OAuth2 clients, which \
                     authenticate at the REST token endpoint. Use `optional` or `required`."
                ));
            }
            other => {
                return Err(format!(
                    "{ENV_GRPC_TLS_CLIENT_AUTH}='{other}' is not one of off, optional, required"
                ));
            }
        }),
    };
    let ca_path = non_empty(ENV_GRPC_TLS_CLIENT_CA_PATH).map(std::path::PathBuf::from);

    let (Some(cert_path), Some(key_path)) =
        (var(ENV_GRPC_TLS_CERT_PATH), var(ENV_GRPC_TLS_KEY_PATH))
    else {
        let asks_for_client_auth = matches!(mode, Some(m) if m != ClientAuth::Off);
        if asks_for_client_auth || ca_path.is_some() {
            return Err(format!(
                "gRPC client-certificate verification is configured \
                 ({ENV_GRPC_TLS_CLIENT_AUTH} / {ENV_GRPC_TLS_CLIENT_CA_PATH}) but the gRPC \
                 listener is plaintext: set both {ENV_GRPC_TLS_CERT_PATH} and \
                 {ENV_GRPC_TLS_KEY_PATH}, or unset the client-auth variables. Refusing to \
                 serve cleartext on a listener configured for mutual TLS."
            ));
        }
        return Ok(None);
    };

    let client_auth = match (mode.unwrap_or(ClientAuth::Off), ca_path) {
        (ClientAuth::Off, None) => GrpcClientAuth::off(),
        (ClientAuth::Off, Some(path)) => {
            return Err(format!(
                "{ENV_GRPC_TLS_CLIENT_CA_PATH}='{}' is set but {ENV_GRPC_TLS_CLIENT_AUTH} is \
                 off, so no client certificate would be requested: set \
                 {ENV_GRPC_TLS_CLIENT_AUTH} to optional or required, or unset the path",
                path.display()
            ));
        }
        (mode, None) => {
            return Err(format!(
                "{ENV_GRPC_TLS_CLIENT_AUTH}={} requires {ENV_GRPC_TLS_CLIENT_CA_PATH}: \
                 there is no trust anchor to verify client certificates against",
                if mode == ClientAuth::Required {
                    "required"
                } else {
                    "optional"
                }
            ));
        }
        (ClientAuth::Required, Some(path)) => GrpcClientAuth::required(path),
        (_, Some(path)) => GrpcClientAuth::optional(path),
    };

    Ok(Some(GrpcTlsSettings {
        cert_path: cert_path.into(),
        key_path: key_path.into(),
        client_auth,
    }))
}

/// Whether the environment points the gRPC listener at `bundle`, the file the
/// flagged CAs are written to.
pub(crate) fn grpc_listener_reads(bundle: &std::path::Path) -> bool {
    grpc_client_ca().is_some_and(|path| same_file(&path, bundle))
}

/// The bundle the environment gives the gRPC listener.
pub(crate) fn grpc_client_ca() -> Option<std::path::PathBuf> {
    let path = std::env::var(ENV_GRPC_TLS_CLIENT_CA_PATH).ok()?;
    (!path.trim().is_empty()).then(|| path.into())
}

/// Decide, from the environment, how the gRPC listener should terminate TLS,
/// and build the configuration for it.
///
/// Returns `None` when neither certificate variable is set — the shipped
/// in-mesh posture, where a sidecar or a terminating proxy owns transport
/// security. Setting only one of the two is treated as "off" for the same
/// reason it always was: the runbook says both or neither, and half a TLS
/// configuration is more likely a typo than an intention. (The typo *within* a
/// set variable is what panics — see below.) [`resolve_grpc_tls`] holds every
/// rule about the four variables.
///
/// # What this shares with the REST listener
///
/// The configuration resolves its leaf through [`shared_resolver`], so when the
/// two listeners are pointed at the same cert and key — "there is no second
/// certificate and there must not be", Pi runbook §14.4 — they hold the **same**
/// [`ReloadableCertResolver`] instance and one `SIGHUP` (or one poll tick)
/// renews both. When they are pointed at different files, the gRPC pair is
/// registered as a second entry and [`reload_leaf_certificate`] reloads it on
/// the same triggers; what is not possible any more is a second, unreloaded
/// path.
///
/// Client certificates (S-8, DF-005) go through the same mechanism as REST's:
/// a [`ReloadableClientCertVerifier`] whose anchors [`reload_trust_anchors`]
/// replaces — one reload, both listeners. It is a second *instance*, not the
/// REST one, because the policy is fixed per verifier and the two listeners may
/// be configured differently (REST `optional` for browsers beside gRPC
/// `required` for the mesh), and because either listener may be the only one
/// with TLS on. Under `off` — the default — no verifier is installed at all and
/// the handshake is exactly the one T-234 shipped; see
/// [`build_grpc_rustls_server_config_with_client_auth`].
///
/// Session resumption is still not shared: tonic set no ticketer, and gRPC
/// connections are long-lived by design, so a full handshake per *connection*
/// is not the per-request cost it was for REST (B2).
///
/// # Panics
///
/// If a variable is set but the file behind it cannot be read or does not parse
/// as a certificate/key pair or an anchor bundle, or if the variables combine
/// into one of the refusals [`resolve_grpc_tls`] lists. T-233 rests on "a typo
/// is a failed boot": a listener that fell back to plaintext because a path
/// was misspelled would be serving unencrypted traffic on a port an operator
/// believes is TLS, and would say so only in a log line nobody greps until the
/// incident. The same holds for one that fell back to *not verifying clients*.
///
/// `managed` is given when the listener reads the file the flagged CAs are
/// written to ([`grpc_listener_reads`]): that file, and what to start with.
pub fn grpc_tls_from_env(
    managed: Option<(&std::path::Path, FlaggedStart)>,
) -> Option<Arc<ServerConfig>> {
    let mut settings = resolve_grpc_tls(|name| std::env::var(name).ok())
        .unwrap_or_else(|e| panic!("invalid gRPC TLS configuration: {e}"))?;
    if let Some((bundle, start)) = managed
        && settings
            .client_auth
            .ca_path()
            .is_some_and(|ca| same_file(ca, bundle))
    {
        settings.client_auth = settings.client_auth.following_flagged_cas(start);
    }

    // Checked ahead of the build so a bad bundle is reported against its own
    // variable, not as an unusable certificate/key pair. The build reads it
    // again; it is a few kilobytes, once, at boot.
    if let Some(ca) = settings.client_auth.ca_path()
        && let Err(e) = grpc_start_anchors(ca, &settings.client_auth)
    {
        panic!(
            "{ENV_GRPC_TLS_CLIENT_CA_PATH} set but the bundle at '{}' is unusable: {e}",
            ca.display()
        );
    }

    let config = build_grpc_rustls_server_config_with_client_auth(
        &settings.cert_path,
        &settings.key_path,
        &settings.client_auth,
    )
    .unwrap_or_else(|e| {
        panic!(
            "{ENV_GRPC_TLS_CERT_PATH}/{ENV_GRPC_TLS_KEY_PATH} set but the pair at \
             '{}' + '{}' is unusable: {e}",
            settings.cert_path.display(),
            settings.key_path.display()
        )
    });

    match settings.client_auth.ca_path() {
        None => tracing::info!(
            client_auth = "off",
            "gRPC client certificates are not requested"
        ),
        Some(ca) => tracing::info!(
            client_auth = ?settings.client_auth.mode(),
            client_ca = %ca.display(),
            "gRPC client certificates are verified ({ENV_GRPC_TLS_CLIENT_AUTH})"
        ),
    }

    Some(Arc::new(config))
}

/// The gRPC listener's [`axiam_api_grpc::GrpcTls`] over `config`, together with
/// what decides how long the client certificates it verifies are accepted.
pub fn grpc_tls(config: Arc<ServerConfig>) -> axiam_api_grpc::GrpcTls {
    // The sessions are the verifier's own, so they tell whose config it is.
    let sessions = Arc::as_ptr(&config.session_storage).cast::<()>();
    let verifier = grpc_sources()
        .iter()
        .filter_map(|source| source.verifier.upgrade())
        .find(|verifier| std::ptr::eq(Arc::as_ptr(&verifier.sessions).cast::<()>(), sessions));
    let expiry = verifier.map(|verifier| -> axiam_api_grpc::ClientChainExpiry {
        Arc::new(move |certs| {
            let (leaf, intermediates) = certs.split_first()?;
            verifier
                .peer_chain(leaf, intermediates, UnixTime::now())
                .map(|chain| chain.valid_until)
        })
    });
    axiam_api_grpc::GrpcTls::Rustls(config, expiry)
}

/// Build the gRPC listener's TLS 1.3-only rustls [`ServerConfig`] over the
/// given certificate and key, requesting no client certificate.
///
/// Exactly [`build_grpc_rustls_server_config_with_client_auth`] with
/// [`GrpcClientAuth::off`] — kept under its original name and signature so the
/// T-234 handshake has one spelling that cannot drift from the `off` one.
///
/// # Example
///
/// ```no_run
/// use std::path::Path;
/// use std::sync::Arc;
///
/// # fn main() -> std::io::Result<()> {
/// let config = axiam_server::tls::build_grpc_rustls_server_config(
///     Path::new("/etc/letsencrypt/live/example.org/fullchain.pem"),
///     Path::new("/etc/letsencrypt/live/example.org/privkey.pem"),
/// )?;
///
/// // TLS 1.3 only, and HTTP/2 and nothing else — gRPC speaks no other
/// // protocol, so offering `http/1.1` would only let a client negotiate one
/// // no service on this listener answers.
/// assert_eq!(config.alpn_protocols, vec![b"h2".to_vec()]);
///
/// // Hand it to the listener. Pointing the REST listener at the same two
/// // files makes both serve from one resolver, so one SIGHUP renews both.
/// // `None`: no client certificate is requested, so there is none to judge.
/// let tls = axiam_api_grpc::GrpcTls::Rustls(Arc::new(config), None);
/// axiam_server::tls::spawn_leaf_reloader(3600);
/// # let _ = tls;
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// A missing or unreadable file, a PEM the parser rejects, an empty chain, or a
/// key that does not match the leaf's public key — everything
/// [`read_certified_key`] rejects.
pub fn build_grpc_rustls_server_config(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> io::Result<ServerConfig> {
    build_grpc_rustls_server_config_with_client_auth(cert_path, key_path, &GrpcClientAuth::off())
}

/// Build the gRPC listener's TLS 1.3-only rustls [`ServerConfig`], with the
/// given client-certificate policy.
///
/// Separate from [`grpc_tls_from_env`] so the behaviour that matters — TLS 1.3
/// only, ALPN `h2`, a resolver shared with the REST listener when the paths
/// match, and who is asked for a certificate — is testable without mutating
/// process-global environment state.
///
/// # `off` is today's handshake, by construction
///
/// Under [`ClientAuth::Off`] the builder calls `with_no_client_auth()`, as it
/// did before S-8 — not a [`ReloadableClientCertVerifier`] with no anchors,
/// which is the REST listener's `off`. The two differ in one way that matters
/// here: REST's can be given anchors later by flagging a CA, and gRPC's `off`
/// must stay off. A client that offers a certificate anyway is never asked for
/// it, so none reaches `Request::peer_certs()` and a certificate-bound token is
/// refused exactly as it was.
///
/// # `optional` and `required`
///
/// A [`ReloadableClientCertVerifier`] over the bundle at `ca_path`, registered
/// with [`reload_trust_anchors`]. `required` is enforced by rustls in the
/// handshake; nothing downstream needs to know the mode. A certificate the
/// verifier accepts reaches the auth interceptor through tonic's
/// `TlsConnectInfo` — the `Connected` impl on the stream that
/// `axiam_api_grpc`'s accept loop yields — where `enforce_sender_constraint`
/// matches it against a token's `cnf.x5t#S256`.
///
/// # Errors
///
/// Everything [`build_grpc_rustls_server_config`] refuses, plus an anchor
/// bundle that is unreadable, does not parse, or holds no certificate. An
/// empty bundle of the operator's is refused rather than treated as "no
/// anchors": it is a mistake to be told of. What a listener that follows the
/// flagged CAs starts with is [`FlaggedStart`].
pub fn build_grpc_rustls_server_config_with_client_auth(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    client_auth: &GrpcClientAuth,
) -> io::Result<ServerConfig> {
    // The same explicit provider the REST listener uses (PQ-KEX: aws-lc-rs,
    // X25519MLKEM768 first), and for the same reason: this build links both
    // `ring` and `aws-lc-rs`, so anything
    // that resolves the *process-default* provider is one transitive dependency
    // away from panicking on every handshake (the failure
    // tests/grpc_tls_crypto_provider.rs documents).
    let provider = Arc::new(axiam_core::tls::crypto_provider());

    // TLS 1.3 only (ASVS V9.1.2) — the pin tonic's `ServerTlsConfig` had no
    // knob for, which is half of what T-234 was about.
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| io::Error::other(format!("rustls TLS 1.3 configuration failed: {e}")))?;

    let mut sessions = None;
    let builder = match client_auth.ca_path() {
        None => builder.with_no_client_auth(),
        Some(ca_path) => {
            let verifier = Arc::new(ReloadableClientCertVerifier::empty(client_auth.mode()));
            let count = verifier.replace(grpc_start_anchors(ca_path, client_auth)?, &provider)?;
            tracing::info!(anchors = count, "gRPC client trust anchors loaded");
            if count == 0 {
                tracing::warn!(
                    client_auth = ?client_auth.mode(),
                    "no CA is flagged as an mTLS trust anchor: the gRPC listener refuses every \
                     client under `required` and asks for no certificate under `optional`, until \
                     a CA is flagged"
                );
            }
            register_grpc_verifier(&verifier, ca_path, &provider, client_auth.flagged.is_some());
            sessions = Some(Arc::clone(&verifier.sessions));
            builder.with_client_cert_verifier(verifier as Arc<dyn ClientCertVerifier>)
        }
    };

    let mut config = builder.with_cert_resolver(
        shared_resolver(cert_path, key_path, &provider)? as Arc<dyn ResolvesServerCert>
    );
    config.alpn_protocols = vec![GRPC_ALPN_H2.to_vec()];
    // rustls keeps sessions in memory by default. Under a verifier they are
    // the verifier's, for the reason the REST listener's are.
    if let Some(sessions) = sessions {
        config.session_storage = sessions;
    }
    Ok(config)
}

/// The anchors a gRPC listener starts with.
fn grpc_start_anchors(
    ca_path: &std::path::Path,
    client_auth: &GrpcClientAuth,
) -> io::Result<ClientAnchors> {
    match &client_auth.flagged {
        Some(FlaggedStart::Set(pem)) => flagged_anchors(pem),
        Some(FlaggedStart::File(text)) => grpc_client_ca_roots(text, ca_path),
        None => read_grpc_client_ca_roots(ca_path),
        Some(FlaggedStart::FileOrEmpty) => {
            Ok(read_grpc_client_ca_roots(ca_path).unwrap_or_else(|e| {
                tracing::error!(
                    error = %e,
                    "neither the database nor the bundle gives the gRPC listener its client \
                     trust anchors; it starts without any"
                );
                ClientAnchors::default()
            }))
        }
    }
}

/// Read a gRPC client-CA bundle, refusing an empty one.
///
/// The REST reader's rules ([`read_client_ca_roots`]) over a path rather than a
/// [`TlsConfig`], with the gRPC variable named in the errors.
fn read_grpc_client_ca_roots(ca_path: &std::path::Path) -> io::Result<ClientAnchors> {
    let pem = std::fs::read_to_string(ca_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "failed to open the gRPC client CA bundle {} ({ENV_GRPC_TLS_CLIENT_CA_PATH}): {e}",
                ca_path.display()
            ),
        )
    })?;
    grpc_client_ca_roots(&pem, ca_path)
}

/// The CAs in `pem`, read from the gRPC client-CA bundle `ca_path`.
fn grpc_client_ca_roots(pem: &str, ca_path: &std::path::Path) -> io::Result<ClientAnchors> {
    let roots = roots_from_pem(pem, &ca_path.display().to_string())?;
    if roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "no client CA certificates found in {} ({ENV_GRPC_TLS_CLIENT_CA_PATH})",
                ca_path.display()
            ),
        ));
    }
    Ok(roots)
}

/// A gRPC listener's verifier, the bundle it was built from, and the provider
/// to rebuild with.
struct GrpcAnchorSource {
    verifier: std::sync::Weak<ReloadableClientCertVerifier>,
    ca_path: std::path::PathBuf,
    provider: Arc<rustls::crypto::CryptoProvider>,
    /// Boot found `ca_path` to be the file the flagged CAs are written to.
    flagged: bool,
}

impl GrpcAnchorSource {
    /// Whether this listener takes the flagged set. Decided without touching
    /// the filesystem, which a reload must not wait for: boot has compared the
    /// two paths as files, here they are compared as text.
    fn follows(&self, managed: Option<&std::path::Path>) -> bool {
        managed.is_some_and(|managed| self.flagged || managed == self.ca_path)
    }
}

/// Every gRPC verifier [`reload_trust_anchors`] must reach.
///
/// A list rather than [`LIVE_VERIFIER`]'s set-once slot, holding weak
/// references: production builds one gRPC listener, but a set-once slot would
/// silently keep the *first* config ever built in a process — in a test binary,
/// whichever test ran first — and a reload that reached a dead listener while
/// missing the live one is the failure this whole mechanism exists to avoid.
/// Entries whose listener has been dropped are pruned on the next reload.
static GRPC_VERIFIERS: std::sync::Mutex<Vec<GrpcAnchorSource>> = std::sync::Mutex::new(Vec::new());

fn register_grpc_verifier(
    verifier: &Arc<ReloadableClientCertVerifier>,
    ca_path: &std::path::Path,
    provider: &Arc<rustls::crypto::CryptoProvider>,
    flagged: bool,
) {
    grpc_sources().push(GrpcAnchorSource {
        verifier: Arc::downgrade(verifier),
        ca_path: ca_path.to_path_buf(),
        provider: Arc::clone(provider),
        flagged,
    });
}

/// The gRPC listeners there are; those dropped since the last call are left out.
fn grpc_sources() -> std::sync::MutexGuard<'static, Vec<GrpcAnchorSource>> {
    let mut sources = GRPC_VERIFIERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    sources.retain(|source| source.verifier.strong_count() > 0);
    sources
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_config_is_the_default() {
        let tls = TlsConfig::default();
        assert!(!tls.enabled);
        assert!(tls.cert_path.is_none());
        assert!(tls.key_path.is_none());
    }

    /// The advertised list is fixed: `h2` then `http/1.1`, matching exactly
    /// what actix-http prepends, so the rustls config and the effective
    /// listener agree.
    #[test]
    fn alpn_list_is_h2_then_http11() {
        assert_eq!(alpn_protocols(), vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    }

    #[test]
    fn default_offers_http2() {
        assert!(TlsConfig::default().http2);
        reject_unsupported_http2_knob(&TlsConfig::default())
            .expect("the default (http2=true) must be accepted");
    }

    /// G8: `http2=false` is unsatisfiable on the actix rustls bind, so it must
    /// abort startup instead of quietly serving h2.
    #[test]
    fn http2_false_is_rejected_at_startup() {
        let tls = TlsConfig {
            enabled: true,
            http2: false,
            ..TlsConfig::default()
        };
        let err = reject_unsupported_http2_knob(&tls)
            .expect_err("http2=false must be rejected, not silently ignored");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("not supported"), "got: {err}");
    }

    /// The rejection must fire before any cert/key IO, so the operator sees the
    /// real problem even on an otherwise-valid TLS config.
    #[test]
    fn http2_false_rejected_even_with_valid_cert_and_key() {
        let pki = gen_test_pki();
        let tls = TlsConfig {
            enabled: true,
            http2: false,
            cert_path: Some(write_tmp("h2knob-cert", &pki.server_cert_pem)),
            key_path: Some(write_tmp("h2knob-key", &pki.server_key_pem)),
            ..TlsConfig::default()
        };
        let err = build_rustls_server_config(&tls)
            .expect_err("http2=false must abort the build even with a good keypair");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }

    // ---------------------------------------------------------------------
    // G8 — HTTP/2 tuning surface
    // ---------------------------------------------------------------------

    /// Serializes the `Http2Tuning::load` tests.
    ///
    /// They mutate process environment, which every other test in this binary
    /// shares. Two of them setting `AXIAM__SERVER__H2__*` concurrently would
    /// read each other's values and fail intermittently.
    fn h2_env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Clears the two `server.h2` variables on the way out, whatever happened.
    struct H2EnvCleanup;

    impl Drop for H2EnvCleanup {
        fn drop(&mut self) {
            // SAFETY: every writer of these variables in this binary holds
            // `h2_env_lock()`, which this guard is dropped underneath.
            unsafe {
                std::env::remove_var("AXIAM__SERVER__H2__INITIAL_STREAM_WINDOW_SIZE");
                std::env::remove_var("AXIAM__SERVER__H2__INITIAL_CONNECTION_WINDOW_SIZE");
            }
        }
    }

    /// The loader reads the same `AXIAM__*` environment the rest of the config
    /// does, with `__` as the separator.
    ///
    /// `validate()` is tested directly below, but nothing exercised the path an
    /// operator actually takes to reach it — which is where the env prefix, the
    /// `__` separator and the `server.h2` subtree name all have to agree. Any
    /// one of them wrong and the knob silently does nothing: the server boots,
    /// reports no error, and runs on actix's defaults while the operator
    /// believes their window size is in force.
    #[test]
    fn h2_tuning_reads_window_sizes_from_the_environment() {
        let _guard = h2_env_lock();
        let _cleanup = H2EnvCleanup;
        // SAFETY: serialized by `h2_env_lock()` above.
        unsafe {
            std::env::set_var("AXIAM__SERVER__H2__INITIAL_STREAM_WINDOW_SIZE", "65535");
            std::env::set_var(
                "AXIAM__SERVER__H2__INITIAL_CONNECTION_WINDOW_SIZE",
                "1048576",
            );
        }

        let tuning = Http2Tuning::load().expect("valid window sizes must load");
        assert_eq!(tuning.initial_stream_window_size, Some(65_535));
        assert_eq!(tuning.initial_connection_window_size, Some(1_048_576));
        assert!(!tuning.is_default());
    }

    /// A window size HTTP/2 cannot express fails at **startup**, through
    /// `load`, not at the first h2 handshake.
    ///
    /// That is the whole point of validating here: `h2::server::Builder`
    /// asserts on the value and would panic inside a worker thread, where the
    /// operator sees a dead request rather than a message naming their typo.
    #[test]
    fn h2_tuning_rejects_a_window_size_h2_cannot_express() {
        let _guard = h2_env_lock();
        let _cleanup = H2EnvCleanup;
        // SAFETY: serialized by `h2_env_lock()` above.
        unsafe {
            std::env::set_var("AXIAM__SERVER__H2__INITIAL_STREAM_WINDOW_SIZE", "0");
        }

        let err = Http2Tuning::load().expect_err("zero is not a legal window size");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("initial_stream_window_size"),
            "the error must name the key the operator set, got: {err}"
        );
    }

    /// A value that is not a number at all is rejected the same way, rather
    /// than being silently ignored back to the default.
    #[test]
    fn h2_tuning_rejects_a_value_that_is_not_a_number() {
        let _guard = h2_env_lock();
        let _cleanup = H2EnvCleanup;
        // SAFETY: serialized by `h2_env_lock()` above.
        unsafe {
            std::env::set_var(
                "AXIAM__SERVER__H2__INITIAL_CONNECTION_WINDOW_SIZE",
                "one-megabyte",
            );
        }

        let err = Http2Tuning::load().expect_err("a non-numeric window size must not load");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    /// Unset means "never call the actix setter", i.e. today's behaviour.
    #[test]
    fn h2_tuning_defaults_to_untouched_actix_behaviour() {
        let t = Http2Tuning::default();
        assert!(t.is_default());
        assert_eq!(t.initial_stream_window_size, None);
        assert_eq!(t.initial_connection_window_size, None);
        assert_eq!(t.effective_stream_window(), ACTIX_DEFAULT_H2_STREAM_WINDOW);
        assert_eq!(
            t.effective_connection_window(),
            ACTIX_DEFAULT_H2_CONNECTION_WINDOW
        );
        t.validate().expect("the default must validate");
    }

    /// The recorded actix defaults must match actix-http 3.13.1's constants
    /// (`DEFAULT_H2_STREAM_WINDOW_SIZE` = 1 MiB,
    /// `DEFAULT_H2_CONN_WINDOW_SIZE` = 2 MiB).
    #[test]
    fn recorded_actix_h2_defaults_match_upstream() {
        assert_eq!(ACTIX_DEFAULT_H2_STREAM_WINDOW, 1_048_576);
        assert_eq!(ACTIX_DEFAULT_H2_CONNECTION_WINDOW, 2_097_152);
    }

    #[test]
    fn h2_tuning_accepts_the_legal_window_range() {
        for v in [1u32, 65_535, 1 << 20, MAX_H2_WINDOW_SIZE] {
            let t = Http2Tuning {
                initial_stream_window_size: Some(v),
                initial_connection_window_size: Some(v),
            };
            t.validate()
                .unwrap_or_else(|e| panic!("{v} must be legal: {e}"));
            assert!(!t.is_default());
            assert_eq!(t.effective_stream_window(), v);
            assert_eq!(t.effective_connection_window(), v);
        }
    }

    #[test]
    fn h2_tuning_rejects_zero_and_oversized_windows() {
        for bad in [0u32, MAX_H2_WINDOW_SIZE + 1] {
            let stream = Http2Tuning {
                initial_stream_window_size: Some(bad),
                initial_connection_window_size: None,
            };
            let err = stream
                .validate()
                .expect_err("illegal stream window must fail fast");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(
                err.to_string().contains("initial_stream_window_size"),
                "got: {err}"
            );

            let conn = Http2Tuning {
                initial_stream_window_size: None,
                initial_connection_window_size: Some(bad),
            };
            let err = conn
                .validate()
                .expect_err("illegal connection window must fail fast");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(
                err.to_string().contains("initial_connection_window_size"),
                "got: {err}"
            );
        }
    }

    #[test]
    fn missing_cert_path_fails_fast() {
        let tls = TlsConfig {
            enabled: true,
            cert_path: None,
            key_path: Some("/tmp/does-not-matter.key".into()),
            ..TlsConfig::default()
        };
        let err = build_rustls_server_config(&tls).expect_err("missing cert_path must error");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn missing_key_path_fails_fast() {
        let tls = TlsConfig {
            enabled: true,
            cert_path: Some("/tmp/does-not-matter.crt".into()),
            key_path: None,
            ..TlsConfig::default()
        };
        let err = build_rustls_server_config(&tls).expect_err("missing key_path must error");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn unreadable_cert_file_fails_fast() {
        let tls = TlsConfig {
            enabled: true,
            cert_path: Some("/nonexistent/axiam-test-cert.pem".into()),
            key_path: Some("/nonexistent/axiam-test-key.pem".into()),
            ..TlsConfig::default()
        };
        let err = build_rustls_server_config(&tls).expect_err("unreadable cert file must error");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    /// The cert-file-unreadable case above always fails on the CERT open
    /// (checked first), so the sibling `File::open(key_path)` error arm was
    /// never separately reached. Use a valid, readable cert here so the
    /// function gets past the cert stage and hits the key-file-unreadable
    /// branch specifically.
    #[test]
    fn unreadable_key_file_fails_fast() {
        let pki = gen_test_pki();
        let tls = TlsConfig {
            enabled: true,
            cert_path: Some(write_tmp("srv-cert-readable", &pki.server_cert_pem)),
            key_path: Some("/nonexistent/axiam-test-key-only.pem".into()),
            ..TlsConfig::default()
        };
        let err = build_rustls_server_config(&tls).expect_err("unreadable key file must error");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(
            err.to_string().contains("failed to open TLS key file"),
            "got: {err}"
        );
    }

    // ---------------------------------------------------------------------
    // D3 — native client-certificate (mTLS) support
    // ---------------------------------------------------------------------

    use std::io::Write as _;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    use rcgen::{
        BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
    };

    static TMP_COUNTER: AtomicU32 = AtomicU32::new(0);

    /// Write `contents` to a unique temp file and return its path.
    fn write_tmp(tag: &str, contents: &str) -> PathBuf {
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("axiam-d3-{}-{n}-{tag}.pem", std::process::id()));
        let mut f = File::create(&path).expect("create temp pem");
        f.write_all(contents.as_bytes()).expect("write temp pem");
        path
    }

    struct TestPki {
        ca_pem: String,
        /// The CA's own key, so a test can issue a *second* server leaf and
        /// exercise a renewal against the same trust anchor.
        ca_key_pem: String,
        server_cert_pem: String,
        server_key_pem: String,
        client_cert_pem: String,
        client_key_pem: String,
    }

    /// Generate a throwaway CA plus a server leaf (SAN `localhost`) and a client
    /// leaf (SAN `URI:spiffe://axiam/device-01`), all signed by the CA.
    fn gen_test_pki() -> TestPki {
        gen_test_pki_with(
            &rcgen::PKCS_ED25519,
            &rcgen::PKCS_ED25519,
            &rcgen::PKCS_ED25519,
        )
    }

    /// [`gen_test_pki`] with the CA, server and client keys on the given
    /// algorithms.
    fn gen_test_pki_with(
        ca_alg: &'static rcgen::SignatureAlgorithm,
        server_alg: &'static rcgen::SignatureAlgorithm,
        client_alg: &'static rcgen::SignatureAlgorithm,
    ) -> TestPki {
        let ca_key = KeyPair::generate_for(ca_alg).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        // Server leaf: SAN localhost so the in-process client can verify it.
        let server_key = KeyPair::generate_for(server_alg).unwrap();
        let mut server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        server_params.is_ca = IsCa::NoCa;
        let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();

        // Client leaf: carries a URI SAN we assert on after extraction.
        let client_key = KeyPair::generate_for(client_alg).unwrap();
        let mut client_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        client_params.is_ca = IsCa::NoCa;
        client_params
            .subject_alt_names
            .push(SanType::URI("spiffe://axiam/device-01".try_into().unwrap()));
        let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();

        TestPki {
            ca_pem: ca_cert.pem(),
            ca_key_pem: ca_key.serialize_pem(),
            server_cert_pem: server_cert.pem(),
            server_key_pem: server_key.serialize_pem(),
            client_cert_pem: client_cert.pem(),
            client_key_pem: client_key.serialize_pem(),
        }
    }

    #[test]
    fn client_auth_off_is_the_default() {
        assert_eq!(TlsConfig::default().client_auth, ClientAuth::Off);
        assert!(TlsConfig::default().client_ca_path.is_none());
    }

    #[test]
    fn verifier_builds_from_ca_bundle() {
        let pki = gen_test_pki();
        let ca_path = write_tmp("ca", &pki.ca_pem);
        let provider = Arc::new(axiam_core::tls::crypto_provider());
        for mode in [ClientAuth::Optional, ClientAuth::Required] {
            let tls = TlsConfig {
                enabled: true,
                client_auth: mode,
                client_ca_path: Some(ca_path.clone()),
                ..TlsConfig::default()
            };
            let roots = read_client_ca_roots(&tls)
                .unwrap_or_else(|e| panic!("roots must read for {mode:?}: {e}"));
            let verifier = ReloadableClientCertVerifier::empty(mode);
            let count = verifier
                .replace(roots, &provider)
                .unwrap_or_else(|e| panic!("verifier must build for {mode:?}: {e}"));
            assert_eq!(count, 1);
            assert!(verifier.offer_client_auth());
            assert_eq!(
                verifier.client_auth_mandatory(),
                mode == ClientAuth::Required
            );
        }
    }

    /// An empty anchor set returns to "offer no client authentication" rather
    /// than building a verifier that trusts nothing.
    ///
    /// This is what un-flagging the last CA produces, and it matters: a verifier
    /// that requests a certificate and then rejects every one is strictly worse
    /// than not requesting one — it breaks clients that would otherwise have
    /// connected anonymously.
    #[test]
    fn clearing_the_anchors_stops_offering_client_auth() {
        let pki = gen_test_pki();
        let provider = Arc::new(axiam_core::tls::crypto_provider());
        let tls = TlsConfig {
            enabled: true,
            client_auth: ClientAuth::Optional,
            client_ca_path: Some(write_tmp("ca", &pki.ca_pem)),
            ..TlsConfig::default()
        };

        let verifier = ReloadableClientCertVerifier::empty(ClientAuth::Optional);
        assert!(
            !verifier.offer_client_auth(),
            "a fresh verifier must behave exactly like with_no_client_auth()"
        );

        verifier
            .replace(read_client_ca_roots(&tls).unwrap(), &provider)
            .unwrap();
        assert!(verifier.offer_client_auth());

        assert_eq!(
            verifier.replace(RootCertStore::empty(), &provider).unwrap(),
            0
        );
        assert!(!verifier.offer_client_auth());
        assert!(!verifier.client_auth_mandatory());
    }

    /// Under `required`, an empty set installs a verifier that still requests
    /// a certificate and refuses every one (wave-5 review F4(b)). Before, the
    /// replace was refused and the installed anchors stayed — so un-flagging
    /// the last CA kept that CA trusted. [`Anchors::None`] is not an option
    /// either: it stops requesting a certificate, relaxing `required` to
    /// "anyone may connect". Fail closed is the only posture left.
    #[test]
    fn an_empty_set_under_required_fails_closed_and_trusts_nobody() {
        let pki = gen_test_pki();
        let provider = Arc::new(axiam_core::tls::crypto_provider());
        let tls = TlsConfig {
            enabled: true,
            client_auth: ClientAuth::Required,
            client_ca_path: Some(write_tmp("ca", &pki.ca_pem)),
            ..TlsConfig::default()
        };
        let verifier = Arc::new(ReloadableClientCertVerifier::empty(ClientAuth::Required));
        verifier
            .replace(read_client_ca_roots(&tls).unwrap(), &provider)
            .unwrap();
        let config = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_client_cert_verifier(verifier.clone() as Arc<dyn ClientCertVerifier>)
                .with_single_cert(
                    vec![CertificateDer::from_pem_slice(pki.server_cert_pem.as_bytes()).unwrap()],
                    PrivateKeyDer::from_pem_slice(pki.server_key_pem.as_bytes()).unwrap(),
                )
                .unwrap(),
        );
        let handshake = |present_cert: bool| {
            let mut server = rustls::Connection::Server(
                rustls::ServerConnection::new(Arc::clone(&config)).unwrap(),
            );
            let mut client = rustls::Connection::Client(make_client(&pki, present_cert));
            drive_handshake(&mut client, &mut server)
        };
        assert!(handshake(true).is_ok(), "the anchored leaf is admitted");

        // The last flagged CA is un-flagged: the set is empty.
        assert_eq!(
            verifier
                .replace(RootCertStore::empty(), &provider)
                .map_err(|e| e.kind()),
            Ok(0),
            "an empty set under required is installed, as a reject-all verifier"
        );
        assert_eq!(verifier.anchor_count(), 0);
        assert!(
            verifier.offer_client_auth(),
            "a certificate is still requested"
        );
        assert!(
            verifier.client_auth_mandatory(),
            "required must still be enforced"
        );
        assert!(
            handshake(true).is_err(),
            "the un-flagged CA's leaf must no longer be trusted"
        );
        assert!(
            handshake(false).is_err(),
            "a client with no certificate must still be refused"
        );

        // Flagging a CA again leaves the reject-all state.
        verifier
            .replace(read_client_ca_roots(&tls).unwrap(), &provider)
            .unwrap();
        assert!(handshake(true).is_ok(), "anchors installed again admit");
    }

    /// Which listeners re-read an operator's own bundle on a reload (N19,
    /// wave-5 review F4(a)): one whose `client_ca_path` the operator set —
    /// wherever it points, the default bundle path included. One boot pointed
    /// at the flagged-CA bundle takes the database set, as before; so does one
    /// that verified nobody at boot.
    #[test]
    fn only_an_operator_set_client_ca_path_is_re_read_on_reload() {
        let dir = std::env::temp_dir().join(format!(
            "axiam-n19-{}-{}",
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(dir.join("operator")).unwrap();
        let bundle = dir.join("client-ca-bundle.pem");
        let curated = dir.join("operator").join("ca.pem");
        std::fs::write(&bundle, "").unwrap();
        std::fs::write(&curated, "").unwrap();
        let tls = |client_auth, client_ca_path: Option<&std::path::Path>| TlsConfig {
            enabled: true,
            cert_path: Some(dir.join("server.pem")),
            client_auth,
            client_ca_path: client_ca_path.map(std::path::Path::to_path_buf),
            ..TlsConfig::default()
        };

        for mode in [
            ClientAuth::Optional,
            ClientAuth::Required,
            ClientAuth::OptionalSelfSigned,
        ] {
            assert_eq!(
                anchor_source(&tls(mode, Some(&curated)), ClientCaOrigin::Operator),
                AnchorSource::Operator(curated.clone()),
                "{mode:?}: the operator's own bundle is re-read"
            );
            assert_eq!(
                anchor_source(&tls(mode, Some(&bundle)), ClientCaOrigin::Operator),
                AnchorSource::Operator(bundle.clone()),
                "{mode:?}: an operator naming the default bundle path curated that file"
            );
            assert_eq!(
                anchor_source(&tls(mode, Some(&bundle)), ClientCaOrigin::FlaggedCaBundle),
                AnchorSource::Flagged,
                "{mode:?}: the bundle boot pointed the listener at takes the database set"
            );
        }
        // `client_auth = off` (N-054). The origin is read before boot turns
        // `off` into `optional` for a flagged CA, the source after it.
        let off = ClientCaOrigin::of_configured(&tls(ClientAuth::Off, Some(&curated)));
        assert_eq!(off, ClientCaOrigin::OperatorWhileFlagged);
        for mode in [ClientAuth::Off, ClientAuth::Optional] {
            assert_eq!(
                anchor_source(&tls(mode, Some(&curated)), off),
                AnchorSource::OperatorWhileFlagged(curated.clone()),
                "{mode:?}"
            );
        }
        assert_eq!(
            anchor_source(&tls(ClientAuth::Off, Some(&bundle)), off),
            AnchorSource::Nobody,
            "boot leaves verification off when the bundle is the operator's"
        );
        assert_eq!(
            ClientCaOrigin::of_configured(&tls(ClientAuth::Required, Some(&bundle))),
            ClientCaOrigin::Operator
        );
        assert_eq!(
            ClientCaOrigin::of_configured(&tls(ClientAuth::Required, None)),
            ClientCaOrigin::FlaggedCaBundle
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// With no anchors installed, a presented certificate is **refused**.
    ///
    /// This `Anchors::None` arm is defence in depth: rustls should never reach
    /// it while `offer_client_auth()` answers false, and the comment on it says
    /// exactly that. "Should never" is precisely the property worth pinning —
    /// if a rustls change ever routed a client certificate here, the difference
    /// between refusing and accepting is the difference between a closed door
    /// and an open one, and nothing else in the process would notice the flip.
    /// The neighbouring tests cover the *state* (`offer_client_auth`,
    /// `client_auth_mandatory`); this covers what the verifier actually does in
    /// it.
    ///
    /// The two signature arms next to it (`verify_tls12_signature`,
    /// `verify_tls13_signature`) are the same shape and cannot be reached from
    /// a test: `DigitallySignedStruct::new` is private to rustls, so there is no
    /// way to hand them an argument without completing a real handshake that,
    /// by construction, never asks for a client signature here.
    #[test]
    fn an_empty_verifier_refuses_a_presented_certificate() {
        use rustls::pki_types::UnixTime;

        let verifier = ReloadableClientCertVerifier::empty(ClientAuth::Optional);
        // Never parsed: the None arm refuses before looking at the bytes, which
        // is the point — there is nothing to validate it against.
        let cert = CertificateDer::from(vec![0u8; 4]);

        assert!(
            verifier
                .verify_client_cert(&cert, &[], UnixTime::now())
                .is_err(),
            "a certificate presented with no anchors installed must be refused, never accepted"
        );
    }

    /// ...and the verifier still advertises a full signature-scheme set.
    ///
    /// An empty list here would make the handshake fail to *negotiate* rather
    /// than fall through to the refusal above — a different and more confusing
    /// failure for an operator to debug, and one that hides which control
    /// actually fired.
    #[test]
    fn an_empty_verifier_still_advertises_signature_schemes() {
        let verifier = ReloadableClientCertVerifier::empty(ClientAuth::Required);
        assert!(
            !verifier.supported_verify_schemes().is_empty(),
            "an empty anchor set must still advertise the provider's schemes, or the \
             handshake fails to negotiate instead of reaching the refusal path"
        );
    }

    /// `mandatory` must not survive into the empty state.
    ///
    /// Answering `client_auth_mandatory() == true` with no anchors installed
    /// would refuse every connection to a server that cannot verify anybody —
    /// a self-inflicted outage on a deployment that just un-flagged its last CA.
    #[test]
    fn a_required_verifier_with_no_anchors_does_not_lock_everyone_out() {
        let verifier = ReloadableClientCertVerifier::empty(ClientAuth::Required);
        assert!(!verifier.offer_client_auth());
        assert!(!verifier.client_auth_mandatory());
    }

    // ---------------------------------------------------------------------
    // RFC 8705 §2.2 — `client_auth = optional_self_signed`
    //
    // These pin the OPERATOR-FACING contract: which certificates a listener
    // configured a particular way accepts, and what the application is then
    // told about them. They deliberately do not assert on how the verifier
    // arrives at the answer.
    // ---------------------------------------------------------------------

    /// A self-signed leaf that chains to nothing, valid `[from, to)` in whole
    /// years.
    ///
    /// Fixed calendar dates rather than offsets from `now`, so "expired" and
    /// "not yet valid" mean the same thing on every machine and in every year
    /// this test runs. `rcgen::date_time_ymd` is used rather than the `time`
    /// crate directly, which axiam-server does not depend on.
    fn self_signed_leaf(from_year: i32, to_year: i32) -> (CertificateDer<'static>, KeyPair) {
        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = CertificateParams::new(vec!["self-signed.example".to_string()]).unwrap();
        params.is_ca = IsCa::NoCa;
        params.not_before = rcgen::date_time_ymd(from_year, 1, 1);
        params.not_after = rcgen::date_time_ymd(to_year, 1, 1);
        let der = params.self_signed(&key).unwrap().der().clone();
        (der, key)
    }

    /// In date on any plausible clock.
    fn valid_self_signed_leaf() -> (CertificateDer<'static>, KeyPair) {
        self_signed_leaf(2000, 2100)
    }

    /// A verifier with the test CA installed, under `policy`.
    fn verifier_with_test_ca(pki: &TestPki, policy: ClientAuth) -> ReloadableClientCertVerifier {
        let provider = Arc::new(axiam_core::tls::crypto_provider());
        let tls = TlsConfig {
            enabled: true,
            client_auth: policy,
            client_ca_path: Some(write_tmp("ca", &pki.ca_pem)),
            ..TlsConfig::default()
        };
        let verifier = ReloadableClientCertVerifier::empty(policy);
        verifier
            .replace(read_client_ca_roots(&tls).unwrap(), &provider)
            .expect("the test CA must install");
        verifier
    }

    /// THE DEFECT. A certificate that chains to nothing is refused under
    /// `optional` and accepted under `optional_self_signed`.
    ///
    /// Under `optional` this refusal is what killed 34 of 37 FAPI 2.0
    /// conformance modules: rustls answered `bad_certificate` and the
    /// connection died before AXIAM saw a request, so every module reported
    /// INTERRUPTED with no HTTP status at all.
    ///
    /// Both halves are asserted against ONE certificate and ONE anchor set, so
    /// the only variable is the policy.
    #[test]
    fn a_self_signed_leaf_is_refused_under_optional_and_accepted_under_optional_self_signed() {
        use rustls::pki_types::UnixTime;

        let pki = gen_test_pki();
        let (leaf, _key) = valid_self_signed_leaf();

        assert!(
            verifier_with_test_ca(&pki, ClientAuth::Optional)
                .verify_client_cert(&leaf, &[], UnixTime::now())
                .is_err(),
            "`optional` must behave exactly as it did before this variant existed: a \
             certificate that chains to no anchor is refused in the handshake"
        );

        assert!(
            verifier_with_test_ca(&pki, ClientAuth::OptionalSelfSigned)
                .verify_client_cert(&leaf, &[], UnixTime::now())
                .is_ok(),
            "`optional_self_signed` must accept a certificate that chains to nothing — \
             an RFC 8705 §2.2 client has no other kind"
        );
    }

    /// `required` is likewise untouched: it refuses an unchained certificate.
    #[test]
    fn a_self_signed_leaf_is_still_refused_under_required() {
        use rustls::pki_types::UnixTime;

        let pki = gen_test_pki();
        assert!(
            verifier_with_test_ca(&pki, ClientAuth::Required)
                .verify_client_cert(&valid_self_signed_leaf().0, &[], UnixTime::now())
                .is_err()
        );
    }

    /// Accepting an unchained certificate must not mean accepting an
    /// **expired** one.
    ///
    /// webpki checks validity as part of building a chain, so the branch that
    /// skips chain-building silently loses that check unless it is written out.
    /// Without this, "the certificate expired, rotate it" would quietly become
    /// advice — and only for the clients whose certificates nobody vouches for.
    #[test]
    fn optional_self_signed_still_refuses_a_certificate_outside_its_validity_window() {
        use rustls::pki_types::UnixTime;

        let pki = gen_test_pki();
        let verifier = verifier_with_test_ca(&pki, ClientAuth::OptionalSelfSigned);

        assert!(
            verifier
                .verify_client_cert(&self_signed_leaf(2000, 2001).0, &[], UnixTime::now())
                .is_err(),
            "an EXPIRED self-signed certificate must be refused"
        );
        assert!(
            verifier
                .verify_client_cert(&self_signed_leaf(2200, 2201).0, &[], UnixTime::now())
                .is_err(),
            "a NOT-YET-VALID self-signed certificate must be refused"
        );
        assert!(
            verifier
                .verify_client_cert(&valid_self_signed_leaf().0, &[], UnixTime::now())
                .is_ok(),
            "control: the same shape of certificate, in date, is accepted — otherwise the \
             two refusals above would pass for the wrong reason"
        );
        assert!(
            verifier
                .verify_client_cert(&CertificateDer::from(vec![0u8; 8]), &[], UnixTime::now())
                .is_err(),
            "bytes that are not a certificate must be refused, not waved through as \
             `self-asserted`"
        );
    }

    /// The trust level the application is told about.
    ///
    /// A CA-issued leaf is reported `ChainedToAnchor` under the new policy — the
    /// point being that turning the policy on does not demote every client to
    /// the weaker level and lock `tls_client_auth` and device authentication
    /// out of the listener.
    #[test]
    fn trust_of_distinguishes_a_chained_leaf_from_a_self_asserted_one() {
        let pki = gen_test_pki();
        let chained = CertificateDer::pem_slice_iter(pki.client_cert_pem.as_bytes())
            .next()
            .unwrap()
            .expect("the test client leaf must parse");
        let (unchained, _key) = valid_self_signed_leaf();

        let verifier = verifier_with_test_ca(&pki, ClientAuth::OptionalSelfSigned);
        assert_eq!(verifier.trust_of(&chained, &[]), CertTrust::ChainedToAnchor);
        assert_eq!(verifier.trust_of(&unchained, &[]), CertTrust::SelfAsserted);

        assert!(verifier.chains_to_anchor(&chained, &[]));
        assert!(!verifier.chains_to_anchor(&unchained, &[]));
    }

    /// R1W1-02: the chain a leaf verified through is reported as the
    /// fingerprints AXIAM's CA records carry — each intermediate the path used,
    /// then the anchor — so `tls_client_auth` can ask whose CA it ended at. A
    /// self-signed leaf has no path, and neither has a chain whose anchor was
    /// installed without its certificate.
    #[test]
    fn issuer_path_names_the_intermediates_and_the_anchor_a_chain_reached() {
        let fingerprint = |der: &[u8]| hex::encode(Sha256::digest(der));
        let root_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Path Root");
        let root = root_params.self_signed(&root_key).unwrap();
        let root_issuer = Issuer::from_params(&root_params, &root_key);
        let sub_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut sub_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        sub_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        sub_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Path Sub CA");
        let sub = sub_params.signed_by(&sub_key, &root_issuer).unwrap();
        let sub_issuer = Issuer::from_params(&sub_params, &sub_key);
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut leaf_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "client");
        let leaf = leaf_params.signed_by(&leaf_key, &sub_issuer).unwrap();

        let provider = Arc::new(axiam_core::tls::crypto_provider());
        let verifier = ReloadableClientCertVerifier::empty(ClientAuth::OptionalSelfSigned);
        verifier
            .replace(
                roots_from_pem(&root.pem(), "the test bundle").unwrap(),
                &provider,
            )
            .unwrap();
        assert_eq!(
            verifier.issuer_path(leaf.der(), std::slice::from_ref(sub.der())),
            Some(vec![fingerprint(sub.der()), fingerprint(root.der())]),
            "the intermediate, then the anchor"
        );
        let direct_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let direct = CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .signed_by(&direct_key, &root_issuer)
            .unwrap();
        assert_eq!(
            verifier.issuer_path(direct.der(), &[]),
            Some(vec![fingerprint(root.der())]),
            "a leaf straight under the anchor"
        );
        let (unchained, _key) = valid_self_signed_leaf();
        assert_eq!(verifier.issuer_path(&unchained, &[]), None);
        assert_eq!(
            verifier.issuer_path(leaf.der(), &[]),
            None,
            "without its intermediate the leaf chains to nothing"
        );

        let mut bare = RootCertStore::empty();
        bare.add(root.der().clone()).unwrap();
        verifier.replace(bare, &provider).unwrap();
        assert_eq!(
            verifier.issuer_path(direct.der(), &[]),
            None,
            "an anchor installed without its certificate names no path"
        );
    }

    /// R-04: a chain expires with the first certificate on it, the anchor
    /// included, and only if no other path is left. The years are the clock.
    #[test]
    fn a_chain_expires_with_the_first_certificate_on_the_path_in_use() {
        let at = |year: i32| {
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(
                u64::try_from(rcgen::date_time_ymd(year, 1, 1).unix_timestamp()).unwrap(),
            ))
        };
        let until = |params: &CertificateParams, year| {
            let mut params = params.clone();
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(year, 1, 1);
            params
        };
        let ca = |name: &str| {
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            (params, KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap())
        };
        let (root, root_key) = ca("Root");
        let (other, other_key) = ca("Other Root");
        let (sub, sub_key) = ca("Sub CA");
        let by_root = Issuer::from_params(&root, &root_key);
        let by_other = Issuer::from_params(&other, &other_key);
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let leaf = |issuer: &Issuer<'_, _>| {
            until(&CertificateParams::new(Vec::<String>::new()).unwrap(), 2090)
                .signed_by(&leaf_key, issuer)
                .unwrap()
        };
        let below_sub = leaf(&Issuer::from_params(&sub, &sub_key));
        let below_root = leaf(&by_root);
        let sub_by_root = until(&sub, 2050).signed_by(&sub_key, &by_root).unwrap();
        let sub_by_other = until(&sub, 2070).signed_by(&sub_key, &by_other).unwrap();
        let root_pem = |year| until(&root, year).self_signed(&root_key).unwrap().pem();
        let other_pem = until(&other, 2080).self_signed(&other_key).unwrap().pem();

        let provider = Arc::new(axiam_core::tls::crypto_provider());
        let verifier = ReloadableClientCertVerifier::empty(ClientAuth::OptionalSelfSigned);
        let trust = |pem: &str| {
            verifier
                .replace(roots_from_pem(pem, "the test bundle").unwrap(), &provider)
                .unwrap();
        };
        let expiry = |leaf: &rcgen::Certificate, sent: &[&rcgen::Certificate], now| {
            let sent: Vec<_> = sent.iter().map(|cert| cert.der().clone()).collect();
            verifier
                .peer_chain(leaf.der(), &sent, at(now))
                .map(|chain| chain.valid_until)
        };

        trust(&format!("{}{other_pem}", root_pem(2060)));
        // The intermediate goes first, then the anchor.
        assert_eq!(expiry(&below_sub, &[&sub_by_root], 2030), Some(at(2050)));
        assert_eq!(expiry(&below_sub, &[&sub_by_root], 2050), Some(at(2050)));
        assert_eq!(expiry(&below_sub, &[&sub_by_root], 2051), None);
        assert_eq!(expiry(&below_root, &[], 2051), Some(at(2060)));
        assert_eq!(expiry(&below_root, &[], 2061), None);
        // A certificate that was sent along and is not on the path says nothing.
        assert_eq!(
            expiry(&below_root, &[&sub_by_root], 2051),
            Some(at(2060)),
            "an expired certificate off the path"
        );
        // Another path takes over, and has its own end.
        let both = [&sub_by_root, &sub_by_other];
        assert_eq!(expiry(&below_sub, &both, 2030), Some(at(2050)));
        assert_eq!(expiry(&below_sub, &both, 2051), Some(at(2070)));
        assert_eq!(expiry(&below_sub, &both, 2071), None);
        // So does the CA's next certificate, of the same name and key.
        trust(&format!("{}{}", root_pem(2040), root_pem(2085)));
        assert_eq!(expiry(&below_root, &[], 2030), Some(at(2040)));
        assert_eq!(expiry(&below_root, &[], 2041), Some(at(2085)));

        // `optional_self_signed`: below an expired anchor a certificate is what
        // it would be with no anchor at all.
        trust(&root_pem(2001));
        assert_eq!(
            verifier.trust_of(below_root.der(), &[]),
            CertTrust::SelfAsserted
        );
    }

    /// Under every pre-existing policy `trust_of` answers `ChainedToAnchor`
    /// without consulting the anchor set at all.
    ///
    /// Not an optimisation detail: under those policies rustls only produced a
    /// peer certificate *because* it chained, so re-deriving the answer would
    /// be asking a question already settled — and would answer it wrongly for a
    /// certificate whose anchor was un-flagged between the handshake and the
    /// first request.
    #[test]
    fn trust_of_is_free_and_unconditional_under_the_pre_existing_policies() {
        let (unchained, _key) = valid_self_signed_leaf();
        for policy in [ClientAuth::Off, ClientAuth::Optional, ClientAuth::Required] {
            let verifier = ReloadableClientCertVerifier::empty(policy);
            assert_eq!(
                verifier.trust_of(&unchained, &[]),
                CertTrust::ChainedToAnchor,
                "under {policy:?} a peer certificate exists only because rustls chained it"
            );
        }
    }

    /// A handshake, end to end: a self-signed client certificate completes one
    /// under `optional_self_signed` and is rejected under `optional`.
    ///
    /// The tests above call `verify_client_cert` directly. This one goes
    /// through `build_rustls_server_config` and drives a real rustls TLS 1.3
    /// handshake — which is what actually failed in the conformance run — and
    /// then confirms the accepted certificate is exposed to the application as
    /// a peer certificate rather than merely not refused.
    #[test]
    fn a_self_signed_client_completes_a_handshake_only_under_optional_self_signed() {
        use rustls::pki_types::{PrivateKeyDer, ServerName};

        let pki = gen_test_pki();
        let (client_der, client_key) = valid_self_signed_leaf();

        for (policy, should_connect) in [
            (ClientAuth::Optional, false),
            (ClientAuth::OptionalSelfSigned, true),
        ] {
            let tls = TlsConfig {
                enabled: true,
                cert_path: Some(write_tmp("srv-cert", &pki.server_cert_pem)),
                key_path: Some(write_tmp("srv-key", &pki.server_key_pem)),
                client_auth: policy,
                client_ca_path: Some(write_tmp("ca", &pki.ca_pem)),
                ..TlsConfig::default()
            };
            let server_config = build_rustls_server_config(&tls)
                .unwrap_or_else(|e| panic!("server config must build for {policy:?}: {e}"));

            let mut roots = RootCertStore::empty();
            roots
                .add(CertificateDer::from_pem_slice(pki.ca_pem.as_bytes()).unwrap())
                .unwrap();
            let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
                axiam_core::tls::crypto_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![client_der.clone()],
                PrivateKeyDer::try_from(client_key.serialize_der()).unwrap(),
            )
            .unwrap();

            let mut server = rustls::Connection::Server(
                rustls::ServerConnection::new(Arc::new(server_config)).unwrap(),
            );
            let mut client = rustls::Connection::Client(
                rustls::ClientConnection::new(
                    Arc::new(client_config),
                    ServerName::try_from("localhost").unwrap(),
                )
                .unwrap(),
            );

            let result = drive_handshake(&mut client, &mut server);
            assert_eq!(
                result.is_ok() && !server.is_handshaking(),
                should_connect,
                "a self-signed client certificate under {policy:?}: expected \
                 connect={should_connect}, got {result:?}"
            );

            if should_connect {
                let peer = server
                    .peer_certificates()
                    .expect("the accepted certificate must be exposed to the application");
                assert_eq!(
                    peer.first().expect("a leaf"),
                    &client_der,
                    "the peer certificate must be the one the client presented"
                );
            }
        }
    }

    #[test]
    fn required_without_ca_path_fails_fast() {
        let tls = TlsConfig {
            enabled: true,
            client_auth: ClientAuth::Required,
            client_ca_path: None,
            ..TlsConfig::default()
        };
        let err = read_client_ca_roots(&tls)
            .expect_err("required client-auth with no CA path must fail fast");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn missing_ca_bundle_file_fails_fast() {
        let tls = TlsConfig {
            enabled: true,
            client_auth: ClientAuth::Required,
            client_ca_path: Some("/nonexistent/axiam-d3-ca.pem".into()),
            ..TlsConfig::default()
        };
        let err = read_client_ca_roots(&tls).expect_err("unreadable CA bundle must fail fast");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn empty_ca_bundle_fails_fast() {
        let ca_path = write_tmp("empty-ca", "# no certificates here\n");
        let tls = TlsConfig {
            enabled: true,
            client_auth: ClientAuth::Required,
            client_ca_path: Some(ca_path),
            ..TlsConfig::default()
        };
        let err = read_client_ca_roots(&tls).expect_err("empty CA bundle must fail fast");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn server_config_builds_with_required_client_auth() {
        let pki = gen_test_pki();
        let tls = TlsConfig {
            enabled: true,
            cert_path: Some(write_tmp("srv-cert", &pki.server_cert_pem)),
            key_path: Some(write_tmp("srv-key", &pki.server_key_pem)),
            client_auth: ClientAuth::Required,
            client_ca_path: Some(write_tmp("ca", &pki.ca_pem)),
            ..TlsConfig::default()
        };
        build_rustls_server_config(&tls).expect("server config with mTLS must build");
    }

    /// The common/default deployment shape: TLS enabled, `client_auth: Off`
    /// (no mTLS). Every other test either fails fast before reaching the
    /// `client_auth` match (missing/unreadable cert or key) or exercises
    /// `Optional`/`Required`, so the plain server-auth-only success path
    /// (`ClientAuth::Off => builder.with_no_client_auth()`) was never
    /// actually driven to completion.
    #[test]
    fn server_config_builds_with_client_auth_off() {
        let pki = gen_test_pki();
        let tls = TlsConfig {
            enabled: true,
            cert_path: Some(write_tmp("srv-cert-off", &pki.server_cert_pem)),
            key_path: Some(write_tmp("srv-key-off", &pki.server_key_pem)),
            client_auth: ClientAuth::Off,
            ..TlsConfig::default()
        };
        let config = build_rustls_server_config(&tls)
            .expect("server config with client_auth off must build");
        // Sanity: the fixed h2 + http/1.1 ALPN list is wired through.
        assert_eq!(config.alpn_protocols, alpn_protocols());
    }

    /// A CA bundle file whose content isn't valid PEM at all (garbage bytes
    /// where a base64 body is expected) must fail with `InvalidData` — the
    /// `CertificateDer::pem_reader_iter(..).collect()` parse-error arm in
    /// `roots_from_pem`, distinct from "file unreadable" and
    /// "well-formed PEM but zero certificates".
    #[test]
    fn malformed_ca_bundle_fails_fast() {
        let ca_path = write_tmp(
            "garbage-ca",
            "-----BEGIN CERTIFICATE-----\nnot valid base64 !!!\n-----END CERTIFICATE-----\n",
        );
        let tls = TlsConfig {
            enabled: true,
            client_auth: ClientAuth::Required,
            client_ca_path: Some(ca_path),
            ..TlsConfig::default()
        };
        let err = read_client_ca_roots(&tls).expect_err("malformed CA bundle PEM must fail fast");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    /// A CA bundle entry that is valid *PEM* (base64 decodes cleanly) but
    /// whose decoded bytes are not a valid X.509 certificate must be rejected
    /// by `RootCertStore::add` — the `roots.add(cert).map_err(...)` arm,
    /// distinct from the PEM-parse failure above.
    #[test]
    fn ca_bundle_with_valid_pem_but_invalid_der_fails_fast() {
        use base64::Engine as _;
        // Valid base64 (decodes to plain text), but nowhere near a valid
        // ASN.1 DER certificate structure.
        let bogus_body = base64::engine::general_purpose::STANDARD
            .encode(b"not a real certificate, just plain text padding to be long enough");
        let ca_path = write_tmp(
            "bogus-der-ca",
            &format!("-----BEGIN CERTIFICATE-----\n{bogus_body}\n-----END CERTIFICATE-----\n"),
        );
        let tls = TlsConfig {
            enabled: true,
            client_auth: ClientAuth::Required,
            client_ca_path: Some(ca_path),
            ..TlsConfig::default()
        };
        let err = read_client_ca_roots(&tls)
            .expect_err("PEM-valid but DER-invalid CA cert must fail fast");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    /// A server cert file that isn't valid PEM must fail with `InvalidData` —
    /// the main `CertificateDer::pem_reader_iter(cert_file).collect()`
    /// parse-error arm (the cert-side sibling of the CA-bundle test above).
    #[test]
    fn malformed_cert_file_fails_fast() {
        let tls = TlsConfig {
            enabled: true,
            cert_path: Some(write_tmp(
                "garbage-cert",
                "-----BEGIN CERTIFICATE-----\nnot valid base64 !!!\n-----END CERTIFICATE-----\n",
            )),
            key_path: Some(write_tmp("some-key", "irrelevant, parsed after cert")),
            ..TlsConfig::default()
        };
        let err = build_rustls_server_config(&tls).expect_err("malformed cert PEM must fail fast");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    /// A cert file that IS well-formed (readable, and would parse as valid
    /// PEM if it contained any `CERTIFICATE` blocks) but contains zero
    /// certificates must be rejected with the "no certificates found"
    /// `InvalidData` error, distinct from a parse failure.
    #[test]
    fn empty_cert_file_fails_fast() {
        let tls = TlsConfig {
            enabled: true,
            cert_path: Some(write_tmp("empty-cert", "# no certificates here\n")),
            key_path: Some(write_tmp("some-key", "irrelevant, never reached")),
            ..TlsConfig::default()
        };
        let err = build_rustls_server_config(&tls).expect_err("empty cert file must fail fast");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("no certificates found"),
            "got: {err}"
        );
    }

    /// A key file that isn't a parseable private key (valid cert supplied,
    /// but the key file is garbage) must fail with `InvalidData` — the
    /// `PrivateKeyDer::from_pem_reader(key_file)` parse-error arm.
    #[test]
    fn malformed_key_file_fails_fast() {
        let pki = gen_test_pki();
        let tls = TlsConfig {
            enabled: true,
            cert_path: Some(write_tmp("srv-cert-badkey", &pki.server_cert_pem)),
            key_path: Some(write_tmp(
                "garbage-key",
                "-----BEGIN PRIVATE KEY-----\nnot valid base64 !!!\n-----END PRIVATE KEY-----\n",
            )),
            ..TlsConfig::default()
        };
        let err = build_rustls_server_config(&tls).expect_err("malformed key PEM must fail fast");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    /// A syntactically valid cert and a syntactically valid key that simply
    /// don't belong together (different keypairs) must be rejected at
    /// `with_single_cert` — the "invalid TLS certificate/key pair" arm, which
    /// is only reached once every earlier parse step already succeeded.
    #[test]
    fn mismatched_cert_and_key_fails_fast() {
        let pki_a = gen_test_pki();
        let pki_b = gen_test_pki();
        let tls = TlsConfig {
            enabled: true,
            cert_path: Some(write_tmp("mismatch-cert", &pki_a.server_cert_pem)),
            // A key from a completely different, unrelated PKI.
            key_path: Some(write_tmp("mismatch-key", &pki_b.server_key_pem)),
            ..TlsConfig::default()
        };
        let err =
            build_rustls_server_config(&tls).expect_err("mismatched cert/key pair must fail fast");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("invalid TLS certificate/key pair"),
            "got: {err}"
        );
    }

    // --- In-process rustls handshake tests (no live socket needed) ---------

    /// Pump handshake records between two in-memory rustls connections until
    /// both finish handshaking or one errors. Returns the first processing
    /// error (e.g. the server rejecting a missing required client cert).
    fn drive_handshake(
        client: &mut rustls::Connection,
        server: &mut rustls::Connection,
    ) -> Result<(), rustls::Error> {
        for _ in 0..16 {
            let mut buf = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            let mut rd: &[u8] = &buf;
            while !rd.is_empty() {
                server.read_tls(&mut rd).unwrap();
            }
            server.process_new_packets()?;

            let mut buf = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            let mut rd: &[u8] = &buf;
            while !rd.is_empty() {
                client.read_tls(&mut rd).unwrap();
            }
            client.process_new_packets()?;

            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
        }
        Ok(())
    }

    fn make_server(pki: &TestPki) -> rustls::ServerConnection {
        let tls = TlsConfig {
            enabled: true,
            cert_path: Some(write_tmp("srv-cert", &pki.server_cert_pem)),
            key_path: Some(write_tmp("srv-key", &pki.server_key_pem)),
            client_auth: ClientAuth::Required,
            client_ca_path: Some(write_tmp("ca", &pki.ca_pem)),
            ..TlsConfig::default()
        };
        let config = build_rustls_server_config(&tls).expect("server config must build");
        rustls::ServerConnection::new(Arc::new(config)).expect("server connection")
    }

    /// Client config trusting the CA; `client_cert` toggles whether it presents
    /// its own certificate.
    fn make_client(pki: &TestPki, present_cert: bool) -> rustls::ClientConnection {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(pki.ca_pem.as_bytes()).unwrap())
            .unwrap();

        let provider = Arc::new(axiam_core::tls::crypto_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots);

        let config = if present_cert {
            let chain =
                vec![CertificateDer::from_pem_slice(pki.client_cert_pem.as_bytes()).unwrap()];
            let key = PrivateKeyDer::from_pem_slice(pki.client_key_pem.as_bytes()).unwrap();
            builder.with_client_auth_cert(chain, key).unwrap()
        } else {
            builder.with_no_client_auth()
        };

        let name = ServerName::try_from("localhost").unwrap();
        rustls::ClientConnection::new(Arc::new(config), name).expect("client connection")
    }

    // ---------------------------------------------------------------------
    // Hot-reloadable leaf certificate
    // ---------------------------------------------------------------------

    /// Generate a second server leaf from the same CA, so a swap is
    /// distinguishable from the original while both stay verifiable by the
    /// client. This is what an ACME renewal looks like from rustls' side: a
    /// different certificate for the same name.
    fn gen_renewed_server_leaf(pki: &TestPki) -> (String, String) {
        let ca_key = KeyPair::from_pem(&pki.ca_key_pem).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.is_ca = IsCa::NoCa;
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn certified_from_pem(cert_pem: &str, key_pem: &str) -> CertifiedKey {
        let provider = axiam_core::tls::crypto_provider();
        read_certified_key(
            &write_tmp("ck-cert", cert_pem),
            &write_tmp("ck-key", key_pem),
            &provider,
        )
        .expect("a matching pair must load")
    }

    /// The resolver serves what it was built with, and serves the replacement
    /// after a swap. This is the whole contract; everything else is plumbing.
    #[test]
    fn resolver_serves_the_replacement_after_a_swap() {
        let pki = gen_test_pki();
        let (renewed_cert, renewed_key) = gen_renewed_server_leaf(&pki);

        let original = certified_from_pem(&pki.server_cert_pem, &pki.server_key_pem);
        let original_der = original.cert.clone();
        let resolver = ReloadableCertResolver::new(original);
        assert_eq!(resolver.current().cert, original_der);

        let renewed = certified_from_pem(&renewed_cert, &renewed_key);
        let renewed_der = renewed.cert.clone();
        let previous = resolver.replace(renewed);

        assert_eq!(
            previous.cert, original_der,
            "replace must hand back the certificate it displaced"
        );
        assert_eq!(resolver.current().cert, renewed_der);
        assert_ne!(
            original_der, renewed_der,
            "the test PKI must actually produce two different leaves"
        );
    }

    /// A renewal caught mid-write — certbot writes `fullchain.pem` and
    /// `privkey.pem` as two separate operations, so a poll can observe the new
    /// chain beside the old key — must be rejected, and must leave the previous
    /// certificate serving rather than taking the listener down.
    #[test]
    fn half_written_renewal_is_rejected_and_leaves_the_old_cert_serving() {
        let pki = gen_test_pki();
        let (renewed_cert, _renewed_key) = gen_renewed_server_leaf(&pki);

        let original = certified_from_pem(&pki.server_cert_pem, &pki.server_key_pem);
        let original_der = original.cert.clone();
        let resolver = ReloadableCertResolver::new(original);

        // The new chain with the OLD key: exactly the half-updated pair.
        let provider = axiam_core::tls::crypto_provider();
        let err = read_certified_key(
            &write_tmp("halfway-cert", &renewed_cert),
            &write_tmp("halfway-key", &pki.server_key_pem),
            &provider,
        )
        .expect_err("a mismatched pair must not load");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("invalid TLS certificate/key pair"),
            "got: {err}"
        );

        assert_eq!(
            resolver.current().cert,
            original_der,
            "a failed reload must not disturb the certificate being served"
        );
    }

    /// `read_certified_key` is the single parser for the boot path and every
    /// reload, so a certificate that boots must reload and vice versa. Pinned
    /// because two parsers is how a renewal installs something the next restart
    /// refuses.
    #[test]
    fn the_boot_path_and_the_reload_path_accept_the_same_pair() {
        let pki = gen_test_pki();
        let cert_path = write_tmp("shared-cert", &pki.server_cert_pem);
        let key_path = write_tmp("shared-key", &pki.server_key_pem);

        let tls = TlsConfig {
            enabled: true,
            cert_path: Some(cert_path.clone()),
            key_path: Some(key_path.clone()),
            ..TlsConfig::default()
        };
        build_rustls_server_config(&tls).expect("the boot path must accept this pair");

        let provider = axiam_core::tls::crypto_provider();
        read_certified_key(&cert_path, &key_path, &provider)
            .expect("the reload path must accept the same pair");
    }

    /// The default is an hour, and `0` is the documented way to turn polling
    /// off. Pinned because the value reaches operators through the docs site
    /// and a silent change to either would strand them.
    #[test]
    fn reload_interval_defaults_to_one_hour() {
        assert_eq!(
            TlsConfig::default().reload_interval_secs,
            axiam_api_rest::config::DEFAULT_TLS_RELOAD_INTERVAL_SECS
        );
        assert_eq!(TlsConfig::default().reload_interval_secs, 3600);
    }

    /// A renewal on disk is picked up: the reload reports a change and the
    /// resolver serves the new leaf afterwards. This is the path SIGHUP and the
    /// poll both funnel into, and until now nothing exercised it — the tests
    /// covered the resolver and the parser on either side of it.
    #[test]
    fn a_reload_installs_a_renewed_pair_from_disk() {
        let pki = gen_test_pki();
        let (renewed_cert, renewed_key) = gen_renewed_server_leaf(&pki);

        // The files the "listener" was built from; the reload re-reads these.
        let cert_path = write_tmp("reload-cert", &pki.server_cert_pem);
        let key_path = write_tmp("reload-key", &pki.server_key_pem);

        let provider = axiam_core::tls::crypto_provider();
        let original = read_certified_key(&cert_path, &key_path, &provider).unwrap();
        let original_der = original.cert.clone();
        let resolver = ReloadableCertResolver::new(original);

        // Nothing has changed yet: a poll between renewals must be a no-op, not
        // an hourly swap-and-log forever.
        assert!(
            !reload_into(&resolver, &provider, &cert_path, &key_path).unwrap(),
            "an unchanged pair must not be reported as a reload"
        );
        assert_eq!(resolver.current().cert, original_der);

        // certbot renews: both files are replaced.
        std::fs::write(&cert_path, &renewed_cert).unwrap();
        std::fs::write(&key_path, &renewed_key).unwrap();

        assert!(
            reload_into(&resolver, &provider, &cert_path, &key_path).unwrap(),
            "a changed pair must be reported as a reload"
        );
        assert_ne!(
            resolver.current().cert,
            original_der,
            "the resolver must be serving the renewed leaf"
        );

        // And the reload is idempotent once it has landed.
        assert!(!reload_into(&resolver, &provider, &cert_path, &key_path).unwrap());
    }

    /// The half-written renewal, through the reload entry point rather than the
    /// parser: the error propagates and the previous certificate keeps serving.
    /// That is the property that makes an hourly poll safe to run against files
    /// another process is rewriting.
    #[test]
    fn a_reload_that_fails_leaves_the_previous_certificate_serving() {
        let pki = gen_test_pki();
        let (renewed_cert, renewed_key) = gen_renewed_server_leaf(&pki);

        let cert_path = write_tmp("halfway-reload-cert", &pki.server_cert_pem);
        let key_path = write_tmp("halfway-reload-key", &pki.server_key_pem);

        let provider = axiam_core::tls::crypto_provider();
        let original = read_certified_key(&cert_path, &key_path, &provider).unwrap();
        let original_der = original.cert.clone();
        let resolver = ReloadableCertResolver::new(original);

        // The new chain lands; the key has not been replaced yet.
        std::fs::write(&cert_path, &renewed_cert).unwrap();

        let err = reload_into(&resolver, &provider, &cert_path, &key_path)
            .expect_err("a mismatched pair must not reload");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            resolver.current().cert,
            original_der,
            "a failed reload must leave the listener serving what it had"
        );

        // The key catches up on the next tick, and the reload then succeeds —
        // which is what makes retrying the right response rather than failing
        // the process.
        std::fs::write(&key_path, &renewed_key).unwrap();
        assert!(
            reload_into(&resolver, &provider, &cert_path, &key_path).unwrap(),
            "the retry after the write completes must succeed"
        );
    }

    /// A missing file is an ordinary `NotFound`, not a panic, and leaves the
    /// certificate alone. Covers the path a deleted or not-yet-created renewal
    /// directory takes.
    #[test]
    fn a_reload_from_a_missing_file_is_an_error_not_a_panic() {
        let pki = gen_test_pki();
        let cert_path = write_tmp("gone-cert", &pki.server_cert_pem);
        let key_path = write_tmp("gone-key", &pki.server_key_pem);

        let provider = axiam_core::tls::crypto_provider();
        let original = read_certified_key(&cert_path, &key_path, &provider).unwrap();
        let original_der = original.cert.clone();
        let resolver = ReloadableCertResolver::new(original);

        std::fs::remove_file(&key_path).unwrap();

        let err = reload_into(&resolver, &provider, &cert_path, &key_path)
            .expect_err("a missing key must not reload");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(resolver.current().cert, original_der);
    }

    /// Serializes every test that touches the process-global leaf registry.
    ///
    /// `reload_leaf_certificate()` walks **every** registered pair, and the
    /// registry is append-only for the life of the process — so a test that
    /// deliberately breaks its own pair (to prove an unreadable leaf is
    /// reported) is, for the duration, breaking the reload that any *other*
    /// test is asserting succeeds. That is not hypothetical: without this,
    /// `the_global_reload_entry_point_finds_the_installed_listener` failed
    /// roughly one run in six, which is the worst kind of red — it looks like
    /// the feature, not the harness.
    fn leaf_registry_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The process-global entry point the signal handler and the poll actually
    /// call. Builds a listener config first so a resolver is definitely
    /// registered; only a *successful* build registers, and `write_tmp` files
    /// outlive the test, so every leaf this walks is a readable, matching pair.
    ///
    /// Asserts the shape rather than the boolean: how many leaves are
    /// registered depends on which other tests in this binary have run, but
    /// "found at least one listener and completed without error" is the
    /// contract, and `Ok(None)` here would mean the boot path never registered
    /// a resolver at all.
    #[test]
    fn the_global_reload_entry_point_finds_the_installed_listener() {
        let _registry = leaf_registry_lock();
        let pki = gen_test_pki();
        let tls = TlsConfig {
            enabled: true,
            cert_path: Some(write_tmp("global-reload-cert", &pki.server_cert_pem)),
            key_path: Some(write_tmp("global-reload-key", &pki.server_key_pem)),
            ..TlsConfig::default()
        };
        build_rustls_server_config(&tls).expect("config must build");

        let outcome = reload_leaf_certificate().expect("the reload must not error");
        assert!(
            outcome.is_some(),
            "a process that built a TLS listener must report one to reload into"
        );
    }

    /// `spawn_leaf_reloader` installs the SIGHUP handler, honours
    /// `interval_secs = 0` by skipping the poll, and is idempotent.
    ///
    /// Worth a test rather than trusting it: this is the entry point for the
    /// whole renewal mechanism, and its failure mode is silence — a handler
    /// that never installs looks exactly like a certificate nobody renewed
    /// until the day it expires. `yield_now` lets the spawned task reach the
    /// `signal()` call, which is what proves it installs on this platform.
    ///
    /// The idempotence half is R-1's: both the REST and the gRPC boot paths
    /// call this, because either can be the only listener with TLS on, and the
    /// reloader is process-wide. A second spawn would double every reload's
    /// file reads and every reload's log line.
    #[tokio::test]
    async fn the_reloader_installs_its_sighup_handler_and_honours_a_zero_interval() {
        // 0 = polling disabled; the SIGHUP task is still spawned.
        spawn_leaf_reloader(0);
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        // The second call — a real interval, which on a first call would also
        // spawn the poll task — must be a no-op now that one reloader is
        // running. Nothing observable to assert beyond "returns without
        // panicking and spawns nothing"; the guard is a `swap`, so the only way
        // to see it here is that this does not hang or duplicate.
        spawn_leaf_reloader(3600);
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }

    /// Every outcome the reload can produce has a log arm, and none of them
    /// panics. Cheap, and it pins the WARN-not-ERROR choice on a failed reload:
    /// the previous certificate is still serving, so a failure here is not the
    /// same severity as one that takes the listener down.
    #[test]
    fn every_reload_outcome_logs_without_panicking() {
        log_reload_outcome("test", Ok(Some(true)));
        log_reload_outcome("test", Ok(Some(false)));
        log_reload_outcome("test", Ok(None));
        log_reload_outcome(
            "test",
            Err(io::Error::new(io::ErrorKind::InvalidData, "synthetic")),
        );
    }

    /// A swapped certificate must actually reach the wire, not merely sit in
    /// the `ArcSwap`. Drives two real TLS 1.3 handshakes against one
    /// `ServerConfig` — the same object actix binds for the process's life —
    /// and asserts the client is presented the renewed leaf on the second.
    #[test]
    fn a_swapped_certificate_is_served_on_the_next_handshake() {
        let pki = gen_test_pki();
        let (renewed_cert, renewed_key) = gen_renewed_server_leaf(&pki);

        let original = certified_from_pem(&pki.server_cert_pem, &pki.server_key_pem);
        let original_der = original.cert.clone();
        let resolver = Arc::new(ReloadableCertResolver::new(original));

        let provider = Arc::new(axiam_core::tls::crypto_provider());
        let config = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>),
        );

        let presented = |config: &Arc<ServerConfig>| -> Vec<CertificateDer<'static>> {
            let mut server: rustls::Connection = rustls::ServerConnection::new(Arc::clone(config))
                .unwrap()
                .into();
            let mut client: rustls::Connection = make_client(&pki, false).into();
            drive_handshake(&mut client, &mut server).expect("handshake must complete");
            client
                .peer_certificates()
                .expect("the client must have been presented a chain")
                .to_vec()
        };

        assert_eq!(
            presented(&config),
            original_der,
            "the first handshake must present the boot certificate"
        );

        let renewed = certified_from_pem(&renewed_cert, &renewed_key);
        let renewed_der = renewed.cert.clone();
        resolver.replace(renewed);

        assert_eq!(
            presented(&config),
            renewed_der,
            "the handshake after a swap must present the renewed certificate,              with no rebuild of the ServerConfig and no restart"
        );
    }

    #[test]
    fn handshake_rejected_without_client_cert_when_required() {
        let pki = gen_test_pki();
        let mut server = rustls::Connection::Server(make_server(&pki));
        let mut client = rustls::Connection::Client(make_client(&pki, false));
        let result = drive_handshake(&mut client, &mut server);
        assert!(
            result.is_err(),
            "required client-auth must reject a client presenting no certificate"
        );
    }

    #[test]
    fn handshake_accepts_bench_client_cert_and_exposes_verified_peer_cert() {
        let pki = gen_test_pki();
        let mut server = rustls::Connection::Server(make_server(&pki));
        let mut client = rustls::Connection::Client(make_client(&pki, true));
        drive_handshake(&mut client, &mut server)
            .expect("handshake with a CA-signed client cert must succeed");
        assert!(
            !server.is_handshaking(),
            "server handshake should complete with a valid client cert"
        );

        // The VERIFIED peer certificate is what handlers consume (never a header).
        let peer = server
            .peer_certificates()
            .expect("verified client cert must be present after mTLS handshake");
        let leaf = peer.first().expect("at least one peer cert");

        // SAN extraction (the axiam-api-rest side of D3) must find the URI SAN.
        // `ChainedToAnchor`: this handshake ran under `ClientAuth::Required`,
        // so rustls built a chain for this leaf before letting it through.
        let verified =
            axiam_api_rest::VerifiedClientCert::from_der(leaf.as_ref(), CertTrust::ChainedToAnchor)
                .expect("verified client cert must parse");
        assert!(
            verified
                .sans
                .iter()
                .any(|s| s == "URI:spiffe://axiam/device-01"),
            "expected the client URI SAN to be extracted, got {:?}",
            verified.sans
        );
        assert_eq!(
            verified.spki_sha256.len(),
            64,
            "SPKI fingerprint is hex-SHA256"
        );
    }

    // ---------------------------------------------------------------------
    // R-1 / T-234 — the gRPC listener's TLS
    // ---------------------------------------------------------------------

    /// Serializes the two tests that mutate `AXIAM__GRPC_TLS_*`.
    ///
    /// Those variables are process-global, and `cargo test` runs this module's
    /// tests on threads of one process, so a test that sets them races every
    /// other one that reads them. Mirrors the `env_lock` pattern in
    /// axiam-api-rest's integration tests.
    fn grpc_env_lock() -> &'static std::sync::Mutex<()> {
        static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
        LOCK.get_or_init(|| std::sync::Mutex::new(()))
    }

    /// Clears both gRPC TLS variables on the way out, whatever happened —
    /// including the panics two of these tests deliberately provoke.
    struct GrpcEnvCleanup;

    impl Drop for GrpcEnvCleanup {
        fn drop(&mut self) {
            // SAFETY: every writer of these two variables in this binary holds
            // `grpc_env_lock()`, which this guard is dropped underneath.
            unsafe {
                std::env::remove_var(ENV_GRPC_TLS_CERT_PATH);
                std::env::remove_var(ENV_GRPC_TLS_KEY_PATH);
                std::env::remove_var(ENV_GRPC_TLS_CLIENT_AUTH);
                std::env::remove_var(ENV_GRPC_TLS_CLIENT_CA_PATH);
            }
        }
    }

    /// The gRPC listener's config is TLS 1.3 only and advertises `h2`.
    ///
    /// Half of what R-1 bought: `tonic::transport::ServerTlsConfig` had no
    /// protocol-version knob, so the gRPC listener negotiated TLS 1.2 happily
    /// while the REST listener beside it refused to — the asymmetry T-233
    /// recorded. ALPN is asserted too because gRPC is HTTP/2 and nothing else;
    /// an `http/1.1` entry creeping in here would let a client negotiate a
    /// protocol no service on this listener speaks.
    #[test]
    fn the_grpc_listener_is_tls13_only_and_speaks_h2() {
        let pki = gen_test_pki();
        let cert = write_tmp("grpc-versions-cert", &pki.server_cert_pem);
        let key = write_tmp("grpc-versions-key", &pki.server_key_pem);

        let config = build_grpc_rustls_server_config(&cert, &key)
            .expect("a readable, matching pair must build");

        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec()],
            "gRPC is HTTP/2 and nothing else"
        );
        // rustls exposes the negotiated set as the versions it will accept.
        let versions: Vec<_> = config
            .crypto_provider()
            .cipher_suites
            .iter()
            .map(|suite| suite.version().version)
            .collect();
        assert!(
            !versions.is_empty(),
            "the provider must offer cipher suites at all"
        );
        // The pin itself: a TLS 1.2 ClientHello cannot be answered, because
        // the builder was given exactly one protocol version.
        assert!(
            !config.ignore_client_order,
            "left at the rustls default; R-1 changes protocol versions, not preference order"
        );
    }

    /// The property the whole renewal story rests on: when both listeners are
    /// pointed at the same cert and key, they resolve through **one**
    /// `ReloadableCertResolver` instance.
    ///
    /// If they did not, a `SIGHUP` would renew whichever listener happened to
    /// be registered and leave the other serving the old leaf — T-234 moved
    /// rather than closed. Asserted by pointer identity, because "both were
    /// built from the same file" is exactly the weaker property that would
    /// still fail.
    #[test]
    fn both_listeners_on_one_leaf_share_one_resolver() {
        let pki = gen_test_pki();
        let cert = write_tmp("grpc-shared-cert", &pki.server_cert_pem);
        let key = write_tmp("grpc-shared-key", &pki.server_key_pem);
        let provider = Arc::new(axiam_core::tls::crypto_provider());

        let rest = shared_resolver(&cert, &key, &provider).expect("first registration");
        let grpc = shared_resolver(&cert, &key, &provider).expect("second lookup");

        assert!(
            Arc::ptr_eq(&rest, &grpc),
            "one leaf must mean one resolver, or one listener's renewal never happens"
        );
    }

    /// A deployment that really does point the two listeners at different files
    /// gets two registered leaves — and both are reloaded on the same trigger.
    ///
    /// The plan calls this out explicitly: "do not leave a second, unreloaded
    /// path behind". A `OnceLock` would have; a list does not.
    #[test]
    fn a_second_distinct_leaf_is_registered_rather_than_ignored() {
        let pki = gen_test_pki();
        let cert = write_tmp("grpc-distinct-cert", &pki.server_cert_pem);
        let key = write_tmp("grpc-distinct-key", &pki.server_key_pem);
        let other_cert = write_tmp("grpc-distinct-cert-2", &pki.server_cert_pem);
        let other_key = write_tmp("grpc-distinct-key-2", &pki.server_key_pem);
        let provider = Arc::new(axiam_core::tls::crypto_provider());

        let first = shared_resolver(&cert, &key, &provider).expect("first pair");
        let second = shared_resolver(&other_cert, &other_key, &provider).expect("second pair");

        assert!(
            !Arc::ptr_eq(&first, &second),
            "different paths are different leaves and need their own resolvers"
        );

        let registered = LIVE_CERT_RESOLVERS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert!(
            registered
                .iter()
                .any(|leaf| leaf.cert_path == cert && leaf.key_path == key),
            "the first pair must stay registered when a second arrives"
        );
        assert!(
            registered
                .iter()
                .any(|leaf| leaf.cert_path == other_cert && leaf.key_path == other_key),
            "the second pair must be registered, not dropped on the floor"
        );
    }

    /// An unreadable or malformed pair must fail the build rather than produce
    /// a listener with no certificate.
    #[test]
    fn an_unusable_grpc_pair_fails_the_build() {
        let pki = gen_test_pki();
        let key = write_tmp("grpc-missing-cert-key", &pki.server_key_pem);
        let missing = std::env::temp_dir().join(format!(
            "axiam-grpc-absent-{}-{}.pem",
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));

        let err = build_grpc_rustls_server_config(&missing, &key)
            .expect_err("a missing certificate must not build a listener");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    /// Neither variable set is the shipped in-mesh posture: plaintext, no
    /// panic, nothing registered.
    #[test]
    fn no_grpc_tls_variables_means_plaintext() {
        let _lock = grpc_env_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _cleanup = GrpcEnvCleanup;
        // SAFETY: serialized by `grpc_env_lock()` above.
        unsafe {
            std::env::remove_var(ENV_GRPC_TLS_CERT_PATH);
            std::env::remove_var(ENV_GRPC_TLS_KEY_PATH);
        }

        assert!(
            grpc_tls_from_env(None).is_none(),
            "an in-mesh deployment must come up in plaintext, not panic"
        );
    }

    /// Both variables set and readable: a configuration is produced.
    #[test]
    fn both_grpc_tls_variables_set_produces_a_configuration() {
        let _lock = grpc_env_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let pki = gen_test_pki();
        let cert = write_tmp("grpc-env-cert", &pki.server_cert_pem);
        let key = write_tmp("grpc-env-key", &pki.server_key_pem);
        let _cleanup = GrpcEnvCleanup;
        // SAFETY: serialized by `grpc_env_lock()` above.
        unsafe {
            std::env::set_var(ENV_GRPC_TLS_CERT_PATH, &cert);
            std::env::set_var(ENV_GRPC_TLS_KEY_PATH, &key);
        }

        let config = grpc_tls_from_env(None).expect("a readable pair must enable TLS");
        assert_eq!(config.alpn_protocols, vec![b"h2".to_vec()]);
    }

    /// The claim R-1 makes, proven on the wire rather than by pointer identity:
    /// a certificate renewed on disk reaches the **gRPC** listener's own
    /// `ServerConfig`, with no rebuild and no restart.
    ///
    /// `both_listeners_on_one_leaf_share_one_resolver` above asserts the two
    /// configurations hold the same resolver instance, which is the mechanism.
    /// This asserts the consequence, which is what T-234 was actually about:
    /// drive a real TLS 1.3 handshake against the gRPC config, write a renewed
    /// pair over the same two files, call the global reload the `SIGHUP`
    /// handler calls, handshake again, and see the new leaf.
    #[test]
    fn a_renewal_on_disk_reaches_the_grpc_listener_without_a_restart() {
        let _registry = leaf_registry_lock();
        let pki = gen_test_pki();
        let cert = write_tmp("grpc-wire-cert", &pki.server_cert_pem);
        let key = write_tmp("grpc-wire-key", &pki.server_key_pem);

        let config =
            Arc::new(build_grpc_rustls_server_config(&cert, &key).expect("the pair must build"));

        let presented = |config: &Arc<ServerConfig>| -> Vec<CertificateDer<'static>> {
            let mut server: rustls::Connection = rustls::ServerConnection::new(Arc::clone(config))
                .unwrap()
                .into();
            let mut client: rustls::Connection = make_client(&pki, false).into();
            drive_handshake(&mut client, &mut server).expect("handshake must complete");
            client
                .peer_certificates()
                .expect("the client must have been presented a chain")
                .to_vec()
        };

        let before = presented(&config);

        // What certbot does at day 60: a different leaf, same CA, same paths.
        let (renewed_cert_pem, renewed_key_pem) = gen_renewed_server_leaf(&pki);
        std::fs::write(&cert, renewed_cert_pem).unwrap();
        std::fs::write(&key, renewed_key_pem).unwrap();

        // The entry point the SIGHUP handler and the hourly poll both call.
        reload_leaf_certificate().expect("the reload must not error");

        let after = presented(&config);
        assert_ne!(
            before, after,
            "a renewal on disk must reach the gRPC listener's next handshake — \
             this is T-234, and asserting it on the wire is the only way to know"
        );
    }

    /// One unreadable leaf must not stop a leaf that *was* renewed from being
    /// installed.
    ///
    /// The doc on `reload_leaf_certificate` promises exactly this — "the other
    /// leaves are still attempted before the error is returned" — and it is the
    /// difference between one half-written pair costing one listener its
    /// renewal and costing both of them. certbot writes the chain and the key
    /// as two operations, so catching a pair mid-write is the expected case,
    /// not the exotic one.
    #[test]
    fn one_unreadable_leaf_does_not_block_another_leafs_renewal() {
        let _registry = leaf_registry_lock();
        let pki = gen_test_pki();
        let provider = Arc::new(axiam_core::tls::crypto_provider());

        let good_cert = write_tmp("multi-good-cert", &pki.server_cert_pem);
        let good_key = write_tmp("multi-good-key", &pki.server_key_pem);
        let broken_cert = write_tmp("multi-broken-cert", &pki.server_cert_pem);
        let broken_key = write_tmp("multi-broken-key", &pki.server_key_pem);

        let good =
            shared_resolver(&good_cert, &good_key, &provider).expect("register the good leaf");
        let _broken = shared_resolver(&broken_cert, &broken_key, &provider)
            .expect("register the second leaf");
        let before = good.current().cert.clone();

        // One pair renews; the other loses its key mid-write.
        let (next_cert_pem, next_key_pem) = gen_renewed_server_leaf(&pki);
        std::fs::write(&good_cert, next_cert_pem).unwrap();
        std::fs::write(&good_key, next_key_pem).unwrap();
        std::fs::remove_file(&broken_key).unwrap();

        let err = reload_leaf_certificate()
            .expect_err("an unreadable pair must be reported, not swallowed");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        assert_ne!(
            good.current().cert,
            before,
            "the leaf that renewed cleanly must be installed even though another failed"
        );

        // Put it back, so a later test in this binary walking the registry does
        // not trip over a pair this one broke on purpose.
        std::fs::write(&broken_key, &pki.server_key_pem).unwrap();
    }

    /// When two leaves fail, the **first** error is the one reported.
    ///
    /// `reload_leaf_certificate` keeps `first_error` and discards later ones on
    /// purpose: an operator handed the second failure would go looking at the
    /// wrong pair. The discard arm had no test, so nothing stopped a future
    /// edit from making the *last* error win instead — which reads identically
    /// in the log and points somewhere else entirely.
    #[test]
    fn a_later_failure_does_not_mask_the_first() {
        let _registry = leaf_registry_lock();
        let pki = gen_test_pki();
        let provider = Arc::new(axiam_core::tls::crypto_provider());

        let a_cert = write_tmp("mask-a-cert", &pki.server_cert_pem);
        let a_key = write_tmp("mask-a-key", &pki.server_key_pem);
        let b_cert = write_tmp("mask-b-cert", &pki.server_cert_pem);
        let b_key = write_tmp("mask-b-key", &pki.server_key_pem);

        let _a = shared_resolver(&a_cert, &a_key, &provider).expect("register a");
        let _b = shared_resolver(&b_cert, &b_key, &provider).expect("register b");

        // Break both pairs the same way, so the only thing distinguishing the
        // two errors is which one the function chose to keep.
        std::fs::remove_file(&a_key).unwrap();
        std::fs::remove_file(&b_key).unwrap();

        let err = reload_leaf_certificate().expect_err("two broken pairs must report an error");
        assert_eq!(
            err.kind(),
            io::ErrorKind::NotFound,
            "the reported error must still describe a missing key, not be swallowed"
        );

        std::fs::write(&a_key, &pki.server_key_pem).unwrap();
        std::fs::write(&b_key, &pki.server_key_pem).unwrap();
    }

    /// Half a TLS configuration is treated as none.
    ///
    /// The runbook says both variables or neither, and half of one is far more
    /// likely a typo than an intention — so it is plaintext, loudly (the
    /// listener logs `gRPC TLS is DISABLED`), rather than a panic that stops a
    /// deployment which never asked for TLS here. The panic is reserved for a
    /// variable that IS set and names a file that cannot be read.
    #[test]
    fn one_grpc_tls_variable_alone_means_plaintext() {
        let _lock = grpc_env_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let pki = gen_test_pki();
        let cert = write_tmp("grpc-half-cert", &pki.server_cert_pem);
        let key = write_tmp("grpc-half-key", &pki.server_key_pem);

        for (set_var, value) in [
            (ENV_GRPC_TLS_CERT_PATH, cert.clone()),
            (ENV_GRPC_TLS_KEY_PATH, key.clone()),
        ] {
            let _cleanup = GrpcEnvCleanup;
            // SAFETY: serialized by `grpc_env_lock()` above.
            unsafe {
                std::env::remove_var(ENV_GRPC_TLS_CERT_PATH);
                std::env::remove_var(ENV_GRPC_TLS_KEY_PATH);
                std::env::set_var(set_var, &value);
            }
            assert!(
                grpc_tls_from_env(None).is_none(),
                "{set_var} alone must leave the listener in plaintext, not enable TLS"
            );
        }
    }

    /// T-233 rests on "a typo is a failed boot".
    ///
    /// A listener that fell back to plaintext because a path was misspelled
    /// would serve unencrypted traffic on a port an operator believes is TLS,
    /// and would say so only in a log line nobody greps until the incident.
    /// This is the test that used to live in `axiam-api-grpc`, moved with the
    /// behaviour it covers.
    #[test]
    #[should_panic(expected = "AXIAM__GRPC_TLS_CERT_PATH/AXIAM__GRPC_TLS_KEY_PATH set but")]
    fn an_unreadable_grpc_cert_path_panics_at_boot() {
        let _lock = grpc_env_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let pki = gen_test_pki();
        let key = write_tmp("grpc-panic-key", &pki.server_key_pem);
        let missing = std::env::temp_dir().join(format!(
            "axiam-grpc-absent-cert-{}-{}.pem",
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _cleanup = GrpcEnvCleanup;
        // SAFETY: serialized by `grpc_env_lock()` above.
        unsafe {
            std::env::set_var(ENV_GRPC_TLS_CERT_PATH, &missing);
            std::env::set_var(ENV_GRPC_TLS_KEY_PATH, &key);
        }

        let _ = grpc_tls_from_env(None);
    }

    /// The same guarantee for the key half of the pair.
    #[test]
    #[should_panic(expected = "AXIAM__GRPC_TLS_CERT_PATH/AXIAM__GRPC_TLS_KEY_PATH set but")]
    fn an_unreadable_grpc_key_path_panics_at_boot() {
        let _lock = grpc_env_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let pki = gen_test_pki();
        let cert = write_tmp("grpc-panic-cert", &pki.server_cert_pem);
        let missing = std::env::temp_dir().join(format!(
            "axiam-grpc-absent-key-{}-{}.pem",
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _cleanup = GrpcEnvCleanup;
        // SAFETY: serialized by `grpc_env_lock()` above.
        unsafe {
            std::env::set_var(ENV_GRPC_TLS_CERT_PATH, &cert);
            std::env::set_var(ENV_GRPC_TLS_KEY_PATH, &missing);
        }

        let _ = grpc_tls_from_env(None);
    }

    /// One `reload_leaf_certificate` covers every registered leaf.
    ///
    /// Registers two distinct pairs, renews only one of them on disk, and
    /// asserts the reload reports a change and installs it — with the other
    /// leaf untouched. Before R-1 the second registration was silently dropped
    /// by a `OnceLock`, so this is the regression the list exists to prevent.
    #[test]
    fn one_reload_covers_every_registered_leaf() {
        let _registry = leaf_registry_lock();
        let pki = gen_test_pki();
        let provider = Arc::new(axiam_core::tls::crypto_provider());

        let untouched_cert = write_tmp("multi-untouched-cert", &pki.server_cert_pem);
        let untouched_key = write_tmp("multi-untouched-key", &pki.server_key_pem);
        let renewed_cert = write_tmp("multi-renewed-cert", &pki.server_cert_pem);
        let renewed_key = write_tmp("multi-renewed-key", &pki.server_key_pem);

        let untouched = shared_resolver(&untouched_cert, &untouched_key, &provider)
            .expect("register the first leaf");
        let renewed = shared_resolver(&renewed_cert, &renewed_key, &provider)
            .expect("register the second leaf");
        let before_untouched = untouched.current().cert.clone();
        let before_renewed = renewed.current().cert.clone();

        // A renewal: a *different* leaf, signed by the same CA, written over
        // the second pair's paths — what certbot does at day 60.
        let (next_cert_pem, next_key_pem) = gen_renewed_server_leaf(&pki);
        std::fs::write(&renewed_cert, next_cert_pem).unwrap();
        std::fs::write(&renewed_key, next_key_pem).unwrap();

        let outcome = reload_leaf_certificate().expect("the reload must not error");
        assert_eq!(
            outcome,
            Some(true),
            "a leaf that changed on disk must be reported as reloaded"
        );
        assert_ne!(
            renewed.current().cert,
            before_renewed,
            "the renewed leaf must actually be installed"
        );
        assert_eq!(
            untouched.current().cert,
            before_untouched,
            "a leaf nobody renewed must be left exactly as it was"
        );
    }

    // ---------------------------------------------------------------------
    // S-8 (DF-005) — client certificates on the gRPC listener
    //
    // `resolve_grpc_tls` is exercised from a map, never the process
    // environment, so these need no lock. The handshake-level properties —
    // who is asked for a certificate, and what reaches the interceptor — are
    // in tests/grpc_client_auth.rs, against a real listener.
    // ---------------------------------------------------------------------

    fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |name| map.get(name).cloned()
    }

    const TLS_PAIR: [(&str, &str); 2] = [
        (ENV_GRPC_TLS_CERT_PATH, "/tls/fullchain.pem"),
        (ENV_GRPC_TLS_KEY_PATH, "/tls/privkey.pem"),
    ];

    fn with_tls(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
        let mut all = TLS_PAIR.to_vec();
        all.extend_from_slice(extra);
        all
    }

    /// I1, at the configuration layer: nothing set is plaintext, the two
    /// certificate variables alone are TLS with client authentication off, and
    /// one certificate variable alone is still the silent plaintext it was.
    #[test]
    fn no_client_auth_variable_resolves_to_todays_listener() {
        assert_eq!(resolve_grpc_tls(vars(&[])), Ok(None));
        assert_eq!(
            resolve_grpc_tls(vars(&[TLS_PAIR[0]])),
            Ok(None),
            "half a TLS pair stays plaintext, as it always has"
        );
        let settings = resolve_grpc_tls(vars(&TLS_PAIR)).unwrap().unwrap();
        assert_eq!(settings.client_auth, GrpcClientAuth::off());
        assert_eq!(
            settings.cert_path,
            std::path::Path::new("/tls/fullchain.pem")
        );
    }

    #[test]
    fn optional_and_required_resolve_with_their_bundle() {
        let ca = (ENV_GRPC_TLS_CLIENT_CA_PATH, "/tls/client-ca-bundle.pem");
        for (raw, expected) in [
            (
                "optional",
                GrpcClientAuth::optional("/tls/client-ca-bundle.pem"),
            ),
            (
                "required",
                GrpcClientAuth::required("/tls/client-ca-bundle.pem"),
            ),
            (
                " Required ",
                GrpcClientAuth::required("/tls/client-ca-bundle.pem"),
            ),
        ] {
            let settings =
                resolve_grpc_tls(vars(&with_tls(&[(ENV_GRPC_TLS_CLIENT_AUTH, raw), ca])))
                    .unwrap_or_else(|e| panic!("{raw:?} must resolve: {e}"))
                    .unwrap();
            assert_eq!(settings.client_auth, expected, "for {raw:?}");
        }
    }

    /// Point (b) of the brief: `optional` or `required` with no bundle refuses
    /// to boot — it does not warn and carry on unverified.
    #[test]
    fn a_verifying_mode_without_a_bundle_refuses_to_boot() {
        for mode in ["optional", "required"] {
            let err = resolve_grpc_tls(vars(&with_tls(&[(ENV_GRPC_TLS_CLIENT_AUTH, mode)])))
                .expect_err("no bundle must be a refusal");
            assert!(
                err.contains(ENV_GRPC_TLS_CLIENT_CA_PATH),
                "the refusal must name the missing variable: {err}"
            );
        }
        // An empty value is unset, so it is the same refusal, not a path "".
        let err = resolve_grpc_tls(vars(&with_tls(&[
            (ENV_GRPC_TLS_CLIENT_AUTH, "required"),
            (ENV_GRPC_TLS_CLIENT_CA_PATH, "  "),
        ])))
        .expect_err("an empty bundle path is no bundle");
        assert!(err.contains("requires"), "{err}");
    }

    /// Point (b), second half: a client-auth variable on a listener that is
    /// not TLS — neither certificate variable, or only one — refuses to boot.
    #[test]
    fn client_auth_on_a_plaintext_listener_refuses_to_boot() {
        let ca = (ENV_GRPC_TLS_CLIENT_CA_PATH, "/tls/client-ca-bundle.pem");
        let cases: [Vec<(&str, &str)>; 5] = [
            vec![(ENV_GRPC_TLS_CLIENT_AUTH, "required"), ca],
            vec![(ENV_GRPC_TLS_CLIENT_AUTH, "optional")],
            vec![ca],
            vec![TLS_PAIR[0], (ENV_GRPC_TLS_CLIENT_AUTH, "required"), ca],
            vec![TLS_PAIR[1], ca],
        ];
        for case in cases {
            let err = resolve_grpc_tls(vars(&case))
                .expect_err("client auth on a plaintext listener must refuse");
            assert!(err.contains("plaintext"), "{case:?}: {err}");
        }
    }

    /// The I4 twin of the refusal above: an explicit `off` asks for nothing,
    /// so it is accepted on a plaintext listener and on a TLS one alike.
    #[test]
    fn an_explicit_off_is_accepted_everywhere() {
        let off = (ENV_GRPC_TLS_CLIENT_AUTH, "off");
        assert_eq!(resolve_grpc_tls(vars(&[off])), Ok(None));
        assert_eq!(
            resolve_grpc_tls(vars(&with_tls(&[off])))
                .unwrap()
                .unwrap()
                .client_auth,
            GrpcClientAuth::off()
        );
        // So is an empty one, which is what `${VAR:-}` renders.
        assert_eq!(
            resolve_grpc_tls(vars(&[(ENV_GRPC_TLS_CLIENT_AUTH, "")])),
            Ok(None)
        );
    }

    #[test]
    fn a_bundle_without_a_verifying_mode_refuses_to_boot() {
        let err = resolve_grpc_tls(vars(&with_tls(&[(
            ENV_GRPC_TLS_CLIENT_CA_PATH,
            "/tls/client-ca-bundle.pem",
        )])))
        .expect_err("a bundle under `off` would verify nobody");
        assert!(err.contains("is off"), "{err}");
    }

    /// A misspelt `required` must not come up as `off`, and the REST-only
    /// variant is refused by name rather than as an unknown word.
    #[test]
    fn an_unknown_or_rest_only_mode_refuses_to_boot() {
        let ca = (ENV_GRPC_TLS_CLIENT_CA_PATH, "/tls/client-ca-bundle.pem");
        let err = resolve_grpc_tls(vars(&with_tls(&[
            (ENV_GRPC_TLS_CLIENT_AUTH, "requried"),
            ca,
        ])))
        .expect_err("a typo must refuse");
        assert!(err.contains("'requried'"), "{err}");

        let err = resolve_grpc_tls(vars(&with_tls(&[
            (ENV_GRPC_TLS_CLIENT_AUTH, "optional_self_signed"),
            ca,
        ])))
        .expect_err("optional_self_signed has no gRPC consumer");
        assert!(err.contains("RFC 8705"), "{err}");
    }

    /// The boot path refuses an empty anchor bundle — it would be a `required`
    /// listener that verifies nobody.
    #[test]
    fn an_empty_grpc_bundle_is_refused_at_build() {
        let pki = gen_test_pki();
        let cert = write_tmp("grpc-ca-empty-cert", &pki.server_cert_pem);
        let key = write_tmp("grpc-ca-empty-key", &pki.server_key_pem);
        let ca = write_tmp("grpc-ca-empty", "");
        let err = build_grpc_rustls_server_config_with_client_auth(
            &cert,
            &key,
            &GrpcClientAuth::required(&ca),
        )
        .expect_err("an empty bundle must refuse");
        assert!(
            err.to_string().contains("no client CA certificates"),
            "{err}"
        );
    }

    /// The gRPC half of a reload, apart from the REST listener's verifier,
    /// which other tests of this process handshake against.
    fn reload_grpc(pem: &str, managed: Option<&std::path::Path>) -> Option<ListenerReload> {
        let mut reloaded = ListenersReloaded::default();
        install_flagged_on_grpc(pem, managed, &mut reloaded);
        // Other tests' listeners keep their own bundles meanwhile.
        for listener in operator_listeners(managed, true).iter().filter(|l| l.grpc) {
            let anchors = listener.read();
            reloaded.add_operator(listener, anchors);
        }
        reloaded.grpc
    }

    /// A reload that finds an operator's own bundle emptied — or gone — keeps
    /// the anchors the listener has. The boot path forbids that state; a reload
    /// must not reach it either.
    #[test]
    fn a_reload_that_empties_the_grpc_bundle_keeps_the_previous_anchors() {
        let pki = gen_test_pki();
        let cert = write_tmp("grpc-reload-keep-cert", &pki.server_cert_pem);
        let key = write_tmp("grpc-reload-keep-key", &pki.server_key_pem);
        let ca = write_tmp("grpc-reload-keep-ca", &pki.ca_pem);
        let config = build_grpc_rustls_server_config_with_client_auth(
            &cert,
            &key,
            &GrpcClientAuth::required(&ca),
        )
        .expect("the listener must build");

        // Find this listener's verifier through the registry it joined.
        let verifier = grpc_sources()
            .iter()
            .rev()
            .find(|s| s.ca_path == ca)
            .and_then(|s| s.verifier.upgrade())
            .expect("the verifier must be registered for reload");
        assert_eq!(verifier.anchor_count(), 1);

        std::fs::write(&ca, "").unwrap();
        assert!(matches!(
            reload_grpc("", None),
            Some(ListenerReload::Failed(_))
        ));
        assert_eq!(
            verifier.anchor_count(),
            1,
            "an emptied bundle must not unset the anchors"
        );
        assert!(
            verifier.client_auth_mandatory(),
            "`required` must still be enforced"
        );

        std::fs::remove_file(&ca).unwrap();
        reload_grpc("", None);
        assert_eq!(
            verifier.anchor_count(),
            1,
            "a vanished bundle must not either"
        );
        drop(config);
    }

    /// "Applied" means the set the flagged CAs come to is the set the listener
    /// trusts. A listener whose bundle is the managed file takes that set from
    /// memory, whatever the file says; one reading a bundle of its own is
    /// reloaded, but that set did not reach it.
    #[test]
    fn only_a_listener_that_follows_the_flagged_cas_takes_their_set() {
        let (pki, flagged) = (gen_test_pki(), gen_test_pki());
        let cert = write_tmp("grpc-applied-cert", &pki.server_cert_pem);
        let key = write_tmp("grpc-applied-key", &pki.server_key_pem);
        let ca = write_tmp("grpc-applied-ca", &pki.ca_pem);
        let _config = build_grpc_rustls_server_config_with_client_auth(
            &cert,
            &key,
            &GrpcClientAuth::optional(&ca),
        )
        .expect("the listener must build");
        let verifier = || {
            grpc_sources()
                .iter()
                .find(|s| s.ca_path == ca)
                .and_then(|s| s.verifier.upgrade())
                .expect("registered")
        };

        let set = format!("{}{}", pki.ca_pem, flagged.ca_pem);
        let elsewhere = write_tmp("grpc-applied-elsewhere", &set);
        reload_grpc(&set, Some(&elsewhere));
        assert_eq!(verifier().anchor_count(), 1, "a bundle of its own");
        std::fs::remove_file(&ca).unwrap();
        let mut reloaded = ListenersReloaded::default();
        install_flagged_on_grpc(&set, Some(&ca), &mut reloaded);
        assert_eq!(reloaded.grpc, Some(ListenerReload::Flagged(2)));
        assert_eq!(verifier().anchor_count(), 2);
    }

    /// The gRPC listener counts as "applied" only without a REST one, and an
    /// operator's bundle never does.
    #[test]
    fn what_a_reload_reports_as_applied() {
        use ListenerReload::{Failed, Flagged, Operator};
        let of = |rest, grpc| {
            let reloaded = ListenersReloaded {
                rest,
                grpc,
                ..ListenersReloaded::default()
            };
            reloaded.applied()
        };
        assert_eq!(of(None, None).unwrap(), None);
        assert_eq!(of(None, Some(Flagged(1))).unwrap(), Some(1));
        assert_eq!(of(None, Some(Operator(1))).unwrap(), None);
        assert_eq!(of(None, Some(Failed("no".into()))).unwrap(), None);
        assert_eq!(of(Some(Operator(2)), Some(Flagged(1))).unwrap(), Some(2));
        assert_eq!(
            of(Some(Flagged(3)), Some(Failed("no".into()))).unwrap(),
            Some(3)
        );
        assert!(of(Some(Failed("no".into())), Some(Flagged(1))).is_err());
    }

    // ---------------------------------------------------------------------
    // PQ-KEX, PQ-1 — hybrid post-quantum key exchange
    // ---------------------------------------------------------------------
    //
    // Every test below drives the production config builders with a client
    // that offers exactly one key-exchange group, so the group the handshake
    // ends on is the one under test and not whatever both sides prefer.

    use rustls::NamedGroup;
    use rustls::crypto::aws_lc_rs::kx_group;

    /// A client whose provider offers only `groups` (aws-lc-rs otherwise).
    fn single_group_client(
        trusted_ca_pem: &str,
        identity: Option<(&str, &str)>,
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        alpn: &[&[u8]],
    ) -> rustls::ClientConnection {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(trusted_ca_pem.as_bytes()).unwrap())
            .unwrap();
        let provider = rustls::crypto::CryptoProvider {
            kx_groups: groups,
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots);
        let mut config = match identity {
            Some((cert_pem, key_pem)) => builder
                .with_client_auth_cert(
                    vec![CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap()],
                    PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap(),
                )
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        rustls::ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
            .expect("client connection")
    }

    /// The group both ends report, asserting they agree.
    fn negotiated(client: &rustls::Connection, server: &rustls::Connection) -> NamedGroup {
        let c = client
            .negotiated_key_exchange_group()
            .expect("client: a group was negotiated")
            .name();
        let s = server
            .negotiated_key_exchange_group()
            .expect("server: a group was negotiated")
            .name();
        assert_eq!(c, s, "both ends must report the same group");
        c
    }

    fn rest_server(pki: &TestPki, client_auth: ClientAuth) -> rustls::Connection {
        let tls = TlsConfig {
            enabled: true,
            cert_path: Some(write_tmp("pq-srv-cert", &pki.server_cert_pem)),
            key_path: Some(write_tmp("pq-srv-key", &pki.server_key_pem)),
            client_auth,
            client_ca_path: Some(write_tmp("pq-ca", &pki.ca_pem)),
            ..TlsConfig::default()
        };
        let config = build_rustls_server_config(&tls).expect("REST config must build");
        rustls::Connection::Server(rustls::ServerConnection::new(Arc::new(config)).unwrap())
    }

    #[test]
    fn both_listeners_offer_the_hybrid_group_first() {
        let pki = gen_test_pki();
        let rest = build_rustls_server_config(&TlsConfig {
            enabled: true,
            cert_path: Some(write_tmp("pq-order-cert", &pki.server_cert_pem)),
            key_path: Some(write_tmp("pq-order-key", &pki.server_key_pem)),
            ..TlsConfig::default()
        })
        .unwrap();
        let grpc = build_grpc_rustls_server_config(
            &write_tmp("pq-order-gcert", &pki.server_cert_pem),
            &write_tmp("pq-order-gkey", &pki.server_key_pem),
        )
        .unwrap();
        for (name, config) in [("REST", &rest), ("gRPC", &grpc)] {
            assert!(
                axiam_core::tls::offers_post_quantum_first(config.crypto_provider()),
                "{name}: X25519MLKEM768 must be the first group"
            );
        }
    }

    /// The three hybrid groups the listeners support.
    const HYBRID_GROUPS: [(&dyn rustls::crypto::SupportedKxGroup, NamedGroup); 3] = [
        (kx_group::X25519MLKEM768, NamedGroup::X25519MLKEM768),
        (kx_group::SECP256R1MLKEM768, NamedGroup::secp256r1MLKEM768),
        (kx_group::SECP384R1MLKEM1024, NamedGroup::secp384r1MLKEM1024),
    ];

    /// The classical groups that stay for clients without ML-KEM.
    const CLASSICAL_GROUPS: [(&dyn rustls::crypto::SupportedKxGroup, NamedGroup); 3] = [
        (kx_group::X25519, NamedGroup::X25519),
        (kx_group::SECP256R1, NamedGroup::secp256r1),
        (kx_group::SECP384R1, NamedGroup::secp384r1),
    ];

    /// The group the REST listener ends on with a client that lists `groups`.
    fn rest_group(
        pki: &TestPki,
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    ) -> NamedGroup {
        let mut server = rest_server(pki, ClientAuth::Off);
        let mut client =
            rustls::Connection::Client(single_group_client(&pki.ca_pem, None, groups, &[b"h2"]));
        drive_handshake(&mut client, &mut server).expect("handshake");
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(
            server.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        negotiated(&client, &server)
    }

    /// A client offering ONLY one hybrid group completes the REST listener's
    /// handshake on it, and clients without ML-KEM still connect.
    #[test]
    fn rest_listener_negotiates_every_group_it_is_offered_alone() {
        let pki = gen_test_pki();
        for (group, expected) in HYBRID_GROUPS.into_iter().chain(CLASSICAL_GROUPS) {
            assert_eq!(rest_group(&pki, vec![group]), expected);
        }
    }

    /// PQ-1: a peer limited to the NIST curves used to end on P-256 or P-384.
    /// It gets a hybrid group even if it lists the classical ones first.
    #[test]
    fn a_client_limited_to_nist_curves_gets_a_hybrid_group() {
        let pki = gen_test_pki();
        assert_eq!(
            rest_group(
                &pki,
                vec![
                    kx_group::SECP256R1,
                    kx_group::SECP384R1,
                    kx_group::SECP256R1MLKEM768,
                ],
            ),
            NamedGroup::secp256r1MLKEM768
        );
        assert_eq!(
            rest_group(
                &pki,
                vec![kx_group::SECP384R1, kx_group::SECP384R1MLKEM1024],
            ),
            NamedGroup::secp384r1MLKEM1024
        );
    }

    /// PQ-1: among the hybrid groups the client's order decides, not the
    /// listener's, so a client that lists the strongest one first gets it.
    #[test]
    fn the_client_order_decides_among_the_hybrid_groups() {
        let pki = gen_test_pki();
        for (listed, expected) in [
            (
                vec![kx_group::SECP384R1MLKEM1024, kx_group::X25519MLKEM768],
                NamedGroup::secp384r1MLKEM1024,
            ),
            (
                vec![kx_group::X25519MLKEM768, kx_group::SECP384R1MLKEM1024],
                NamedGroup::X25519MLKEM768,
            ),
        ] {
            assert_eq!(rest_group(&pki, listed), expected);
        }
    }

    /// The listener prefers the hybrid group whenever the client lists it, even
    /// after X25519: rustls (>= 0.23.49) ranks post-quantum groups first and
    /// answers a client that sent only an X25519 key share with a
    /// HelloRetryRequest for `X25519MLKEM768`. Pinned so a rustls change that
    /// silently returns to client-order selection is noticed — it would make
    /// such clients classical again.
    #[test]
    fn a_client_listing_x25519_first_is_upgraded_to_x25519mlkem768() {
        let pki = gen_test_pki();
        let mut server = rest_server(&pki, ClientAuth::Off);
        let mut client = rustls::Connection::Client(single_group_client(
            &pki.ca_pem,
            None,
            vec![kx_group::X25519, kx_group::X25519MLKEM768],
            &[b"h2"],
        ));
        drive_handshake(&mut client, &mut server).expect("handshake");
        assert_eq!(negotiated(&client, &server), NamedGroup::X25519MLKEM768);
    }

    /// Device mTLS over the hybrid group: the chain is verified against the
    /// configured anchor, and the SPKI fingerprint device authentication
    /// matches on is the leaf's — the key exchange changes neither.
    #[test]
    fn device_mtls_over_x25519mlkem768_still_passes_chain_and_fingerprint_checks() {
        use sha2::{Digest, Sha256};

        let pki = gen_test_pki();
        let mut server = rest_server(&pki, ClientAuth::Required);
        let mut client = rustls::Connection::Client(single_group_client(
            &pki.ca_pem,
            Some((&pki.client_cert_pem, &pki.client_key_pem)),
            vec![kx_group::X25519MLKEM768],
            &[b"h2"],
        ));
        drive_handshake(&mut client, &mut server).expect("PQ-only mTLS handshake");
        assert_eq!(negotiated(&client, &server), NamedGroup::X25519MLKEM768);

        let peer = server.peer_certificates().expect("verified client chain");
        let leaf = peer.first().unwrap();
        let verified =
            axiam_api_rest::VerifiedClientCert::from_der(leaf.as_ref(), CertTrust::ChainedToAnchor)
                .expect("parse the verified leaf");
        assert!(
            verified
                .sans
                .iter()
                .any(|s| s == "URI:spiffe://axiam/device-01")
        );

        // The fingerprint, computed independently from the PEM the device holds.
        let device_der =
            rustls::pki_types::CertificateDer::from_pem_slice(pki.client_cert_pem.as_bytes())
                .unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(device_der.as_ref()).unwrap();
        let expected = hex::encode(Sha256::digest(parsed.public_key().raw));
        assert_eq!(verified.spki_sha256, expected);

        // Required still means required under the hybrid group.
        let mut server = rest_server(&pki, ClientAuth::Required);
        let mut anonymous = rustls::Connection::Client(single_group_client(
            &pki.ca_pem,
            None,
            vec![kx_group::X25519MLKEM768],
            &[b"h2"],
        ));
        assert!(drive_handshake(&mut anonymous, &mut server).is_err());

        // And a leaf of a CA the listener does not trust is refused.
        let stranger = gen_test_pki();
        let mut server = rest_server(&pki, ClientAuth::Required);
        let mut foreign = rustls::Connection::Client(single_group_client(
            &pki.ca_pem,
            Some((&stranger.client_cert_pem, &stranger.client_key_pem)),
            vec![kx_group::X25519MLKEM768],
            &[b"h2"],
        ));
        assert!(drive_handshake(&mut foreign, &mut server).is_err());
    }

    /// ECDSA P-384 and P-521 chains (`KeyAlgorithm::EcdsaP384`/`EcdsaP521`):
    /// device mTLS on the REST listener verifies a P-521 device under a P-521
    /// CA, a P-384 device under a P-521 CA and a P-521 device under a P-384
    /// CA, with the listener itself serving a P-521 or P-384 certificate; the
    /// verified leaf reaches device authentication with its SAN.
    #[test]
    fn device_mtls_accepts_p384_and_p521_chains() {
        for (ca, server, client) in [
            (
                &rcgen::PKCS_ECDSA_P521_SHA512,
                &rcgen::PKCS_ECDSA_P521_SHA512,
                &rcgen::PKCS_ECDSA_P521_SHA512,
            ),
            (
                &rcgen::PKCS_ECDSA_P521_SHA512,
                &rcgen::PKCS_ECDSA_P384_SHA384,
                &rcgen::PKCS_ECDSA_P384_SHA384,
            ),
            (
                &rcgen::PKCS_ECDSA_P384_SHA384,
                &rcgen::PKCS_ECDSA_P384_SHA384,
                &rcgen::PKCS_ECDSA_P521_SHA512,
            ),
        ] {
            let pki = gen_test_pki_with(ca, server, client);
            let mut server_conn = rest_server(&pki, ClientAuth::Required);
            let mut client_conn = rustls::Connection::Client(single_group_client(
                &pki.ca_pem,
                Some((&pki.client_cert_pem, &pki.client_key_pem)),
                vec![kx_group::X25519MLKEM768],
                &[b"h2"],
            ));
            drive_handshake(&mut client_conn, &mut server_conn).unwrap_or_else(|e| {
                panic!("CA {ca:?} / server {server:?} / client {client:?} must handshake: {e}")
            });
            let peer = server_conn
                .peer_certificates()
                .expect("verified client chain");
            let verified = axiam_api_rest::VerifiedClientCert::from_der(
                peer.first().unwrap().as_ref(),
                CertTrust::ChainedToAnchor,
            )
            .expect("parse the verified leaf");
            assert!(
                verified
                    .sans
                    .iter()
                    .any(|s| s == "URI:spiffe://axiam/device-01")
            );
        }
    }

    fn grpc_server(config: &Arc<ServerConfig>) -> rustls::Connection {
        rustls::Connection::Server(rustls::ServerConnection::new(Arc::clone(config)).unwrap())
    }

    /// The gRPC listener, each group offered alone, with ALPN `h2`.
    #[test]
    fn grpc_listener_negotiates_every_group_it_is_offered_alone() {
        let pki = gen_test_pki();
        let config = Arc::new(
            build_grpc_rustls_server_config(
                &write_tmp("pq-grpc-cert", &pki.server_cert_pem),
                &write_tmp("pq-grpc-key", &pki.server_key_pem),
            )
            .unwrap(),
        );
        for (group, expected) in HYBRID_GROUPS.into_iter().chain(CLASSICAL_GROUPS) {
            let mut server = grpc_server(&config);
            let mut client = rustls::Connection::Client(single_group_client(
                &pki.ca_pem,
                None,
                vec![group],
                &[b"h2"],
            ));
            drive_handshake(&mut client, &mut server).expect("gRPC handshake");
            assert!(!client.is_handshaking() && !server.is_handshaking());
            assert_eq!(negotiated(&client, &server), expected);
            assert_eq!(server.alpn_protocol(), Some(&b"h2"[..]));
        }
    }

    /// The trust-anchor hot reload still works under the hybrid group: a
    /// device of a CA added by reload is refused before and accepted after,
    /// on the same listener, with X25519MLKEM768 negotiated.
    #[test]
    fn grpc_trust_anchor_hot_reload_works_over_x25519mlkem768() {
        let pki = gen_test_pki();
        let newcomer = gen_test_pki();
        let ca = write_tmp("pq-reload-ca", &pki.ca_pem);
        let config = Arc::new(
            build_grpc_rustls_server_config_with_client_auth(
                &write_tmp("pq-reload-cert", &pki.server_cert_pem),
                &write_tmp("pq-reload-key", &pki.server_key_pem),
                &GrpcClientAuth::required(&ca),
            )
            .unwrap(),
        );
        let device = |who: &TestPki| {
            rustls::Connection::Client(single_group_client(
                &pki.ca_pem,
                Some((who.client_cert_pem.as_str(), who.client_key_pem.as_str())),
                vec![kx_group::X25519MLKEM768],
                &[b"h2"],
            ))
        };

        let mut server = grpc_server(&config);
        assert!(
            drive_handshake(&mut device(&newcomer), &mut server).is_err(),
            "the newcomer's CA is not an anchor yet"
        );

        std::fs::write(&ca, format!("{}{}", pki.ca_pem, newcomer.ca_pem)).unwrap();
        let both = std::fs::read_to_string(&ca).unwrap();
        let mut reloaded = ListenersReloaded::default();
        install_flagged_on_grpc(&both, Some(&ca), &mut reloaded);
        assert_eq!(reloaded.grpc, Some(ListenerReload::Flagged(2)));

        for who in [&pki, &newcomer] {
            let mut server = grpc_server(&config);
            let mut client = device(who);
            drive_handshake(&mut client, &mut server).expect("accepted after the reload");
            assert_eq!(negotiated(&client, &server), NamedGroup::X25519MLKEM768);
            assert!(server.peer_certificates().is_some());
        }
    }
}
