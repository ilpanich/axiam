//! Integration test: a trust-anchor reload never replaces the operator's
//! curated client-CA bundle, and never relaxes a configured `required` (N19).
//!
//! An operator who sets `AXIAM__SERVER__TLS__CLIENT_AUTH=required` and points
//! `AXIAM__SERVER__TLS__CLIENT_CA_PATH` at a bundle they curated keeps exactly
//! that at boot: `mtls_anchors::plan` never replaces an operator-set path, and
//! boot refuses an empty bundle. A CA flag change runs
//! `tls::reload_trust_anchors` with a PEM built from database rows, and that
//! reload must not reach a state the boot path cannot: the listener has to keep
//! trusting the curated bundle, and keep refusing a client with no certificate,
//! whatever set the database produces — including the empty one un-flagging
//! the last CA produces.
//!
//! # Why this is its own test binary
//!
//! `reload_trust_anchors` reaches `LIVE_VERIFIER`, a process-global set once by
//! the first `build_rustls_server_config` in the process. The lib's TLS tests
//! build listeners of their own, so a reload there would race them; here the
//! listener built below is the only one, and the reload reaches it
//! deterministically. One `#[test]` for the same reason.
//!
//! The handshakes are real TLS 1.3 handshakes between in-memory rustls
//! connections against the `ServerConfig` the production function built — the
//! object actix binds for the process's life.

use std::path::PathBuf;
use std::sync::Arc;

use axiam_api_rest::config::{ClientAuth, TlsConfig};
use axiam_server::tls::{build_rustls_server_config, reload_trust_anchors};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use uuid::Uuid;

/// A scratch directory that cleans up after itself even on a failed assertion.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("axiam-n19-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Self(dir)
    }

    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.0.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("scratch subdir");
        }
        std::fs::write(&path, contents).expect("write scratch file");
        path
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// A CA that can issue leaves.
struct TestCa {
    pem: String,
    params: CertificateParams,
    key: KeyPair,
}

impl TestCa {
    fn new(name: &str) -> Self {
        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&key).unwrap();
        Self {
            pem: cert.pem(),
            params,
            key,
        }
    }

    /// A leaf `(cert_pem, key_pem)` with the given DNS or URI SAN.
    fn leaf(&self, san: SanType) -> (String, String) {
        let issuer = Issuer::from_params(&self.params, &self.key);
        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::NoCa;
        params.subject_alt_names.push(san);
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }
}

/// Pump handshake records between two in-memory rustls connections until both
/// finish or one errors. Returns the first processing error.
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

/// One handshake against `config`, the client presenting `client_cert` if any.
fn handshake(
    config: &Arc<rustls::ServerConfig>,
    server_ca_pem: &str,
    client_cert: Option<&(String, String)>,
) -> Result<(), rustls::Error> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(server_ca_pem.as_bytes()).unwrap())
        .unwrap();
    let provider = Arc::new(axiam_core::tls::crypto_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
    let client_config = match client_cert {
        Some((cert, key)) => builder
            .with_client_auth_cert(
                vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()],
                PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    let mut client: rustls::Connection = rustls::ClientConnection::new(
        Arc::new(client_config),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap()
    .into();
    let mut server: rustls::Connection = rustls::ServerConnection::new(Arc::clone(config))
        .unwrap()
        .into();
    drive_handshake(&mut client, &mut server)
}

/// Assert the operator's posture: a leaf under the curated CA completes the
/// handshake, and a client with no certificate is refused.
fn assert_operator_posture(
    config: &Arc<rustls::ServerConfig>,
    server_ca_pem: &str,
    curated_leaf: &(String, String),
    after: &str,
) {
    assert!(
        handshake(config, server_ca_pem, Some(curated_leaf)).is_ok(),
        "{after}: a leaf under the operator's curated CA must still complete the handshake \
         (the curated bundle must not be replaced by database rows)"
    );
    assert!(
        handshake(config, server_ca_pem, None).is_err(),
        "{after}: a client presenting no certificate must still be refused \
         (client_auth = required must not be relaxed)"
    );
}

#[test]
fn a_reload_keeps_the_operators_curated_bundle_and_required_policy() {
    let dir = ScratchDir::new();

    let server_ca = TestCa::new("N19 Server CA");
    let (server_cert, server_key) =
        server_ca.leaf(SanType::DnsName("localhost".try_into().unwrap()));
    let curated_ca = TestCa::new("N19 Curated Operator CA");
    let curated_leaf = curated_ca.leaf(SanType::URI("spiffe://axiam/curated".try_into().unwrap()));
    let flagged_ca = TestCa::new("N19 Flagged Organization CA");
    let flagged_leaf = flagged_ca.leaf(SanType::URI("spiffe://axiam/flagged".try_into().unwrap()));

    // The operator's configuration: `required`, over a bundle they curated
    // somewhere other than the path flagged CAs are written to.
    let tls = TlsConfig {
        enabled: true,
        cert_path: Some(dir.write("server.pem", &server_cert)),
        key_path: Some(dir.write("server.key", &server_key)),
        client_auth: ClientAuth::Required,
        client_ca_path: Some(dir.write("operator/curated-ca.pem", &curated_ca.pem)),
        ..TlsConfig::default()
    };
    let config = Arc::new(build_rustls_server_config(&tls).expect("server config must build"));

    // Boot posture.
    assert_operator_posture(&config, &server_ca.pem, &curated_leaf, "at boot");
    assert!(
        handshake(&config, &server_ca.pem, Some(&flagged_leaf)).is_err(),
        "at boot: a leaf under a CA the operator did not curate is refused"
    );

    // An organization administrator flags their CA: the reload carries the
    // database-derived set, which holds only that CA.
    let flagged = reload_trust_anchors(&flagged_ca.pem, None);
    assert!(flagged.is_ok(), "the reload itself succeeds: {flagged:?}");
    assert_operator_posture(
        &config,
        &server_ca.pem,
        &curated_leaf,
        "after a flag change",
    );
    assert!(
        handshake(&config, &server_ca.pem, Some(&flagged_leaf)).is_err(),
        "after a flag change: a database row must not extend the operator's curated \
         trust set, which no restart would reproduce"
    );

    // The last CA is un-flagged: the database-derived set is empty.
    let _ = reload_trust_anchors("", None);
    assert_operator_posture(
        &config,
        &server_ca.pem,
        &curated_leaf,
        "after the last CA is un-flagged",
    );
}
