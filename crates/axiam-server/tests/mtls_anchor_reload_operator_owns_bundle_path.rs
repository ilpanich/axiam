//! Integration test (wave-5 review F4(a) and F4(c)): an operator whose
//! `client_ca_path` names the very file the flagged-CA bundle defaults to
//! (`<dir of cert_path>/client-ca-bundle.pem`) curated that file, and a reload
//! re-reads it rather than installing database rows; and a REST-side reload
//! failure does not stop the gRPC listener from being reloaded.
//!
//! Its own binary for the reason `mtls_anchor_reload_operator_bundle.rs` gives:
//! `reload_trust_anchors` reaches `LIVE_VERIFIER`, set once per process by the
//! first `build_rustls_server_config`. One `#[test]`.

use std::path::PathBuf;
use std::sync::Arc;

use axiam_api_rest::config::{ClientAuth, TlsConfig};
use axiam_server::tls::{
    GrpcClientAuth, build_grpc_rustls_server_config_with_client_auth, build_rustls_server_config,
    reload_trust_anchors,
};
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
    let mut client_config = client_config;
    // The gRPC listener speaks h2 only; offering it is harmless to REST.
    client_config.alpn_protocols = vec![b"h2".to_vec()];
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

#[test]
fn an_operator_file_at_the_bundle_path_is_re_read_and_grpc_reloads_regardless() {
    let dir = ScratchDir::new();

    let server_ca = TestCa::new("F4 Server CA");
    let (server_cert, server_key) =
        server_ca.leaf(SanType::DnsName("localhost".try_into().unwrap()));
    let curated_ca = TestCa::new("F4 Curated Operator CA");
    let curated_leaf = curated_ca.leaf(SanType::URI("spiffe://axiam/curated".try_into().unwrap()));
    let flagged_ca = TestCa::new("F4 Flagged Organization CA");
    let flagged_leaf = flagged_ca.leaf(SanType::URI("spiffe://axiam/flagged".try_into().unwrap()));
    let grpc_ca = TestCa::new("F4 gRPC CA");
    let grpc_leaf = grpc_ca.leaf(SanType::URI("spiffe://axiam/grpc".try_into().unwrap()));
    let later_ca = TestCa::new("F4 Later gRPC CA");
    let later_leaf = later_ca.leaf(SanType::URI("spiffe://axiam/later".try_into().unwrap()));

    let cert_path = dir.write("server.pem", &server_cert);
    let key_path = dir.write("server.key", &server_key);
    // The operator's own bundle, at exactly the default bundle path beside
    // the server certificate.
    let operator_bundle = dir.write("client-ca-bundle.pem", &curated_ca.pem);
    let tls = TlsConfig {
        enabled: true,
        cert_path: Some(cert_path.clone()),
        key_path: Some(key_path.clone()),
        client_auth: ClientAuth::Required,
        client_ca_path: Some(operator_bundle.clone()),
        ..TlsConfig::default()
    };
    let rest = Arc::new(build_rustls_server_config(&tls).expect("REST config must build"));

    let grpc_bundle = dir.write("grpc/client-ca.pem", &grpc_ca.pem);
    let grpc = Arc::new(
        build_grpc_rustls_server_config_with_client_auth(
            &cert_path,
            &key_path,
            &GrpcClientAuth::required(grpc_bundle.clone()),
        )
        .expect("gRPC config must build"),
    );

    assert!(handshake(&rest, &server_ca.pem, Some(&curated_leaf)).is_ok());
    assert!(handshake(&rest, &server_ca.pem, Some(&flagged_leaf)).is_err());
    assert!(handshake(&grpc, &server_ca.pem, Some(&grpc_leaf)).is_ok());

    // F4(a): a flag change carries the database set. The REST listener
    // re-reads the operator's file instead of installing it.
    let flagged = reload_trust_anchors(&flagged_ca.pem, None);
    assert!(flagged.is_ok(), "the reload itself succeeds: {flagged:?}");
    assert!(
        handshake(&rest, &server_ca.pem, Some(&curated_leaf)).is_ok(),
        "the operator's curated CA must still be trusted after a flag change"
    );
    assert!(
        handshake(&rest, &server_ca.pem, Some(&flagged_leaf)).is_err(),
        "a database row must not replace the operator's file at the bundle path"
    );

    // F4(c): the REST half fails (the operator's file is now empty, which boot
    // refuses too), but the gRPC listener is still reloaded from its own file.
    std::fs::write(&operator_bundle, "").unwrap();
    std::fs::write(&grpc_bundle, format!("{}{}", grpc_ca.pem, later_ca.pem)).unwrap();
    let failed = reload_trust_anchors("", None);
    assert!(
        failed.is_err(),
        "an empty operator bundle is refused: {failed:?}"
    );
    assert!(
        handshake(&rest, &server_ca.pem, Some(&curated_leaf)).is_ok(),
        "a refused REST reload keeps the anchors it had"
    );
    assert!(
        handshake(&grpc, &server_ca.pem, Some(&later_leaf)).is_ok(),
        "the gRPC listener must be reloaded even when the REST half fails"
    );
}
