//! PQ-KEX — the native REST listener over a real socket.
//!
//! The listener is built by the production `build_rustls_server_config` with
//! `client_auth = required`, served by actix with the production
//! `lift_verified_client_certificate` hook, and dialled by a rustls client
//! that offers exactly one key-exchange group. What is asserted:
//!
//! * a client offering ONLY one of the hybrid groups (`X25519MLKEM768`,
//!   `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) completes the handshake, the
//!   connection reports that group, and the device certificate it presented
//!   reaches the handler verified (chained to the anchor) with the SPKI
//!   fingerprint device authentication matches on;
//! * a client offering only X25519, P-256 or P-384 does the same with it.
//!
//! Its own test binary, because the listener installs the process-wide live
//! client verifier (first build wins) that the hook consults.

use std::sync::Arc;

use actix_web::{App, HttpRequest, HttpResponse, HttpServer, web};
use axiam_api_rest::VerifiedClientCert;
use axiam_api_rest::config::{ClientAuth, TlsConfig};
use axiam_server::tls::{build_rustls_server_config, lift_verified_client_certificate};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SanType};
use rustls::NamedGroup;
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Pki {
    ca_pem: String,
    server_cert_pem: String,
    server_key_pem: String,
    device_cert_pem: String,
    device_key_pem: String,
}

fn pki() -> Pki {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca, &ca_key);

    let server_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let server = CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&server_key, &issuer)
        .unwrap();

    let device_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut device = CertificateParams::new(Vec::<String>::new()).unwrap();
    device
        .subject_alt_names
        .push(SanType::URI("spiffe://axiam/device-pq".try_into().unwrap()));
    let device = device.signed_by(&device_key, &issuer).unwrap();

    Pki {
        ca_pem: ca_cert.pem(),
        server_cert_pem: server.pem(),
        server_key_pem: server_key.serialize_pem(),
        device_cert_pem: device.pem(),
        device_key_pem: device_key.serialize_pem(),
    }
}

/// The verified device certificate as the handler sees it.
async fn whoami(req: HttpRequest) -> HttpResponse {
    match req.conn_data::<VerifiedClientCert>() {
        Some(vc) => HttpResponse::Ok().body(format!(
            "{}|{}",
            vc.trust.is_chained_to_anchor(),
            vc.spki_sha256
        )),
        None => HttpResponse::Unauthorized().finish(),
    }
}

#[actix_rt::test]
async fn the_rest_listener_negotiates_every_offered_group_with_device_mtls() {
    let pki = pki();
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, body: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, body).unwrap();
        path
    };
    let config = build_rustls_server_config(&TlsConfig {
        enabled: true,
        cert_path: Some(write("server.pem", &pki.server_cert_pem)),
        key_path: Some(write("server.key", &pki.server_key_pem)),
        client_auth: ClientAuth::Required,
        client_ca_path: Some(write("ca.pem", &pki.ca_pem)),
        ..TlsConfig::default()
    })
    .expect("the REST listener config");

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = HttpServer::new(|| App::new().route("/", web::get().to(whoami)))
        .on_connect(lift_verified_client_certificate)
        .workers(1)
        .listen_rustls_0_23(listener, config)
        .expect("listen")
        .run();
    let handle = server.handle();
    actix_rt::spawn(server);

    let device_der = CertificateDer::from_pem_slice(pki.device_cert_pem.as_bytes()).unwrap();
    let (_, parsed) = x509_parser::parse_x509_certificate(device_der.as_ref()).unwrap();
    let expected_fingerprint = hex::encode(Sha256::digest(parsed.public_key().raw));

    for (group, expected) in [
        (kx_group::X25519MLKEM768, NamedGroup::X25519MLKEM768),
        (kx_group::SECP256R1MLKEM768, NamedGroup::secp256r1MLKEM768),
        (kx_group::SECP384R1MLKEM1024, NamedGroup::secp384r1MLKEM1024),
        (kx_group::X25519, NamedGroup::X25519),
        (kx_group::SECP256R1, NamedGroup::secp256r1),
        (kx_group::SECP384R1, NamedGroup::secp384r1),
    ] {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(pki.ca_pem.as_bytes()).unwrap())
            .unwrap();
        let provider = rustls::crypto::CryptoProvider {
            kx_groups: vec![group],
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![device_der.clone()],
                PrivateKeyDer::from_pem_slice(pki.device_key_pem.as_bytes()).unwrap(),
            )
            .unwrap();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .expect("the handshake completes");
        assert_eq!(
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .expect("a group was negotiated")
                .name(),
            expected
        );

        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        tls.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(
            response.ends_with(&format!("true|{expected_fingerprint}")),
            "the verified device certificate, chained, with its SPKI fingerprint: {response}"
        );
    }
    handle.stop(true).await;
}
