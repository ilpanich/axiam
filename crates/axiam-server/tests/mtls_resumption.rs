//! H-140 follow-up: a TLS session a client opened while its CA was a trust
//! anchor does not outlive the CA.
//!
//! TLS 1.3 resumption skips the client-certificate verifier: rustls restores
//! the certificate from the session. A client that keeps resuming would keep
//! being recognised after its CA is un-flagged or revoked. A binary of its own
//! because the REST verifier is a process-global set once.

mod mtls_common;
mod mtls_connect;

use std::sync::Arc;

use axiam_api_rest::config::{ClientAuth, TlsConfig};
use axiam_server::tls::{
    ClientCaOrigin, GrpcClientAuth, build_grpc_rustls_server_config_with_client_auth,
    build_rustls_server_config_with_origin, reload_trust_anchors,
};
use mtls_common::{ScratchDir, TestCa, client};
use mtls_connect::connect;
use rcgen::SanType;
use rustls::HandshakeKind;

#[test]
fn a_session_is_not_resumed_after_its_ca_leaves_the_trust_store() {
    let dir = ScratchDir::new();
    let server_ca = TestCa::new("Server CA");
    let (cert, key) = server_ca.leaf(SanType::DnsName("localhost".try_into().unwrap()));
    let (cert, key) = (
        dir.write("server.pem", &cert),
        dir.write("server.key", &key),
    );
    let (a, b) = (TestCa::new("CA A"), TestCa::new("CA B"));
    let both = format!("{}{}", a.pem, b.pem);
    let bundle = dir.write("client-ca-bundle.pem", &both);

    let rest = build_rustls_server_config_with_origin(
        &TlsConfig {
            enabled: true,
            cert_path: Some(cert.clone()),
            key_path: Some(key.clone()),
            client_auth: ClientAuth::Optional,
            client_ca_path: Some(bundle.clone()),
            ..TlsConfig::default()
        },
        ClientCaOrigin::FlaggedCaBundle,
    )
    .unwrap();
    let grpc = build_grpc_rustls_server_config_with_client_auth(
        &cert,
        &key,
        &GrpcClientAuth::required(&bundle),
    )
    .unwrap();

    let device = |ca: &TestCa| {
        let leaf = ca.leaf(SanType::URI("spiffe://axiam/device".try_into().unwrap()));
        client(&server_ca.pem, &leaf)
    };
    let listeners = [("REST", Arc::new(rest)), ("gRPC", Arc::new(grpc))].map(|(name, listener)| {
        let clients = (device(&a), device(&b));
        for client in [&clients.0, &clients.1] {
            assert_eq!(connect(&listener, client), Ok((true, HandshakeKind::Full)));
            assert_eq!(
                connect(&listener, client),
                Ok((true, HandshakeKind::Resumed)),
                "{name}: resumption works"
            );
        }
        (name, listener, clients)
    });

    // Nothing left the set: nobody's session is ended.
    reload_trust_anchors(&both, Some(&bundle)).unwrap();
    for (name, listener, (from_a, _)) in &listeners {
        assert_eq!(
            connect(listener, from_a),
            Ok((true, HandshakeKind::Resumed)),
            "{name}: an unchanged set ends no session"
        );
    }

    // CA A is un-flagged.
    std::fs::write(&bundle, &b.pem).unwrap();
    reload_trust_anchors(&b.pem, Some(&bundle)).unwrap();
    for (name, listener, (from_a, from_b)) in &listeners {
        assert!(
            connect(listener, from_a).is_err(),
            "{name}: the client of the un-flagged CA must not get back in by resuming"
        );
        assert_eq!(
            connect(listener, from_b),
            Ok((true, HandshakeKind::Full)),
            "{name}: the other client is verified again and served"
        );
    }
}
