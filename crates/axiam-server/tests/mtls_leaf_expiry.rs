//! V-04 / N-051 (T-585): an expired client certificate is no identity on the
//! REST listener, on a resumed session and on a connection that stays open.
//!
//! TLS 1.3 resumption skips the client-certificate verifier: rustls restores
//! the certificate from the session without reading its dates again. So these
//! tests go through the real listener, `on_connect` hook and middleware.

mod mtls_common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use actix_web::{App, HttpRequest, HttpServer, web};
use axiam_api_rest::VerifiedClientCert;
use axiam_api_rest::config::{ClientAuth, TlsConfig};
use axiam_server::tls::{
    ClientCaOrigin, build_rustls_server_config_with_origin, lift_verified_client_certificate,
    refuse_expired_client_certificate,
};
use mtls_common::{ScratchDir, TestCa, client};
use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519,
    SanType,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, HandshakeKind};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// How long the client leaves live; the tests sleep past it.
const LIFETIME: Duration = Duration::from_secs(8);

fn short_lived() -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .subject_alt_names
        .push(SanType::URI("spiffe://axiam/device".try_into().unwrap()));
    params.not_before = (SystemTime::now() - Duration::from_secs(60)).into();
    params.not_after = (SystemTime::now() + LIFETIME).into();
    params
}

/// A short-lived leaf of its own CA: `(ca_pem, (cert_pem, key_pem))`.
fn ca_issued() -> (String, (String, String)) {
    let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "External CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let leaf = short_lived()
        .signed_by(&key, &Issuer::from_params(&ca, &ca_key))
        .unwrap();
    (ca_pem, (leaf.pem(), key.serialize_pem()))
}

/// A short-lived self-signed leaf, with a CA bundle that did not issue it.
fn self_signed() -> (String, (String, String)) {
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let leaf = short_lived().self_signed(&key).unwrap();
    (
        TestCa::new("Some CA").pem,
        (leaf.pem(), key.serialize_pem()),
    )
}

/// Says whether the request's connection carries a certificate identity.
async fn identity(req: HttpRequest) -> &'static str {
    match req.conn_data::<VerifiedClientCert>() {
        Some(_) => "certificate",
        None => "anonymous",
    }
}

struct Listener {
    mode: ClientAuth,
    addr: SocketAddr,
    client: Arc<ClientConfig>,
}

/// The production listener configuration and `on_connect` hook over one route.
fn listen(
    mode: ClientAuth,
    dir: &ScratchDir,
    server_ca: &TestCa,
    (ca_pem, leaf): (String, (String, String)),
) -> Listener {
    let (cert, key) = server_ca.leaf(SanType::DnsName("localhost".try_into().unwrap()));
    let config = build_rustls_server_config_with_origin(
        &TlsConfig {
            enabled: true,
            cert_path: Some(dir.write("server.pem", &cert)),
            key_path: Some(dir.write("server.key", &key)),
            client_auth: mode,
            client_ca_path: Some(dir.write(&format!("{mode:?}.pem"), &ca_pem)),
            ..TlsConfig::default()
        },
        ClientCaOrigin::FlaggedCaBundle,
    )
    .unwrap();
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let server = HttpServer::new(|| {
        App::new()
            .route("/", web::get().to(identity))
            .wrap(actix_web::middleware::from_fn(
                refuse_expired_client_certificate,
            ))
    })
    .on_connect(lift_verified_client_certificate)
    // Longer than the certificates live, for the connection kept open.
    .keep_alive(Duration::from_secs(60))
    .workers(1)
    .listen_rustls_0_23(socket, config)
    .unwrap()
    .run();
    actix_web::rt::spawn(server);
    Listener {
        mode,
        addr,
        client: client(&server_ca.pem, &leaf),
    }
}

async fn connect(listener: &Listener) -> TlsStream<TcpStream> {
    let tcp = TcpStream::connect(listener.addr).await.unwrap();
    TlsConnector::from(listener.client.clone())
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap()
}

/// One `GET /` on `tls`, which stays open: the status and the body.
async fn get(tls: &mut TlsStream<TcpStream>) -> (u16, String) {
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    loop {
        let mut chunk = [0u8; 1024];
        let n = tls.read(&mut chunk).await.unwrap();
        assert_ne!(n, 0, "the connection closed without an answer");
        response.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&response);
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length: usize = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, value)| value.trim().parse().ok())
                .expect("a content-length");
            if body.len() >= length {
                let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
                return (status, body.to_owned());
            }
        }
    }
}

#[actix_web::test]
async fn an_expired_certificate_is_no_identity_on_the_rest_listener() {
    axiam_core::tls::install_process_default();
    let dir = ScratchDir::new();
    let server_ca = TestCa::new("Server CA");
    let listeners = [
        listen(ClientAuth::Required, &dir, &server_ca, ca_issued()),
        listen(ClientAuth::Optional, &dir, &server_ca, ca_issued()),
        listen(
            ClientAuth::OptionalSelfSigned,
            &dir,
            &server_ca,
            self_signed(),
        ),
    ];
    let served = (200, "certificate".to_owned());

    let mut open = Vec::new();
    for listener in &listeners {
        let mut first = connect(listener).await;
        assert_eq!(get(&mut first).await, served, "{:?}", listener.mode);
        let mut second = connect(listener).await;
        assert_eq!(
            second.get_ref().1.handshake_kind(),
            Some(HandshakeKind::Resumed),
            "{:?}: resumption works",
            listener.mode
        );
        assert_eq!(get(&mut second).await, served, "{:?}", listener.mode);
        open.push(second);
    }

    tokio::time::sleep(LIFETIME + Duration::from_secs(3)).await;

    let mut wrong = Vec::new();
    for (listener, mut kept) in listeners.iter().zip(open) {
        // N-051: the connection opened before the expiry.
        let answer = get(&mut kept).await;
        if answer.0 != 401 {
            wrong.push(format!("{:?}, open connection: {answer:?}", listener.mode));
        }
        // V-04: new connections that resume the session.
        for _ in 0..2 {
            let mut late = connect(listener).await;
            let kind = late.get_ref().1.handshake_kind();
            assert_eq!(kind, Some(HandshakeKind::Resumed), "{:?}", listener.mode);
            let answer = get(&mut late).await;
            if answer.0 != 401 {
                wrong.push(format!("{:?}, resumed: {answer:?}", listener.mode));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "an expired certificate was still served: {wrong:#?}"
    );
}
