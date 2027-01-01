//! A REST listener as production builds it, over one route that says whether
//! the connection carries a certificate identity.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use actix_web::{App, HttpRequest, HttpServer, web};
use axiam_api_rest::VerifiedClientCert;
use axiam_api_rest::config::{ClientAuth, TlsConfig};
use axiam_server::tls::{
    ClientCaOrigin, build_rustls_server_config_with_origin, lift_verified_client_certificate,
    refuse_expired_client_certificate,
};
use rcgen::SanType;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::mtls_common::{ScratchDir, TestCa};

/// Says whether the request's connection carries a certificate identity.
async fn identity(req: HttpRequest) -> &'static str {
    match req.conn_data::<VerifiedClientCert>() {
        Some(_) => "certificate",
        None => "anonymous",
    }
}

/// The production listener configuration and `on_connect` hook over one route.
pub fn listen(mode: ClientAuth, dir: &ScratchDir, server_ca: &TestCa, ca_pem: &str) -> SocketAddr {
    let (cert, key) = server_ca.leaf(SanType::DnsName("localhost".try_into().unwrap()));
    let config = build_rustls_server_config_with_origin(
        &TlsConfig {
            enabled: true,
            cert_path: Some(dir.write("server.pem", &cert)),
            key_path: Some(dir.write("server.key", &key)),
            client_auth: mode,
            client_ca_path: Some(dir.write(&format!("{mode:?}.pem"), ca_pem)),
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
    addr
}

pub async fn connect(addr: SocketAddr, client: &Arc<ClientConfig>) -> TlsStream<TcpStream> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    TlsConnector::from(client.clone())
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap()
}

/// One `GET /` on `tls`, which stays open: the status and the body.
pub async fn get(tls: &mut TlsStream<TcpStream>) -> (u16, String) {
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
