//! PQ-1 — which key-exchange groups AXIAM offers when it dials out, read from
//! the `ClientHello` a peer receives.
//!
//! The first tests run the real binary: what is under test is `main`'s order of
//! work. The preference has to be read before the process-wide rustls provider
//! is installed, and the provider before the first client exists. The first
//! client is the one that asks Vault for the secrets, long before anything
//! listens, so a Vault address that points at a bare socket is enough.
//!
//! The others look at the clients the binary tests do not reach, at the listeners,
//! and at what different servers make of the two orders.

use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{HandshakeKind, NamedGroup};

const PREFER_STRONGEST: &str = "AXIAM__OUTBOUND_TLS__PREFER_STRONGEST_KEX";

const DEFAULT_ORDER: [NamedGroup; 6] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::secp256r1MLKEM768,
    NamedGroup::X25519,
    NamedGroup::secp384r1MLKEM1024,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
];

const LISTENER_ORDER: [NamedGroup; 6] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::secp256r1MLKEM768,
    NamedGroup::secp384r1MLKEM1024,
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
];

const STRONGEST_ORDER: [NamedGroup; 6] = [
    NamedGroup::secp384r1MLKEM1024,
    NamedGroup::X25519MLKEM768,
    NamedGroup::secp256r1MLKEM768,
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
];

/// The server binary with nothing but `env` configured.
fn axiam_server(env: &[(&str, &str)]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_axiam-server"));
    command
        .env_clear()
        // No `config/default.toml` here.
        .current_dir(std::env::temp_dir())
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// Runs `command` until the first `ClientHello` reaches `listener`, and
/// returns the groups it lists.
fn offered_groups(listener: &TcpListener, mut command: Command) -> Vec<NamedGroup> {
    let mut child = command.spawn().expect("the server binary starts");
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("accept: {e}"),
        }
        if Instant::now() > deadline || child.try_wait().unwrap().is_some() {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!("the server never dialled out: {}", text(&output));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let groups = listed_groups(&mut socket);
    let _ = child.kill();
    let _ = child.wait();
    groups
}

/// The groups the `ClientHello` arriving on `socket` lists.
fn listed_groups(socket: &mut TcpStream) -> Vec<NamedGroup> {
    socket.set_nonblocking(false).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut acceptor = rustls::server::Acceptor::default();
    let accepted = loop {
        assert!(acceptor.read_tls(socket).expect("a ClientHello") > 0);
        if let Some(accepted) = acceptor.accept().map_err(|(e, _)| e).unwrap() {
            break accepted;
        }
    };
    accepted
        .client_hello()
        .named_groups()
        .expect("a supported_groups extension")
        .to_vec()
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn peer() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

fn groups_offered_to_vault(setting: Option<&str>) -> Vec<NamedGroup> {
    let (listener, addr) = peer();
    let address = format!("https://{addr}");
    let mut env = vec![
        ("AXIAM__AUTH__SECRET_PROVIDER", "vault"),
        ("AXIAM__AUTH__VAULT_ADDR", address.as_str()),
        ("AXIAM__AUTH__VAULT_TOKEN", "unused"),
    ];
    env.extend(setting.map(|value| (PREFER_STRONGEST, value)));
    offered_groups(&listener, axiam_server(&env))
}

#[test]
fn unset_or_off_the_server_offers_the_default_order() {
    assert_eq!(groups_offered_to_vault(None), DEFAULT_ORDER);
    assert_eq!(groups_offered_to_vault(Some("false")), DEFAULT_ORDER);
}

#[test]
fn turned_on_the_strongest_group_comes_first_from_the_first_connection_on() {
    assert_eq!(groups_offered_to_vault(Some("true")), STRONGEST_ORDER);
}

/// The subcommand that opens the datastore follows the setting too.
#[test]
fn reminting_the_setup_token_follows_the_setting() {
    for (setting, expected) in [("false", DEFAULT_ORDER), ("true", STRONGEST_ORDER)] {
        let (listener, addr) = peer();
        let url = format!("https://{addr}");
        let mut command = axiam_server(&[
            ("AXIAM__DB__URL", url.as_str()),
            (PREFER_STRONGEST, setting),
        ]);
        command.args(["setup-token", "--remint"]);
        assert_eq!(offered_groups(&listener, command), expected, "{setting}");
    }
}

/// A value that is not a boolean stops the start before anything is dialled.
#[test]
fn a_value_that_is_not_a_boolean_stops_the_start() {
    let (listener, addr) = peer();
    let address = format!("https://{addr}");
    for value in ["strongest", ""] {
        let mut child = axiam_server(&[
            ("AXIAM__AUTH__SECRET_PROVIDER", "vault"),
            ("AXIAM__AUTH__VAULT_ADDR", address.as_str()),
            ("AXIAM__AUTH__VAULT_TOKEN", "unused"),
            (PREFER_STRONGEST, value),
        ])
        .spawn()
        .unwrap();
        let mut stderr = String::new();
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline || listener.accept().is_ok() {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{value:?} was accepted");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(!status.success(), "{value:?}");
        assert!(stderr.contains("prefer_strongest_kex"), "{stderr}");
    }
}

/// The groups a client offers when `dial` makes it connect to an address.
async fn offered_by<F: Future>(dial: impl FnOnce(SocketAddr) -> F) -> Vec<NamedGroup> {
    let (listener, addr) = peer();
    let hello = std::thread::spawn(move || listed_groups(&mut listener.accept().unwrap().0));
    // The peer hangs up after the ClientHello, so every dial fails.
    let _ = tokio::time::timeout(Duration::from_secs(30), dial(addr)).await;
    hello.join().unwrap()
}

/// The clients that build their own TLS configuration take the process default:
/// AMQP, SMTP, and the datastore over both engines. (HTTPS is what the binary
/// tests see; LDAP is in `axiam-directory`.)
#[tokio::test(flavor = "multi_thread")]
async fn the_broker_mail_and_datastore_clients_follow_the_setting() {
    axiam_core::tls::install_outbound_default(true);

    let amqp = offered_by(|addr| async move {
        let config = axiam_amqp::AmqpConfig {
            url: format!("amqps://guest:guest@{addr}"),
            max_retries: 0,
            connect_timeout_ms: 5_000,
            ..Default::default()
        };
        axiam_amqp::AmqpManager::connect(&config).await.is_ok()
    });
    assert_eq!(amqp.await, STRONGEST_ORDER, "AMQP");

    let smtp = offered_by(|addr| async move {
        use axiam_email::provider::EmailProvider;
        let egress = axiam_email::EmailEgress::new(
            axiam_email::egress::AddressPolicy::new().admitting_loopback_for_tests(),
        );
        let config = axiam_core::models::email::SmtpConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
            username: "relay".into(),
            password: uuid::Uuid::new_v4().to_string(),
            starttls: false,
        };
        let message = axiam_email::message::EmailMessage {
            to: "recipient@example.com".into(),
            subject: "Hello".into(),
            html_body: None,
            text_body: Some("Hi".into()),
        };
        axiam_email::providers::smtp::SmtpProvider::new(&config, egress)
            .unwrap()
            .send("AXIAM", "noreply@example.com", None, &message)
            .await
            .is_ok()
    });
    assert_eq!(smtp.await, STRONGEST_ORDER, "SMTP");

    for scheme in ["https", "wss"] {
        let datastore = offered_by(|addr| async move {
            let config = axiam_db::DbConfig {
                url: format!("{scheme}://{addr}"),
                ..Default::default()
            };
            axiam_db::DbPool::connect(&config).await.is_ok()
        });
        assert_eq!(datastore.await, STRONGEST_ORDER, "SurrealDB over {scheme}");
    }
}

/// Both listeners keep their own order whatever the process default is.
#[test]
fn the_listeners_do_not_change_with_the_setting() {
    axiam_core::tls::install_outbound_default(true);

    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();

    let grpc = axiam_server::tls::build_grpc_rustls_server_config(&cert_path, &key_path).unwrap();
    let rest = axiam_server::tls::build_rustls_server_config(&axiam_api_rest::config::TlsConfig {
        enabled: true,
        cert_path: Some(cert_path),
        key_path: Some(key_path),
        ..Default::default()
    })
    .unwrap();
    for (name, config) in [("REST", rest), ("gRPC", grpc)] {
        let groups: Vec<_> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(groups, LISTENER_ORDER, "{name}");
    }
}

/// The group and the kind of the first handshake between an outgoing client and
/// a rustls server that has only `server_groups`.
fn handshake(
    prefer_strongest: bool,
    server_groups: &[&'static dyn SupportedKxGroup],
) -> (NamedGroup, HandshakeKind) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(CryptoProvider {
        kx_groups: server_groups.to_vec(),
        ..aws_lc_rs::default_provider()
    }))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let provider = axiam_core::tls::outbound_crypto_provider(prefer_strongest);
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

    let mut server = rustls::ServerConnection::new(Arc::new(server)).unwrap();
    let mut client =
        rustls::ClientConnection::new(Arc::new(client), "localhost".try_into().unwrap()).unwrap();
    while client.is_handshaking() || server.is_handshaking() {
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        let mut wire = wire.as_slice();
        while !wire.is_empty() {
            server.read_tls(&mut wire).unwrap();
            server.process_new_packets().unwrap();
        }
        let mut wire = Vec::new();
        server.write_tls(&mut wire).unwrap();
        let mut wire = wire.as_slice();
        while !wire.is_empty() {
            client.read_tls(&mut wire).unwrap();
            client.process_new_packets().unwrap();
        }
    }
    (
        client.negotiated_key_exchange_group().unwrap().name(),
        client.handshake_kind().unwrap(),
    )
}

/// PQ-1: with the default order a server without ML-KEM answers the first
/// `ClientHello`. The extra round trip is left for a server whose only hybrid
/// group is SecP384r1MLKEM1024, which still gets it when it prefers hybrid
/// groups as rustls does. (OpenSSL 3.5 takes X25519, which it has a share for.)
#[test]
fn by_default_a_server_without_ml_kem_costs_no_extra_round_trip() {
    for (server_groups, expected) in [
        (
            vec![kx_group::X25519],
            (NamedGroup::X25519, HandshakeKind::Full),
        ),
        (
            vec![kx_group::X25519MLKEM768, kx_group::X25519],
            (NamedGroup::X25519MLKEM768, HandshakeKind::Full),
        ),
        (
            vec![kx_group::X25519, kx_group::SECP384R1MLKEM1024],
            (
                NamedGroup::secp384r1MLKEM1024,
                HandshakeKind::FullWithHelloRetryRequest,
            ),
        ),
    ] {
        assert_eq!(handshake(false, &server_groups), expected);
    }
}

/// What the opt-in costs: the extra round trip with a server without ML-KEM.
#[test]
fn preferring_the_strongest_costs_a_round_trip_without_ml_kem_only() {
    for (server_groups, expected) in [
        (
            vec![kx_group::X25519],
            (NamedGroup::X25519, HandshakeKind::FullWithHelloRetryRequest),
        ),
        (
            vec![kx_group::X25519MLKEM768, kx_group::X25519],
            (NamedGroup::X25519MLKEM768, HandshakeKind::Full),
        ),
        (
            vec![kx_group::X25519, kx_group::SECP384R1MLKEM1024],
            (NamedGroup::secp384r1MLKEM1024, HandshakeKind::Full),
        ),
    ] {
        assert_eq!(handshake(true, &server_groups), expected);
    }
}
