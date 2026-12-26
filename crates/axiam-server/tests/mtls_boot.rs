//! What the REST and the gRPC listener trust once `axiam_server::boot::serve`,
//! the function `main` calls, has started them (batch S4d).
//!
//! The gRPC listener is configured by environment variables, and the REST
//! listener's verifier is one per process, so every test runs its scenario in a
//! process of its own: the test binary, started again for that one test.

mod mtls_common;
mod mtls_fingerprint;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axiam_api_rest::HealthChecker;
use axiam_api_rest::health::AlwaysHealthy;
use axiam_auth::config::AuthConfig;
use axiam_core::ca_keys::CaKeyCustody;
use axiam_core::models::certificate::{KeyAlgorithm, StoreCaCertificate};
use axiam_core::repository::CaCertificateRepository as _;
use axiam_db::{DbPool, SurrealCaCertificateRepository};
use axiam_server::boot::{AppConfig, ServeOptions, serve};
use chrono::Utc;
use mtls_common::{ScratchDir, TestCa, client};
use mtls_fingerprint::fingerprint;
use rcgen::SanType;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

const CHILD: &str = "AXIAM_TEST_MTLS_BOOT";

/// Run `scenario` in a process of its own, whose environment has the gRPC
/// listener verify clients under `mode` against `client_ca` in a scratch
/// directory. Fails when that process fails.
fn in_a_process<F: Future<Output = ()>>(
    name: &str,
    mode: &str,
    client_ca: &str,
    scenario: impl FnOnce(Server) -> F,
) {
    if std::env::var(CHILD).as_deref() == Ok(name) {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(async { scenario(Server::prepare().await).await });
        return;
    }
    let dir = ScratchDir::new();
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture"])
        .env(CHILD, name)
        .env("AXIAM_TEST_DIR", &dir.0)
        .env("AXIAM__GRPC_TLS_CERT_PATH", dir.0.join("server.pem"))
        .env("AXIAM__GRPC_TLS_KEY_PATH", dir.0.join("server.key"))
        .env("AXIAM__GRPC_TLS_CLIENT_AUTH", mode)
        .env("AXIAM__GRPC_TLS_CLIENT_CA_PATH", dir.0.join(client_ca))
        .output()
        .expect("the test binary starts again");
    assert!(
        child.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
}

/// The database and the files of a server that is not started yet.
struct Server {
    dir: ScratchDir,
    db: Surreal<Db>,
    cas: SurrealCaCertificateRepository<Db>,
    org: Uuid,
    server_ca: TestCa,
    config: AppConfig,
    rest_port: u16,
    grpc_port: u16,
}

impl Server {
    async fn prepare() -> Self {
        axiam_core::tls::install_process_default();
        let dir = ScratchDir(PathBuf::from(std::env::var("AXIAM_TEST_DIR").unwrap()));
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();

        let server_ca = TestCa::new("Server CA");
        let (cert, key) = server_ca.leaf(SanType::DnsName("localhost".try_into().unwrap()));
        let cert_path = dir.write("server.pem", &cert);
        let key_path = dir.write("server.key", &key);

        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut config = AppConfig::default();
        config.amqp.enabled = false;
        config.auth = AuthConfig {
            jwt_private_key_pem: pair.serialize_pem(),
            jwt_public_key_pem: pair.public_key_pem(),
            jwt_issuer: "axiam-test".into(),
            oauth2_issuer_url: "https://iam.example.test".into(),
            ..AuthConfig::default()
        };
        axiam_auth::client_secret::install_from_config(&config.auth).unwrap();
        config.auth.resolve_keys().unwrap();
        config.server.host = "127.0.0.1".into();
        config.server.port = free_port();
        config.server.tls.enabled = true;
        config.server.tls.cert_path = Some(cert_path);
        config.server.tls.key_path = Some(key_path);
        config.server.tls.trust_anchor_reload_interval_secs = 5;
        config.grpc.host = "127.0.0.1".into();
        config.grpc.port = free_port();
        Self {
            cas: SurrealCaCertificateRepository::new(db.clone()),
            org: Uuid::new_v4(),
            dir,
            db,
            server_ca,
            rest_port: config.server.port,
            grpc_port: config.grpc.port,
            config,
        }
    }

    async fn store(&self, ca: &TestCa, flagged: bool) -> Uuid {
        let id = Uuid::new_v4();
        self.cas
            .create(StoreCaCertificate {
                id,
                organization_id: self.org,
                tenant_id: None,
                parent_ca_id: None,
                subject: "CN=Device CA".into(),
                public_cert_pem: ca.pem.clone(),
                chain_pem: None,
                fingerprint: fingerprint(&ca.pem),
                key_algorithm: KeyAlgorithm::Ed25519,
                not_before: Utc::now() - chrono::Duration::days(1),
                not_after: Utc::now() + chrono::Duration::days(365),
                encrypted_private_key: None,
                key_custody: CaKeyCustody::External,
                key_locator: None,
            })
            .await
            .expect("store the CA");
        self.flag(id, flagged).await;
        id
    }

    async fn flag(&self, id: Uuid, flagged: bool) {
        self.cas
            .set_mtls_trust_anchor(self.org, id, flagged)
            .await
            .expect("set the flag");
    }

    /// Start it, and wait until both listeners answer. `Err` when it does not
    /// start.
    async fn start(&mut self) -> Result<(), String> {
        let (done, mut stopped) = tokio::sync::oneshot::channel();
        let config = std::mem::take(&mut self.config);
        let pool = Arc::new(DbPool::from_embedded(self.db.clone()));
        // The composition root is one very large future; see
        // `minimal_profile_boot.rs`.
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_stack_size(32 * 1024 * 1024)
                    .enable_all()
                    .build()
                    .unwrap();
                let health: Arc<dyn HealthChecker> = Arc::new(AlwaysHealthy);
                let ended = runtime.block_on(serve(config, pool, health, ServeOptions::default()));
                let _ = done.send(ended);
            })
            .unwrap();
        for port in [self.rest_port, self.grpc_port] {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
            while tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_err()
            {
                if let Ok(ended) =
                    tokio::time::timeout(Duration::from_millis(50), &mut stopped).await
                {
                    return Err(format!("{ended:?}"));
                }
                assert!(tokio::time::Instant::now() < deadline, "no listener");
            }
        }
        Ok(())
    }

    /// Whether the listener on `port` serves a client with a certificate of
    /// `ca`. In TLS 1.3 the client is done before the server has judged its
    /// certificate, so what decides is whether an answer comes.
    async fn serves(&self, port: u16, ca: &TestCa) -> bool {
        let leaf = ca.leaf(SanType::URI("spiffe://axiam/device".try_into().unwrap()));
        let mut config = (*client(&self.server_ca.pem, &leaf)).clone();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("the listener answers");
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let Ok(mut tls) = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
        else {
            return false;
        };
        // The HTTP/2 preface and an empty SETTINGS frame.
        let _ = tls
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
            .await;
        let mut answer = [0_u8; 9];
        let read = tokio::time::timeout(Duration::from_secs(10), tls.read_exact(&mut answer)).await;
        read.expect("an answer or a refusal").is_ok()
    }

    async fn rest_serves(&self, ca: &TestCa) -> bool {
        self.serves(self.rest_port, ca).await
    }

    async fn grpc_serves(&self, ca: &TestCa) -> bool {
        self.serves(self.grpc_port, ca).await
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// S4-AB2 / S4-AB5: the bundle cannot be written, as on the read-only mount of
/// the shipped Kubernetes manifests. Both listeners verify clients against the
/// flagged CAs all the same.
#[test]
fn a_bundle_that_cannot_be_written_does_not_switch_verification_off() {
    in_a_process(
        "a_bundle_that_cannot_be_written_does_not_switch_verification_off",
        "required",
        "a-file/bundle.pem",
        |mut server| async move {
            let below = server.dir.write("a-file", "not a directory");
            server.config.server.tls.client_ca_bundle_path = Some(below.join("bundle.pem"));
            let (flagged, stranger) = (TestCa::new("Flagged"), TestCa::new("Stranger"));
            server.store(&flagged, true).await;
            server.start().await.expect("the server starts");
            assert!(server.rest_serves(&flagged).await && server.grpc_serves(&flagged).await);
            assert!(!server.rest_serves(&stranger).await, "REST verifies");
            assert!(!server.grpc_serves(&stranger).await, "gRPC verifies");
        },
    );
}
