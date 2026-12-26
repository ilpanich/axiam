//! What the REST and the gRPC listener trust once `axiam_server::boot::serve`,
//! the function `main` calls, has started them (batch S4d).
//!
//! The gRPC listener is configured by environment variables, and the REST
//! listener's verifier is one per process, so every test runs its scenario in a
//! process of its own: the test binary, started again for that one test.

mod mtls_common;
mod mtls_fingerprint;
#[cfg(unix)]
mod mtls_pipe;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axiam_api_rest::HealthChecker;
use axiam_api_rest::config::ClientAuth;
use axiam_api_rest::health::AlwaysHealthy;
use axiam_auth::config::AuthConfig;
use axiam_core::ca_keys::CaKeyCustody;
use axiam_core::models::certificate::{KeyAlgorithm, StoreCaCertificate};
use axiam_core::repository::CaCertificateRepository as _;
use axiam_db::{DbPool, SurrealCaCertificateRepository};
use axiam_server::boot::{AppConfig, ServeOptions, serve};
use axiam_server::mtls_anchors::BUNDLE_MARKER;
use chrono::Utc;
use mtls_common::{ScratchDir, TestCa, client};
use mtls_fingerprint::fingerprint;
#[cfg(unix)]
use mtls_pipe::changing_file;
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
        let id = self.store_text(ca, ca.pem.clone()).await;
        self.flag(id, flagged).await;
        id
    }

    /// Store a CA recorded as `ca`, whose stored text is `pem`.
    async fn store_text(&self, ca: &TestCa, pem: String) -> Uuid {
        let id = Uuid::new_v4();
        self.cas
            .create(StoreCaCertificate {
                id,
                organization_id: self.org,
                tenant_id: None,
                parent_ca_id: None,
                subject: "CN=Device CA".into(),
                public_cert_pem: pem,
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

/// The file the flagged CAs are written to, beside the server's certificate.
const BUNDLE: &str = "client-ca-bundle.pem";

/// Wait until `condition` holds; the database is read again every 5 seconds.
async fn eventually<F: Future<Output = bool>>(what: &str, condition: impl Fn() -> F) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !condition().await {
        assert!(tokio::time::Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// H-140: nothing is flagged. The server starts, REST answers, gRPC refuses
/// every client; and the first CA flagged is trusted without a restart.
#[test]
fn a_server_without_a_flagged_ca_starts_and_refuses_every_grpc_client() {
    in_a_process(
        "a_server_without_a_flagged_ca_starts_and_refuses_every_grpc_client",
        "required",
        BUNDLE,
        |mut server| async move {
            let ca = TestCa::new("Flagged later");
            let id = server.store(&ca, false).await;
            server.start().await.expect("the server starts");
            assert!(server.rest_serves(&ca).await);
            assert!(!server.grpc_serves(&ca).await, "nothing is flagged");
            server.flag(id, true).await;
            let trusted = async || server.grpc_serves(&ca).await;
            eventually("the flagged CA is trusted", trusted).await;
        },
    );
}

/// The same under `optional`: no certificate is asked for, so a client is
/// served, certificate or not.
#[test]
fn an_optional_grpc_listener_without_a_flagged_ca_asks_for_no_certificate() {
    in_a_process(
        "an_optional_grpc_listener_without_a_flagged_ca_asks_for_no_certificate",
        "optional",
        BUNDLE,
        |mut server| async move {
            server.start().await.expect("the server starts");
            assert!(server.grpc_serves(&TestCa::new("Anybody")).await);
        },
    );
}

/// S4-AB4: the last CA was un-flagged while the bundle could not be written,
/// or by a release that kept it. A bundle of AXIAM's, with its first line or,
/// from 1.7, without it, is not trusted against the database.
#[test]
fn a_stale_bundle_of_axiams_is_not_trusted() {
    in_a_process(
        "a_stale_bundle_of_axiams_is_not_trusted",
        "required",
        BUNDLE,
        |mut server| async move {
            // As 1.7 wrote it: a CA imported with a second certificate in its
            // text, all of it.
            let (stale, hidden) = (TestCa::new("Un-flagged"), TestCa::new("Hidden"));
            let text = format!("{}{}", stale.pem, hidden.pem);
            server.store_text(&stale, text.clone()).await;
            server.dir.write(BUNDLE, &text);
            server.start().await.expect("the server starts");
            assert!(!server.grpc_serves(&stale).await && !server.grpc_serves(&hidden).await);
        },
    );
}

/// The same with the first line AXIAM writes, whatever the file holds: also a
/// CA whose organization has been deleted.
#[test]
fn a_marked_bundle_is_not_trusted_against_the_database() {
    in_a_process(
        "a_marked_bundle_is_not_trusted_against_the_database",
        "required",
        BUNDLE,
        |mut server| async move {
            let deleted = TestCa::new("Of a deleted organization");
            server
                .dir
                .write(BUNDLE, &format!("{BUNDLE_MARKER}{}", deleted.pem));
            server.start().await.expect("the server starts");
            assert!(!server.grpc_serves(&deleted).await);
        },
    );
}

/// A bundle an operator wrote by hand at that path, which 1.7 allowed: its CA
/// is on no record. It is kept, as long as nothing is flagged.
#[test]
fn an_operators_bundle_at_the_managed_path_is_kept() {
    in_a_process(
        "an_operators_bundle_at_the_managed_path_is_kept",
        "required",
        BUNDLE,
        |mut server| async move {
            let (own, stranger) = (TestCa::new("The operator's"), TestCa::new("Stranger"));
            server.dir.write(BUNDLE, &own.pem);
            server.start().await.expect("the server starts");
            assert!(server.grpc_serves(&own).await);
            assert!(!server.grpc_serves(&stranger).await);
        },
    );
}

/// The database cannot be read at start: the file is used. (The outage is a
/// field that fails for every row read, so one must be flagged.) The first read that
/// works puts the listener in step, here with nothing flagged.
#[test]
fn a_bundle_used_during_an_outage_gives_way_to_the_database() {
    in_a_process(
        "a_bundle_used_during_an_outage_gives_way_to_the_database",
        "required",
        BUNDLE,
        |mut server| async move {
            let ca = TestCa::new("Un-flagged");
            server.store(&ca, true).await;
            server.dir.write(BUNDLE, &ca.pem);
            let outage = "DEFINE FIELD outage ON ca_certificate COMPUTED { THROW 'away' }";
            server.db.query(outage).await.unwrap().check().unwrap();
            server.start().await.expect("the server starts");
            assert!(server.grpc_serves(&ca).await, "the file is used");
            let over = "BEGIN; REMOVE FIELD outage ON ca_certificate; \
                        UPDATE ca_certificate SET mtls_trust_anchor = false; COMMIT;";
            server.db.query(over).await.unwrap().check().unwrap();
            let refused = async || !server.grpc_serves(&ca).await;
            eventually("nothing is flagged", refused).await;
        },
    );
}

/// Set the stored text of every CA. One that is no string makes the question
/// whose the bundle is fail, and not, while nothing is flagged, the read of the
/// flagged CAs.
async fn set_text(db: &Surreal<Db>, text: serde_json::Value) {
    db.query(
        "DEFINE FIELD OVERWRITE public_cert_pem ON ca_certificate TYPE any; \
         UPDATE ca_certificate SET public_cert_pem = $text",
    )
    .bind(("text", text))
    .await
    .unwrap()
    .check()
    .unwrap();
}

/// CD-1: whose the bundle is cannot be told at start. Nothing is flagged, so it
/// is not trusted, and it is replaced once the database answers.
#[test]
fn a_bundle_of_unknown_ownership_is_not_trusted() {
    in_a_process(
        "a_bundle_of_unknown_ownership_is_not_trusted",
        "required",
        BUNDLE,
        |mut server| async move {
            let stale = TestCa::new("Un-flagged");
            server.store(&stale, false).await;
            let bundle = server.dir.write(BUNDLE, &stale.pem);
            set_text(&server.db, 0.into()).await;
            server.start().await.expect("the server starts");
            assert!(!server.grpc_serves(&stale).await, "nothing is flagged");
            // A further failed attempt does not bring it in either.
            tokio::time::sleep(Duration::from_secs(7)).await;
            assert!(!server.grpc_serves(&stale).await, "nor later");
            assert_eq!(std::fs::read_to_string(&bundle).unwrap(), stale.pem);
            set_text(&server.db, stale.pem.clone().into()).await;
            let replaced = async || std::fs::read_to_string(&bundle).unwrap() == BUNDLE_MARKER;
            eventually("the bundle is replaced", replaced).await;
            assert!(!server.grpc_serves(&stale).await);
        },
    );
}

/// The same with a bundle that turns out to be the operator's: refused while
/// that cannot be told, trusted as soon as it can.
#[test]
fn an_operators_bundle_is_trusted_once_it_is_known_to_be_theirs() {
    in_a_process(
        "an_operators_bundle_is_trusted_once_it_is_known_to_be_theirs",
        "required",
        BUNDLE,
        |mut server| async move {
            let (own, on_record) = (TestCa::new("The operator's"), TestCa::new("On record"));
            server.store(&on_record, false).await;
            let text = format!("{}{}", own.pem, on_record.pem);
            let bundle = server.dir.write(BUNDLE, &text);
            set_text(&server.db, 0.into()).await;
            server.start().await.expect("the server starts");
            assert!(!server.grpc_serves(&own).await);
            set_text(&server.db, on_record.pem.clone().into()).await;
            let trusted = async || server.grpc_serves(&own).await;
            eventually("the operator's bundle is trusted", trusted).await;
            assert_eq!(std::fs::read_to_string(&bundle).unwrap(), text);
        },
    );
}

/// CD-11: the bundle cannot be read at start, here because a directory has its
/// name. Nothing is flagged: the server starts and gRPC refuses every client,
/// until the operator's file can be read.
#[test]
fn a_bundle_that_cannot_be_read_at_start_is_read_later() {
    in_a_process(
        "a_bundle_that_cannot_be_read_at_start_is_read_later",
        "required",
        BUNDLE,
        |mut server| async move {
            let own = TestCa::new("The operator's");
            let bundle = server.dir.0.join(BUNDLE);
            std::fs::create_dir(&bundle).unwrap();
            server.start().await.expect("the server starts");
            assert!(!server.grpc_serves(&own).await);
            std::fs::remove_dir(&bundle).unwrap();
            server.dir.write(BUNDLE, &own.pem);
            let trusted = async || server.grpc_serves(&own).await;
            eventually("the operator's bundle is trusted", trusted).await;
        },
    );
}

/// CD-11: at start too the listener trusts the text whose owner was asked for,
/// not what a second read finds.
#[cfg(unix)]
#[test]
fn the_bundle_is_read_once_at_start() {
    in_a_process(
        "the_bundle_is_read_once_at_start",
        "required",
        BUNDLE,
        |mut server| async move {
            let (own, stale) = (TestCa::new("The operator's"), TestCa::new("Un-flagged"));
            let texts = vec![own.pem.clone(), stale.pem.clone(), stale.pem.clone()];
            changing_file(&server.dir.0.join(BUNDLE), texts);
            server.start().await.expect("the server starts");
            assert!(!server.grpc_serves(&stale).await, "a later read");
            assert!(server.grpc_serves(&own).await, "the text that was judged");
        },
    );
}

/// CD-2: a bundle of 1.7 is known as AXIAM's by the CAs on record. The start
/// that recognises it replaces it, so that it is not taken for the operator's
/// at the next one, when the organization has been deleted.
#[test]
fn a_stale_bundle_is_replaced_while_it_can_be_recognised() {
    in_a_process(
        "a_stale_bundle_is_replaced_while_it_can_be_recognised",
        "required",
        BUNDLE,
        |mut server| async move {
            let stale = TestCa::new("Un-flagged");
            server.store(&stale, false).await;
            let bundle = server.dir.write(BUNDLE, &stale.pem);
            server.start().await.expect("the server starts");
            let replaced = async || std::fs::read_to_string(&bundle).unwrap() == BUNDLE_MARKER;
            eventually("the bundle is replaced", replaced).await;
            let deleted = "DELETE ca_certificate";
            server.db.query(deleted).await.unwrap().check().unwrap();
            tokio::time::sleep(Duration::from_secs(6)).await;
            assert!(!server.grpc_serves(&stale).await);
        },
    );
}

/// An operator's own bundle must hold a CA, as before.
#[test]
fn an_empty_bundle_of_the_operators_own_refuses_to_start() {
    in_a_process(
        "an_empty_bundle_of_the_operators_own_refuses_to_start",
        "required",
        "own.pem",
        |mut server| async move {
            server.dir.write("own.pem", "");
            server.start().await.expect_err("nothing to verify against");
        },
    );
}

/// The REST listener's rule is unchanged: told to ask for a certificate, it
/// refuses to start without a flagged CA or a bundle of the operator's.
fn rest_refuses_to_start_without_a_ca(name: &str, client_auth: ClientAuth) {
    in_a_process(name, "optional", BUNDLE, |mut server| async move {
        server.config.server.tls.client_auth = client_auth;
        let refused = server.start().await.expect_err("nothing to verify against");
        assert!(refused.contains("client_ca_path"), "{refused}");
    });
}

#[test]
fn a_required_rest_listener_without_a_ca_refuses_to_start() {
    let name = "a_required_rest_listener_without_a_ca_refuses_to_start";
    rest_refuses_to_start_without_a_ca(name, ClientAuth::Required);
}

/// CD-7: not only under `required`.
#[test]
fn an_optional_rest_listener_without_a_ca_refuses_to_start() {
    let name = "an_optional_rest_listener_without_a_ca_refuses_to_start";
    rest_refuses_to_start_without_a_ca(name, ClientAuth::Optional);
}

#[test]
fn an_optional_self_signed_rest_listener_without_a_ca_refuses_to_start() {
    let name = "an_optional_self_signed_rest_listener_without_a_ca_refuses_to_start";
    rest_refuses_to_start_without_a_ca(name, ClientAuth::OptionalSelfSigned);
}
