//! H-140: a CA flagged, un-flagged or revoked on one replica reaches the
//! listeners of another.
//!
//! This process is the *other* replica. It holds a REST and a gRPC listener
//! built by the production functions and runs the sync task boot spawns. The
//! change is a write to the shared database, which is all this replica would
//! see of it, followed by the signed broadcast or by nothing.
//!
//! One `#[tokio::test]` for the listeners, in a binary of its own: the REST
//! verifier is a process-global set once.

mod mtls_common;
mod mtls_connect;
mod mtls_fingerprint;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axiam_amqp::InternalSigner;
use axiam_amqp::cache_invalidation::NonceGuard;
use axiam_amqp::trust_anchor_reload::{ReloadOutcome, build_signed_reload, process_reload};
use axiam_api_rest::TrustAnchorReloader as _;
use axiam_api_rest::config::{ClientAuth, TlsConfig};
use axiam_core::ca_keys::CaKeyCustody;
use axiam_core::models::certificate::{KeyAlgorithm, StoreCaCertificate};
use axiam_core::repository::CaCertificateRepository as _;
use axiam_db::SurrealCaCertificateRepository;
use axiam_server::mtls_anchors::{
    AnchorSet, BUNDLE_MARKER, Disk, TrustAnchorAnnouncer, TrustAnchorReload, apply, plan,
    spawn_trust_anchor_sync, write_bundle,
};
use axiam_server::tls::{
    ClientCaOrigin, GrpcClientAuth, build_grpc_rustls_server_config_with_client_auth,
    build_rustls_server_config_with_origin,
};
use chrono::Utc;
use mtls_common::{ScratchDir, TestCa, client};
use mtls_connect::connect;
use mtls_fingerprint::fingerprint;
use rcgen::SanType;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use tokio::sync::Notify;
use uuid::Uuid;

/// The master signing key of this run: random, the same for every call.
fn master_key() -> &'static [u8] {
    static KEY: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let parts = [uuid::Uuid::new_v4(), uuid::Uuid::new_v4()];
        parts.iter().flat_map(|u| u.into_bytes()).collect()
    })
}

async fn database() -> Surreal<Db> {
    let db = Surreal::new::<Mem>(()).await.expect("in-memory DB");
    db.use_ns("test").use_db("test").await.expect("ns/db");
    axiam_db::run_migrations(&db).await.expect("migrations");
    db
}

/// Store `ca`, flagged as an mTLS trust anchor. Returns its id.
async fn store_flagged(repo: &SurrealCaCertificateRepository<Db>, org: Uuid, ca: &TestCa) -> Uuid {
    let id = Uuid::new_v4();
    repo.create(StoreCaCertificate {
        id,
        organization_id: org,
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
        key_custody: CaKeyCustody::Vault,
        key_locator: Some(format!("axiam/ca/{id}")),
    })
    .await
    .expect("store the CA");
    repo.set_mtls_trust_anchor(org, id, true)
        .await
        .expect("flag it");
    id
}

/// What the consumer does with a delivery, without the broker.
fn deliver(raw: &[u8], replica: Uuid, guard: &NonceGuard, wake: &Notify) {
    let skew = chrono::Duration::seconds(300);
    let outcome = process_reload(raw, master_key(), replica, guard, skew, Utc::now());
    assert_eq!(outcome, ReloadOutcome::Reload);
    wake.notify_one();
}

/// Wait until `condition` holds, at most `limit`.
async fn within(limit: Duration, what: &str, condition: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + limit;
    while !condition() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "not within {limit:?}: {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

const SOON: Duration = Duration::from_secs(8);

/// Held by every test that installs a set of anchors: the REST listener's
/// verifier is one per process, so another test's set would replace this one's.
static LISTENERS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const NEVER_BY_ITSELF: Duration = Duration::from_secs(3600);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_made_on_another_replica_reaches_both_listeners() {
    let _alone = LISTENERS.lock().await;
    let dir = ScratchDir::new();
    let db = database().await;
    // The other replica's handle on the shared database.
    let elsewhere = SurrealCaCertificateRepository::new(db.clone());
    let org = Uuid::new_v4();
    let (a, b) = (TestCa::new("Device CA A"), TestCa::new("Device CA B"));
    let a_id = store_flagged(&elsewhere, org, &a).await;
    let b_id = store_flagged(&elsewhere, org, &b).await;

    // Boot, as `boot.rs` does it.
    let server_ca = TestCa::new("Server CA");
    let (cert, key) = server_ca.leaf(SanType::DnsName("localhost".try_into().unwrap()));
    let cert_path = dir.write("server.pem", &cert);
    let key_path = dir.write("server.key", &key);
    let mut tls = TlsConfig {
        enabled: true,
        cert_path: Some(cert_path.clone()),
        key_path: Some(key_path.clone()),
        ..TlsConfig::default()
    };
    let anchors = AnchorSet::of(elsewhere.read_mtls_trust_anchors().await.unwrap());
    let boot_plan = plan(&tls, &anchors);
    let bundle = apply(&mut tls, &boot_plan).expect("bundle");
    write_bundle(&bundle, &anchors.pem).unwrap();
    let rest = Arc::new(
        build_rustls_server_config_with_origin(&tls, ClientCaOrigin::FlaggedCaBundle).unwrap(),
    );
    let grpc = Arc::new(
        build_grpc_rustls_server_config_with_client_auth(
            &cert_path,
            &key_path,
            &GrpcClientAuth::required(&bundle),
        )
        .unwrap(),
    );
    let reload = Arc::new(
        TrustAnchorReload::new(
            SurrealCaCertificateRepository::new(db.clone()),
            Some(bundle.clone()),
        )
        .with_installed(Some(anchors.pem.clone()), true),
    );

    // A fresh client each time: these are about new handshakes.
    let accepts = |listener: &Arc<rustls::ServerConfig>, ca: &TestCa| {
        let leaf = ca.leaf(SanType::URI("spiffe://axiam/device".try_into().unwrap()));
        matches!(
            connect(listener, &client(&server_ca.pem, &leaf)),
            Ok((true, _))
        )
    };
    let both_accept = |ca: &TestCa| accepts(&rest, ca) && accepts(&grpc, ca);
    let both_refuse = |ca: &TestCa| !accepts(&rest, ca) && !accepts(&grpc, ca);
    assert!(both_accept(&a) && both_accept(&b), "at boot");

    // --- By message ------------------------------------------------------
    let sync = spawn_trust_anchor_sync(reload.clone(), NEVER_BY_ITSELF);
    let guard = NonceGuard::new();
    let (this_replica, other_replica) = (Uuid::new_v4(), Uuid::new_v4());
    let signer = InternalSigner::new(master_key().to_vec());
    let broadcast = || {
        let raw = build_signed_reload(&signer, other_replica, Utc::now()).unwrap();
        deliver(&raw, this_replica, &guard, &reload.wake());
    };

    elsewhere
        .set_mtls_trust_anchor(org, a_id, false)
        .await
        .unwrap();
    assert!(both_accept(&a), "nothing has told this replica yet");
    broadcast();
    within(SOON, "un-flagged elsewhere, by message", || both_refuse(&a)).await;
    assert!(both_accept(&b), "the CA still flagged is still trusted");

    elsewhere
        .set_mtls_trust_anchor(org, a_id, true)
        .await
        .unwrap();
    broadcast();
    within(SOON, "flagged elsewhere, by message", || both_accept(&a)).await;

    // --- A flood ---------------------------------------------------------
    // Each message is valid. The bundle's reads cannot be counted from here;
    // that the loop is one permit and one read a second is what bounds them,
    // and that a change sent within the flood still arrives is what matters.
    for _ in 0..5_000 {
        broadcast();
    }
    elsewhere
        .set_mtls_trust_anchor(org, a_id, false)
        .await
        .unwrap();
    broadcast();
    within(SOON, "un-flagged within a flood", || both_refuse(&a)).await;
    sync.abort();

    // --- By the periodic read, with no message at all ----------------------
    let sync = spawn_trust_anchor_sync(reload.clone(), Duration::from_secs(1));
    elsewhere
        .set_mtls_trust_anchor(org, a_id, true)
        .await
        .unwrap();
    within(SOON, "flagged elsewhere, by the read", || both_accept(&a)).await;
    elsewhere.revoke(org, a_id).await.unwrap();
    within(SOON, "revoked elsewhere, by the read", || both_refuse(&a)).await;
    assert!(both_accept(&b));

    // --- A failed read ----------------------------------------------------
    // The un-flag is written while the read fails. The set is kept, not emptied; once the read
    // works again the un-flag still arrives, with no message.
    let c = TestCa::new("Device CA C");
    let c_id = store_flagged(&elsewhere, org, &c).await;
    within(SOON, "a further CA", || both_accept(&c)).await;
    db.query(
        "BEGIN; \
         UPDATE type::record('ca_certificate', $id) SET mtls_trust_anchor = false; \
         DEFINE FIELD outage ON ca_certificate COMPUTED { THROW 'the database is away' }; \
         COMMIT;",
    )
    .bind(("id", c_id.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();
    assert!(reload.refresh().await.is_err(), "the read fails");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(both_accept(&b) && both_accept(&c), "the set is kept");
    assert_eq!(count(&bundle), 2, "and so is the bundle");
    db.query("REMOVE FIELD outage ON ca_certificate")
        .await
        .unwrap()
        .check()
        .unwrap();
    within(SOON, "un-flagged during an outage", || both_refuse(&c)).await;
    assert!(both_accept(&b));

    // --- A legitimately empty set -------------------------------------------
    // On both listeners: REST stops asking for a certificate, and the gRPC
    // listener, `required`, refuses every client. The next flagged CA is
    // trusted by both.
    elsewhere
        .set_mtls_trust_anchor(org, b_id, false)
        .await
        .unwrap();
    within(SOON, "the last CA un-flagged", || both_refuse(&b)).await;
    assert_eq!(count(&bundle), 0);
    elsewhere
        .set_mtls_trust_anchor(org, c_id, true)
        .await
        .unwrap();
    within(SOON, "a CA flagged again", || both_accept(&c)).await;
    assert!(both_refuse(&b));
    sync.abort();
    assert_eq!(tls.client_auth, ClientAuth::Optional);
}

fn count(bundle: &Path) -> usize {
    std::fs::read_to_string(bundle)
        .unwrap()
        .matches("BEGIN CERTIFICATE")
        .count()
}

/// A deployment in which nothing was ever flagged: the periodic read leaves
/// the default bundle path alone. An operator may have written a bundle for the
/// gRPC listener there.
#[tokio::test]
async fn a_refresh_with_nothing_flagged_touches_no_file() {
    let dir = ScratchDir::new();
    let db = database().await;
    let hand_written = dir.write("client-ca-bundle.pem", "an operator's own bundle");
    let absent = dir.0.join("absent.pem");
    for path in [&hand_written, &absent] {
        TrustAnchorReload::new(
            SurrealCaCertificateRepository::new(db.clone()),
            Some(path.clone()),
        )
        .refresh()
        .await
        .expect("refresh");
    }
    assert_eq!(
        std::fs::read_to_string(&hand_written).unwrap(),
        "an operator's own bundle"
    );
    assert!(!absent.exists());
}

/// CD-5: boot could not read the flagged CAs. The first retry comes after
/// seconds, not after the interval, also without a broker.
#[tokio::test]
async fn a_start_that_is_not_in_step_is_retried_soon() {
    let _alone = LISTENERS.lock().await;
    let dir = ScratchDir::new();
    let db = database().await;
    let repo = SurrealCaCertificateRepository::new(db.clone());
    store_flagged(&repo, Uuid::new_v4(), &TestCa::new("CA")).await;
    let bundle = dir.0.join("bundle.pem");
    let reload = TrustAnchorReload::new(repo, Some(bundle.clone())).with_installed(None, true);
    let sync = spawn_trust_anchor_sync(Arc::new(reload), NEVER_BY_ITSELF);
    within(SOON, "read again", || bundle.exists()).await;
    sync.abort();
}

/// CD-8: boot gave up on writing the bundle. As long as that write may still
/// come round, no newer one is made that it would undo.
#[tokio::test]
async fn a_write_boot_gave_up_on_does_not_undo_a_newer_one() {
    let _alone = LISTENERS.lock().await;
    let dir = ScratchDir::new();
    let db = database().await;
    let repo = SurrealCaCertificateRepository::new(db.clone());
    let ca = TestCa::new("CA");
    store_flagged(&repo, Uuid::new_v4(), &ca).await;
    let bundle = dir.0.join("bundle.pem");

    let mut disk = Disk::default();
    let (release, held) = std::sync::mpsc::channel::<()>();
    let late = bundle.clone();
    let written = disk.run("the write of boot", move || {
        held.recv().ok();
        write_bundle(&late, "out of date")
    });
    assert!(written.await.is_err(), "boot gives up");
    let reload = TrustAnchorReload::new(repo, Some(bundle.clone()))
        .with_installed(Some(String::new()), false)
        .with_disk(disk);
    assert!(reload.refresh().await.is_err());
    assert!(!bundle.exists(), "the newer write waits its turn");
    release.send(()).unwrap();
    within(SOON, "the late write", || bundle.exists()).await;
    let expected = format!("{BUNDLE_MARKER}{}", ca.pem);
    let deadline = tokio::time::Instant::now() + SOON;
    while reload.refresh().await.is_err() {
        assert!(tokio::time::Instant::now() < deadline, "never in step");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(std::fs::read_to_string(&bundle).unwrap(), expected);
}

struct CountingAnnouncer(Arc<AtomicUsize>);

impl TrustAnchorAnnouncer for CountingAnnouncer {
    fn announce(
        &self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = axiam_core::error::AxiamResult<()>> + Send + '_>,
    > {
        Box::pin(async {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(axiam_core::error::AxiamError::ServiceUnavailable(
                "no broker".into(),
            ))
        })
    }
}

/// The replica that serves the change tells the others, also when it cannot
/// write its own bundle, and a broker that refuses does not fail the change. Following
/// somebody else's change tells nobody, or two replicas would answer each
/// other for ever.
#[tokio::test]
async fn only_a_change_made_here_is_announced() {
    let _alone = LISTENERS.lock().await;
    let dir = ScratchDir::new();
    let db = database().await;
    let sent = Arc::new(AtomicUsize::new(0));
    let repo = SurrealCaCertificateRepository::new(db.clone());
    store_flagged(&repo, Uuid::new_v4(), &TestCa::new("CA")).await;
    let reloader = |bundle: std::path::PathBuf| {
        TrustAnchorReload::new(
            SurrealCaCertificateRepository::new(db.clone()),
            Some(bundle),
        )
        .with_announcer(Arc::new(CountingAnnouncer(sent.clone())))
    };

    let here = reloader(dir.0.join("bundle.pem"));
    here.refresh().await.expect("refresh");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(sent.load(Ordering::SeqCst), 0, "following is silent");
    assert!(here.reload().await.complete(), "the change does not fail");
    within(SOON, "announced", || sent.load(Ordering::SeqCst) == 1).await;

    // The bundle cannot be written below a file. That does not fail the change
    // either (S4-AB2), and a refresh reports it until it is written.
    let blocked = reloader(dir.write("a-file", "x").join("bundle.pem"));
    assert!(
        blocked.reload().await.complete(),
        "the change does not fail"
    );
    assert!(blocked.refresh().await.is_err());
    within(SOON, "announced all the same", || {
        sent.load(Ordering::SeqCst) == 2
    })
    .await;
}
