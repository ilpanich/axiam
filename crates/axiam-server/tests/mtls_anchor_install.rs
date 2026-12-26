//! What reaches the REST and the gRPC listener of the flagged CAs, when a
//! stored CA cannot be used, when the bundle file cannot be written, and when
//! nothing is flagged any more (batch S4d).
//!
//! The REST verifier is a process-global set once, so the tests share one pair
//! of listeners, built by the production functions, and take turns on it.

mod mtls_common;
mod mtls_connect;
mod mtls_fingerprint;
#[cfg(unix)]
mod mtls_pipe;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axiam_api_rest::ListenerAnchors::{Flagged, FlaggedNotApplied, Operator, OperatorNotRead};
use axiam_api_rest::TrustAnchorReloader as _;
use axiam_api_rest::config::{ClientAuth, TlsConfig};
use axiam_core::ca_keys::CaKeyCustody;
use axiam_core::models::certificate::{KeyAlgorithm, StoreCaCertificate};
use axiam_core::repository::CaCertificateRepository as _;
use axiam_db::SurrealCaCertificateRepository;
use axiam_server::mtls_anchors::{BUNDLE_MARKER, BundleOwner, TrustAnchorReload};
use axiam_server::tls::{
    ClientCaOrigin, GrpcClientAuth, build_grpc_rustls_server_config_with_client_auth,
    build_rustls_server_config_with_origin,
};
use chrono::Utc;
use mtls_common::{ScratchDir, TestCa, client};
use mtls_connect::connect;
use mtls_fingerprint::fingerprint;
#[cfg(unix)]
use mtls_pipe::changing_file;
use rcgen::SanType;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

/// A PEM block whose contents are not base64.
const BROKEN_BLOCK: &str = "-----BEGIN CERTIFICATE-----\n%%%%\n-----END CERTIFICATE-----\n";

struct Listeners {
    rest: Arc<rustls::ServerConfig>,
    grpc: Arc<rustls::ServerConfig>,
    server_ca: TestCa,
    /// The bundle both listeners were built from.
    bundle: PathBuf,
    _dir: ScratchDir,
}

impl Listeners {
    fn build() -> Self {
        let dir = ScratchDir::new();
        let server_ca = TestCa::new("Server CA");
        let (cert, key) = server_ca.leaf(SanType::DnsName("localhost".try_into().unwrap()));
        let cert_path = dir.write("server.pem", &cert);
        let key_path = dir.write("server.key", &key);
        let bundle = dir.write("client-ca-bundle.pem", &TestCa::new("At boot").pem);
        let rest = build_rustls_server_config_with_origin(
            &TlsConfig {
                enabled: true,
                cert_path: Some(cert_path.clone()),
                key_path: Some(key_path.clone()),
                client_auth: ClientAuth::Optional,
                client_ca_path: Some(bundle.clone()),
                ..TlsConfig::default()
            },
            ClientCaOrigin::FlaggedCaBundle,
        )
        .unwrap();
        let grpc = build_grpc_rustls_server_config_with_client_auth(
            &cert_path,
            &key_path,
            &GrpcClientAuth::required(&bundle),
        )
        .unwrap();
        Self {
            rest: Arc::new(rest),
            grpc: Arc::new(grpc),
            server_ca,
            bundle,
            _dir: dir,
        }
    }

    fn accepts(&self, listener: &Arc<rustls::ServerConfig>, ca: &TestCa) -> bool {
        let leaf = ca.leaf(SanType::URI("spiffe://axiam/device".try_into().unwrap()));
        matches!(
            connect(listener, &client(&self.server_ca.pem, &leaf)),
            Ok((true, _))
        )
    }

    /// Whether the REST and the gRPC listener accept a client of `ca`.
    fn trust(&self, ca: &TestCa) -> (bool, bool) {
        (self.accepts(&self.rest, ca), self.accepts(&self.grpc, ca))
    }
}

const BOTH: (bool, bool) = (true, true);
const NEITHER: (bool, bool) = (false, false);

/// The one pair of listeners, for one test at a time.
async fn listeners() -> tokio::sync::MutexGuard<'static, Listeners> {
    static LISTENERS: std::sync::LazyLock<tokio::sync::Mutex<Listeners>> =
        std::sync::LazyLock::new(|| tokio::sync::Mutex::new(Listeners::build()));
    LISTENERS.lock().await
}

struct Cas {
    db: Surreal<Db>,
    repo: SurrealCaCertificateRepository<Db>,
    org: Uuid,
}

impl Cas {
    async fn new() -> Self {
        let db = Surreal::new::<Mem>(()).await.expect("in-memory DB");
        db.use_ns("test").use_db("test").await.expect("ns/db");
        axiam_db::run_migrations(&db).await.expect("migrations");
        Self {
            repo: SurrealCaCertificateRepository::new(db.clone()),
            db,
            org: Uuid::new_v4(),
        }
    }

    fn reloader(&self, bundle: &Path) -> TrustAnchorReload<Db> {
        TrustAnchorReload::new(
            SurrealCaCertificateRepository::new(self.db.clone()),
            Some(bundle.to_path_buf()),
        )
    }

    /// Store a flagged CA recorded as `ca`, whose stored text is `pem`.
    async fn flag_text(&self, ca: &TestCa, pem: String) -> Uuid {
        let id = Uuid::new_v4();
        self.repo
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
        self.set_flag(id, true).await;
        id
    }

    async fn flag(&self, ca: &TestCa) -> Uuid {
        self.flag_text(ca, ca.pem.clone()).await
    }

    async fn set_flag(&self, id: Uuid, flagged: bool) {
        self.repo
            .set_mtls_trust_anchor(self.org, id, flagged)
            .await
            .expect("set the flag");
    }
}

// ---------------------------------------------------------------------------
// S4-AB1: one CA at a time
// ---------------------------------------------------------------------------

/// A stored CA whose text does not parse as a whole, one whose recorded
/// certificate is not in its text and one whose row does not decode: none of
/// them keeps another CA's removal from the listeners.
#[tokio::test]
async fn a_ca_that_cannot_be_used_holds_back_no_other() {
    let on = listeners().await;
    let cas = Cas::new().await;
    let reload = cas.reloader(&on.bundle);
    let (good, removed) = (TestCa::new("Good"), TestCa::new("Removed"));
    cas.flag(&good).await;
    let removed_id = cas.flag(&removed).await;
    assert!(reload.reload().await.complete(), "reload");
    assert_eq!((on.trust(&good), on.trust(&removed)), (BOTH, BOTH));

    let mixed = TestCa::new("Followed by a broken block");
    cas.flag_text(&mixed, format!("{}{BROKEN_BLOCK}", mixed.pem))
        .await;
    let absent = TestCa::new("Not in its own text");
    let absent_id = cas.flag_text(&absent, BROKEN_BLOCK.into()).await;
    let undecodable = cas.flag(&TestCa::new("Undecodable")).await;
    cas.db
        .query(
            "DEFINE FIELD OVERWRITE key_algorithm ON ca_certificate TYPE string; \
             UPDATE type::record('ca_certificate', $id) SET key_algorithm = 'Unreadable'",
        )
        .bind(("id", undecodable.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
    cas.repo.revoke(cas.org, removed_id).await.unwrap();
    let reloaded = reload.reload().await;
    assert!(reloaded.complete(), "the other CAs are installed");
    let mut unusable = reloaded.unusable;
    unusable.sort();
    let mut expected = [absent_id, undecodable].map(|id| id.to_string());
    expected.sort();
    assert_eq!(unusable, expected, "the administrator is told");
    assert_eq!(on.trust(&removed), NEITHER, "revoked");
    assert_eq!(on.trust(&good), BOTH);
    assert_eq!(on.trust(&mixed), BOTH, "its recorded certificate is usable");
    assert_eq!(on.trust(&absent), NEITHER);
}

/// A second certificate in the text of a stored CA is one nobody was shown.
#[tokio::test]
async fn only_the_certificate_a_ca_is_recorded_as_is_trusted() {
    let on = listeners().await;
    let cas = Cas::new().await;
    let (recorded, hidden) = (TestCa::new("Recorded"), TestCa::new("Hidden"));
    cas.flag_text(&recorded, format!("{}{}", recorded.pem, hidden.pem))
        .await;
    assert!(cas.reloader(&on.bundle).reload().await.complete(), "reload");
    assert_eq!(on.trust(&recorded), BOTH);
    assert_eq!(on.trust(&hidden), NEITHER);
    assert!(
        !std::fs::read_to_string(&on.bundle)
            .unwrap()
            .contains(hidden.pem.lines().nth(2).unwrap()),
        "nor written for others to read"
    );
}

// ---------------------------------------------------------------------------
// S4-AB2: the listeners first, then the file
// ---------------------------------------------------------------------------

/// The bundle cannot be written (its directory has become a file, as on a
/// volume that is gone). The removal reaches the listeners all the same.
#[tokio::test]
async fn a_bundle_that_cannot_be_written_does_not_keep_a_removed_ca_trusted() {
    let on = listeners().await;
    let cas = Cas::new().await;
    let (kept, removed) = (TestCa::new("Kept"), TestCa::new("Removed"));
    cas.flag(&kept).await;
    let removed_id = cas.flag(&removed).await;
    assert!(cas.reloader(&on.bundle).reload().await.complete(), "reload");
    assert_eq!(on.trust(&removed), BOTH);

    // The directory's name is now that of a file.
    let dir = on.bundle.parent().unwrap();
    let away = dir.with_extension("away");
    std::fs::rename(dir, &away).unwrap();
    std::fs::write(dir, "not a directory").unwrap();
    cas.set_flag(removed_id, false).await;
    let changed = cas.reloader(&on.bundle).reload().await;
    let trusted = (on.trust(&removed), on.trust(&kept));
    std::fs::remove_file(dir).unwrap();
    std::fs::rename(&away, dir).unwrap();
    assert_eq!(trusted, (NEITHER, BOTH), "un-flagged");
    assert!(changed.complete(), "the listeners follow: {changed:?}");

    // Once the volume is back the bundle follows as well.
    let reload = cas.reloader(&on.bundle);
    reload.refresh().await.expect("refresh");
    assert_eq!(
        std::fs::read_to_string(&on.bundle).unwrap(),
        format!("{BUNDLE_MARKER}{}", kept.pem)
    );
}

// ---------------------------------------------------------------------------
// H-140 / S4-AB3 / S4-AB4: the last CA
// ---------------------------------------------------------------------------

/// Un-flagging the last CA empties the gRPC listener too, sessions included,
/// and the next flagged CA brings it back without a restart.
#[tokio::test]
async fn the_last_ca_leaves_the_grpc_listener_too() {
    let on = listeners().await;
    let cas = Cas::new().await;
    let reload = cas.reloader(&on.bundle);
    let last = TestCa::new("The last one");
    let id = cas.flag(&last).await;
    assert!(reload.reload().await.complete(), "reload");
    assert_eq!(on.trust(&last), BOTH);
    let known = client(
        &on.server_ca.pem,
        &last.leaf(SanType::URI("spiffe://axiam/device".try_into().unwrap())),
    );
    assert!(connect(&on.grpc, &known).is_ok());

    cas.set_flag(id, false).await;
    assert!(reload.reload().await.complete(), "reload");
    assert_eq!(on.trust(&last), NEITHER);
    assert!(
        connect(&on.grpc, &known).is_err(),
        "required: refused, also when it offers its earlier session"
    );

    cas.set_flag(id, true).await;
    assert!(reload.reload().await.complete(), "reload");
    assert_eq!(on.trust(&last), BOTH);
}

/// Nothing is flagged and nothing was: a reload somebody asked for leaves the
/// bundle an operator wrote by hand at that path alone, as the periodic one
/// does.
#[tokio::test]
async fn a_reload_with_nothing_flagged_keeps_an_operators_file() {
    let _on = listeners().await;
    let cas = Cas::new().await;
    let dir = ScratchDir::new();
    let own = TestCa::new("The operator's").pem;
    let path = dir.write("client-ca-bundle.pem", &own);
    let _ = cas.reloader(&path).reload().await;
    assert_eq!(std::fs::read_to_string(&path).unwrap(), own);
}

/// CD-3: nothing is flagged, and whose the bundle is cannot be told. The gRPC
/// listener keeps the set it has; it does not read the file, which lists a CA
/// that was un-flagged. The administrator is told that nothing was applied.
#[tokio::test]
async fn a_bundle_of_unknown_ownership_is_not_read_into_the_listener() {
    let on = listeners().await;
    let cas = Cas::new().await;
    let stale = TestCa::new("Un-flagged");
    let id = cas.flag(&stale).await;
    let before = cas.reloader(&on.bundle);
    assert!(before.reload().await.complete(), "reload");
    cas.set_flag(id, false).await;
    assert!(before.reload().await.complete(), "reload");
    assert_eq!(on.trust(&stale), NEITHER);

    std::fs::write(&on.bundle, &stale.pem).unwrap();
    // A text that is no string: the read of the flagged CAs succeeds, as none
    // is, and the question whose the bundle is fails.
    let set_text = async |text: serde_json::Value| {
        cas.db
            .query(
                "DEFINE FIELD OVERWRITE public_cert_pem ON ca_certificate TYPE any; \
                 UPDATE ca_certificate SET public_cert_pem = $text",
            )
            .bind(("text", text))
            .await
            .unwrap()
            .check()
            .unwrap();
    };
    set_text(0.into()).await;
    let restarted = cas.reloader(&on.bundle);
    let reloaded = restarted.reload().await;
    assert_eq!(on.trust(&stale), NEITHER, "not brought in");
    assert_eq!(reloaded.grpc, Some(FlaggedNotApplied));
    assert_eq!(std::fs::read_to_string(&on.bundle).unwrap(), stale.pem);
    assert!(restarted.refresh().await.is_err(), "it is tried again");

    set_text(stale.pem.clone().into()).await;
    restarted.refresh().await.expect("refresh");
    assert_eq!(on.trust(&stale), NEITHER);
    assert_eq!(std::fs::read_to_string(&on.bundle).unwrap(), BUNDLE_MARKER);
}

/// CD-2: a bundle once recognised as AXIAM's stays so, though it could not be
/// replaced at first and the CAs it was recognised by have been deleted since.
#[tokio::test]
async fn a_recognised_bundle_does_not_become_the_operators() {
    let on = listeners().await;
    let cas = Cas::new().await;
    let stale = TestCa::new("Of a deleted organization");
    let owner = BundleOwner::Axiam { lists_cas: true };
    let restarted = cas.reloader(&on.bundle).with_bundle_owner(&owner);
    std::fs::write(&on.bundle, &stale.pem).unwrap();
    restarted.refresh().await.expect("refresh");
    assert_eq!(on.trust(&stale), NEITHER);
    assert_eq!(std::fs::read_to_string(&on.bundle).unwrap(), BUNDLE_MARKER);
}

/// CD-11: the file cannot be read, here because a directory has its name. That
/// says nothing about whose it is, so the listener keeps its set and it is
/// asked again.
#[tokio::test]
async fn a_bundle_that_cannot_be_read_is_nobodys() {
    let on = listeners().await;
    let cas = Cas::new().await;
    for kind in [
        std::io::ErrorKind::PermissionDenied,
        std::io::ErrorKind::StaleNetworkFileHandle,
        std::io::ErrorKind::Other,
    ] {
        let owner = BundleOwner::of(Err(kind.into()), &cas.repo).await;
        assert!(
            matches!(owner, BundleOwner::Unknown(_)),
            "{kind}: {owner:?}"
        );
    }

    std::fs::remove_file(&on.bundle).unwrap();
    std::fs::create_dir(&on.bundle).unwrap();
    let restarted = cas.reloader(&on.bundle);
    let reloaded = restarted.reload().await;
    let tried_again = restarted.refresh().await;
    std::fs::remove_dir(&on.bundle).unwrap();
    std::fs::write(&on.bundle, "").unwrap();
    assert_eq!(reloaded.grpc, Some(FlaggedNotApplied));
    assert!(tried_again.is_err());
    restarted.refresh().await.expect("refresh");
}

/// CD-11: what the listener trusts is the text whose owner was asked for, not
/// what a second read finds.
#[cfg(unix)]
#[tokio::test]
async fn the_bundle_is_read_once_for_a_decision() {
    let on = listeners().await;
    let cas = Cas::new().await;
    let (own, stale) = (TestCa::new("The operator's"), TestCa::new("Un-flagged"));
    std::fs::remove_file(&on.bundle).unwrap();
    changing_file(&on.bundle, vec![own.pem.clone(), stale.pem.clone()]);
    let reloaded = cas.reloader(&on.bundle).reload().await;
    let trusted = (on.trust(&own), on.trust(&stale));
    std::fs::remove_file(&on.bundle).unwrap();
    std::fs::write(&on.bundle, "").unwrap();
    assert_eq!(reloaded.grpc, Some(Operator(1)));
    assert_eq!(trusted, ((false, true), NEITHER));
}

// ---------------------------------------------------------------------------
// S4-AB6: what the administrator is told
// ---------------------------------------------------------------------------

/// The answer is given listener by listener, also when the read fails.
#[tokio::test]
async fn a_reload_answers_for_each_listener() {
    let on = listeners().await;
    let cas = Cas::new().await;
    cas.flag(&TestCa::new("Flagged")).await;
    let done = cas.reloader(&on.bundle).reload().await;
    assert_eq!(
        (done.https, done.grpc),
        (Some(Flagged(1)), Some(Flagged(1)))
    );

    // The gRPC listener's bundle is one of the operator's when the server
    // writes its own elsewhere.
    let elsewhere = ScratchDir::new().write("client-ca-bundle.pem", "");
    std::fs::write(&on.bundle, "").unwrap();
    let reload = cas.reloader(&elsewhere).reload().await;
    assert_eq!(
        (reload.https, reload.grpc),
        (Some(Flagged(1)), Some(OperatorNotRead))
    );
    assert!(!reload.complete());

    cas.db
        .query("DEFINE FIELD outage ON ca_certificate COMPUTED { THROW 'away' }")
        .await
        .unwrap()
        .check()
        .unwrap();
    let away = cas.reloader(&on.bundle).reload().await;
    let kept = Some(FlaggedNotApplied);
    assert_eq!((away.https, away.grpc), (kept, kept));
}
