//! Building the mTLS client trust store out of the organization CAs an operator
//! flagged in the admin UI.
//!
//! # What this is for
//!
//! `AXIAM__SERVER__TLS__CLIENT_AUTH` and `AXIAM__SERVER__TLS__CLIENT_CA_PATH`
//! are how the rustls listener is told to verify client certificates. Setting
//! them by hand means an operator has to get a copy of their organization CA's
//! certificate onto the server volume themselves, keep it in step with the CA
//! they actually issue from, and remember to remove it when they rotate — for a
//! CA that AXIAM generated, holds, and already shows them on a page.
//!
//! Flagging a CA
//! ([`axiam_core::models::certificate::CaCertificate::mtls_trust_anchor`]) does
//! that work instead: the certificate is exported at startup and the listener is
//! pointed at it.
//!
//! # The private key is not involved
//!
//! Only `public_cert_pem` is written. The signing key stays wherever its
//! custodian put it — Vault, under the deployment's own policy — and never
//! reaches the volume. Nothing is weakened by the copy: a trust anchor is
//! public by construction. It is what the server offers every client during the
//! handshake, and every device that validates an AXIAM-issued chain already
//! holds it.
//!
//! # Applying a change without a restart
//!
//! rustls builds its `RootCertStore` once, when the `ServerConfig` is
//! constructed, and actix-web binds that config for the life of the process —
//! so flagging a CA used to change what the *next* boot trusted, and the API
//! said so.
//!
//! What rustls does consult per handshake is the **verifier**. A verifier that
//! delegates to a swappable anchor set therefore gives the config something
//! permanent to hold while what it trusts changes underneath;
//! [`crate::tls::ReloadableClientCertVerifier`] is that, and
//! [`TrustAnchorReload`] here is what drives it from the handler that flags a
//! CA. The bundle on disk is still written and still read at every boot, so a
//! restart reaches the same state by the same path.
//!
//! A REST listener built from a `client_ca_path` the operator curated is the
//! exception: a reload re-reads that file rather than installing the flagged
//! set, because boot never replaces an operator's path and a reload must not
//! reach a state the next boot would not. Under `client_auth = required` an
//! empty set is refused rather than installed, so a reload never stops the
//! listener requesting certificates (N19). See
//! [`crate::tls::reload_trust_anchors`].
//!
//! The gRPC listener, when `AXIAM__GRPC_TLS_CLIENT_AUTH` verifies clients,
//! holds a verifier of its own on the same mechanism and is reloaded by the
//! same call: it re-reads `AXIAM__GRPC_TLS_CLIENT_CA_PATH`, so pointing that at
//! this bundle gives both listeners one anchor set (S-8).
//!
//! # Every replica follows (H-140)
//!
//! The replica that serves the change reloads its own listeners and broadcasts
//! a signed message that only says "read again"
//! ([`axiam_amqp::trust_anchor_reload`]). Every other replica then reads the
//! database itself, and each one also does so on an interval
//! ([`spawn_trust_anchor_sync`]), so a lost message or a deployment without a
//! broker converges too.
//!
//! Connections already established keep the verifier they handshook with. That
//! is correct rather than a limitation: a certificate accepted a moment ago
//! does not become invalid mid-connection, and ending a session that is already
//! authenticated is what session revocation is for.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axiam_api_rest::config::{ClientAuth, TlsConfig};
use axiam_core::error::{AxiamError, AxiamResult};
use tokio::sync::{Mutex, Notify};

/// The bundle filename used when only [`TlsConfig::cert_path`] is known.
const DEFAULT_BUNDLE_FILENAME: &str = "client-ca-bundle.pem";

/// What [`plan`] decided to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorPlan {
    /// Nothing to do. No CA is flagged, so the deployment's TLS posture is
    /// untouched — the case every existing deployment is in.
    NoAnchors,
    /// CAs are flagged but there is nowhere to put the bundle: neither
    /// `client_ca_bundle_path` nor `cert_path` is set, so no path can be
    /// derived. Reported to the operator rather than guessed at.
    NoBundlePath,
    /// CAs are flagged, but the operator's own `client_ca_path` names the very
    /// file the bundle would be written to (wave-5 review F4(a)). That file is
    /// theirs: nothing is written and nothing changes. Reported, because the
    /// flagged CAs do not reach the listener.
    OperatorOwnsBundlePath {
        /// The operator's file.
        path: PathBuf,
        /// How many CAs are flagged, for the warning.
        anchor_count: usize,
    },
    /// Write `pem` to `path`, and apply `client_auth` / `client_ca_path` as
    /// described by the two booleans.
    Write {
        /// Where the bundle goes.
        path: PathBuf,
        /// The concatenated PEM certificates.
        pem: String,
        /// How many CAs went in, for the startup log line.
        anchor_count: usize,
        /// Whether to turn `client_auth` on. False when the operator already
        /// chose a mode, which is never overridden.
        set_client_auth: bool,
        /// Whether to point `client_ca_path` at the bundle. False when the
        /// operator named their own bundle, which is never overridden.
        set_client_ca_path: bool,
    },
}

/// Where the bundle should be written, given the TLS configuration.
///
/// An explicit `client_ca_bundle_path` wins. Otherwise the bundle goes beside
/// the server's certificate, which is the directory an operator has already had
/// to make readable-and-writable for TLS material — inventing a path under
/// `/var/lib` would work on one packaging and not another.
pub fn bundle_path(tls: &TlsConfig) -> Option<PathBuf> {
    if let Some(ref explicit) = tls.client_ca_bundle_path {
        return Some(explicit.clone());
    }
    tls.cert_path
        .as_ref()
        .and_then(|p| p.parent())
        .map(|dir| dir.join(DEFAULT_BUNDLE_FILENAME))
}

/// Whether the operator's own `client_ca_path` names the file the flagged-CA
/// bundle is written to (wave-5 review F4(a)) — typically
/// `<dir of cert_path>/client-ca-bundle.pem`, named by an operator who curated
/// that file themselves.
///
/// Read off the configuration **before** [`apply`]: afterwards a path boot set
/// to the bundle looks the same. When it holds, boot ([`plan`]) and every
/// reload ([`TrustAnchorReload`]) leave the file alone, and the REST listener
/// re-reads it on a reload as any operator bundle
/// ([`crate::tls::ClientCaOrigin::Operator`]).
pub fn operator_owns_bundle_path(tls: &TlsConfig) -> bool {
    match (tls.client_ca_path.as_deref(), bundle_path(tls)) {
        (Some(configured), Some(bundle)) => crate::tls::same_file(configured, &bundle),
        _ => false,
    }
}

/// A flagged CA that is not trusted because its row or its text cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedCa {
    /// The CA's id.
    pub id: String,
    /// What is wrong with it.
    pub reason: String,
}

/// The client trust anchors the flagged CAs come to.
///
/// Built CA by CA (S4-AB1): the one certificate AXIAM recorded of each
/// ([`axiam_pki::recorded_certificate`]), and nothing else its stored text may
/// hold. A CA that has none, or one the TLS stack does not take as a trust
/// anchor, is left out and named; it holds back no other CA's change, and if it
/// was trusted before it no longer is.
///
/// A CA's `chain_pem` is **not** included. Under `vault_pki` custody
/// `public_cert_pem` is the signing intermediate and `chain_pem` carries the
/// root above it; adding the root to a *client* trust store would extend trust
/// to everything else that root ever signs, which is broader than the operator
/// flagged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnchorSet {
    /// The certificates, each one PEM block on lines of its own.
    pub pem: String,
    /// How many there are.
    pub count: usize,
    /// The flagged CAs that are not among them.
    pub skipped: Vec<SkippedCa>,
}

impl AnchorSet {
    /// The set `rows` come to.
    pub fn of(rows: axiam_db::MtlsTrustAnchorRows) -> Self {
        let mut set = Self::default();
        for (id, reason) in rows.unreadable {
            set.skipped.push(SkippedCa { id, reason });
        }
        for ca in &rows.anchors {
            let usable = axiam_pki::recorded_certificate(ca)
                .map_err(|e| e.to_string())
                .and_then(|recorded| {
                    axiam_pki::check_trust_anchor(&recorded.der).map(|()| recorded.pem)
                });
            match usable {
                Ok(pem) => {
                    set.pem.push_str(&pem);
                    set.count += 1;
                }
                Err(reason) => set.skipped.push(SkippedCa {
                    id: ca.id.to_string(),
                    reason,
                }),
            }
        }
        set
    }

    /// Log the flagged CAs that are not trusted.
    pub fn report_skipped(&self) {
        for ca in &self.skipped {
            tracing::error!(
                ca_id = %ca.id,
                reason = %ca.reason,
                "a CA is flagged as an mTLS trust anchor but cannot be used as one and is NOT \
                 trusted; import it again, or un-flag it"
            );
        }
    }
}

/// Decide what to do with the flagged CAs, without touching the filesystem.
///
/// Split from the doing so the decision — especially "does an operator's
/// explicit setting survive?" — is testable without a disk or a database.
///
/// # Examples
///
/// ```
/// use axiam_api_rest::config::{ClientAuth, TlsConfig};
/// use axiam_server::mtls_anchors::{plan, AnchorPlan, AnchorSet};
///
/// // No flagged CAs: nothing changes, which is every existing deployment.
/// let tls = TlsConfig::default();
/// assert_eq!(plan(&tls, &AnchorSet::default()), AnchorPlan::NoAnchors);
/// ```
pub fn plan(tls: &TlsConfig, anchors: &AnchorSet) -> AnchorPlan {
    if anchors.count == 0 {
        return AnchorPlan::NoAnchors;
    }
    let Some(path) = bundle_path(tls) else {
        return AnchorPlan::NoBundlePath;
    };
    if operator_owns_bundle_path(tls) {
        return AnchorPlan::OperatorOwnsBundlePath {
            path,
            anchor_count: anchors.count,
        };
    }
    AnchorPlan::Write {
        path,
        pem: anchors.pem.clone(),
        anchor_count: anchors.count,
        // An operator who set `client_auth` made a decision — including the
        // decision to leave it `off` while keeping a CA flagged for a later
        // change. `Off` is the default, so "still Off" is the only reading
        // available here that does not override a deliberate `required`.
        set_client_auth: tls.client_auth == ClientAuth::Off,
        // Likewise: a bundle the operator named is theirs. Pointing at ours
        // instead would replace a trust store they curated with one assembled
        // from database rows.
        set_client_ca_path: tls.client_ca_path.is_none(),
    }
}

/// Apply a [`AnchorPlan::Write`] to `tls`, writing the bundle to disk.
///
/// Returns the path written on success.
///
/// # Errors
///
/// Any I/O failure creating the directory or writing the file.
pub fn apply(tls: &mut TlsConfig, plan: &AnchorPlan) -> std::io::Result<Option<PathBuf>> {
    let AnchorPlan::Write {
        path,
        pem,
        set_client_auth,
        set_client_ca_path,
        ..
    } = plan
    else {
        return Ok(None);
    };

    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    write_bundle(path, pem)?;

    if *set_client_auth {
        // `Optional`, never `Required`. A server that suddenly refuses every
        // client without a certificate would lock every browser out of the
        // admin UI the moment an operator flagged a CA — including the operator
        // who flagged it. `Optional` verifies a certificate when one is offered
        // and lets password and passkey logins carry on working, which is the
        // posture an IoT deployment actually wants: devices authenticate by
        // certificate, humans do not.
        tls.client_auth = ClientAuth::Optional;
    }
    if *set_client_ca_path {
        tls.client_ca_path = Some(path.clone());
    }
    Ok(Some(path.clone()))
}

/// Write `pem` to `path`, replacing whatever was there.
///
/// The bundle is rebuilt from the database on every boot, so a partial write
/// from a previous crash is not something to preserve. It is also not secret —
/// these are the certificates the server hands to every client — so no special
/// permissions are set beyond the process umask.
fn write_bundle(path: &Path, pem: &str) -> std::io::Result<()> {
    std::fs::write(path, pem)
}

// ---------------------------------------------------------------------------
// Live reload
// ---------------------------------------------------------------------------

/// How long one read of the flagged CAs may take. It is made under the lock
/// every reload takes, so a read that never answers must not hold it for good.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// The least time between two reads the sync task makes, however many
/// broadcasts arrive.
const MIN_SYNC_GAP: Duration = Duration::from_secs(1);

/// How soon the sync task tries again after a failure. Doubled on each further
/// failure, up to the configured interval.
const SYNC_RETRY: Duration = Duration::from_secs(5);

type AnnounceFuture<'a> = Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>>;

/// Tells the other replicas to read their anchors again.
pub trait TrustAnchorAnnouncer: Send + Sync {
    /// Send the message.
    ///
    /// # Errors
    ///
    /// It demonstrably did not go out. The other replicas then follow on their
    /// next periodic read.
    fn announce(&self) -> AnnounceFuture<'_>;
}

impl TrustAnchorAnnouncer for axiam_amqp::TrustAnchorReloadPublisher {
    fn announce(&self) -> AnnounceFuture<'_> {
        Box::pin(async move {
            self.publish()
                .await
                .map_err(|e| AxiamError::ServiceUnavailable(e.to_string()))
        })
    }
}

/// Rebuilds the trust anchor bundle from the database and installs it on the
/// running listener.
///
/// Registered in `AppState` at startup as the implementation of
/// [`axiam_api_rest::TrustAnchorReloader`], and driven by
/// [`spawn_trust_anchor_sync`]. It holds the CA repository and the resolved
/// bundle path — the same path the boot sequence wrote, so a reload and a
/// restart converge on the same file.
pub struct TrustAnchorReload<C: surrealdb::Connection> {
    ca_repo: axiam_db::SurrealCaCertificateRepository<C>,
    /// Where the bundle is written. `None` when no path could be derived, or
    /// when the operator's own `client_ca_path` names that file
    /// ([`operator_owns_bundle_path`]), which is never written: nothing on
    /// disk changes, and the REST listener re-reads the operator's file.
    bundle_path: Option<PathBuf>,
    /// The set this process last installed; `None` after an attempt that did
    /// not reach every listener, so that the next one is made in full.
    ///
    /// Held from the read to the install. Without it two reloads could
    /// overlap, and the one that read before an un-flag install after it.
    installed: Mutex<Option<String>>,
    /// The flagged CAs the last read could not use, so that they are logged
    /// when they change and not on every read.
    skipped: std::sync::Mutex<Vec<SkippedCa>>,
    announcer: Option<Arc<dyn TrustAnchorAnnouncer>>,
    /// Asks the sync task for a read now.
    wake: Arc<Notify>,
}

impl<C: surrealdb::Connection> TrustAnchorReload<C> {
    /// A reloader for a listener that holds no flagged CA yet.
    pub fn new(
        ca_repo: axiam_db::SurrealCaCertificateRepository<C>,
        bundle_path: Option<PathBuf>,
    ) -> Self {
        Self {
            ca_repo,
            bundle_path,
            installed: Mutex::new(Some(String::new())),
            skipped: std::sync::Mutex::new(Vec::new()),
            announcer: None,
            wake: Arc::new(Notify::new()),
        }
    }

    /// The flagged CAs boot installed ([`installed_by`]).
    ///
    /// What a refresh finds is compared with this. In particular a deployment
    /// that never flagged a CA has nothing installed and nothing in the
    /// database, so its files are never touched: a bundle an operator wrote for
    /// the gRPC listener at the default path is not emptied.
    pub fn with_installed(mut self, pem: String) -> Self {
        self.installed = Mutex::new(Some(pem));
        self
    }

    /// The flagged CAs boot found unusable, and logged.
    pub fn with_skipped(mut self, skipped: Vec<SkippedCa>) -> Self {
        self.skipped = std::sync::Mutex::new(skipped);
        self
    }

    /// Log the flagged CAs `set` leaves out, if they are not those the last
    /// read left out.
    fn note_skipped(&self, set: &AnchorSet) {
        let mut known = self
            .skipped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *known != set.skipped {
            set.report_skipped();
            known.clone_from(&set.skipped);
        }
    }

    /// Tell the other replicas after each change made on this one.
    pub fn with_announcer(mut self, announcer: Arc<dyn TrustAnchorAnnouncer>) -> Self {
        self.announcer = Some(announcer);
        self
    }

    /// Set this to have the sync task read the database now.
    pub fn wake(&self) -> Arc<Notify> {
        Arc::clone(&self.wake)
    }

    /// Bring this replica's listeners in step with the database, if they are
    /// not. Says nothing to the other replicas.
    ///
    /// # Errors
    ///
    /// The database could not be read, or the set could not be installed. The
    /// listeners keep what they have, and the next call tries again.
    pub async fn refresh(&self) -> AxiamResult<()> {
        self.bring_in_step(true).await.map(|_| ())
    }

    async fn bring_in_step(&self, only_if_changed: bool) -> AxiamResult<Option<usize>> {
        let mut installed = self.installed.lock().await;

        // Re-read rather than accept a delta from the caller. The listener's
        // trust store is a whole set, the database is what a restart would
        // read, and rebuilding from it is what keeps the two from drifting
        // — including when two administrators toggle two CAs at once.
        //
        // A read that fails or never answers returns here, before anything is
        // touched. An empty answer to a read that succeeded is the truth.
        let rows = tokio::time::timeout(READ_TIMEOUT, self.ca_repo.read_mtls_trust_anchors())
            .await
            .map_err(|_| {
                AxiamError::Internal("reading the mTLS trust anchors timed out".to_string())
            })??;
        let set = AnchorSet::of(rows);
        self.note_skipped(&set);
        let pem = set.pem;
        if only_if_changed && installed.as_deref() == Some(pem.as_str()) {
            return Ok(None);
        }
        // Unknown until the whole of what follows has succeeded, also when
        // this future is dropped half way.
        *installed = None;

        // Write the bundle first. If the process dies between the write and
        // the swap, the next boot reads the file and reaches the same state;
        // the other order would leave a listener trusting a set that no
        // restart could reproduce.
        if let Some(path) = self.bundle_path.as_ref() {
            if let Some(dir) = path.parent() {
                tokio::fs::create_dir_all(dir).await.map_err(|e| {
                    AxiamError::Internal(format!(
                        "failed to create the trust anchor bundle directory {}: {e}",
                        dir.display()
                    ))
                })?;
            }
            tokio::fs::write(path, &pem).await.map_err(|e| {
                AxiamError::Internal(format!(
                    "failed to write the trust anchor bundle {}: {e}",
                    path.display()
                ))
            })?;
        }

        let reloaded =
            crate::tls::reload_listeners(&pem, self.bundle_path.as_deref()).map_err(|e| {
                AxiamError::Internal(format!(
                    "failed to install the trust anchor bundle on the listener: {e}"
                ))
            })?;
        if reloaded.grpc_failed {
            // Logged by the listener's own reload. `installed` stays unknown,
            // so it is tried again; the caller of a refresh hears of it.
            if only_if_changed {
                return Err(AxiamError::Internal(
                    "the gRPC listener kept its previous trust anchors".to_string(),
                ));
            }
            self.wake.notify_one();
            return Ok(reloaded.applied);
        }
        *installed = Some(pem);
        if only_if_changed {
            tracing::info!(
                trusted_cas = set.count,
                "the flagged mTLS trust anchors changed in the database; listeners reloaded"
            );
        }
        Ok(reloaded.applied)
    }
}

impl<C: surrealdb::Connection> axiam_api_rest::TrustAnchorReloader for TrustAnchorReload<C> {
    fn reload<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<Option<usize>>> + Send + 'a>> {
        Box::pin(async move {
            let outcome = self.bring_in_step(false).await;
            if outcome.is_err() {
                // The row is written; do not leave this replica behind it
                // until somebody changes a flag again.
                self.wake.notify_one();
            }
            // The others are told whatever happened here: the change is in the
            // database. In the background, so a broker that does not answer
            // does not hold the administrator's request.
            if let Some(announcer) = self.announcer.clone() {
                tokio::spawn(async move {
                    if let Err(error) = announcer.announce().await {
                        tracing::warn!(
                            %error,
                            "the mTLS trust-anchor change could not be broadcast; the other \
                             replicas follow on their next periodic read"
                        );
                    }
                });
            }
            outcome
        })
    }

    fn reads_operator_bundle(&self) -> bool {
        crate::tls::rest_listener_reads_operator_bundle()
    }
}

/// What boot installed from `anchors`, for [`TrustAnchorReload::with_installed`].
///
/// `written` tells whether [`apply`] wrote the bundle. If it did not, no
/// flagged CA reached a listener, and the first refresh installs what it finds.
pub fn installed_by(anchors: &AnchorSet, written: bool) -> String {
    if written {
        anchors.pem.clone()
    } else {
        String::new()
    }
}

/// Keep this replica's listeners in step with the database: every `interval`,
/// and as soon as [`TrustAnchorReload::wake`] is set (H-140).
///
/// Started once the listeners exist. A failure is logged and tried again soon;
/// the listeners keep what they have meanwhile. A burst of wake-ups is one read
/// a second at most.
pub fn spawn_trust_anchor_sync<C: surrealdb::Connection>(
    reload: Arc<TrustAnchorReload<C>>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let first_retry = SYNC_RETRY.min(interval);
        let mut retry = first_retry;
        let mut wait = interval;
        loop {
            tokio::select! {
                () = reload.wake.notified() => {}
                () = tokio::time::sleep(wait) => {}
            }
            match reload.refresh().await {
                Ok(()) => {
                    wait = interval;
                    retry = first_retry;
                }
                Err(error) => {
                    wait = retry;
                    retry = (retry * 2).min(interval);
                    tracing::error!(
                        %error,
                        retry_in_secs = wait.as_secs(),
                        "the mTLS trust anchors could not be brought in step with the database; \
                         the listeners keep the set they have"
                    );
                }
            }
            tokio::time::sleep(MIN_SYNC_GAP).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axiam_core::ca_keys::CaKeyCustody;
    use axiam_core::models::certificate::{CaCertificate, CertificateStatus, KeyAlgorithm};
    use chrono::{Duration, Utc};
    use uuid::Uuid;

    /// The PEM of a CA of its own.
    fn ca_pem(name: &str) -> String {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.self_signed(&key).unwrap().pem()
    }

    /// The SHA-256 of the first certificate in `pem`.
    fn fingerprint(pem: &str) -> String {
        use rustls::pki_types::pem::PemObject as _;
        use sha2::Digest as _;
        let der = rustls::pki_types::CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        hex::encode(sha2::Sha256::digest(der))
    }

    /// A flagged CA recorded with `fingerprint`, whose stored text is `pem`.
    fn row(pem: &str, fingerprint: String) -> CaCertificate {
        CaCertificate {
            id: Uuid::new_v4(),
            organization_id: Uuid::new_v4(),
            tenant_id: None,
            parent_ca_id: None,
            subject: "CN=Test Root".into(),
            public_cert_pem: pem.into(),
            chain_pem: None,
            fingerprint,
            key_algorithm: KeyAlgorithm::Ed25519,
            not_before: Utc::now() - Duration::days(1),
            not_after: Utc::now() + Duration::days(365),
            status: CertificateStatus::Active,
            encrypted_private_key: None,
            key_custody: CaKeyCustody::Vault,
            key_locator: Some("axiam/ca/x".into()),
            mtls_trust_anchor: true,
            created_at: Utc::now(),
        }
    }

    fn set(anchors: Vec<CaCertificate>) -> AnchorSet {
        AnchorSet::of(axiam_db::MtlsTrustAnchorRows {
            anchors,
            unreadable: Vec::new(),
        })
    }

    /// What one flagged CA comes to.
    fn one() -> AnchorSet {
        let pem = ca_pem("One");
        set(vec![row(&pem, fingerprint(&pem))])
    }

    fn tls_with_cert(dir: &Path) -> TlsConfig {
        TlsConfig {
            enabled: true,
            cert_path: Some(dir.join("server.pem")),
            key_path: Some(dir.join("server.key")),
            ..TlsConfig::default()
        }
    }

    #[test]
    fn no_flagged_cas_changes_nothing() {
        // The property every existing deployment depends on.
        assert_eq!(
            plan(&TlsConfig::default(), &AnchorSet::default()),
            AnchorPlan::NoAnchors
        );
    }

    #[test]
    fn flagged_cas_with_nowhere_to_write_are_reported_not_guessed() {
        let tls = TlsConfig::default(); // no cert_path, no bundle path
        assert_eq!(plan(&tls, &one()), AnchorPlan::NoBundlePath);
    }

    #[test]
    fn the_bundle_lands_beside_the_servers_own_certificate_by_default() {
        let tls = tls_with_cert(Path::new("/etc/axiam/tls"));
        match plan(&tls, &one()) {
            AnchorPlan::Write { path, .. } => {
                assert_eq!(path, Path::new("/etc/axiam/tls/client-ca-bundle.pem"));
            }
            other => panic!("expected a write plan, got {other:?}"),
        }
    }

    #[test]
    fn an_explicit_bundle_path_wins_over_the_derived_one() {
        let mut tls = tls_with_cert(Path::new("/etc/axiam/tls"));
        tls.client_ca_bundle_path = Some(PathBuf::from("/srv/anchors.pem"));
        match plan(&tls, &one()) {
            AnchorPlan::Write { path, .. } => assert_eq!(path, Path::new("/srv/anchors.pem")),
            other => panic!("expected a write plan, got {other:?}"),
        }
    }

    #[test]
    fn an_operators_explicit_client_auth_is_never_overridden() {
        // The important one. Someone who set `required` chose a stricter posture
        // than this feature would install, and silently relaxing it to
        // `optional` would be a security regression performed by a convenience.
        let mut tls = tls_with_cert(Path::new("/etc/axiam/tls"));
        tls.client_auth = ClientAuth::Required;
        match plan(&tls, &one()) {
            AnchorPlan::Write {
                set_client_auth, ..
            } => assert!(!set_client_auth),
            other => panic!("expected a write plan, got {other:?}"),
        }
    }

    #[test]
    fn an_operators_own_ca_bundle_is_never_replaced() {
        let mut tls = tls_with_cert(Path::new("/etc/axiam/tls"));
        tls.client_ca_path = Some(PathBuf::from("/etc/pki/corporate-roots.pem"));
        match plan(&tls, &one()) {
            AnchorPlan::Write {
                set_client_ca_path, ..
            } => assert!(!set_client_ca_path),
            other => panic!("expected a write plan, got {other:?}"),
        }
    }

    /// The certificates are separated whatever the stored text ends with.
    /// Without that the concatenation reads
    /// `-----END CERTIFICATE----------BEGIN CERTIFICATE-----`, which parses as
    /// neither certificate and yields a silently empty trust store.
    #[test]
    fn certificates_cannot_run_together() {
        let (a, b) = (ca_pem("A"), ca_pem("B"));
        let set = set(vec![
            row(a.trim_end(), fingerprint(&a)),
            row(&b, fingerprint(&b)),
        ]);
        assert_eq!(set.pem, format!("{a}{b}"));
        assert_eq!(set.count, 2);
        assert_eq!(set.skipped, Vec::new());
    }

    /// S4-AB1: of a stored CA only the certificate it is recorded as, wherever
    /// it stands in the text; and a CA without it is named, not trusted.
    #[test]
    fn a_ca_contributes_the_certificate_it_is_recorded_as_or_nothing() {
        let (recorded, other) = (ca_pem("Recorded"), ca_pem("Other"));
        let broken = "-----BEGIN CERTIFICATE-----\n%%\n-----END CERTIFICATE-----\n";
        for text in [
            format!("{recorded}{other}"),
            format!("{other}{recorded}"),
            format!("{recorded}{broken}"),
            format!("{broken}{recorded}"),
            format!("words {recorded}-----BEGIN"),
        ] {
            let set = set(vec![row(&text, fingerprint(&recorded))]);
            assert_eq!(set.pem, recorded, "{text}");
            assert_eq!(set.skipped, Vec::new());
        }
        for text in [other.as_str(), broken, ""] {
            let bad = row(text, fingerprint(&recorded));
            let id = bad.id.to_string();
            let set = set(vec![bad, row(&other, fingerprint(&other))]);
            assert_eq!(set.pem, other, "{text}");
            assert_eq!(set.skipped.len(), 1, "{text}");
            assert_eq!(set.skipped[0].id, id);
        }
    }

    /// Bytes after the certificate inside its block, which the stored
    /// fingerprint covers: the TLS stack would refuse the whole set over it.
    #[test]
    fn a_certificate_the_tls_stack_refuses_is_left_out() {
        use rustls::pki_types::pem::PemObject as _;
        use sha2::Digest as _;
        let good = ca_pem("Good");
        let mut der =
            rustls::pki_types::CertificateDer::from_pem_slice(ca_pem("Trailing").as_bytes())
                .unwrap()
                .to_vec();
        der.extend_from_slice(&[5, 0]);
        use base64::Engine as _;
        let text = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(&der)
        );
        let set = set(vec![
            row(&text, hex::encode(sha2::Sha256::digest(&der))),
            row(&good, fingerprint(&good)),
        ]);
        assert_eq!(set.pem, good);
        assert_eq!(set.skipped.len(), 1);
    }

    #[test]
    fn apply_writes_the_bundle_and_points_the_listener_at_it() {
        let dir = std::env::temp_dir().join(format!("axiam-mtls-{}", Uuid::new_v4()));
        let mut tls = tls_with_cert(&dir);
        let set = one();
        let p = plan(&tls, &set);
        let written = apply(&mut tls, &p).expect("write must succeed");

        let path = written.expect("a write plan returns its path");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), set.pem);
        // Optional, not Required — see `apply`.
        assert_eq!(tls.client_auth, ClientAuth::Optional);
        assert_eq!(tls.client_ca_path, Some(path));

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Wave-5 review F4(a): an operator whose `client_ca_path` names the very
    /// file the bundle defaults to (`<dir of cert_path>/client-ca-bundle.pem`)
    /// curated that file. Boot must not overwrite it with database rows.
    #[test]
    fn an_operator_file_at_the_default_bundle_path_is_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("axiam-mtls-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let operator_file = dir.join(DEFAULT_BUNDLE_FILENAME);
        std::fs::write(&operator_file, "-----OPERATOR-----\n").unwrap();
        let mut tls = tls_with_cert(&dir);
        tls.client_auth = ClientAuth::Required;
        tls.client_ca_path = Some(operator_file.clone());

        let p = plan(&tls, &one());
        let written = apply(&mut tls, &p).expect("apply must not fail");

        assert_eq!(written, None, "nothing is written: {p:?}");
        assert_eq!(
            std::fs::read_to_string(&operator_file).unwrap(),
            "-----OPERATOR-----\n",
            "the operator's own file must be left exactly as they wrote it"
        );
        assert_eq!(tls.client_ca_path, Some(operator_file));
        assert_eq!(tls.client_auth, ClientAuth::Required);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn apply_is_a_no_op_for_a_plan_that_is_not_a_write() {
        let mut tls = TlsConfig::default();
        assert_eq!(apply(&mut tls, &AnchorPlan::NoAnchors).unwrap(), None);
        assert_eq!(apply(&mut tls, &AnchorPlan::NoBundlePath).unwrap(), None);
        assert_eq!(tls.client_auth, ClientAuth::Off);
        assert!(tls.client_ca_path.is_none());
    }
}
