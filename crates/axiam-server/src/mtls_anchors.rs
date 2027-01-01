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
//! CA. Boot and every reload install the set they read from the database, from
//! memory, and then write the bundle, for whatever else reads that file. A
//! volume that is read-only, full or gone therefore keeps no removed CA trusted
//! (S4-AB2).
//!
//! A REST listener built from a `client_ca_path` the operator curated is the
//! exception: a reload re-reads that file rather than installing the flagged
//! set, because boot never replaces an operator's path and a reload must not
//! reach a state the next boot would not. With `client_auth = off` boot and
//! reload read that file only while a CA is flagged (N-054). Under `client_auth = required` an
//! empty set is refused rather than installed, so a reload never stops the
//! listener requesting certificates (N19). See
//! [`crate::tls::reload_trust_anchors`].
//!
//! The gRPC listener, when `AXIAM__GRPC_TLS_CLIENT_AUTH` verifies clients,
//! holds a verifier of its own on the same mechanism and is reloaded by the
//! same call. Where `AXIAM__GRPC_TLS_CLIENT_CA_PATH` names this bundle it takes
//! the same set (S-8); a bundle of its own is read again.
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
//! # The last CA
//!
//! No CA flagged means no client certificate is trusted, on either listener:
//! under `required` every client is refused, under the optional modes no
//! certificate is asked for. Whether any is flagged is decided from the database
//! alone. The one file that still counts then is an operator's own at the
//! bundle path ([`BundleOwner`]).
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

use axiam_api_rest::TrustAnchorsReloaded;
use axiam_api_rest::config::{ClientAuth, TlsConfig};
use axiam_core::error::{AxiamError, AxiamResult};
use chrono::{DateTime, Utc};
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
    /// The CA among them that expires last, and when.
    pub last_to_expire: Option<(String, DateTime<Utc>)>,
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
                    if !matches!(set.last_to_expire, Some((_, last)) if last >= ca.not_after) {
                        set.last_to_expire = Some((ca.id.to_string(), ca.not_after));
                    }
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

/// The old default place of the bundle, `client-ca-bundle.pem` beside the
/// server's certificate, when the gRPC listener still reads it though the
/// bundle is written elsewhere (CD-6).
///
/// The listener then trusts what an earlier release last wrote there, and no
/// un-flag reaches it. `None` also when the operator's own `client_ca_path`
/// names that file: then it is theirs.
pub fn grpc_reads_old_default(tls: &TlsConfig, grpc_client_ca: &Path) -> Option<PathBuf> {
    let now = tls.client_ca_bundle_path.as_deref()?;
    let old = tls.cert_path.as_deref()?.parent()?;
    let old = old.join(DEFAULT_BUNDLE_FILENAME);
    let same = crate::tls::same_file;
    let theirs = tls.client_ca_path.as_deref().is_some_and(|p| same(p, &old));
    (same(grpc_client_ca, &old) && !same(now, &old) && !theirs).then_some(old)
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

/// Apply an [`AnchorPlan::Write`] to `tls`: point the listener at the bundle.
///
/// Returns where the bundle goes; [`write_bundle`] puts it there. The listener
/// is built from the set itself
/// ([`crate::tls::build_rustls_server_config_with_flagged`]), so it verifies
/// clients also when the write fails (S4-AB2).
pub fn apply(tls: &mut TlsConfig, plan: &AnchorPlan) -> Option<PathBuf> {
    let AnchorPlan::Write {
        path,
        set_client_auth,
        set_client_ca_path,
        ..
    } = plan
    else {
        return None;
    };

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
    Some(path.clone())
}

/// The first line of every bundle AXIAM writes, by which it knows the file as
/// its own. PEM readers skip it.
pub const BUNDLE_MARKER: &str =
    "# Written by AXIAM from the CAs flagged as mTLS trust anchors. Edits are lost.\n";

/// Whose the file at the bundle path is.
///
/// Asked only when no CA is flagged. A bundle that lists CAs is then either one
/// of AXIAM's that is out of date, and not to be trusted against the database,
/// or one an operator wrote by hand at that path for the gRPC listener, which
/// earlier releases allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleOwner {
    /// AXIAM's, or there is none. `lists_cas` when it still lists some.
    Axiam {
        /// Whether the file holds a certificate.
        lists_cas: bool,
    },
    /// The operator's. This is what was read, to be used and not read again;
    /// empty when it is no text.
    Operator(String),
    /// Unknown: the file could not be read, or the database, which decides.
    Unknown(String),
}

impl BundleOwner {
    /// Whose `file` is, as read from the bundle path.
    ///
    /// AXIAM's when it starts with [`BUNDLE_MARKER`]. Releases before 1.8 wrote
    /// no such line; a file without it is AXIAM's when it is empty, or when
    /// every certificate in it belongs to a CA on record, flagged or not. One
    /// unknown certificate, or anything that is no certificate, makes it the
    /// operator's.
    ///
    /// A file that could not be read is of unknown ownership (CD-11): the next
    /// read may find a bundle of AXIAM's that is out of date.
    pub async fn of<C: surrealdb::Connection>(
        file: std::io::Result<String>,
        ca_repo: &axiam_db::SurrealCaCertificateRepository<C>,
    ) -> Self {
        let text = match file {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            // No text, and AXIAM writes nothing else. It holds no CA that can
            // be used either.
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                tracing::error!(error = %e, "the client-CA bundle is not UTF-8 text");
                return Self::Operator(String::new());
            }
            Err(e) => return Self::Unknown(format!("the file could not be read: {e}")),
        };
        let lists_cas = text.contains("-----BEGIN");
        if text.starts_with(BUNDLE_MARKER.trim_end()) || text.trim().is_empty() {
            return Self::Axiam { lists_cas };
        }
        let listed = match fingerprints(&text) {
            Some(listed) if !listed.is_empty() => listed,
            _ => return Self::Operator(text),
        };
        let read = tokio::time::timeout(READ_TIMEOUT, ca_repo.texts_by_fingerprints(&listed)).await;
        let on_record = match read {
            Ok(Ok(rows)) => rows,
            Ok(Err(e)) => return Self::Unknown(e.to_string()),
            Err(_) => return Self::Unknown("reading the CAs timed out".to_string()),
        };
        // Such a release wrote the whole text of a CA, in which there may be
        // further certificates (S4-AB1).
        let known: std::collections::HashSet<String> = on_record
            .into_iter()
            .flat_map(|(fingerprint, text)| {
                let mut all = fingerprints(&text).unwrap_or_default();
                all.push(fingerprint);
                all
            })
            .collect();
        if listed.iter().all(|fingerprint| known.contains(fingerprint)) {
            Self::Axiam { lists_cas }
        } else {
            Self::Operator(text)
        }
    }
}

/// The SHA-256 of every certificate in `text`, `None` when some of it does not
/// parse.
fn fingerprints(text: &str) -> Option<Vec<String>> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;
    use sha2::Digest as _;
    CertificateDer::pem_slice_iter(text.as_bytes())
        .map(|cert| Some(hex::encode(sha2::Sha256::digest(cert.ok()?))))
        .collect()
}

/// The text of the bundle at `path`. Blocks.
fn read_bundle(path: &Path) -> std::io::Result<String> {
    std::fs::read_to_string(path)
}

/// Write the certificates `pem` to `path`, below [`BUNDLE_MARKER`], creating its
/// directory and replacing the file in one step, so that no reader sees half of
/// it. Blocks.
///
/// The file is not secret (these are the certificates the server names to every
/// client), so it gets the process umask, or the mode of the file it replaces.
/// Where a new file cannot be put beside it (a directory that is read-only, a
/// file mounted by itself) it is written in place.
///
/// A file that does not say it is AXIAM's may be an operator's, whatever the
/// database makes of it, so it is copied to `<name>.replaced-<hash>` first
/// (CD-4). The hash is of its content: no copy replaces another, and the same
/// file is copied once (CD-12).
///
/// # Errors
///
/// Any I/O failure of both ways, or of the copy. Without a copy the file is
/// left as it is.
pub fn write_bundle(path: &Path, pem: &str) -> std::io::Result<()> {
    // A symlink stays one: what it names is replaced.
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    copy_unmarked(&path, dir)?;
    let text = format!("{BUNDLE_MARKER}{pem}");
    let next = dir.join(format!(".client-ca-{}.tmp", uuid::Uuid::new_v4()));
    let replaced = std::fs::write(&next, &text)
        .and_then(|()| match std::fs::metadata(&path) {
            Ok(old) => std::fs::set_permissions(&next, old.permissions()),
            Err(_) => Ok(()),
        })
        .and_then(|()| std::fs::rename(&next, &path));
    replaced.or_else(|_| {
        let _ = std::fs::remove_file(&next);
        std::fs::write(&path, &text)
    })
}

/// Copy the file at `path`, in `dir`, to `<name>.replaced-<hash>` unless it
/// starts with [`BUNDLE_MARKER`] or holds nothing.
///
/// `path` is read once. Another replica may replace it at any time, and what is
/// copied must be what was looked at.
fn copy_unmarked(path: &Path, dir: &Path) -> std::io::Result<()> {
    use sha2::Digest as _;
    let failed = |e: std::io::Error| {
        let why = "the file does not say that AXIAM wrote it, and is left as it is because no \
                   copy of it could be kept";
        std::io::Error::new(e.kind(), format!("{why}: {e}"))
    };
    let old = match std::fs::read(path) {
        Ok(old) => old,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(failed(e)),
    };
    if old.starts_with(BUNDLE_MARKER.trim_end().as_bytes()) || old.trim_ascii().is_empty() {
        return Ok(());
    }
    let mut copy = path.as_os_str().to_owned();
    let digest = hex::encode(sha2::Sha256::digest(&old));
    copy.push(format!(".replaced-{}", &digest[..12]));
    let copy = PathBuf::from(copy);
    if std::fs::read(&copy).is_ok_and(|kept| kept == old) {
        return Ok(());
    }
    let next = dir.join(format!(".client-ca-{}.tmp", uuid::Uuid::new_v4()));
    std::fs::write(&next, &old)
        .and_then(|()| std::fs::set_permissions(&next, std::fs::metadata(path)?.permissions()))
        .and_then(|()| std::fs::rename(&next, &copy))
        .map_err(|e| {
            let _ = std::fs::remove_file(&next);
            failed(e)
        })?;
    tracing::warn!(
        bundle = %path.display(),
        copy = %copy.display(),
        "the trust anchor bundle AXIAM is about to replace does not say that AXIAM wrote it; \
         this copy of it is kept"
    );
    Ok(())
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

/// How long a reload waits for a volume. What the listeners hold in memory has
/// changed by then (S4-AB2).
const FILE_TIMEOUT: Duration = Duration::from_secs(5);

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

/// How long before the last flagged CA expires the server starts to say so.
const EXPIRY_NOTICE: chrono::Duration = chrono::Duration::days(30);

/// Whether to log that `ca`, the last flagged one to expire, does so at
/// `not_after`: within [`EXPIRY_NOTICE`], once a day at most.
fn expiry_is_due(
    ca: &str,
    not_after: DateTime<Utc>,
    logged: Option<&(String, DateTime<Utc>)>,
    now: DateTime<Utc>,
) -> bool {
    not_after - now <= EXPIRY_NOTICE
        && !matches!(logged, Some((of, at)) if of == ca && now - *at < chrono::Duration::days(1))
}

/// How far this process has followed the database.
#[derive(Debug, Default)]
struct InStep {
    /// The set the listeners that follow the flagged CAs hold. `None` when that
    /// is not known.
    installed: Option<String>,
    /// Whether everything else that belongs to `installed` is done: every
    /// listener took it, the operator's bundles were read again and the bundle
    /// was written. Tried again until it is.
    complete: bool,
    /// The bundle is AXIAM's, whatever the database says later: a set that was
    /// not empty has been installed, or the file listed CAs and was AXIAM's.
    /// The second is known by the CAs on record, which can be deleted before
    /// the file is replaced.
    owns_bundle: bool,
    /// When the coming expiry of the last usable CA was last logged, and which
    /// CA that was.
    expiry_logged: Option<(String, DateTime<Utc>)>,
    /// The file operations.
    disk: Disk,
}

/// The last file operation, which may still wait for its volume. No other is
/// started before it ends: threads would pile up, and a write that comes round
/// late would undo a newer one. Boot hands its own to the reloader.
#[derive(Debug, Default)]
pub struct Disk(Option<tokio::task::JoinHandle<()>>);

impl Disk {
    /// Run `work`, which touches files, for 5 seconds at most.
    ///
    /// # Errors
    ///
    /// It has not ended by then, it panicked, or it was not started because an
    /// earlier one has not ended.
    pub async fn run<T: Send + 'static>(
        &mut self,
        what: &str,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> AxiamResult<T> {
        if self.0.as_ref().is_some_and(|last| !last.is_finished()) {
            return Err(AxiamError::Internal(format!(
                "{what} was not tried: an earlier file operation has not ended"
            )));
        }
        let (done, result) = tokio::sync::oneshot::channel();
        self.0 = Some(tokio::task::spawn_blocking(move || {
            let _ = done.send(work());
        }));
        let result = tokio::time::timeout(FILE_TIMEOUT, result).await;
        if result.is_ok() {
            // It has ended, though its task may not say so yet.
            self.0 = None;
        }
        match result {
            Ok(Ok(result)) => Ok(result),
            Ok(Err(_)) => Err(AxiamError::Internal(format!("{what} panicked"))),
            Err(_) => Err(AxiamError::Internal(format!(
                "{what} did not end within {} s",
                FILE_TIMEOUT.as_secs()
            ))),
        }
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
    /// How far this process has followed the database.
    ///
    /// Held from the read to the install. Without it two reloads could
    /// overlap, and the one that read before an un-flag install after it.
    state: Mutex<InStep>,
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
            state: Mutex::new(InStep {
                installed: Some(String::new()),
                complete: true,
                ..InStep::default()
            }),
            skipped: std::sync::Mutex::new(Vec::new()),
            announcer: None,
            wake: Arc::new(Notify::new()),
        }
    }

    /// The flagged CAs boot installed, and whether it also wrote the bundle.
    /// `None` when boot could not read them: the first read installs what it
    /// finds.
    ///
    /// What a refresh finds is compared with this. In particular a deployment
    /// that never flagged a CA has nothing installed and nothing in the
    /// database, so a refresh touches none of its files.
    pub fn with_installed(mut self, pem: Option<String>, written: bool) -> Self {
        self.state = Mutex::new(InStep {
            complete: written && pem.is_some(),
            owns_bundle: pem.as_ref().is_some_and(|pem| !pem.is_empty()),
            installed: pem,
            ..InStep::default()
        });
        self
    }

    /// The file operation boot may have given up on (CD-8). Called after
    /// [`Self::with_installed`].
    pub fn with_disk(mut self, disk: Disk) -> Self {
        self.state.get_mut().disk = disk;
        self
    }

    /// Whose boot found the bundle to be, asked with nothing flagged. Called
    /// after [`Self::with_installed`].
    ///
    /// Unless that is settled, and the file lists no CA against the database,
    /// the first refresh asks again and replaces the file if it is AXIAM's.
    pub fn with_bundle_owner(mut self, owner: &BundleOwner) -> Self {
        let state = self.state.get_mut();
        match owner {
            BundleOwner::Axiam { lists_cas: true } => {
                state.owns_bundle = true;
                state.complete = false;
            }
            BundleOwner::Unknown(_) => state.complete = false,
            BundleOwner::Axiam { lists_cas: false } | BundleOwner::Operator(_) => {}
        }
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

    /// The flagged CAs the last read could not use.
    fn skipped_ids(&self) -> Vec<String> {
        self.skipped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|ca| ca.id.clone())
            .collect()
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
        self.bring_in_step(true).await?;
        Ok(())
    }

    /// `None` when `only_if_changed` and there was nothing to do.
    ///
    /// # Errors
    ///
    /// The database could not be read, and nothing was changed; or, with
    /// `only_if_changed`, something is left to try again. Without it, what
    /// became of each listener is the answer, and the sync task is woken for
    /// the rest.
    async fn bring_in_step(
        &self,
        only_if_changed: bool,
    ) -> AxiamResult<Option<crate::tls::ListenersReloaded>> {
        let mut state = self.state.lock().await;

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
        if let Some((ca, not_after)) = &set.last_to_expire {
            let now = Utc::now();
            if expiry_is_due(ca, *not_after, state.expiry_logged.as_ref(), now) {
                tracing::warn!(
                    ca_id = %ca,
                    %not_after,
                    "every CA flagged as an mTLS trust anchor expires within 30 days, this one \
                     last. After that no client certificate is accepted, and a REST listener \
                     that follows them does not start again with client_auth set to anything \
                     but off. Flag its successor before"
                );
                state.expiry_logged = Some((ca.clone(), now));
            }
        }
        let changed = state.installed.as_deref() != Some(set.pem.as_str());
        if only_if_changed && !changed && state.complete {
            return Ok(None);
        }

        // The listeners first, from memory: a CA that was removed is out before
        // anything waits for a volume (S4-AB2). A process that dies before the
        // bundle is written is not behind it either, since boot builds the
        // listeners from the database too.
        let mut left_over = Vec::new();
        let mut managed = self.bundle_path.as_deref();
        let mut owner = None;
        if set.count > 0 {
            state.owns_bundle = true;
        } else if let Some(path) = managed
            && !state.owns_bundle
        {
            // Nothing is flagged, nor was since the start. The file may be an
            // operator's, whose gRPC listener takes the text read here, the
            // one that is judged (CD-11); nothing else is done with it.
            let read = {
                let path = path.to_path_buf();
                state
                    .disk
                    .run("reading the trust anchor bundle", move || {
                        read_bundle(&path)
                    })
                    .await
            };
            let of = match read {
                Ok(file) => BundleOwner::of(file, &self.ca_repo).await,
                Err(error) => BundleOwner::Unknown(error.to_string()),
            };
            match &of {
                BundleOwner::Axiam { lists_cas } => state.owns_bundle = *lists_cas,
                BundleOwner::Operator(_) | BundleOwner::Unknown(_) => managed = None,
            }
            owner = Some(of);
        }
        // Also when this future is dropped half way.
        state.complete = false;
        let mut reloaded = crate::tls::install_flagged(&set.pem, managed);
        state.installed = Some(set.pem.clone());

        let bundle = self.bundle_path.as_deref();
        match owner {
            // A listener on a bundle nobody can say whose it is keeps what it
            // has. The file may list a CA that was removed.
            Some(BundleOwner::Unknown(error)) => {
                let why = format!("whose the bundle is could not be told: {error}");
                reloaded.keep_followers(bundle, &why);
                left_over.push(why);
            }
            Some(BundleOwner::Operator(text)) => reloaded.give_followers(bundle, &text),
            Some(BundleOwner::Axiam { .. }) | None => {}
        }
        // Those on a bundle at a path of its own.
        let any_flagged = set.count > 0;
        let listeners = crate::tls::operator_listeners(bundle, any_flagged);
        if !listeners.is_empty() {
            let read = state
                .disk
                .run("reading the operator's client-CA bundles", move || {
                    listeners
                        .into_iter()
                        .map(|listener| {
                            let anchors = listener.read();
                            (listener, anchors)
                        })
                        .collect::<Vec<_>>()
                })
                .await;
            match read {
                Ok(read) => {
                    for (listener, anchors) in read {
                        reloaded.add_operator(&listener, anchors);
                    }
                }
                Err(error) => {
                    let why = error.to_string();
                    for listener in crate::tls::operator_listeners(bundle, any_flagged) {
                        reloaded.add_operator(&listener, Err(std::io::Error::other(why.clone())));
                    }
                }
            }
        }
        if !reloaded.complete() {
            left_over.push("a listener kept its previous trust anchors".to_string());
        }

        if let Some(path) = managed.map(Path::to_path_buf) {
            let shown = path.display().to_string();
            let written = state
                .disk
                .run("writing the trust anchor bundle", move || {
                    write_bundle(&path, &set.pem)
                })
                .await
                .and_then(|written| written.map_err(|e| AxiamError::Internal(e.to_string())));
            if let Err(error) = written {
                tracing::error!(
                    bundle = %shown,
                    %error,
                    "the trust anchor bundle could not be written; the listeners do not depend \
                     on it, and it is tried again"
                );
                left_over.push(format!("the bundle {shown} was not written: {error}"));
            }
        }

        state.complete = left_over.is_empty();
        if only_if_changed {
            if changed {
                tracing::info!(
                    trusted_cas = set.count,
                    "the flagged mTLS trust anchors changed in the database; listeners reloaded"
                );
            }
            if !left_over.is_empty() {
                return Err(AxiamError::Internal(left_over.join("; ")));
            }
        } else if !left_over.is_empty() {
            self.wake.notify_one();
        }
        Ok(Some(reloaded))
    }
}

impl<C: surrealdb::Connection> axiam_api_rest::TrustAnchorReloader for TrustAnchorReload<C> {
    fn reload<'a>(&'a self) -> Pin<Box<dyn Future<Output = TrustAnchorsReloaded> + Send + 'a>> {
        Box::pin(async move {
            let mut outcome = match self.bring_in_step(false).await {
                Ok(reloaded) => reloaded.unwrap_or_default().outcome(),
                Err(error) => {
                    tracing::error!(
                        %error,
                        "the flagged mTLS trust anchors could not be read; every listener keeps \
                         what it has, and the read is tried again"
                    );
                    // The row is written; do not leave this replica behind it
                    // until somebody changes a flag again.
                    self.wake.notify_one();
                    crate::tls::ListenersReloaded::none(self.bundle_path.as_deref()).outcome()
                }
            };
            outcome.unusable = self.skipped_ids();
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
}

/// Keep this replica's listeners in step with the database: every `interval`,
/// and as soon as [`TrustAnchorReload::wake`] is set (H-140).
///
/// Started once the listeners exist; when boot left something undone, the first
/// read comes soon. A failure is logged and tried again soon;
/// the listeners keep what they have meanwhile. A burst of wake-ups is one read
/// a second at most.
pub fn spawn_trust_anchor_sync<C: surrealdb::Connection>(
    reload: Arc<TrustAnchorReload<C>>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let first_retry = SYNC_RETRY.min(interval);
        let mut retry = first_retry;
        let in_step = reload.state.lock().await.complete;
        let mut wait = if in_step { interval } else { first_retry };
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
                        "the mTLS trust anchors are not wholly in step with the database"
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
    use chrono::Duration;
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
    fn apply_points_the_listener_at_the_bundle() {
        let mut tls = tls_with_cert(Path::new("/etc/axiam/tls"));
        let p = plan(&tls, &one());
        let path = apply(&mut tls, &p).expect("a write plan returns its path");
        // Optional, not Required — see `apply`.
        assert_eq!(tls.client_auth, ClientAuth::Optional);
        assert_eq!(tls.client_ca_path, Some(path));
    }

    /// The directory is made, a file is replaced as a whole and keeps its mode,
    /// a symlink stays one, and nothing is left beside it.
    #[cfg(unix)]
    #[test]
    fn the_bundle_is_replaced_in_one_step() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("axiam-mtls-{}", Uuid::new_v4()));
        let path = dir.join("nested/bundle.pem");
        write_bundle(&path, "first").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let link = dir.join("link.pem");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        write_bundle(&link, "second").unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{BUNDLE_MARKER}second")
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(
            std::fs::read_dir(dir.join("nested")).unwrap().count(),
            1,
            "no temporary file is left"
        );
        assert!(write_bundle(&path.join("below-a-file"), "x").is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// An operation that has ended is no obstacle to the next one, also when
    /// that follows at once.
    #[tokio::test(flavor = "multi_thread")]
    async fn file_operations_follow_each_other() {
        let mut disk = Disk::default();
        for n in 0..2000 {
            assert_eq!(disk.run("counting", move || n).await.unwrap(), n);
        }
    }

    /// A volume that does not answer: the step goes on without it, and no
    /// second operation starts before the first one ends.
    #[tokio::test]
    async fn a_file_operation_that_hangs_is_not_waited_for_or_repeated() {
        let mut disk = Disk::default();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let hung = disk.run("the first", move || held.recv().ok()).await;
        assert!(hung.unwrap_err().to_string().contains("did not end"));
        let second = disk.run("the second", || ()).await;
        assert!(second.unwrap_err().to_string().contains("was not tried"));
        release.send(()).unwrap();
        disk.0.as_mut().unwrap().await.unwrap();
        disk.run("the third", || ()).await.expect("free again");
    }

    /// The copies of replaced files in `dir`.
    fn copies(dir: &Path) -> Vec<PathBuf> {
        let entries = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path());
        let prefix = format!("{DEFAULT_BUNDLE_FILENAME}.replaced");
        entries
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(&prefix)
            })
            .collect()
    }

    /// CD-4, CD-12: a file AXIAM did not mark is copied before it is replaced,
    /// one of its own is not. No copy replaces another, and the same file is
    /// copied once. Without a copy the file stays.
    #[test]
    fn a_file_without_the_marker_is_copied_before_it_is_replaced() {
        let dir = std::env::temp_dir().join(format!("axiam-mtls-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(DEFAULT_BUNDLE_FILENAME);
        // The first 12 hex digits of `printf %s "$text" | sha256sum`.
        let copy = |digest| dir.join(format!("{DEFAULT_BUNDLE_FILENAME}.replaced-{digest}"));
        let read = |path: &Path| std::fs::read_to_string(path).unwrap();

        std::fs::write(&path, "\n").unwrap();
        write_bundle(&path, "first").unwrap();
        write_bundle(&path, "second").unwrap();
        assert!(
            copies(&dir).is_empty(),
            "nothing of anybody else's was replaced"
        );

        let (first, second) = (copy("414e105a4b0e"), copy("fe03c2121f05"));
        for own in ["an operator's", "another of theirs", "an operator's"] {
            std::fs::write(&path, own).unwrap();
            write_bundle(&path, "third").unwrap();
            assert_eq!(read(&path), format!("{BUNDLE_MARKER}third"));
        }
        assert_eq!(copies(&dir).len(), 2, "one copy of each");
        assert_eq!(read(&first), "an operator's");
        assert_eq!(read(&second), "another of theirs");

        std::fs::remove_file(&first).unwrap();
        std::fs::create_dir_all(first.join("in-the-way")).unwrap();
        std::fs::write(&path, "an operator's").unwrap();
        let refused = write_bundle(&path, "fourth").expect_err("no copy, no write");
        assert!(refused.to_string().contains("copy"), "{refused}");
        assert_eq!(read(&path), "an operator's");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 3, "nothing left");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// CD-12: another replica on the same volume replaces the operator's file
    /// after this one has read it. The copy is of what was read.
    #[cfg(unix)]
    #[test]
    fn a_file_another_replica_has_replaced_is_copied_as_it_was() {
        let dir = std::env::temp_dir().join(format!("axiam-mtls-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(DEFAULT_BUNDLE_FILENAME);
        std::fs::write(&path, "an operator's").unwrap();
        // A pipe where the copy goes: this replica looks there after it has read
        // the file, and waits until the other one is done.
        let copy = dir.join(format!("{DEFAULT_BUNDLE_FILENAME}.replaced-414e105a4b0e"));
        let pipe = std::process::Command::new("mkfifo").arg(&copy).status();
        assert!(pipe.expect("mkfifo").success());
        let other = {
            let (path, copy) = (path.clone(), copy.clone());
            std::thread::spawn(move || {
                let waiting = std::fs::OpenOptions::new().write(true).open(copy).unwrap();
                let theirs = path.with_extension("next");
                std::fs::write(&theirs, format!("{BUNDLE_MARKER}flagged")).unwrap();
                std::fs::rename(&theirs, &path).unwrap();
                drop(waiting);
            })
        };
        write_bundle(&path, "flagged").unwrap();
        other.join().unwrap();
        assert_eq!(std::fs::read_to_string(&copy).unwrap(), "an operator's");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// CD-6: the gRPC listener was left on the old default when the bundle moved.
    #[test]
    fn a_grpc_listener_left_on_the_old_default_is_noticed() {
        let old = Path::new("/etc/axiam/tls/client-ca-bundle.pem");
        let mut tls = tls_with_cert(Path::new("/etc/axiam/tls"));
        assert_eq!(grpc_reads_old_default(&tls, old), None, "not moved");
        let new = PathBuf::from("/var/lib/axiam/tls/client-ca-bundle.pem");
        tls.client_ca_bundle_path = Some(new.clone());
        assert_eq!(grpc_reads_old_default(&tls, old).as_deref(), Some(old));
        assert_eq!(grpc_reads_old_default(&tls, &new), None, "moved along");
        let own = Path::new("/etc/axiam/own.pem");
        assert_eq!(grpc_reads_old_default(&tls, own), None);
        tls.client_ca_path = Some(old.to_path_buf());
        assert_eq!(grpc_reads_old_default(&tls, old), None, "the operator's");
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
        let written = apply(&mut tls, &p);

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

    /// From 30 days before the last CA expires, once a day, and again at once
    /// for another CA.
    #[test]
    fn the_coming_expiry_is_logged_once_a_day() {
        let now = Utc::now();
        let due = |days, logged: Option<(&str, i64)>| {
            let logged = logged.map(|(ca, hours)| (ca.to_owned(), now - Duration::hours(hours)));
            expiry_is_due("a", now + Duration::days(days), logged.as_ref(), now)
        };
        assert!(!due(31, None));
        assert!(due(30, None) && due(1, None));
        assert!(!due(29, Some(("a", 23))));
        assert!(due(29, Some(("a", 24))));
        assert!(due(29, Some(("b", 1))));

        let (a, b) = (ca_pem("A"), ca_pem("B"));
        let (mut first, second) = (row(&a, fingerprint(&a)), row(&b, fingerprint(&b)));
        first.not_after = now + Duration::days(9);
        let expected = (second.id.to_string(), second.not_after);
        assert_eq!(set(vec![first, second]).last_to_expire, Some(expected));
    }

    #[test]
    fn apply_is_a_no_op_for_a_plan_that_is_not_a_write() {
        let mut tls = TlsConfig::default();
        assert_eq!(apply(&mut tls, &AnchorPlan::NoAnchors), None);
        assert_eq!(apply(&mut tls, &AnchorPlan::NoBundlePath), None);
        assert_eq!(tls.client_auth, ClientAuth::Off);
        assert!(tls.client_ca_path.is_none());
    }
}
