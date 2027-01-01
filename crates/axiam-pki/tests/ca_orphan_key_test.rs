//! A CA whose row could not be written leaves no key behind at an external
//! custodian (#1125), and no key is deleted while the row may exist.

#[allow(dead_code)] // only the fake Vault and the key are used here
mod support;

use std::sync::Arc;

use axiam_core::ca_keys::CaKeyCustody;
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::certificate::{
    CaCertificate, CaKeyMove, CaVaultForwardCandidate, CreateCaCertificate, CreateIntermediateCa,
    ImportCaCertificate, KeyAlgorithm, RevocationStamp, RevokedCertificate, SignIntermediateCsr,
    StoreCaCertificate,
};
use axiam_core::repository::{CaCertificateRepository, PaginatedResult, Pagination};
use axiam_db::repository::SurrealCaCertificateRepository;
use axiam_pki::ca::{CaService, PkiConfig};
use axiam_pki::{CaKeyCustodians, DatabaseCaKeyStore, VaultCaKeyConfig, VaultCaKeyStore};
use axiam_test_support::MockServer;
use chrono::{DateTime, Utc};
use serde_json::json;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;
use wiremock::matchers::{method, path_regex};
use wiremock::{Mock, ResponseTemplate};

/// What the row write does, and whether the row can be read afterwards.
#[derive(Clone, Copy, PartialEq)]
enum Row {
    /// Written as asked.
    Written,
    /// Refused by the database, nothing written.
    Refused,
    /// The answer never came; nothing to be read (yet).
    TimedOut,
    /// Written, and reported as refused (a request sent twice).
    WrittenThenRefused,
    /// Refused, and the database cannot be read either.
    RefusedAndUnreadable,
    /// Written; a later move to another custodian is reported as failed and
    /// arrives after all, just before the lease is given back.
    MovedLate,
    /// The write is never answered.
    Stalled,
}

struct Repo {
    inner: SurrealCaCertificateRepository<Db>,
    row: Row,
    late_move: std::sync::Mutex<Option<CaKeyMove>>,
    stalled: Arc<tokio::sync::Notify>,
}

impl CaCertificateRepository for Repo {
    async fn create(&self, input: StoreCaCertificate) -> AxiamResult<CaCertificate> {
        let refused = || AxiamError::AlreadyExists {
            entity: "ca_certificate".into(),
        };
        match self.row {
            Row::Written | Row::MovedLate => self.inner.create(input).await,
            Row::Refused | Row::RefusedAndUnreadable => Err(refused()),
            Row::TimedOut => Err(AxiamError::Database("the query timed out".into())),
            Row::WrittenThenRefused => {
                self.inner.create(input).await?;
                Err(refused())
            }
            Row::Stalled => {
                self.stalled.notify_one();
                std::future::pending().await
            }
        }
    }

    async fn get_by_id(&self, organization_id: Uuid, id: Uuid) -> AxiamResult<CaCertificate> {
        if self.row == Row::RefusedAndUnreadable {
            return Err(AxiamError::Database("connection lost".into()));
        }
        self.inner.get_by_id(organization_id, id).await
    }

    async fn revoke(&self, organization_id: Uuid, id: Uuid) -> AxiamResult<()> {
        self.inner.revoke(organization_id, id).await
    }

    async fn list_by_organization(
        &self,
        organization_id: Uuid,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<CaCertificate>> {
        self.inner
            .list_by_organization(organization_id, pagination)
            .await
    }

    async fn list_visible_to(
        &self,
        organization_id: Uuid,
        visible_tenants: &[Uuid],
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<CaCertificate>> {
        self.inner
            .list_visible_to(organization_id, visible_tenants, pagination)
            .await
    }

    async fn list_by_tenant(
        &self,
        organization_id: Uuid,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<CaCertificate>> {
        self.inner
            .list_by_tenant(organization_id, tenant_id, pagination)
            .await
    }

    async fn get_by_issuer_id(&self, id: Uuid) -> AxiamResult<CaCertificate> {
        self.inner.get_by_issuer_id(id).await
    }

    async fn set_mtls_trust_anchor(
        &self,
        organization_id: Uuid,
        id: Uuid,
        enabled: bool,
    ) -> AxiamResult<CaCertificate> {
        self.inner
            .set_mtls_trust_anchor(organization_id, id, enabled)
            .await
    }

    async fn claim_custody_lease(
        &self,
        organization_id: Uuid,
        id: Uuid,
        custody: CaKeyCustody,
        holder: Uuid,
        ttl: std::time::Duration,
    ) -> AxiamResult<Option<CaCertificate>> {
        self.inner
            .claim_custody_lease(organization_id, id, custody, holder, ttl)
            .await
    }

    async fn release_custody_lease(
        &self,
        organization_id: Uuid,
        id: Uuid,
        holder: Uuid,
    ) -> AxiamResult<()> {
        let late = self.late_move.lock().unwrap().take();
        if let Some(late) = late {
            self.inner
                .update_key_custody(organization_id, id, late)
                .await?;
        }
        self.inner
            .release_custody_lease(organization_id, id, holder)
            .await
    }

    async fn update_key_custody(
        &self,
        organization_id: Uuid,
        id: Uuid,
        key_move: CaKeyMove,
    ) -> AxiamResult<CaCertificate> {
        if self.row == Row::MovedLate {
            *self.late_move.lock().unwrap() = Some(key_move);
            return Err(AxiamError::Database("connection reset".into()));
        }
        self.inner
            .update_key_custody(organization_id, id, key_move)
            .await
    }

    async fn list_revoked_children(
        &self,
        parent_ca_id: Uuid,
        expiring_after: DateTime<Utc>,
    ) -> AxiamResult<Vec<RevokedCertificate>> {
        self.inner
            .list_revoked_children(parent_ca_id, expiring_after)
            .await
    }

    async fn list_revoked_children_stamps(
        &self,
        parent_ca_id: Uuid,
        expiring_after: DateTime<Utc>,
    ) -> AxiamResult<Vec<RevocationStamp>> {
        self.inner
            .list_revoked_children_stamps(parent_ca_id, expiring_after)
            .await
    }

    async fn list_by_fingerprints(
        &self,
        fingerprints: &[String],
    ) -> AxiamResult<Vec<CaCertificate>> {
        self.inner.list_by_fingerprints(fingerprints).await
    }

    async fn list_due_vault_forwards(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> AxiamResult<Vec<CaVaultForwardCandidate>> {
        self.inner.list_due_vault_forwards(now, limit).await
    }

    async fn claim_vault_forward(
        &self,
        organization_id: Uuid,
        id: Uuid,
        seen_next_attempt_at: Option<DateTime<Utc>>,
        lease_until: DateTime<Utc>,
    ) -> AxiamResult<bool> {
        self.inner
            .claim_vault_forward(organization_id, id, seen_next_attempt_at, lease_until)
            .await
    }

    async fn record_vault_forward_failure(
        &self,
        organization_id: Uuid,
        id: Uuid,
        claimed_until: DateTime<Utc>,
        attempts: u32,
        next_attempt_at: DateTime<Utc>,
        error: &str,
    ) -> AxiamResult<bool> {
        self.inner
            .record_vault_forward_failure(
                organization_id,
                id,
                claimed_until,
                attempts,
                next_attempt_at,
                error,
            )
            .await
    }

    async fn count_vault_forwards_failing(&self, min_attempts: u32) -> AxiamResult<u64> {
        self.inner.count_vault_forwards_failing(min_attempts).await
    }

    async fn mark_revocation_forwarded(&self, organization_id: Uuid, id: Uuid) -> AxiamResult<()> {
        self.inner
            .mark_revocation_forwarded(organization_id, id)
            .await
    }

    async fn list_mtls_trust_anchors(&self) -> AxiamResult<Vec<CaCertificate>> {
        self.inner.list_mtls_trust_anchors().await
    }
}

async fn database() -> Surreal<Db> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

/// A Vault KV engine that accepts writes and answers a delete with `deleted`.
async fn vault(deleted: u16) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex("^/v1/secret/data/.*"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {}})))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path_regex("^/v1/secret/metadata/.*"))
        .respond_with(ResponseTemplate::new(deleted))
        .mount(&server)
        .await;
    server
}

/// The service over `row`, with `default` as the deployment's custodian.
fn service(
    db: &Surreal<Db>,
    server: &MockServer,
    default: CaKeyCustody,
    row: Row,
) -> CaService<Repo> {
    let permits = Arc::new(tokio::sync::Semaphore::new(2));
    service_with(db, server, default, row, permits, Arc::default())
}

fn service_with(
    db: &Surreal<Db>,
    server: &MockServer,
    default: CaKeyCustody,
    row: Row,
    permits: Arc<tokio::sync::Semaphore>,
    stalled: Arc<tokio::sync::Notify>,
) -> CaService<Repo> {
    let vault = VaultCaKeyStore::new(VaultCaKeyConfig {
        address: server.uri(),
        token: Uuid::new_v4().to_string(),
        mount: "secret".into(),
        prefix: "axiam/ca-keys".into(),
        ca_cert_path: None,
    })
    .expect("store");
    let custodians = CaKeyCustodians::new(
        Some(DatabaseCaKeyStore::new(support::test_key())),
        Some(vault),
        None,
        Some(default),
    )
    .expect("custodians");
    CaService::new(
        Repo {
            inner: SurrealCaCertificateRepository::new(db.clone()),
            row,
            late_move: std::sync::Mutex::new(None),
            stalled,
        },
        PkiConfig {
            encryption_key: Some(support::test_key()),
            ..Default::default()
        },
        permits,
        Arc::new(custodians),
    )
}

fn new_ca(organization_id: Uuid) -> CreateCaCertificate {
    CreateCaCertificate {
        organization_id,
        subject: "Orphan Test CA".into(),
        key_algorithm: KeyAlgorithm::Ed25519,
        validity_days: 365,
        intermediate_subject: None,
        intermediate_validity_days: None,
        issue_from_root: false,
    }
}

/// The CA ids of the keys written, and of the keys deleted, at Vault.
async fn written_and_deleted(server: &MockServer) -> (Vec<String>, Vec<String>) {
    let requests = server.received_requests().await.expect("recorded");
    let ids = |verb: &str| {
        requests
            .iter()
            .filter(|r| r.method.as_str() == verb)
            .map(|r| r.url.path().rsplit('/').next().unwrap().to_owned())
            .collect()
    };
    (ids("POST"), ids("DELETE"))
}

#[tokio::test]
async fn a_refused_row_takes_its_stored_key_with_it() {
    let (db, server) = (database().await, vault(204).await);
    let svc = service(&db, &server, CaKeyCustody::Vault, Row::Refused);

    let error = svc.generate(new_ca(Uuid::new_v4())).await.unwrap_err();

    assert!(matches!(error, AxiamError::AlreadyExists { .. }));
    let (written, deleted) = written_and_deleted(&server).await;
    assert_eq!(written.len(), 1);
    assert_eq!(deleted, written);
}

/// The ordinary way to get there: the same CA imported twice.
#[tokio::test]
async fn importing_a_ca_twice_leaves_one_key() {
    let (db, server) = (database().await, vault(204).await);
    let organization_id = Uuid::new_v4();
    let donor = service(&db, &server, CaKeyCustody::Database, Row::Written)
        .generate(new_ca(Uuid::new_v4()))
        .await
        .unwrap();
    let import = || ImportCaCertificate {
        organization_id,
        public_cert_pem: donor.certificate.public_cert_pem.clone(),
        private_key_pem: donor.private_key_pem.clone(),
    };
    let svc = service(&db, &server, CaKeyCustody::Vault, Row::Written);

    svc.import(import()).await.unwrap();
    let error = svc.import(import()).await.unwrap_err();

    assert!(matches!(error, AxiamError::AlreadyExists { .. }));
    let (written, deleted) = written_and_deleted(&server).await;
    assert_eq!(written.len(), 2);
    assert_eq!(deleted, [written[1].clone()], "the first CA keeps its key");
}

#[tokio::test]
async fn a_refused_intermediate_takes_its_stored_key_with_it() {
    let (db, server) = (database().await, vault(204).await);
    let organization_id = Uuid::new_v4();
    let parent = service(&db, &server, CaKeyCustody::Database, Row::Written)
        .generate(new_ca(organization_id))
        .await
        .unwrap();
    let svc = service(&db, &server, CaKeyCustody::Vault, Row::Refused);

    svc.generate_intermediate(CreateIntermediateCa {
        organization_id,
        tenant_id: Uuid::new_v4(),
        parent_ca_id: parent.certificate.id,
        subject: "Orphan Test Intermediate".into(),
        key_algorithm: KeyAlgorithm::Ed25519,
        validity_days: 30,
    })
    .await
    .unwrap_err();

    let (written, deleted) = written_and_deleted(&server).await;
    assert_eq!(written.len(), 1);
    assert_eq!(deleted, written);
}

/// Whenever the row may exist, now or in a moment, the key stays.
#[tokio::test]
async fn the_key_stays_while_the_row_may_exist() {
    for row in [
        Row::TimedOut,
        Row::WrittenThenRefused,
        Row::RefusedAndUnreadable,
    ] {
        let (db, server) = (database().await, vault(204).await);
        let svc = service(&db, &server, CaKeyCustody::Vault, row);

        svc.generate(new_ca(Uuid::new_v4())).await.unwrap_err();

        let (written, deleted) = written_and_deleted(&server).await;
        assert_eq!(written.len(), 1);
        assert!(deleted.is_empty(), "case {}", row as u8);
    }
}

#[tokio::test]
async fn a_failed_cleanup_reports_the_original_error() {
    let (db, server) = (database().await, vault(500).await);
    let svc = service(&db, &server, CaKeyCustody::Vault, Row::Refused);

    let error = svc.generate(new_ca(Uuid::new_v4())).await.unwrap_err();

    assert!(matches!(error, AxiamError::AlreadyExists { .. }));
    assert_eq!(written_and_deleted(&server).await.1.len(), 1);
}

/// A migration's row write reports a lost connection and is applied after all,
/// after the row was read again: the copy it names is the CA's only key.
#[tokio::test]
async fn a_migrated_key_stays_while_its_row_may_still_move() {
    let (db, server) = (database().await, vault(204).await);
    let organization_id = Uuid::new_v4();
    let ca = service(&db, &server, CaKeyCustody::Database, Row::Written)
        .generate(new_ca(organization_id))
        .await
        .unwrap()
        .certificate;

    let error = service(&db, &server, CaKeyCustody::Vault, Row::MovedLate)
        .migrate_key_custody(organization_id, ca.id)
        .await
        .unwrap_err();

    assert!(matches!(error, AxiamError::Database(_)));
    let row = SurrealCaCertificateRepository::new(db.clone())
        .get_by_id(organization_id, ca.id)
        .await
        .unwrap();
    assert_eq!(row.key_custody, CaKeyCustody::Vault);
    let (written, deleted) = written_and_deleted(&server).await;
    assert_eq!(written.len(), 1);
    assert!(deleted.is_empty(), "the row names this copy");
}

/// F-06: the permit is for the key generation and signing, not for the wait
/// until the row is written.
#[tokio::test]
async fn no_permit_is_held_while_a_ca_row_is_written() {
    let (db, server) = (database().await, vault(204).await);
    let organization_id = Uuid::new_v4();
    let parent = service(&db, &server, CaKeyCustody::Database, Row::Written)
        .generate(new_ca(organization_id))
        .await
        .unwrap();
    let (tenant_id, parent_ca_id) = (Uuid::new_v4(), parent.certificate.id);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut csr = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    csr.distinguished_name
        .push(rcgen::DnType::CommonName, "Own Key CA");
    let csr_pem = csr.serialize_request(&key).unwrap().pem().unwrap();

    for door in ["root", "intermediate", "csr"] {
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        let stalled = Arc::new(tokio::sync::Notify::new());
        let svc = service_with(
            &db,
            &server,
            CaKeyCustody::Database,
            Row::Stalled,
            permits.clone(),
            stalled.clone(),
        );
        let call = async {
            match door {
                "root" => svc.generate(new_ca(organization_id)).await.map(drop),
                "intermediate" => svc
                    .generate_intermediate(CreateIntermediateCa {
                        organization_id,
                        tenant_id,
                        parent_ca_id,
                        subject: "Stalled Intermediate".into(),
                        key_algorithm: KeyAlgorithm::Ed25519,
                        validity_days: 30,
                    })
                    .await
                    .map(drop),
                _ => svc
                    .sign_intermediate_csr(
                        SignIntermediateCsr {
                            organization_id,
                            tenant_id,
                            parent_ca_id,
                            csr_pem: csr_pem.clone(),
                            validity_days: 30,
                        },
                        &Default::default(),
                    )
                    .await
                    .map(drop),
            }
        };
        tokio::pin!(call);
        tokio::select! {
            answer = &mut call => panic!("{door}: {answer:?}"),
            () = stalled.notified() => {}
        }
        assert_eq!(permits.available_permits(), 1, "{door}");
    }
}

/// TA-34: a server that stops between the key store and the row leaves a key at
/// the custodian; the log names it before the row is attempted.
#[tokio::test]
async fn a_stored_key_is_named_in_the_log_before_its_row_is_written() {
    let (db, server) = (database().await, vault(204).await);
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _logging = tracing::subscriber::set_default(subscriber);
    let stalled = Arc::new(tokio::sync::Notify::new());
    let svc = service_with(
        &db,
        &server,
        CaKeyCustody::Vault,
        Row::Stalled,
        Arc::new(tokio::sync::Semaphore::new(1)),
        stalled.clone(),
    );
    tokio::select! {
        answer = svc.generate(new_ca(Uuid::new_v4())) => panic!("{:?}", answer.map(drop)),
        () = stalled.notified() => {}
    }

    let (written, _) = written_and_deleted(&server).await;
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains("CA private key stored") && text.contains(&written[0]),
        "the key at the custodian is not in the log"
    );
}

#[derive(Clone, Default)]
struct Log(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// R-06: one blocking thread, occupied: the key work stays queued while the
/// request is dropped, and the permit must stay with it.
#[test]
fn a_dropped_ca_request_keeps_its_permit() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (db, server) = (database().await, vault(204).await);
        let organization_id = Uuid::new_v4();
        let parent = service(&db, &server, CaKeyCustody::Database, Row::Written)
            .generate(new_ca(organization_id))
            .await
            .unwrap();
        let (tenant_id, parent_ca_id) = (Uuid::new_v4(), parent.certificate.id);
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut csr = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        csr.distinguished_name
            .push(rcgen::DnType::CommonName, "Own Key CA");
        let csr_pem = csr.serialize_request(&key).unwrap().pem().unwrap();

        for door in ["root", "intermediate", "csr"] {
            let permits = Arc::new(tokio::sync::Semaphore::new(1));
            let svc = service_with(
                &db,
                &server,
                CaKeyCustody::Database,
                Row::Written,
                permits.clone(),
                Arc::default(),
            );
            let request = async {
                match door {
                    "root" => svc.generate(new_ca(organization_id)).await.map(drop),
                    "intermediate" => svc
                        .generate_intermediate(CreateIntermediateCa {
                            organization_id,
                            tenant_id,
                            parent_ca_id,
                            subject: "Dropped Intermediate".into(),
                            key_algorithm: KeyAlgorithm::Ed25519,
                            validity_days: 30,
                        })
                        .await
                        .map(drop),
                    _ => svc
                        .sign_intermediate_csr(
                            SignIntermediateCsr {
                                organization_id,
                                tenant_id,
                                parent_ca_id,
                                csr_pem: csr_pem.clone(),
                                validity_days: 30,
                            },
                            &Default::default(),
                        )
                        .await
                        .map(drop),
                }
            };
            let (release, held) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = held.recv();
            });
            {
                let mut request = std::pin::pin!(request);
                std::future::poll_fn(|cx| {
                    let done = request.as_mut().poll(cx).is_ready();
                    assert!(!done, "{door}: ended while its work was held back");
                    if permits.available_permits() == 0 {
                        std::task::Poll::Ready(())
                    } else {
                        std::task::Poll::Pending
                    }
                })
                .await;
            }
            assert!(
                permits.try_acquire().is_err(),
                "{door}: the permit is free while the dropped work has not ended"
            );
            release.send(()).unwrap();
            blocker.await.unwrap();
            drop(permits.acquire().await.unwrap());
        }
    });
}
