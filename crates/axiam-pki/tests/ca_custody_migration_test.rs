//! `CaService::migrate_key_custody` — moving a CA signing key between
//! custodians.
//!
//! This is the operation `docs/pki/README.md` points an operator at when their
//! CA keys are in the database and they wanted them in Vault, and it had no
//! test: the whole function was uncovered, error arms and success path alike.
//! It is also the one PKI operation that reads a private key back out of one
//! custodian and writes it into another, so "what does it do when a step
//! fails" is worth pinning rather than inferring.
//!
//! Vault is a `wiremock` server here, the same way `vault_ca_key_store_test.rs`
//! does it — the custodian under test is the real `VaultCaKeyStore` talking
//! real HTTP, only the far end is a fake.

mod support;

use std::sync::{Arc, Mutex};

use axiam_core::ca_keys::{CaKeyCustody, CaKeyRef, CaKeyStore as _, KeyPurpose};
use axiam_core::error::AxiamError;
use axiam_core::models::certificate::{CreateCaCertificate, KeyAlgorithm};
use axiam_core::repository::CaCertificateRepository as _;
use axiam_db::repository::SurrealCaCertificateRepository;
use axiam_pki::ca::{CaService, PkiConfig};
use axiam_pki::{
    CaKeyCustodians, DatabaseCaKeyStore, VaultCaKeyConfig, VaultCaKeyStore, VaultPkiCaKeyStore,
    VaultPkiConfig, VaultPkiIssuer, VaultPkiLocator,
};
use serde_json::json;
use support::VaultServer;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;
use wiremock::matchers::{any, method, path_regex};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

type TestDb = surrealdb::engine::local::Db;

const TOKEN: &str = "hvs.test-only-not-a-real-token"; // gitleaks:allow
const PREFIX: &str = "axiam/ca-keys";

async fn setup_db() -> Surreal<TestDb> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

fn pki_config() -> PkiConfig {
    PkiConfig {
        encryption_key: Some(support::test_key()),
        ..Default::default()
    }
}

fn vault_store(server: &MockServer) -> VaultCaKeyStore {
    VaultCaKeyStore::new(VaultCaKeyConfig {
        address: server.uri(),
        token: TOKEN.into(),
        mount: "secret".into(),
        prefix: PREFIX.into(),
        ca_cert_path: None,
    })
    .expect("no trust anchor configured, so the client builds")
}

/// Both custodians available, defaulting to whichever the test is migrating
/// *to* — `migrate_key_custody` reads its target from `default_store()`.
fn custodians(server: Option<&MockServer>, default: CaKeyCustody) -> Arc<CaKeyCustodians> {
    Arc::new(
        CaKeyCustodians::new(
            Some(DatabaseCaKeyStore::new(support::test_key())),
            server.map(vault_store),
            None,
            Some(default),
        )
        .expect("both custodians configured"),
    )
}

fn service(
    db: &Surreal<TestDb>,
    custodians: Arc<CaKeyCustodians>,
) -> CaService<SurrealCaCertificateRepository<TestDb>> {
    CaService::new(
        SurrealCaCertificateRepository::new(db.clone()),
        pki_config(),
        Arc::new(tokio::sync::Semaphore::new(4)),
        custodians,
    )
}

fn new_ca(organization_id: Uuid) -> CreateCaCertificate {
    CreateCaCertificate {
        organization_id,
        subject: "Migration Test CA".into(),
        key_algorithm: KeyAlgorithm::Ed25519,
        validity_days: 365,
        intermediate_subject: None,
        intermediate_validity_days: None,
        issue_from_root: false,
    }
}

/// Accept every Vault KV write and read, so a migration *into* Vault completes.
async fn mount_vault_accepts_writes(server: &MockServer, pem_readback: &str) {
    Mock::given(method("POST"))
        .and(path_regex(r"^/v1/secret/data/.*"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "version": 1 }
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v1/secret/data/.*"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "data": { "private_key_pem": pem_readback } }
        })))
        .mount(server)
        .await;
}

// ---------------------------------------------------------------------------
// The move itself
// ---------------------------------------------------------------------------

#[tokio::test]
async fn migrating_a_database_ca_into_vault_moves_the_key_and_re_keys_the_row() {
    let server = VaultServer::start().await;
    mount_vault_accepts_writes(&server, "unused").await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    let db = setup_db().await;
    let org = Uuid::new_v4();

    // Generate under database custody...
    let generated = service(&db, custodians(None, CaKeyCustody::Database))
        .generate(new_ca(org))
        .await
        .expect("CA generation must succeed")
        .certificate;
    assert_eq!(generated.key_custody, CaKeyCustody::Database);
    assert!(
        generated.encrypted_private_key.is_some(),
        "database custody seals the key into the row — that is the state this \
         migration exists to get a deployment out of"
    );

    // ...then migrate into Vault.
    let migrated = service(&db, custodians(Some(&server), CaKeyCustody::Vault))
        .migrate_key_custody(org, generated.id)
        .await
        .expect("migration must succeed");

    assert_eq!(migrated.key_custody, CaKeyCustody::Vault);
    assert_eq!(
        migrated.key_locator.as_deref(),
        Some(format!("{PREFIX}/{org}/{}", generated.id).as_str()),
        "the row must now point at the Vault path rather than hold the key"
    );

    // The row is the record of custody, so re-read it rather than trusting the
    // returned value: a migration that answered correctly and persisted
    // nothing would leave the key unreachable after a restart.
    let refetched = SurrealCaCertificateRepository::new(db.clone())
        .get_by_id(org, generated.id)
        .await
        .expect("the CA row must still exist");
    assert_eq!(refetched.key_custody, CaKeyCustody::Vault);
    assert!(
        refetched.encrypted_private_key.is_none(),
        "the database copy must be released once Vault holds the key — leaving \
         it is the whole exposure the migration is meant to end"
    );

    // And Vault actually received the key, under the field its own loader reads.
    let writes = server.received_requests().await.unwrap();
    let put = writes
        .iter()
        .find(|r| r.method == wiremock::http::Method::POST)
        .expect("the key must have been written to Vault");
    let body: serde_json::Value = serde_json::from_slice(&put.body).unwrap();
    let sent = body["data"]["private_key_pem"]
        .as_str()
        .expect("the key must be sent under `private_key_pem`");
    assert!(
        sent.contains("PRIVATE KEY"),
        "a PEM private key must reach Vault, got {sent:?}"
    );
}

#[tokio::test]
async fn a_release_failure_still_completes_the_migration() {
    // The key has already moved by the time the old custodian is released, so
    // a failure there is an orphaned copy to clean up — not a reason to fail
    // the operation and leave the row pointing at a custodian that no longer
    // has it. Migrating Vault -> database with Vault's DELETE refusing is the
    // way to drive that arm: the database store's own delete cannot fail.
    let server = VaultServer::start().await;
    let db = setup_db().await;
    let org = Uuid::new_v4();

    // Generate under Vault custody, then read the key back out of "Vault"
    // during the migration.
    let pem = {
        // A throwaway CA under database custody, only to obtain a real,
        // well-formed private key PEM for the fake Vault to serve back.
        let seed = service(&db, custodians(None, CaKeyCustody::Database))
            .generate(new_ca(org))
            .await
            .unwrap()
            .certificate;
        let store = DatabaseCaKeyStore::new(support::test_key());
        let key_ref = CaService::<SurrealCaCertificateRepository<TestDb>>::key_ref(&seed);
        use axiam_core::ca_keys::CaKeyStore as _;
        store
            .load(&key_ref, seed.encrypted_private_key.as_deref())
            .await
            .expect("the seed key must decrypt")
    };

    mount_vault_accepts_writes(&server, &pem).await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let vault_ca = service(&db, custodians(Some(&server), CaKeyCustody::Vault))
        .generate(new_ca(org))
        .await
        .expect("CA generation under Vault custody must succeed")
        .certificate;
    assert_eq!(vault_ca.key_custody, CaKeyCustody::Vault);

    let migrated = service(&db, custodians(Some(&server), CaKeyCustody::Database))
        .migrate_key_custody(org, vault_ca.id)
        .await
        .expect("a failed release must not fail the migration");

    assert_eq!(migrated.key_custody, CaKeyCustody::Database);
    assert!(
        migrated.encrypted_private_key.is_some(),
        "the database custodian must now hold the key — it has nowhere but this \
         column to put it, and the Vault copy has just been released"
    );

    // Not merely "a column is populated": the key must still open, and be the
    // key Vault handed over. A migration that stored something unreadable
    // there would satisfy the assertion above and still have destroyed the CA.
    use axiam_core::ca_keys::CaKeyStore as _;
    let recovered = DatabaseCaKeyStore::new(support::test_key())
        .load(
            &CaService::<SurrealCaCertificateRepository<TestDb>>::key_ref(&migrated),
            migrated.encrypted_private_key.as_deref(),
        )
        .await
        .expect("the migrated key must decrypt out of its new custodian");
    assert_eq!(
        recovered.trim(),
        pem.trim(),
        "the key that came out of Vault must be the key now in the row"
    );
}

// ---------------------------------------------------------------------------
// The refusals
// ---------------------------------------------------------------------------

#[tokio::test]
async fn migrating_to_the_custodian_it_already_uses_is_refused() {
    let db = setup_db().await;
    let org = Uuid::new_v4();

    let generated = service(&db, custodians(None, CaKeyCustody::Database))
        .generate(new_ca(org))
        .await
        .unwrap()
        .certificate;

    let err = service(&db, custodians(None, CaKeyCustody::Database))
        .migrate_key_custody(org, generated.id)
        .await
        .expect_err("a no-op migration must be refused, not silently re-done");

    let msg = err.to_string();
    assert!(
        msg.contains("already held by") && msg.contains("database"),
        "the refusal must name the custodian the operator is already on: {msg}"
    );
}

#[tokio::test]
async fn migrating_an_imported_trust_anchor_is_refused() {
    // An imported trust anchor is a certificate AXIAM holds no private key
    // for. There is nothing to move, and the message has to say so — an
    // operator reading "migration failed" would reasonably retry it.
    let server = VaultServer::start().await;
    mount_vault_accepts_writes(&server, "unused").await;
    let db = setup_db().await;
    let org = Uuid::new_v4();

    let generated = service(&db, custodians(None, CaKeyCustody::Database))
        .generate(new_ca(org))
        .await
        .unwrap()
        .certificate;
    // Re-mark the row as an imported anchor.
    run(
        &db,
        "UPDATE ca_certificate SET key_custody = 'external', encrypted_private_key = NONE",
    )
    .await;

    let err = service(&db, custodians(Some(&server), CaKeyCustody::Vault))
        .migrate_key_custody(org, generated.id)
        .await
        .expect_err("there is no key to move");

    let msg = err.to_string();
    assert!(
        msg.contains("nothing to move") || msg.contains("trust anchor"),
        "the refusal must explain that AXIAM holds no key for this CA: {msg}"
    );
}

#[tokio::test]
async fn migrating_an_unknown_ca_is_not_found() {
    let db = setup_db().await;
    let err = service(&db, custodians(None, CaKeyCustody::Database))
        .migrate_key_custody(Uuid::new_v4(), Uuid::new_v4())
        .await
        .expect_err("an unknown CA cannot be migrated");
    assert!(
        matches!(err, axiam_core::error::AxiamError::NotFound { .. }),
        "expected NotFound, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// H-055: only a CA that may still sign can be moved
// ---------------------------------------------------------------------------

/// Vault writes and deletes accepted, and a database-custody CA to move.
async fn database_ca_and_vault() -> (VaultServer, Surreal<TestDb>, Uuid, Uuid) {
    let server = VaultServer::start().await;
    mount_vault_accepts_writes(&server, "unused").await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let db = setup_db().await;
    let org = Uuid::new_v4();
    let ca = service(&db, custodians(None, CaKeyCustody::Database))
        .generate(new_ca(org))
        .await
        .unwrap()
        .certificate;
    (server, db, org, ca.id)
}

async fn assert_refused_and_unmoved(
    server: &MockServer,
    db: &Surreal<TestDb>,
    org: Uuid,
    id: Uuid,
) {
    let err = service(db, custodians(Some(server), CaKeyCustody::Vault))
        .migrate_key_custody(org, id)
        .await
        .expect_err("a CA that may not sign must not get a new custodian");
    assert!(
        matches!(err, axiam_core::error::AxiamError::Conflict { .. }),
        "expected Conflict, got {err:?}"
    );
    let row = SurrealCaCertificateRepository::new(db.clone())
        .get_by_id(org, id)
        .await
        .unwrap();
    assert_eq!(row.key_custody, CaKeyCustody::Database);
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "no key may reach Vault for a CA that was refused"
    );
}

#[tokio::test]
async fn migrating_a_revoked_ca_is_refused() {
    let (server, db, org, id) = database_ca_and_vault().await;
    service(&db, custodians(None, CaKeyCustody::Database))
        .revoke(org, id)
        .await
        .unwrap();
    assert_refused_and_unmoved(&server, &db, org, id).await;
}

#[tokio::test]
async fn migrating_an_expired_ca_is_refused() {
    let (server, db, org, id) = database_ca_and_vault().await;
    db.query("UPDATE type::record('ca_certificate', $id) SET not_after = time::now() - 1d")
        .bind(("id", id.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
    assert_refused_and_unmoved(&server, &db, org, id).await;
}

/// The revocation lands between the status check and the row update: the
/// update must lose, and the copy already written to the target is released.
#[tokio::test]
async fn a_ca_revoked_while_its_key_is_being_copied_is_not_moved() {
    let server = VaultServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"^/v1/secret/data/.*"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "data": { "version": 1 } }))
                .set_delay(std::time::Duration::from_millis(500)),
        )
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let db = setup_db().await;
    let org = Uuid::new_v4();
    let database = service(&db, custodians(None, CaKeyCustody::Database));
    let id = database.generate(new_ca(org)).await.unwrap().certificate.id;

    let to_vault = service(&db, custodians(Some(&server), CaKeyCustody::Vault));
    let (migrated, ()) = tokio::join!(to_vault.migrate_key_custody(org, id), async {
        while server.received_requests().await.unwrap().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        database.revoke(org, id).await.unwrap();
    });

    assert!(
        matches!(
            migrated,
            Err(axiam_core::error::AxiamError::Conflict { .. })
        ),
        "got {migrated:?}"
    );
    let row = SurrealCaCertificateRepository::new(db.clone())
        .get_by_id(org, id)
        .await
        .unwrap();
    assert_eq!(row.key_custody, CaKeyCustody::Database);
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|r| r.method == wiremock::http::Method::DELETE),
        "the copy written for a CA that was revoked meanwhile must be released"
    );
}

// ---------------------------------------------------------------------------
// S1 gate B F3 / F4: into Vault's PKI engine, where a copy is a live issuer
// ---------------------------------------------------------------------------

/// Vault's PKI engine as far as an import needs it: keys and issuers it keeps,
/// an import that names only what is new, and a key name given once.
#[derive(Clone, Default)]
struct PkiEngine {
    /// `(id, name, pem)` of every key.
    keys: Arc<Mutex<Vec<(String, String, String)>>>,
    /// `(id, key id, certificate)` of every issuer.
    issuers: Arc<Mutex<Vec<(String, String, String)>>>,
    /// Refuse `keys/import` and reading a key, as a policy written before
    /// AXIAM named its keys does.
    old_policy: bool,
    /// How much longer the answer that names a new issuer takes.
    slower_by: std::time::Duration,
}

impl PkiEngine {
    async fn start(&self) -> VaultServer {
        let server = VaultServer::start().await;
        Mock::given(any())
            .respond_with(self.clone())
            .mount(&server)
            .await;
        server
    }

    fn live_issuers(&self) -> usize {
        self.issuers.lock().unwrap().len()
    }

    fn key_id(&self, pem: &str, name: &str) -> String {
        let mut keys = self.keys.lock().unwrap();
        if let Some((id, ..)) = keys.iter().find(|(_, _, held)| held == pem) {
            return id.clone();
        }
        let id = format!("key-{}", Uuid::new_v4());
        keys.push((id.clone(), name.into(), pem.into()));
        id
    }
}

impl Respond for PkiEngine {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let data =
            |d: serde_json::Value| ResponseTemplate::new(200).set_body_json(json!({ "data": d }));
        let route = request
            .url
            .path()
            .strip_prefix("/v1/pki_int/")
            .unwrap()
            .to_owned();
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
        let pem = body["pem_bundle"].as_str().unwrap_or_default();
        match (request.method.as_str(), route.split_once('/').unwrap()) {
            ("POST", ("keys", "import")) | ("GET", ("key", _)) if self.old_policy => {
                ResponseTemplate::new(403).set_body_json(json!({ "errors": ["permission denied"] }))
            }
            ("POST", ("keys", "import")) => {
                let name = body["key_name"].as_str().unwrap_or_default();
                data(json!({ "key_id": self.key_id(pem.trim(), name), "key_name": name }))
            }
            ("POST", ("issuers", "import/bundle")) => {
                let at = pem.find("-----BEGIN CERTIFICATE").unwrap();
                let (key, certificate) = (pem[..at].trim(), pem[at..].trim());
                let key_id = self.key_id(key, "");
                let mut issuers = self.issuers.lock().unwrap();
                if let Some((id, ..)) = issuers.iter().find(|(_, _, c)| c == certificate) {
                    return data(json!({
                        "imported_issuers": null,
                        "existing_issuers": [id],
                        "mapping": { id: key_id },
                    }));
                }
                let id = format!("issuer-{}", Uuid::new_v4());
                issuers.push((id.clone(), key_id.clone(), certificate.into()));
                // Long enough for a test to act between the import and the
                // row's update.
                data(json!({ "imported_issuers": [id], "mapping": { &id: key_id } }))
                    .set_delay(std::time::Duration::from_millis(500) + self.slower_by)
            }
            ("GET", ("key", id)) => match self
                .keys
                .lock()
                .unwrap()
                .iter()
                .find(|(held, ..)| held == id)
            {
                Some((id, name, _)) => data(json!({ "key_id": id, "key_name": name })),
                None => ResponseTemplate::new(404),
            },
            ("DELETE", ("issuer", id)) => {
                self.issuers.lock().unwrap().retain(|(held, ..)| held != id);
                ResponseTemplate::new(204)
            }
            ("DELETE", ("key", id)) => {
                self.keys.lock().unwrap().retain(|(held, ..)| held != id);
                ResponseTemplate::new(204)
            }
            other => panic!("unexpected Vault request {other:?}"),
        }
    }
}

fn to_vault_pki(
    db: &Surreal<TestDb>,
    server: &MockServer,
) -> CaService<SurrealCaCertificateRepository<TestDb>> {
    let pki = VaultPkiCaKeyStore::new(VaultPkiConfig {
        address: server.uri(),
        token: TOKEN.into(),
        root_mount: "pki".into(),
        int_mount: "pki_int".into(),
        ca_cert_path: None,
    })
    .unwrap();
    service(
        db,
        Arc::new(
            CaKeyCustodians::new(
                Some(DatabaseCaKeyStore::new(support::test_key())),
                None,
                Some(pki),
                Some(CaKeyCustody::VaultPki),
            )
            .unwrap(),
        ),
    )
}

async fn database_ca() -> (Surreal<TestDb>, Uuid, Uuid) {
    let db = setup_db().await;
    let org = Uuid::new_v4();
    let ca = service(&db, custodians(None, CaKeyCustody::Database))
        .generate(new_ca(org))
        .await
        .unwrap()
        .certificate;
    (db, org, ca.id)
}

async fn run(db: &Surreal<TestDb>, statement: &str) {
    db.query(statement).await.unwrap().check().unwrap();
}

/// Every update that moves a CA's key fails with `message` until the event is
/// removed.
async fn refuse_updates(db: &Surreal<TestDb>, message: &str) {
    run(
        db,
        &format!(
            "DEFINE EVENT refuse ON TABLE ca_certificate WHEN $event = 'UPDATE' \
             AND $before.key_custody != $after.key_custody \
             THEN {{ THROW '{message}' }}"
        ),
    )
    .await;
}

async fn expire_the_lease(db: &Surreal<TestDb>) {
    run(
        db,
        "UPDATE ca_certificate SET custody_lease_expires_at = time::now() - 1s",
    )
    .await;
}

/// Migrate into the engine and run `meanwhile` between the import and the
/// row's update.
async fn migrate_while<F: std::future::Future<Output = ()>>(
    db: &Surreal<TestDb>,
    engine: &PkiEngine,
    (org, id): (Uuid, Uuid),
    meanwhile: F,
) -> axiam_core::error::AxiamResult<axiam_core::models::certificate::CaCertificate> {
    let server = engine.start().await;
    let to_vault = to_vault_pki(db, &server);
    let (migrated, ()) = tokio::join!(to_vault.migrate_key_custody(org, id), async {
        while engine.live_issuers() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        meanwhile.await;
    });
    migrated
}

#[tokio::test]
async fn a_ca_deleted_while_its_key_is_being_copied_leaves_no_issuer() {
    let (db, org, id) = database_ca().await;
    let engine = PkiEngine::default();
    let migrated = migrate_while(&db, &engine, (org, id), run(&db, "DELETE ca_certificate")).await;
    assert!(
        matches!(migrated, Err(AxiamError::NotFound { .. })),
        "got {migrated:?}"
    );
    assert_eq!(engine.live_issuers(), 0, "no row names it: release it");
}

/// A write conflict that passes is retried, and the CA has moved.
#[tokio::test]
async fn a_write_conflict_on_the_row_is_retried() {
    let (db, org, id) = database_ca().await;
    let engine = PkiEngine::default();
    refuse_updates(&db, "Transaction conflict: can be retried").await;
    let migrated = migrate_while(&db, &engine, (org, id), async {
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        run(&db, "REMOVE EVENT refuse ON TABLE ca_certificate").await;
    })
    .await
    .expect("a conflict that passes is no reason to fail");
    assert_eq!(migrated.key_custody, CaKeyCustody::VaultPki);
    assert_eq!(engine.live_issuers(), 1);
}

/// Any other failure: the row is read again and says the CA has not moved, but
/// the update may still arrive. The issuer is kept, and the next run adopts it.
#[tokio::test]
async fn a_row_that_could_not_be_updated_keeps_the_issuer_for_the_next_run() {
    for message in ["disk full", "Transaction conflict: can be retried"] {
        let (db, org, id) = database_ca().await;
        let engine = PkiEngine::default();
        refuse_updates(&db, message).await;
        migrate_while(&db, &engine, (org, id), async {})
            .await
            .expect_err("the row was not updated");
        assert_eq!(engine.live_issuers(), 1, "{message}");
        let row = SurrealCaCertificateRepository::new(db.clone())
            .get_by_id(org, id)
            .await
            .unwrap();
        assert_eq!(row.key_custody, CaKeyCustody::Database);
        assert!(row.encrypted_private_key.is_some());

        run(&db, "REMOVE EVENT refuse ON TABLE ca_certificate").await;
        migrate_while(&db, &engine, (org, id), async {})
            .await
            .expect("the issuer Vault holds is this CA's");
        assert_eq!(engine.live_issuers(), 1, "{message}");
        assert_key_is_held(&db, &engine, org, id).await;
    }
}

/// The error came after all from an update that was applied: the row names the
/// new issuer, which is then the CA's only key and is never released.
#[tokio::test]
async fn an_issuer_the_row_names_is_not_released() {
    let (db, org, id) = database_ca().await;
    let engine = PkiEngine::default();
    let migrated = migrate_while(&db, &engine, (org, id), async {
        let (issuer, key, _) = engine.issuers.lock().unwrap()[0].clone();
        let locator = serde_json::to_string(&VaultPkiLocator {
            issuing: VaultPkiIssuer {
                mount: "pki_int".into(),
                issuer,
                key,
            },
            root: None,
        })
        .unwrap();
        db.query(
            "UPDATE ca_certificate SET key_custody = 'vault_pki', key_locator = $locator, \
             encrypted_private_key = NONE",
        )
        .bind(("locator", locator))
        .await
        .unwrap()
        .check()
        .unwrap();
        refuse_updates(&db, "connection reset").await;
    })
    .await;
    assert_eq!(engine.live_issuers(), 1, "the row names this issuer");
    assert_eq!(migrated.unwrap().key_custody, CaKeyCustody::VaultPki);
}

/// AXIAM stopped after the import and before the row's update. The retry finds
/// the issuer by the name its key was given and records it.
#[tokio::test]
async fn a_migration_that_stopped_after_the_import_can_be_run_again() {
    let (db, org, id) = database_ca().await;
    let engine = PkiEngine::default();
    let server = engine.start().await;
    let to_vault = to_vault_pki(&db, &server);
    tokio::select! {
        r = to_vault.migrate_key_custody(org, id) => panic!("not interrupted: {r:?}"),
        () = async {
            while engine.live_issuers() == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        } => {}
    }

    // The one that was cut off still has its lease.
    let refused = to_vault
        .migrate_key_custody(org, id)
        .await
        .expect_err("the lease has not expired");
    assert!(
        matches!(&refused, AxiamError::Conflict { reason } if reason.contains("under way")),
        "{refused:?}"
    );
    expire_the_lease(&db).await;

    let migrated = to_vault
        .migrate_key_custody(org, id)
        .await
        .expect("the issuer Vault holds is this CA's");
    let locator = VaultPkiLocator::parse(migrated.key_locator.as_deref().unwrap()).unwrap();
    assert_eq!(engine.live_issuers(), 1);
    assert_eq!(locator.issuing.issuer, engine.issuers.lock().unwrap()[0].0);
    assert_eq!(locator.issuing.key, engine.keys.lock().unwrap()[0].0);
}

/// An issuer Vault holds for something else is still refused: two rows must
/// not share one.
#[tokio::test]
async fn an_issuer_that_is_not_this_cas_is_not_adopted() {
    let (db, org, id) = database_ca().await;
    let certificate = SurrealCaCertificateRepository::new(db.clone())
        .get_by_id(org, id)
        .await
        .unwrap();
    let engine = PkiEngine::default();
    let of_another = format!("axiam-ca-{}", Uuid::new_v4());
    let key_pem = DatabaseCaKeyStore::new(support::test_key())
        .load(
            &CaKeyRef {
                organization_id: org,
                ca_id: id,
                purpose: KeyPurpose::Ca,
                custody: CaKeyCustody::Database,
                locator: String::new(),
            },
            certificate.encrypted_private_key.as_deref(),
        )
        .await
        .unwrap();
    let key = engine.key_id(key_pem.trim(), &of_another);
    engine.issuers.lock().unwrap().push((
        "theirs".into(),
        key,
        certificate.public_cert_pem.trim().into(),
    ));
    let server = engine.start().await;
    let err = to_vault_pki(&db, &server)
        .migrate_key_custody(org, id)
        .await
        .expect_err("another CA's issuer");
    assert!(matches!(err, AxiamError::Validation { .. }), "{err:?}");
    assert_eq!(engine.live_issuers(), 1, "and it is left alone");
}

/// A token whose policy predates the key name still imports.
#[tokio::test]
async fn a_policy_without_the_key_paths_still_migrates() {
    let (db, org, id) = database_ca().await;
    let engine = PkiEngine {
        old_policy: true,
        ..Default::default()
    };
    let migrated = migrate_while(&db, &engine, (org, id), async {})
        .await
        .unwrap();
    assert_eq!(migrated.key_custody, CaKeyCustody::VaultPki);
}

/// S2 review B, answer 5. Two migrations of one CA, interleaved: the second
/// imports the issuer the first one made, its row write fails, and it cleans
/// up before the first one writes the row. The CA must still have a key.
#[tokio::test]
async fn two_interleaved_migrations_never_lose_the_key() {
    let (db, org, id) = database_ca().await;
    let engine = PkiEngine {
        slower_by: std::time::Duration::from_secs(3),
        ..Default::default()
    };
    let (server_a, server_b) = (engine.start().await, engine.start().await);
    let (node_a, node_b) = (to_vault_pki(&db, &server_a), to_vault_pki(&db, &server_b));
    let (first, second) = tokio::join!(node_a.migrate_key_custody(org, id), async {
        while engine.live_issuers() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        refuse_updates(&db, "disk full").await;
        let second = node_b.migrate_key_custody(org, id).await;
        run(&db, "REMOVE EVENT refuse ON TABLE ca_certificate").await;
        second
    });
    second.expect_err("the second migration did not move the key");
    assert_key_is_held(&db, &engine, org, id).await;
    assert_eq!(first.unwrap().key_custody, CaKeyCustody::VaultPki);
}

/// A migration was held up for so long that its lease ran out and another one
/// took over. It can record nothing any more, and it leaves the issuer alone:
/// the other one may be about to record it.
#[tokio::test]
async fn a_migration_that_lost_its_lease_records_and_deletes_nothing() {
    let (db, org, id) = database_ca().await;
    let engine = PkiEngine::default();
    let refused = migrate_while(&db, &engine, (org, id), async {
        run(
            &db,
            "UPDATE ca_certificate SET custody_lease_holder = 'another', \
             custody_lease_expires_at = time::now() + 10m",
        )
        .await;
    })
    .await
    .expect_err("another migration has the lease");
    assert!(
        matches!(&refused, AxiamError::Conflict { reason } if reason.contains("took over")),
        "{refused:?}"
    );
    assert_eq!(engine.live_issuers(), 1);
    let row = SurrealCaCertificateRepository::new(db.clone())
        .get_by_id(org, id)
        .await
        .unwrap();
    assert_eq!(row.key_custody, CaKeyCustody::Database);
    assert!(row.encrypted_private_key.is_some());

    // The lease was not this one's to give back.
    migrate_while(&db, &engine, (org, id), async {})
        .await
        .expect_err("another migration has the lease");
}

/// A migration that ended gives its lease back, whether it moved the key or not.
#[tokio::test]
async fn a_failed_migration_can_be_run_again_at_once() {
    let (db, org, id) = database_ca().await;
    let engine = PkiEngine::default();
    migrate_while(&db, &engine, (org, id), async {
        refuse_updates(&db, "disk full").await;
    })
    .await
    .expect_err("the row could not be written");
    run(&db, "REMOVE EVENT refuse ON TABLE ca_certificate").await;
    let migrated = migrate_while(&db, &engine, (org, id), async {})
        .await
        .expect("no lease is left behind");
    assert_eq!(migrated.key_custody, CaKeyCustody::VaultPki);
    assert_key_is_held(&db, &engine, org, id).await;
}

/// The custodian the row names holds the key: the sealed copy in the row, or a
/// live issuer.
async fn assert_key_is_held(db: &Surreal<TestDb>, engine: &PkiEngine, org: Uuid, id: Uuid) {
    let row = SurrealCaCertificateRepository::new(db.clone())
        .get_by_id(org, id)
        .await
        .unwrap();
    match row.key_custody {
        CaKeyCustody::Database => assert!(row.encrypted_private_key.is_some()),
        CaKeyCustody::VaultPki => {
            let locator = VaultPkiLocator::parse(row.key_locator.as_deref().unwrap()).unwrap();
            assert!(
                engine
                    .issuers
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(held, ..)| *held == locator.issuing.issuer),
                "the row names an issuer that was deleted, and the source copy is gone"
            );
        }
        other => panic!("{other}"),
    }
}
