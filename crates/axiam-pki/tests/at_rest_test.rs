//! The private keys the PKI seals into the database: CA keys, SAML signing keys
//! and OpenPGP signing keys, across a key change and across the two stored forms.

#[path = "../../axiam-core/tests/at_rest/release_1_8.rs"]
mod release_1_8;
mod support;

use std::sync::Arc;

use axiam_core::at_rest::{AtRestFormat, AtRestKeyring};
use axiam_core::ca_keys::{CaKeyCustody, CaKeyRef, CaKeyStore as _, KeyPurpose, StoredCaKey};
use axiam_core::models::certificate::{CaCertificate, CreateCaCertificate, KeyAlgorithm};
use axiam_core::models::pgp_key::{CreatePgpKey, PgpKeyAlgorithm, PgpKeyPurpose};
use axiam_core::repository::{CaCertificateRepository as _, PgpKeyRepository as _};
use axiam_db::repository::{SurrealCaCertificateRepository, SurrealPgpKeyRepository};
use axiam_pki::ca::{CaService, PkiConfig};
use axiam_pki::pgp::PgpService;
use axiam_pki::{CaKeyCustodians, DatabaseCaKeyStore, VaultCaKeyConfig, VaultCaKeyStore};
use axiam_test_support::MockServer;
use release_1_8::random_key;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;
use wiremock::matchers::method;
use wiremock::{Mock, ResponseTemplate};

use AtRestFormat::{Compat18, Envelope, EnvelopeOnly};

type Key = [u8; 32];

async fn setup_db() -> Surreal<Db> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

fn config(current: Key, previous: Option<Key>, format: AtRestFormat) -> PkiConfig {
    PkiConfig {
        encryption_key: Some(current),
        encryption_key_previous: previous,
        at_rest_format: format,
        ..Default::default()
    }
}

fn semaphore() -> Arc<tokio::sync::Semaphore> {
    Arc::new(tokio::sync::Semaphore::new(4))
}

fn store(current: Key, previous: Option<Key>, format: AtRestFormat) -> DatabaseCaKeyStore {
    DatabaseCaKeyStore::new(AtRestKeyring::new(&current, previous.as_ref(), format))
}

fn key_ref(purpose: KeyPurpose, organization_id: Uuid, id: Uuid) -> CaKeyRef {
    CaKeyRef {
        organization_id,
        ca_id: id,
        purpose,
        custody: CaKeyCustody::Database,
        locator: String::new(),
    }
}

async fn seal(store: &DatabaseCaKeyStore, at: &CaKeyRef, pem: &str) -> Vec<u8> {
    match store
        .store(at.purpose, at.organization_id, at.ca_id, pem)
        .await
        .expect("sealed")
    {
        StoredCaKey::Inline(sealed) => sealed,
        StoredCaKey::Referenced(_) => panic!("the database custodian hands back ciphertext"),
    }
}

/// CA keys and SAML signing keys go through the same store.
const PURPOSES: [KeyPurpose; 2] = [KeyPurpose::Ca, KeyPurpose::SamlIdp];

#[tokio::test]
async fn a_key_written_by_1_8_opens_until_only_envelopes_are_read() {
    let legacy = release_1_8::fixtures();
    let (pem, sealed) = &legacy.bytes;
    for purpose in PURPOSES {
        let at = key_ref(purpose, Uuid::new_v4(), Uuid::new_v4());
        for format in [Compat18, Envelope] {
            for ring in [
                store(legacy.key, None, format),
                store(random_key(), Some(legacy.key), format),
            ] {
                let opened = ring.load(&at, Some(sealed)).await.expect("opens");
                assert!(*opened == *pem, "the key of 1.8 comes back unchanged");
            }
        }
        let refused = store(legacy.key, None, EnvelopeOnly)
            .load(&at, Some(sealed))
            .await
            .expect_err("a value in the 1.8 form");
        assert!(refused.to_string().contains("envelope_only"), "{refused}");
    }
}

#[tokio::test]
async fn compat_1_8_writes_what_1_8_reads() {
    let (current, previous) = (random_key(), random_key());
    let pem = Uuid::new_v4().to_string();
    for purpose in PURPOSES {
        let at = key_ref(purpose, Uuid::new_v4(), Uuid::new_v4());
        let sealed = seal(&store(current, Some(previous), Compat18), &at, &pem).await;
        let opened = release_1_8::decrypt_bytes(&current, &sealed).expect("1.8 reads it");
        assert!(opened == pem.as_bytes());
    }
}

/// Whoever can write to the database can copy a sealed key to another row or to
/// the other table. It must not open there, under any format.
#[tokio::test]
async fn an_envelope_opens_only_where_it_was_written() {
    let key = random_key();
    let pem = Uuid::new_v4().to_string();
    let (org, id) = (Uuid::new_v4(), Uuid::new_v4());
    for purpose in PURPOSES {
        let at = key_ref(purpose, org, id);
        let sealed = seal(&store(key, None, Envelope), &at, &pem).await;
        assert!(sealed.starts_with(b"axe1:"));
        let other = match purpose {
            KeyPurpose::Ca => KeyPurpose::SamlIdp,
            KeyPurpose::SamlIdp => KeyPurpose::Ca,
        };
        for format in [Compat18, Envelope, EnvelopeOnly] {
            let ring = store(key, None, format);
            assert!(*ring.load(&at, Some(&sealed)).await.expect("its own row") == pem);
            for elsewhere in [
                key_ref(other, org, id),
                key_ref(purpose, Uuid::new_v4(), id),
                key_ref(purpose, org, Uuid::new_v4()),
            ] {
                let refused = ring
                    .load(&elsewhere, Some(&sealed))
                    .await
                    .expect_err("another place")
                    .to_string();
                assert!(refused.contains(&elsewhere.ca_id.to_string()), "{refused}");
                assert!(!refused.contains(&pem), "an error names no value");
            }
        }
    }
}

fn ca_service(
    db: &Surreal<Db>,
    config: PkiConfig,
    vault: Option<VaultCaKeyStore>,
) -> CaService<SurrealCaCertificateRepository<Db>> {
    let target = if vault.is_some() {
        CaKeyCustody::Vault
    } else {
        CaKeyCustody::Database
    };
    ca_service_to(db, config, vault, target)
}

fn ca_service_to(
    db: &Surreal<Db>,
    config: PkiConfig,
    vault: Option<VaultCaKeyStore>,
    target: CaKeyCustody,
) -> CaService<SurrealCaCertificateRepository<Db>> {
    let database = config.keyring().map(DatabaseCaKeyStore::new);
    let custodians = CaKeyCustodians::new(database, vault, None, Some(target)).unwrap();
    CaService::new(
        SurrealCaCertificateRepository::new(db.clone()),
        config,
        semaphore(),
        Arc::new(custodians),
    )
}

/// The row's key, opened as the signing path opens it.
async fn ca_key(ring: &DatabaseCaKeyStore, ca: &CaCertificate) -> String {
    let at = CaService::<SurrealCaCertificateRepository<Db>>::key_ref(ca);
    ring.load(&at, ca.encrypted_private_key.as_deref())
        .await
        .expect("the CA's key opens")
        .to_string()
}

/// A CA key moved out of the database and back, while the key that seals it is
/// changed and then the form.
#[tokio::test]
async fn a_custody_move_opens_the_previous_key_and_seals_with_the_current_one() {
    let (old, new) = (random_key(), random_key());
    let db = setup_db().await;
    let org = Uuid::new_v4();
    let ca = ca_service(&db, config(old, None, Compat18), None)
        .generate(CreateCaCertificate {
            organization_id: org,
            subject: "Key Change CA".into(),
            key_algorithm: KeyAlgorithm::Ed25519,
            validity_days: 365,
            intermediate_subject: None,
            intermediate_validity_days: None,
            issue_from_root: false,
        })
        .await
        .expect("a CA")
        .certificate;
    let pem = ca_key(&store(old, None, Compat18), &ca).await;

    let server = MockServer::start().await;
    let answers = [
        ("POST", serde_json::json!({ "data": { "version": 1 } })),
        (
            "GET",
            serde_json::json!({ "data": { "data": { "private_key_pem": pem } } }),
        ),
        ("DELETE", serde_json::json!({})),
    ];
    for (verb, body) in answers {
        Mock::given(method(verb))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
    }
    let vault = || {
        VaultCaKeyStore::new(VaultCaKeyConfig {
            address: server.uri(),
            token: Uuid::new_v4().to_string(),
            mount: "secret".into(),
            prefix: "axiam/ca".into(),
            ca_cert_path: None,
        })
        .unwrap()
    };

    // Out: the database holds the key under the previous key.
    let changed = config(new, Some(old), Envelope);
    let moved = ca_service(&db, changed.clone(), Some(vault()))
        .migrate_key_custody(org, ca.id)
        .await
        .expect("the previous key opens the row");
    assert_eq!(moved.key_custody, CaKeyCustody::Vault);
    let sent = server.received_requests().await.unwrap();
    let put = sent.iter().find(|r| r.method.as_str() == "POST").unwrap();
    let body: serde_json::Value = serde_json::from_slice(&put.body).unwrap();
    assert!(
        body["data"]["private_key_pem"].as_str() == Some(&pem),
        "Vault got the key itself"
    );

    // Back: sealed anew, under the current key alone and for this row.
    ca_service_to(&db, changed, Some(vault()), CaKeyCustody::Database)
        .migrate_key_custody(org, ca.id)
        .await
        .expect("back into the database");
    let row = SurrealCaCertificateRepository::new(db.clone())
        .get_by_id(org, ca.id)
        .await
        .unwrap();
    let sealed = row.encrypted_private_key.as_deref().expect("in the row");
    assert!(sealed.starts_with(b"axe1:"));
    assert!(ca_key(&store(new, None, EnvelopeOnly), &row).await == pem);
}

fn signing_key(tenant_id: Uuid) -> CreatePgpKey {
    CreatePgpKey {
        tenant_id,
        name: "Auditor".into(),
        email: "audit@axiam.dev".into(),
        algorithm: PgpKeyAlgorithm::Ed25519,
        purpose: PgpKeyPurpose::AuditSigning,
    }
}

#[tokio::test]
async fn an_audit_signing_key_survives_a_key_change_and_is_bound_to_its_tenant() {
    let (old, new) = (random_key(), random_key());
    let db = setup_db().await;
    let repo = SurrealPgpKeyRepository::new(db.clone());
    let service = |config| PgpService::new(repo.clone(), config, semaphore());

    // In the 1.8 form: 1.8 reads it, and so does a server that changed its key.
    let tenant = Uuid::new_v4();
    service(config(old, None, Compat18))
        .generate(signing_key(tenant))
        .await
        .expect("a signing key");
    let sealed = repo.get_signing_key(tenant).await.unwrap();
    let sealed = sealed.encrypted_private_key.expect("sealed");
    let armored = release_1_8::decrypt_bytes(&old, &sealed).expect("1.8 reads it");
    assert!(armored.starts_with(b"-----BEGIN PGP PRIVATE KEY BLOCK"));
    for format in [Compat18, Envelope] {
        service(config(new, Some(old), format))
            .sign_audit_batch(tenant, Vec::new())
            .await
            .expect("the previous key opens it");
    }
    assert!(
        service(config(new, None, Compat18))
            .sign_audit_batch(tenant, Vec::new())
            .await
            .is_err(),
        "without the previous key nothing opens it"
    );

    // As an envelope: readable in every format, and only for its own tenant.
    let (owner, thief) = (Uuid::new_v4(), Uuid::new_v4());
    let enveloped = service(config(new, None, Envelope));
    for tenant in [owner, thief] {
        enveloped.generate(signing_key(tenant)).await.unwrap();
    }
    for format in [Compat18, Envelope, EnvelopeOnly] {
        service(config(new, None, format))
            .sign_audit_batch(owner, Vec::new())
            .await
            .expect("an envelope opens in every format");
    }
    db.query(
        "UPDATE pgp_key SET encrypted_private_key = \
         (SELECT VALUE encrypted_private_key FROM ONLY pgp_key \
          WHERE tenant_id = $owner LIMIT 1) WHERE tenant_id = $thief",
    )
    .bind(("owner", owner.to_string()))
    .bind(("thief", thief.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();
    let copied = repo.get_signing_key(thief).await.unwrap();
    let original = repo.get_signing_key(owner).await.unwrap();
    assert!(
        copied.encrypted_private_key == original.encrypted_private_key,
        "the copy happened"
    );
    assert!(
        enveloped.sign_audit_batch(thief, Vec::new()).await.is_err(),
        "another tenant's key does not sign"
    );
}
