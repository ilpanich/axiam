//! Integration tests for PgpService — key generation, audit signing, and encryption.
//!
//! Validated threats:
//!   T-07-03: Ed25519 key rejected for encryption (pgp.rs:173)
//!   T-07-04: PGP sign+verify roundtrip (CA key material recoverable from encrypted store)

mod support;

use std::sync::Arc;

use axiam_core::error::AxiamResult;
use axiam_core::models::audit::{ActorType, AuditLogEntry, AuditOutcome};
use axiam_core::models::pgp_key::{
    CreatePgpKey, PgpKey, PgpKeyAlgorithm, PgpKeyPurpose, StorePgpKey,
};
use axiam_core::repository::{PaginatedResult, Pagination, PgpKeyRepository};
use axiam_db::repository::SurrealPgpKeyRepository;
use axiam_pki::ca::PkiConfig;
use axiam_pki::pgp::PgpService;
use chrono::Utc;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use tokio::sync::{Notify, Semaphore};
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

async fn setup_db() -> Surreal<TestDb> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

fn test_pki_config() -> PkiConfig {
    PkiConfig {
        encryption_key: Some(support::test_key()),
        ..Default::default()
    }
}

fn make_audit_entries(tenant_id: uuid::Uuid) -> Vec<AuditLogEntry> {
    vec![AuditLogEntry {
        id: uuid::Uuid::new_v4(),
        tenant_id,
        actor_id: uuid::Uuid::new_v4(),
        actor_type: ActorType::System,
        action: "test.action".into(),
        resource_id: None,
        outcome: AuditOutcome::Success,
        ip_address: None,
        metadata: serde_json::json!({}),
        timestamp: Utc::now(),
        organization_id: None,
    }]
}

// ---------------------------------------------------------------------------
// PGP sign + verify roundtrip (T-07-04)
// ---------------------------------------------------------------------------

/// Generate an Ed25519Legacy AuditSigning key, sign a batch, then verify the
/// signature parses back and verifies against the public key.
#[tokio::test]
async fn pgp_sign_audit_batch_and_verify_roundtrip() {
    let db = setup_db().await;
    let tenant_id = uuid::Uuid::new_v4();

    let repo = SurrealPgpKeyRepository::new(db);
    let svc = PgpService::new(
        repo,
        test_pki_config(),
        std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
    );

    // Generate an AuditSigning key (Ed25519Legacy — signing only)
    let generated = svc
        .generate(CreatePgpKey {
            tenant_id,
            name: "Test Auditor".into(),
            email: "audit@axiam.dev".into(),
            algorithm: PgpKeyAlgorithm::Ed25519,
            purpose: PgpKeyPurpose::AuditSigning,
        })
        .await
        .expect("AuditSigning key generation must succeed");

    // The private key is NOT returned for AuditSigning keys — it is server-side only.
    assert!(
        generated.private_key_armored.is_none(),
        "private key must not be returned for AuditSigning keys"
    );

    // Sign a batch of audit entries
    let entries = make_audit_entries(tenant_id);
    let batch = svc
        .sign_audit_batch(tenant_id, entries)
        .await
        .expect("sign_audit_batch must succeed");

    assert!(
        !batch.signature_armored.is_empty(),
        "signature_armored must be non-empty"
    );
    assert!(
        batch.signature_armored.contains("BEGIN PGP MESSAGE"),
        "signature must be an armored PGP message"
    );

    // Verify roundtrip: parse the signed message and verify against the public key.
    // The public key is stored in the DB and retrieved via the generated key record.
    use pgp::composed::{Deserializable, Message, SignedPublicKey};

    let (pub_key, _) = SignedPublicKey::from_string(&generated.key.public_key_armored)
        .expect("public key must parse");

    // Parse the signed message — the armored data
    let (mut msg, _headers) =
        Message::from_string(&batch.signature_armored).expect("signed message must parse");

    // verify_read reads the message content and then verifies
    msg.verify_read(&pub_key)
        .expect("signature must verify against the public key");
}

// ---------------------------------------------------------------------------
// Ed25519 encryption reject (T-07-03 — ASVS V6)
// ---------------------------------------------------------------------------

/// Ed25519 keys must be rejected for encryption (pgp.rs:173).
/// Only Rsa4096 Export keys support encryption.
#[tokio::test]
async fn pgp_rejects_ed25519_for_encryption() {
    let db = setup_db().await;
    let tenant_id = uuid::Uuid::new_v4();

    let repo = SurrealPgpKeyRepository::new(db);
    let svc = PgpService::new(
        repo,
        test_pki_config(),
        std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
    );

    // Generate an Ed25519 Export key
    let generated = svc
        .generate(CreatePgpKey {
            tenant_id,
            name: "Ed25519 Export Key".into(),
            email: "export@axiam.dev".into(),
            algorithm: PgpKeyAlgorithm::Ed25519,
            purpose: PgpKeyPurpose::Export,
        })
        .await
        .expect("Ed25519 Export key generation must succeed");

    // Encryption attempt must fail — Ed25519 is signing-only
    let result = svc
        .encrypt_for_export(tenant_id, generated.key.id, b"secret data")
        .await;

    assert!(
        result.is_err(),
        "Ed25519 key must be rejected for encryption"
    );
    let err_msg = format!("{:?}", result.unwrap_err());
    assert!(
        err_msg.contains("Ed25519") || err_msg.contains("encryption"),
        "error must mention Ed25519 / encryption, got: {err_msg}"
    );
}

// ---------------------------------------------------------------------------
// RSA-4096 Export key: encrypt succeeds
// ---------------------------------------------------------------------------

/// RSA-4096 Export keys must support encryption and return non-empty ciphertext.
#[tokio::test]
async fn pgp_rsa4096_export_key_encrypts_successfully() {
    let db = setup_db().await;
    let tenant_id = uuid::Uuid::new_v4();

    let repo = SurrealPgpKeyRepository::new(db);
    let svc = PgpService::new(
        repo,
        test_pki_config(),
        std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
    );

    // Generate an Rsa4096 Export key
    let generated = svc
        .generate(CreatePgpKey {
            tenant_id,
            name: "RSA Export Key".into(),
            email: "rsa-export@axiam.dev".into(),
            algorithm: PgpKeyAlgorithm::Rsa4096,
            purpose: PgpKeyPurpose::Export,
        })
        .await
        .expect("Rsa4096 Export key generation must succeed");

    // Encrypt some plaintext
    let export = svc
        .encrypt_for_export(tenant_id, generated.key.id, b"secret payload")
        .await
        .expect("Rsa4096 Export key must support encryption");

    assert!(
        !export.ciphertext_armored.is_empty(),
        "ciphertext must be non-empty"
    );
    assert!(
        export.ciphertext_armored.contains("BEGIN PGP MESSAGE"),
        "ciphertext must be an armored PGP message"
    );
}

// ---------------------------------------------------------------------------
// encrypt_for_export: status/purpose validation branches
// ---------------------------------------------------------------------------

/// A revoked (non-Active) key must be rejected for encryption, regardless
/// of algorithm/purpose (pgp.rs `encrypt_for_export`, status check).
#[tokio::test]
async fn pgp_encrypt_rejects_revoked_key() {
    let db = setup_db().await;
    let tenant_id = uuid::Uuid::new_v4();

    let repo = SurrealPgpKeyRepository::new(db);
    let svc = PgpService::new(
        repo,
        test_pki_config(),
        std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
    );

    let generated = svc
        .generate(CreatePgpKey {
            tenant_id,
            name: "Revoked Export Key".into(),
            email: "revoked@axiam.dev".into(),
            algorithm: PgpKeyAlgorithm::Rsa4096,
            purpose: PgpKeyPurpose::Export,
        })
        .await
        .expect("Rsa4096 Export key generation must succeed");

    svc.revoke(tenant_id, generated.key.id)
        .await
        .expect("revoke must succeed");

    let result = svc
        .encrypt_for_export(tenant_id, generated.key.id, b"secret data")
        .await;

    assert!(result.is_err(), "revoked key must be rejected");
    let err_msg = format!("{:?}", result.unwrap_err());
    assert!(
        err_msg.contains("not active"),
        "error must mention the key is not active, got: {err_msg}"
    );
}

/// A key generated for AuditSigning (not Export) must be rejected by
/// `encrypt_for_export` even when the algorithm supports encryption
/// (pgp.rs `encrypt_for_export`, purpose check).
#[tokio::test]
async fn pgp_encrypt_rejects_non_export_purpose() {
    let db = setup_db().await;
    let tenant_id = uuid::Uuid::new_v4();

    let repo = SurrealPgpKeyRepository::new(db);
    let svc = PgpService::new(
        repo,
        test_pki_config(),
        std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
    );

    // AuditSigning keys can only be Ed25519 in practice, but the purpose
    // check runs before the algorithm check, so any AuditSigning key must
    // be rejected here regardless.
    let generated = svc
        .generate(CreatePgpKey {
            tenant_id,
            name: "Signing Key".into(),
            email: "signer@axiam.dev".into(),
            algorithm: PgpKeyAlgorithm::Ed25519,
            purpose: PgpKeyPurpose::AuditSigning,
        })
        .await
        .expect("AuditSigning key generation must succeed");

    let result = svc
        .encrypt_for_export(tenant_id, generated.key.id, b"secret data")
        .await;

    assert!(result.is_err(), "non-Export key must be rejected");
    let err_msg = format!("{:?}", result.unwrap_err());
    assert!(
        err_msg.contains("Export"),
        "error must mention Export keys, got: {err_msg}"
    );
}

// ---------------------------------------------------------------------------
// generate(): missing encryption key configuration (SEC-012)
// ---------------------------------------------------------------------------

/// Generating a non-Export (i.e. server-stored) key without
/// `PkiConfig::encryption_key` configured must fail fast rather than
/// storing an unencrypted private key (pgp.rs `generate`, SEC-012).
#[tokio::test]
async fn pgp_generate_audit_signing_without_encryption_key_errors() {
    let db = setup_db().await;
    let tenant_id = uuid::Uuid::new_v4();

    let repo = SurrealPgpKeyRepository::new(db);
    let svc = PgpService::new(
        repo,
        PkiConfig {
            encryption_key: None,
            ..Default::default()
        },
        std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
    );

    let result = svc
        .generate(CreatePgpKey {
            tenant_id,
            name: "No Key Config".into(),
            email: "nokey@axiam.dev".into(),
            algorithm: PgpKeyAlgorithm::Ed25519,
            purpose: PgpKeyPurpose::AuditSigning,
        })
        .await;

    assert!(
        result.is_err(),
        "AuditSigning key generation without an encryption key must fail"
    );
    let err_msg = format!("{:?}", result.unwrap_err());
    assert!(
        err_msg.contains("ENCRYPTION_KEY"),
        "error must mention the missing encryption key config, got: {err_msg}"
    );
}

/// Export keys are never stored encrypted (private key is returned once,
/// never persisted), so generating one must succeed even with no
/// encryption key configured.
#[tokio::test]
async fn pgp_generate_export_key_without_encryption_key_succeeds() {
    let db = setup_db().await;
    let tenant_id = uuid::Uuid::new_v4();

    let repo = SurrealPgpKeyRepository::new(db);
    let svc = PgpService::new(
        repo,
        PkiConfig {
            encryption_key: None,
            ..Default::default()
        },
        std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
    );

    let result = svc
        .generate(CreatePgpKey {
            tenant_id,
            name: "Export No Key Config".into(),
            email: "exportnokey@axiam.dev".into(),
            algorithm: PgpKeyAlgorithm::Rsa4096,
            purpose: PgpKeyPurpose::Export,
        })
        .await
        .expect("Export key generation must not require an encryption key");

    assert!(
        result.private_key_armored.is_some(),
        "Export key must return its private key"
    );
}

// ---------------------------------------------------------------------------
// sign_audit_batch: missing signing key / missing encryption key
// ---------------------------------------------------------------------------

/// Signing a batch for a tenant with no AuditSigning key at all must
/// surface a not-found error from `get_signing_key`, not panic.
#[tokio::test]
async fn pgp_sign_audit_batch_without_signing_key_errors() {
    let db = setup_db().await;
    let tenant_id = uuid::Uuid::new_v4();

    let repo = SurrealPgpKeyRepository::new(db);
    let svc = PgpService::new(
        repo,
        test_pki_config(),
        std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
    );

    let entries = make_audit_entries(tenant_id);
    let result = svc.sign_audit_batch(tenant_id, entries).await;

    assert!(
        result.is_err(),
        "signing with no AuditSigning key for the tenant must fail"
    );
}

/// A service configured with no `PkiConfig::encryption_key` cannot decrypt
/// a stored signing key's private key material, so `sign_audit_batch` must
/// fail even though a valid signing key exists.
#[tokio::test]
async fn pgp_sign_audit_batch_without_encryption_key_errors() {
    let db = setup_db().await;
    let tenant_id = uuid::Uuid::new_v4();

    // Generate the signing key with a properly configured service.
    let repo = SurrealPgpKeyRepository::new(db.clone());
    let setup_svc = PgpService::new(
        repo,
        test_pki_config(),
        std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
    );
    setup_svc
        .generate(CreatePgpKey {
            tenant_id,
            name: "Auditor".into(),
            email: "audit2@axiam.dev".into(),
            algorithm: PgpKeyAlgorithm::Ed25519,
            purpose: PgpKeyPurpose::AuditSigning,
        })
        .await
        .expect("AuditSigning key generation must succeed");

    // Now build a second service pointed at the same DB but with no
    // encryption key configured, and try to sign with it.
    let repo2 = SurrealPgpKeyRepository::new(db);
    let svc_no_key = PgpService::new(
        repo2,
        PkiConfig {
            encryption_key: None,
            ..Default::default()
        },
        std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
    );

    let entries = make_audit_entries(tenant_id);
    let result = svc_no_key.sign_audit_batch(tenant_id, entries).await;

    assert!(
        result.is_err(),
        "signing without a configured encryption key must fail"
    );
    let err_msg = format!("{:?}", result.unwrap_err());
    assert!(
        err_msg.contains("ENCRYPTION_KEY"),
        "error must mention the missing encryption key config, got: {err_msg}"
    );
}

// ---------------------------------------------------------------------------
// The registry of algorithms (CA-05)
// ---------------------------------------------------------------------------

async fn service_with_key(
    algorithm: PgpKeyAlgorithm,
    purpose: PgpKeyPurpose,
) -> (
    PgpService<SurrealPgpKeyRepository<TestDb>>,
    axiam_core::models::pgp_key::GeneratedPgpKey,
) {
    let svc = PgpService::new(
        SurrealPgpKeyRepository::new(setup_db().await),
        test_pki_config(),
        std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
    );
    let key = svc
        .generate(CreatePgpKey {
            tenant_id: uuid::Uuid::new_v4(),
            name: "Registry".into(),
            email: "registry@axiam.dev".into(),
            algorithm,
            purpose,
        })
        .await
        .expect("a key");
    (svc, key)
}

/// The modulus of an RSA key, in bits.
fn modulus_bits(armored: &str) -> u32 {
    use pgp::composed::{Deserializable, SignedPublicKey};
    use pgp::ser::Serialize;
    use pgp::types::{KeyDetails, PublicParams};
    let (key, _) = SignedPublicKey::from_string(armored).unwrap();
    let PublicParams::RSA(rsa) = key.primary_key.public_params() else {
        panic!("not RSA");
    };
    // The modulus comes first, and an OpenPGP integer starts with its length in bits.
    let bytes = rsa.to_bytes().unwrap();
    u16::from_be_bytes([bytes[0], bytes[1]]).into()
}

#[tokio::test]
async fn the_registry_lists_the_signatures_of_an_audit_batch() {
    use axiam_core::crypto_policy::{Alg, find};
    use pgp::composed::Message;
    use pgp::crypto::{hash::HashAlgorithm, public_key::PublicKeyAlgorithm};

    let entry = find("pgp-signature").unwrap();
    let mut ours = Vec::new();
    for algorithm in [PgpKeyAlgorithm::Rsa4096, PgpKeyAlgorithm::Ed25519] {
        let rsa = algorithm == PgpKeyAlgorithm::Rsa4096;
        let (svc, key) = service_with_key(algorithm, PgpKeyPurpose::AuditSigning).await;
        if rsa {
            assert_eq!(
                entry.parameter("rsa_modulus_bits"),
                Some(modulus_bits(&key.key.public_key_armored))
            );
        }
        let tenant_id = key.key.tenant_id;
        let batch = svc
            .sign_audit_batch(tenant_id, make_audit_entries(tenant_id))
            .await
            .unwrap();
        let (mut message, _) = Message::from_string(&batch.signature_armored).unwrap();
        message.as_data_vec().unwrap();
        let Message::Signed { reader, .. } = &message else {
            panic!("not signed");
        };
        let signature = reader.signature(0).unwrap().expect("one signature");
        let config = signature.config().unwrap();
        ours.push(match (config.pub_alg, config.hash_alg) {
            (PublicKeyAlgorithm::RSA, HashAlgorithm::Sha256) => Alg::RsaPkcs1Sha256,
            (PublicKeyAlgorithm::EdDSALegacy, HashAlgorithm::Sha256) => Alg::Ed25519,
            other => panic!("{other:?} is not in the registry"),
        });
    }
    assert_eq!(ours, entry.allowed);
}

#[tokio::test]
async fn the_registry_names_the_encryption_of_an_export() {
    use axiam_core::crypto_policy::{Alg, find};
    use pgp::composed::{Deserializable, Edata, Esk, Message, SignedSecretKey};
    use pgp::crypto::{public_key::PublicKeyAlgorithm, sym::SymmetricKeyAlgorithm};
    use pgp::types::{DecryptionKey, EskType, Password};

    let (svc, key) = service_with_key(PgpKeyAlgorithm::Rsa4096, PgpKeyPurpose::Export).await;
    let session_key = find("pgp-session-key").unwrap();
    assert_eq!(
        session_key.parameter("rsa_modulus_bits"),
        Some(modulus_bits(&key.key.public_key_armored))
    );
    let export = svc
        .encrypt_for_export(key.key.tenant_id, key.key.id, b"payload")
        .await
        .unwrap();
    let (message, _) = Message::from_string(&export.ciphertext_armored).unwrap();
    let Message::Encrypted { esk, edata, .. } = message else {
        panic!("not encrypted");
    };
    let [Esk::PublicKeyEncryptedSessionKey(esk)] = &esk[..] else {
        panic!("one session key, for a public key");
    };
    let wrapped = match esk.algorithm().unwrap() {
        PublicKeyAlgorithm::RSA => Alg::RsaesPkcs1,
        other => panic!("{other:?} is not in the registry"),
    };
    assert_eq!(session_key.allowed, [wrapped]);

    let (secret, _) = SignedSecretKey::from_string(&key.private_key_armored.unwrap()).unwrap();
    let plain = secret
        .primary_key
        .decrypt(&Password::empty(), esk.values().unwrap(), EskType::V3_4)
        .unwrap()
        .unwrap();
    // A V3_4 session key opens version 1 of the packet, which is CFB.
    assert!(matches!(edata, Edata::SymEncryptedProtectedData { .. }));
    let content = match plain.sym_algorithm() {
        Some(SymmetricKeyAlgorithm::AES256) => Alg::Aes256Cfb,
        other => panic!("{other:?} is not in the registry"),
    };
    assert_eq!(find("pgp-encryption").unwrap().allowed, [content]);
}

/// A PGP key store whose write is never answered.
struct StalledStore(Arc<Notify>);

impl PgpKeyRepository for StalledStore {
    async fn create(&self, _input: StorePgpKey) -> AxiamResult<PgpKey> {
        self.0.notify_one();
        std::future::pending().await
    }
    async fn get_by_id(&self, _tenant_id: Uuid, _id: Uuid) -> AxiamResult<PgpKey> {
        unimplemented!()
    }
    async fn get_signing_key(&self, _tenant_id: Uuid) -> AxiamResult<PgpKey> {
        unimplemented!()
    }
    async fn revoke(&self, _tenant_id: Uuid, _id: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn list(
        &self,
        _tenant_id: Uuid,
        _pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<PgpKey>> {
        unimplemented!()
    }
}

/// F-06: the permit is for the key generation, not for the write after it.
#[tokio::test]
async fn no_permit_is_held_while_a_pgp_key_is_written() {
    let permits = Arc::new(Semaphore::new(1));
    let reached = Arc::new(Notify::new());
    let svc = PgpService::new(
        StalledStore(reached.clone()),
        test_pki_config(),
        permits.clone(),
    );
    let call = svc.generate(CreatePgpKey {
        tenant_id: Uuid::new_v4(),
        name: "Signing Key".into(),
        email: "signer@axiam.dev".into(),
        algorithm: PgpKeyAlgorithm::Ed25519,
        purpose: PgpKeyPurpose::AuditSigning,
    });
    tokio::pin!(call);
    tokio::select! {
        answer = &mut call => panic!("{}", answer.is_ok()),
        () = reached.notified() => {}
    }
    assert_eq!(permits.available_permits(), 1);
}

/// One blocking thread, occupied: the key generation stays queued while the
/// request is dropped, and the permit must stay with it (R-06).
fn abandoned_request_keeps_the_permit<F: std::future::Future>(
    test: impl FnOnce(Arc<Semaphore>) -> F,
) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let permits = Arc::new(Semaphore::new(1));
        let request = test(permits.clone());
        let (release, held) = std::sync::mpsc::channel::<()>();
        let blocker = tokio::task::spawn_blocking(move || {
            let _ = held.recv();
        });
        {
            let mut request = std::pin::pin!(request);
            std::future::poll_fn(|cx| {
                let done = request.as_mut().poll(cx).is_ready();
                assert!(!done, "the request ended while its work was held back");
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
            "the permit is free while the work of the dropped request has not ended"
        );
        release.send(()).unwrap();
        blocker.await.unwrap();
        drop(permits.acquire().await.unwrap());
    });
}

#[test]
fn a_dropped_pgp_key_generation_keeps_its_permit() {
    abandoned_request_keeps_the_permit(|permits| async move {
        let svc = PgpService::new(
            StalledStore(Arc::new(Notify::new())),
            test_pki_config(),
            permits,
        );
        let _ = svc
            .generate(CreatePgpKey {
                tenant_id: Uuid::new_v4(),
                name: "Signing Key".into(),
                email: "signer@axiam.dev".into(),
                algorithm: PgpKeyAlgorithm::Ed25519,
                purpose: PgpKeyPurpose::AuditSigning,
            })
            .await;
    });
}
