//! OpenPGP key management — generation, audit signing, and encryption.

use axiam_core::at_rest::{AtRestKeyring, Location};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::id::new_id;
use axiam_core::models::audit::AuditLogEntry;
use axiam_core::models::pgp_key::{
    CreatePgpKey, EncryptedExport, GeneratedPgpKey, PgpKey, PgpKeyAlgorithm, PgpKeyPurpose,
    PgpKeyStatus, SignedAuditBatch, StorePgpKey,
};
use axiam_core::repository::{PaginatedResult, Pagination, PgpKeyRepository};
use chrono::Utc;
use pgp::composed::{
    ArmorOptions, Deserializable, KeyType, MessageBuilder, SecretKeyParamsBuilder, SignedPublicKey,
    SignedSecretKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{KeyDetails, KeyVersion, Password};
use std::sync::Arc;
use tokio::sync::Semaphore;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::PkiConfig;
use crate::crypto::os_rng;

/// Service for OpenPGP key management, audit signing, and encryption.
#[derive(Clone)]
pub struct PgpService<R> {
    repo: R,
    /// Seals the signing keys; `None` when no key is configured.
    keyring: Option<AtRestKeyring>,
    /// Shared bounding semaphore for CPU-bound crypto (CQ-B02).
    crypto_semaphore: Arc<Semaphore>,
    /// How long an acquire of that semaphore waits before `503` (#671).
    permit_wait: std::time::Duration,
}

impl<R: PgpKeyRepository> PgpService<R> {
    pub fn new(repo: R, config: PkiConfig, crypto_semaphore: Arc<Semaphore>) -> Self {
        Self {
            repo,
            keyring: config.keyring(),
            crypto_semaphore,
            permit_wait: crate::permit::DEFAULT_PERMIT_WAIT,
        }
    }

    /// Replace the default wait for a crypto permit with the deployment's
    /// `hash_acquire_timeout_secs` (#671).
    #[must_use]
    pub fn with_permit_wait(mut self, wait: std::time::Duration) -> Self {
        self.permit_wait = wait;
        self
    }

    fn keyring(&self) -> AxiamResult<&AtRestKeyring> {
        self.keyring.as_ref().ok_or_else(|| {
            AxiamError::Internal(
                "AXIAM__AUTH__PKI_ENCRYPTION_KEY not set — CA/cert key encryption unavailable"
                    .into(),
            )
        })
    }

    /// Generate an OpenPGP keypair.
    ///
    /// - **AuditSigning**: encrypts private key with AES-256-GCM, stores it.
    /// - **Export**: does NOT store the private key; returns it once.
    pub async fn generate(&self, input: CreatePgpKey) -> AxiamResult<GeneratedPgpKey> {
        let user_id = format!("{} <{}>", input.name, input.email);

        // CPU-bound PGP keygen runs in spawn_blocking behind semaphore (CQ-B02).
        let _permit =
            crate::permit::bounded_permit(&self.crypto_semaphore, self.permit_wait).await?;

        let algorithm = input.algorithm.clone();
        let (mut private_key_armored, public_key_armored, fingerprint) =
            tokio::task::spawn_blocking(
                move || -> AxiamResult<(Zeroizing<String>, String, String)> {
                    let secret_key = generate_keypair(&algorithm, &user_id)?;
                    let public_key = secret_key.to_public_key();

                    let private_key_armored = secret_key
                        .to_armored_string(ArmorOptions::default())
                        .map(Zeroizing::new)
                        .map_err(|e| {
                            AxiamError::Crypto(format!("failed to armor private key: {e}"))
                        })?;

                    let public_key_armored: String = public_key
                        .to_armored_string(ArmorOptions::default())
                        .map_err(|e| {
                            AxiamError::Crypto(format!("failed to armor public key: {e}"))
                        })?;

                    let fingerprint = hex::encode(public_key.fingerprint());
                    Ok((private_key_armored, public_key_armored, fingerprint))
                },
            )
            .await
            .map_err(|e| AxiamError::Internal(format!("spawn_blocking join error: {e}")))??;
        drop(_permit);

        // Encrypt private key for storage (only for AuditSigning).
        // Encryption key must be present for non-export keys (SEC-012).
        let is_export = input.purpose == PgpKeyPurpose::Export;
        let encrypted_private_key = if !is_export {
            let at = Location::pgp_private_key(input.tenant_id, &fingerprint);
            Some(
                self.keyring()?
                    .seal_bytes(&at, private_key_armored.as_bytes())?,
            )
        } else {
            None
        };

        let store = StorePgpKey {
            tenant_id: input.tenant_id,
            name: input.name,
            purpose: input.purpose,
            public_key_armored,
            fingerprint,
            algorithm: input.algorithm,
            encrypted_private_key,
        };

        let key = self.repo.create(store).await?;

        // Only return private key for Export keys; AuditSigning keys are server-side only.
        let returned_private_key = if is_export {
            Some(std::mem::take(&mut *private_key_armored))
        } else {
            None
        };

        Ok(GeneratedPgpKey {
            key,
            private_key_armored: returned_private_key,
        })
    }

    pub async fn get(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<PgpKey> {
        self.repo.get_by_id(tenant_id, id).await
    }

    pub async fn revoke(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<()> {
        self.repo.revoke(tenant_id, id).await
    }

    pub async fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<PgpKey>> {
        self.repo.list(tenant_id, pagination).await
    }

    /// Sign a batch of audit log entries with the tenant's AuditSigning key.
    pub async fn sign_audit_batch(
        &self,
        tenant_id: Uuid,
        entries: Vec<AuditLogEntry>,
    ) -> AxiamResult<SignedAuditBatch> {
        let signing_key = self.repo.get_signing_key(tenant_id).await?;

        let encrypted_pk = signing_key
            .encrypted_private_key
            .as_ref()
            .ok_or_else(|| AxiamError::Crypto("signing key has no encrypted private key".into()))?;

        let at = Location::pgp_private_key(tenant_id, &signing_key.fingerprint);
        let private_key_armored = self.keyring()?.open(&at, encrypted_pk.as_slice())?;

        // CPU-bound PGP signing runs in spawn_blocking behind semaphore (CQ-B02).
        let _permit =
            crate::permit::bounded_permit(&self.crypto_semaphore, self.permit_wait).await?;

        // Serialize entries to JSON
        let entry_ids: Vec<Uuid> = entries.iter().map(|e| e.id).collect();
        let entry_ids_clone = entry_ids.clone();
        let data = serde_json::to_vec(&entries)
            .map_err(|e| AxiamError::Crypto(format!("failed to serialize entries: {e}")))?;

        let signed_msg = tokio::task::spawn_blocking(move || -> AxiamResult<String> {
            let armored = std::str::from_utf8(&private_key_armored)
                .map_err(|e| AxiamError::Crypto(format!("invalid UTF-8 in private key: {e}")))?;
            let (secret_key, _) = SignedSecretKey::from_string(armored)
                .map_err(|e| AxiamError::Crypto(format!("failed to parse private key: {e}")))?;
            // The decrypted text is wiped as soon as it is parsed.
            drop(private_key_armored);

            let mut msg_builder = MessageBuilder::from_bytes("audit-batch", data);
            msg_builder.sign(
                &secret_key.primary_key,
                Password::default(),
                HashAlgorithm::Sha256,
            );
            msg_builder
                .to_armored_string(&mut os_rng(), ArmorOptions::default())
                .map_err(|e| AxiamError::Crypto(format!("failed to sign data: {e}")))
        })
        .await
        .map_err(|e| AxiamError::Internal(format!("spawn_blocking join error: {e}")))??;

        Ok(SignedAuditBatch {
            batch_id: new_id(),
            tenant_id,
            signing_key_id: signing_key.id,
            entry_ids: entry_ids_clone,
            signature_armored: signed_msg,
            signed_at: Utc::now(),
        })
    }

    /// Encrypt data with a recipient's PGP public key.
    pub async fn encrypt_for_export(
        &self,
        tenant_id: Uuid,
        key_id: Uuid,
        plaintext: &[u8],
    ) -> AxiamResult<EncryptedExport> {
        let key = self.repo.get_by_id(tenant_id, key_id).await?;

        if key.status != PgpKeyStatus::Active {
            return Err(AxiamError::Validation {
                message: "PGP key is not active".into(),
            });
        }
        if key.purpose != PgpKeyPurpose::Export {
            return Err(AxiamError::Validation {
                message: "only Export keys can be used for encryption".into(),
            });
        }
        if key.algorithm == PgpKeyAlgorithm::Ed25519 {
            return Err(AxiamError::Validation {
                message: "Ed25519 keys do not support encryption; use Rsa4096".into(),
            });
        }

        let (public_key, _) = SignedPublicKey::from_string(&key.public_key_armored)
            .map_err(|e| AxiamError::Crypto(format!("failed to parse public key: {e}")))?;

        let plaintext_owned = plaintext.to_vec();
        let mut builder = MessageBuilder::from_bytes("export.bin", plaintext_owned)
            .seipd_v1(&mut os_rng(), SymmetricKeyAlgorithm::AES256);
        builder
            .encrypt_to_key(&mut os_rng(), &public_key)
            .map_err(|e| AxiamError::Crypto(format!("failed to encrypt data: {e}")))?;

        let ciphertext_armored: String = builder
            .to_armored_string(&mut os_rng(), ArmorOptions::default())
            .map_err(|e| AxiamError::Crypto(format!("failed to armor ciphertext: {e}")))?;

        Ok(EncryptedExport {
            recipient_key_id: key_id,
            ciphertext_armored,
        })
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn generate_keypair(algorithm: &PgpKeyAlgorithm, user_id: &str) -> AxiamResult<SignedSecretKey> {
    let key_type = match algorithm {
        PgpKeyAlgorithm::Ed25519 => {
            crate::crypto::warn_ed25519("OpenPGP");
            KeyType::Ed25519Legacy
        }
        PgpKeyAlgorithm::Rsa4096 => KeyType::Rsa(4096),
    };

    let mut builder = SecretKeyParamsBuilder::default();
    builder
        .key_type(key_type)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id(user_id.into())
        .preferred_symmetric_algorithms(smallvec::smallvec![SymmetricKeyAlgorithm::AES256])
        .preferred_hash_algorithms(smallvec::smallvec![HashAlgorithm::Sha256])
        .version(KeyVersion::V4);

    let params = builder
        .build()
        .map_err(|e| AxiamError::Crypto(format!("failed to build key params: {e}")))?;

    let signed_secret_key = params
        .generate(&mut os_rng())
        .map_err(|e| AxiamError::Crypto(format!("failed to generate keypair: {e}")))?;

    Ok(signed_secret_key)
}
