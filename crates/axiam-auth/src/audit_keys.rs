//! The keys of the audit log's evidence (TA-25, #1142): one P-384 pair that
//! signs, and the public halves of the ones before it. What is signed, and what
//! that proves, is in [`axiam_core::audit_evidence`].

use std::collections::HashMap;

use axiam_core::audit_evidence::{AuditBatch, StoredAuditBatch};
use axiam_core::secrets as keys;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey};
use sha2::{Digest, Sha256};

use crate::keyring::{JwtPublicKey, parse_public_keys};

/// The deployment's audit keys, empty when it has none.
#[derive(Default)]
pub struct AuditKeys {
    signing: Option<(String, EncodingKey)>,
    verifying: HashMap<String, DecodingKey>,
}

/// Names only.
impl std::fmt::Debug for AuditKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditKeys")
            .field("signing", &self.signing_key_id())
            .field("verifying", &self.verifying.keys())
            .finish()
    }
}

/// Whether a batch is what its key signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchSignature {
    /// It is.
    Valid,
    /// It was changed, or was never signed.
    Invalid,
    /// No configured key has the name the batch gives.
    UnknownKey,
}

impl AuditKeys {
    /// The keys in `private` and `previous`, as the secret provider has them;
    /// blank means absent.
    ///
    /// # Errors
    ///
    /// Names the variable of a value that is no P-384 key, and never its content.
    pub fn from_pem(private: &str, previous: &str) -> Result<Self, String> {
        let mut found = Self::default();
        let previous_var = keys::env_var_name(keys::AUDIT_PREVIOUS_PUBLIC_KEYS_PEM);
        for key in parse_public_keys(&previous_var, previous)? {
            let JwtPublicKey::P384(point) = key else {
                return Err(format!("{previous_var}: an audit key is a P-384 key"));
            };
            found.add(&point);
        }
        if !private.trim().is_empty() {
            let (key, point) = signing_pair(private).ok_or_else(|| {
                format!(
                    "{}: expected a P-384 private key in PEM (PKCS#8)",
                    keys::env_var_name(keys::AUDIT_SIGNING_KEY_PEM)
                )
            })?;
            found.signing = Some((found.add(&point), key));
        }
        Ok(found)
    }

    fn add(&mut self, point: &[u8; 97]) -> String {
        let id = hex::encode(Sha256::digest(point));
        self.verifying
            .insert(id.clone(), DecodingKey::from_ec_der(point));
        id
    }

    /// The name of the key that signs, if there is one.
    #[must_use]
    pub fn signing_key_id(&self) -> Option<&str> {
        self.signing.as_ref().map(|(id, _)| id.as_str())
    }

    /// Sign `batch`, whose `key_id` is set here.
    ///
    /// # Errors
    ///
    /// No key is configured, or the library fails.
    pub fn sign(&self, mut batch: AuditBatch) -> Result<StoredAuditBatch, String> {
        let (id, key) = self.signing.as_ref().ok_or("no audit signing key")?;
        batch.key_id.clone_from(id);
        let signature = jsonwebtoken::crypto::sign(&batch.encode(), key, Algorithm::ES384)
            .map_err(|_| "the audit signing key does not sign")?;
        Ok(StoredAuditBatch { batch, signature })
    }

    /// Check the signature of `signed`.
    #[must_use]
    pub fn verify(&self, signed: &StoredAuditBatch) -> BatchSignature {
        let Some(key) = self.verifying.get(&signed.batch.key_id) else {
            return BatchSignature::UnknownKey;
        };
        let message = signed.batch.encode();
        match jsonwebtoken::crypto::verify(&signed.signature, &message, key, Algorithm::ES384) {
            Ok(true) => BatchSignature::Valid,
            _ => BatchSignature::Invalid,
        }
    }
}

/// The private key in `pem` and its public point, proven to belong together.
fn signing_pair(pem: &str) -> Option<(EncodingKey, [u8; 97])> {
    // The library's messages are dropped: they may quote what it read.
    let key = EncodingKey::from_ec_pem(pem.as_bytes()).ok()?;
    let jwk = Jwk::from_encoding_key(&key, Algorithm::ES384).ok()?;
    let AlgorithmParameters::EllipticCurve(public) = jwk.algorithm else {
        return None;
    };
    let mut point = vec![4];
    for coordinate in [&public.x, &public.y] {
        point.extend(URL_SAFE_NO_PAD.decode(coordinate).ok()?);
    }
    let point: [u8; 97] = point.try_into().ok()?;
    let probe = b"axiam/audit-key-check/v1";
    let signature = jsonwebtoken::crypto::sign(probe, &key, Algorithm::ES384).ok()?;
    let verifying = DecodingKey::from_ec_der(&point);
    jsonwebtoken::crypto::verify(&signature, probe, &verifying, Algorithm::ES384)
        .ok()?
        .then_some((key, point))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axiam_core::audit_evidence::AuditChain;
    use axiam_core::crypto_policy::{Alg, find};
    use chrono::Utc;

    fn pair(kind: &'static rcgen::SignatureAlgorithm) -> rcgen::KeyPair {
        rcgen::KeyPair::generate_for(kind).unwrap()
    }

    fn batch() -> AuditBatch {
        AuditBatch {
            chain: AuditChain::tenant(uuid::Uuid::new_v4()),
            sequence: 0,
            previous: None,
            previous_signed_at: None,
            signed_at: Utc::now(),
            scanned_through: Utc::now(),
            retained_from: None,
            key_id: String::new(),
            entries: Vec::new(),
        }
    }

    #[test]
    fn a_batch_verifies_until_it_is_changed_and_after_its_key_was_replaced() {
        let (old, new) = (
            pair(&rcgen::PKCS_ECDSA_P384_SHA384),
            pair(&rcgen::PKCS_ECDSA_P384_SHA384),
        );
        let before = AuditKeys::from_pem(&old.serialize_pem(), "").unwrap();
        let signed = before.sign(batch()).unwrap();
        assert_eq!(before.verify(&signed), BatchSignature::Valid);

        let mut changed = signed.clone();
        changed.batch.sequence = 1;
        assert_eq!(before.verify(&changed), BatchSignature::Invalid);

        let after = AuditKeys::from_pem(&new.serialize_pem(), &old.public_key_pem()).unwrap();
        assert_eq!(after.verify(&signed), BatchSignature::Valid);
        assert_ne!(after.signing_key_id(), before.signing_key_id());
        let forgot = AuditKeys::from_pem(&new.serialize_pem(), "").unwrap();
        assert_eq!(forgot.verify(&signed), BatchSignature::UnknownKey);
        // Verifying needs no private key.
        let public_only = AuditKeys::from_pem("", &old.public_key_pem()).unwrap();
        assert_eq!(public_only.verify(&signed), BatchSignature::Valid);
        assert!(public_only.sign(batch()).is_err());
    }

    #[test]
    fn only_a_p384_key_is_taken() {
        for kind in [&rcgen::PKCS_ED25519, &rcgen::PKCS_ECDSA_P256_SHA256] {
            let other = pair(kind);
            let error = AuditKeys::from_pem(&other.serialize_pem(), "").unwrap_err();
            assert!(
                error.contains("AXIAM__AUTH__AUDIT_SIGNING_KEY_PEM"),
                "{error}"
            );
            assert!(AuditKeys::from_pem("", &other.public_key_pem()).is_err());
        }
        assert!(AuditKeys::from_pem("garbage", "").is_err());
        assert_eq!(
            AuditKeys::from_pem(" \n", "").unwrap().signing_key_id(),
            None
        );
    }

    /// This file and the registry agree (CA-05).
    #[test]
    fn the_registry_names_the_algorithm() {
        let entry = find("audit-batch-signature").unwrap();
        assert_eq!(entry.allowed, [Alg::EcdsaP384Sha384]);
        assert_eq!(
            entry.current.jose_name(),
            Some(format!("{:?}", Algorithm::ES384).as_str())
        );
        let id = find("audit-key-id").unwrap();
        let keys = AuditKeys::from_pem(&pair(&rcgen::PKCS_ECDSA_P384_SHA384).serialize_pem(), "");
        let bytes = id.parameter("output_bytes").unwrap() as usize;
        assert_eq!(keys.unwrap().signing_key_id().unwrap().len(), 2 * bytes);
    }
}
