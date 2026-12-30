//! The keyed pseudonym of a deleted user. Encryption at rest is in
//! [`axiam_core::at_rest`].

use hmac::{Hmac, Mac};
use sha2::Sha256;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// GDPR pseudonym helper (D-02)
// ---------------------------------------------------------------------------

/// Compute a deterministic, keyed GDPR audit pseudonym for a deleted user.
///
/// Returns `"DELETED_USER_{16-char-hex}"` (64 bits from HMAC-SHA256).
///
/// - **Deterministic**: the same `(pepper, tenant_id, user_id)` triple always
///   produces the same pseudonym, so all audit entries for a deleted user can
///   still be correlated post-erasure without re-identifying the subject.
/// - **Brute-force resistant**: the pepper must be secret. Without it, an
///   attacker cannot map candidate `user_id` values back to a pseudonym.
/// - **Per-tenant**: `tenant_id` is part of the HMAC input, so the same
///   `user_id` in two different tenants produces different pseudonyms.
pub fn gdpr_pseudonym(pepper: &[u8; 32], tenant_id: Uuid, user_id: Uuid) -> String {
    let mut mac =
        <HmacSha256 as hmac::KeyInit>::new_from_slice(pepper).expect("HMAC accepts any key length");
    mac.update(tenant_id.as_bytes());
    mac.update(user_id.as_bytes());
    let tag = mac.finalize().into_bytes();
    format!("DELETED_USER_{}", hex::encode(&tag[..8]))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gdpr_pseudonym_deterministic() {
        let pepper = [0x42u8; 32];
        let tenant = Uuid::nil();
        let user = Uuid::new_v4();
        let p1 = gdpr_pseudonym(&pepper, tenant, user);
        let p2 = gdpr_pseudonym(&pepper, tenant, user);
        assert_eq!(p1, p2, "same inputs must produce the same pseudonym");
        assert!(
            p1.starts_with("DELETED_USER_"),
            "format must match DELETED_USER_<hex>"
        );
        assert_eq!(
            p1.len(),
            "DELETED_USER_".len() + 16,
            "must be 16 hex chars (8 bytes)"
        );
    }

    #[test]
    fn gdpr_pseudonym_differs_for_different_users() {
        let pepper = [0x42u8; 32];
        let tenant = Uuid::nil();
        let user1 = Uuid::new_v4();
        let user2 = Uuid::new_v4();
        let p1 = gdpr_pseudonym(&pepper, tenant, user1);
        let p2 = gdpr_pseudonym(&pepper, tenant, user2);
        assert_ne!(
            p1, p2,
            "different user_ids must produce different pseudonyms"
        );
    }

    #[test]
    fn gdpr_pseudonym_differs_for_different_tenants() {
        let pepper = [0x42u8; 32];
        let user = Uuid::new_v4();
        let t1 = Uuid::new_v4();
        let t2 = Uuid::new_v4();
        let p1 = gdpr_pseudonym(&pepper, t1, user);
        let p2 = gdpr_pseudonym(&pepper, t2, user);
        assert_ne!(
            p1, p2,
            "different tenant_ids must produce different pseudonyms"
        );
    }
}

/// This file and the registry agree (CA-05).
#[cfg(test)]
mod crypto_policy_tests {
    use super::*;
    use axiam_core::crypto_policy::{Alg, find};

    /// The MAC the registry names for `id`.
    fn mac(id: &str, key: &[u8], input: &[u8]) -> Vec<u8> {
        let mut mac = match find(id).unwrap().current {
            Alg::HmacSha256 => <HmacSha256 as hmac::KeyInit>::new_from_slice(key).unwrap(),
            other => panic!("{other:?}"),
        };
        mac.update(input);
        mac.finalize().into_bytes().to_vec()
    }

    #[test]
    fn a_pseudonym_is_made_as_the_registry_says() {
        let pepper: [u8; 32] = rand::random();
        let (tenant, user) = (Uuid::new_v4(), Uuid::new_v4());
        let input = [*tenant.as_bytes(), *user.as_bytes()].concat();
        let id = "audit-pseudonym";
        let len = find(id).unwrap().parameter("output_bytes").unwrap() as usize;
        let expected = hex::encode(&mac(id, &pepper, &input)[..len]);
        assert!(gdpr_pseudonym(&pepper, tenant, user) == format!("DELETED_USER_{expected}"));
    }
}
