//! The opaque handles that lead a browser back to a record on the server, and
//! their digests: what the login hop ([`crate::login_hop_record`]) and the SAML
//! IdP's sign-in both need, so it is in every build.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::Rng;
use sha2::{Digest, Sha256};

/// The opaque handle's length: 32 CSPRNG bytes, base64url without padding.
const HANDLE_LEN: usize = 43;

/// 256 random bits, base64url: a handle, or a browser-binding secret.
pub(crate) fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The digest under which either is stored.
pub(crate) fn sha256_hex(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// A well-formed handle: exactly what [`random_token`] mints.
pub(crate) fn is_handle(value: &str) -> bool {
    value.len() == HANDLE_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_handle_is_exactly_what_is_minted() {
        let minted = random_token();
        assert!(is_handle(&minted));
        assert!(!is_handle(&format!("{minted}a")));
        assert!(!is_handle(&minted.replacen(|_: char| true, "+", 1)));
        assert!(!is_handle(""));
        assert_ne!(random_token(), random_token());
    }
}

/// This file and the registry agree (CA-05).
#[cfg(test)]
mod crypto_policy_tests {
    use super::*;
    use axiam_core::crypto_policy::{Alg, find};

    /// The digest the registry names for `id`.
    fn digest(id: &str, input: &[u8]) -> Vec<u8> {
        match find(id).unwrap().current {
            Alg::Sha256 => Sha256::digest(input).to_vec(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_registry_names_the_stored_digest() {
        assert_eq!(
            sha256_hex("value"),
            hex::encode(digest("stored-token-digest", b"value"))
        );
    }
}
