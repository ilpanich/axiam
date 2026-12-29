//! What AXIAM 1.8.0 (`3785ee0`) does with an encrypted column: its decryption
//! functions, copied and frozen, and values its encryption functions wrote.
//!
//! Included by the tests of every crate that writes such a column. "1.8 reads
//! what this version writes in `compat_1_8`" is tested against this copy, so it
//! must not follow later changes of the code.
#![allow(dead_code)] // no single test uses all of it

use aes_gcm::aead::Aead;
use aes_gcm::aead::consts::U12;
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};

/// `axiam_auth::crypto::aes256gcm_decrypt`: one text column.
pub fn decrypt_text(key: &[u8; 32], encoded: &str) -> Result<Vec<u8>, String> {
    let combined = STANDARD
        .decode(encoded)
        .map_err(|e| format!("base64 decode: {e}"))?;
    if combined.len() < 13 {
        return Err("ciphertext too short".into());
    }
    let (nonce_bytes, ciphertext) = combined.split_at(12);
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
    let nonce = Nonce::<U12>::try_from(nonce_bytes).map_err(|_| "invalid nonce length")?;
    cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|e| format!("AES-GCM decrypt: {e}"))
}

/// `axiam_auth::crypto::decrypt_separate`: a nonce and a ciphertext column.
pub fn decrypt_split(
    key: &[u8; 32],
    nonce_b64: &str,
    ciphertext_b64: &str,
) -> Result<Vec<u8>, String> {
    let nonce_bytes = STANDARD
        .decode(nonce_b64)
        .map_err(|e| format!("nonce base64 decode: {e}"))?;
    let ciphertext = STANDARD
        .decode(ciphertext_b64)
        .map_err(|e| format!("ciphertext base64 decode: {e}"))?;
    if nonce_bytes.len() != 12 {
        return Err(format!("nonce must be 12 bytes, got {}", nonce_bytes.len()));
    }
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
    let nonce =
        Nonce::<U12>::try_from(nonce_bytes.as_slice()).map_err(|_| "nonce must be 12 bytes")?;
    cipher
        .decrypt(&nonce, ciphertext.as_slice())
        .map_err(|e| format!("AES-GCM decrypt: {e}"))
}

/// `axiam_pki::crypto::decrypt_secret`: one bytes column.
pub fn decrypt_bytes(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 12 {
        return Err("encrypted data too short (missing nonce)".into());
    }
    let (nonce_bytes, ciphertext) = data.split_at(12);
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
    let nonce = Nonce::<U12>::try_from(nonce_bytes).map_err(|_| "invalid nonce length")?;
    cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|e| format!("AES-256-GCM decryption failed: {e}"))
}

/// Values written by 1.8.0 under `key`, with their plaintexts.
pub struct Fixtures {
    pub key: [u8; 32],
    /// `(plaintext, value)`.
    pub text: (String, String),
    /// `(plaintext, nonce, ciphertext)`.
    pub split: (String, String, String),
    /// `(plaintext, value)`.
    pub bytes: (String, Vec<u8>),
}

pub fn fixtures() -> Fixtures {
    let json: serde_json::Value = serde_json::from_str(include_str!("legacy_1_8.json")).unwrap();
    let field = |shape: &str, name: &str| json[shape][name].as_str().unwrap().to_owned();
    Fixtures {
        key: key_of(json["key_label"].as_str().unwrap()),
        text: (field("text", "plaintext"), field("text", "value")),
        split: (
            field("split", "plaintext"),
            field("split", "nonce"),
            field("split", "ciphertext"),
        ),
        bytes: (
            field("bytes", "plaintext"),
            STANDARD.decode(field("bytes", "value_base64")).unwrap(),
        ),
    }
}

/// The test files name a key by a label and hold no key.
pub fn key_of(label: &str) -> [u8; 32] {
    Sha256::digest(label.as_bytes()).into()
}

/// A key of its own for every call.
pub fn random_key() -> [u8; 32] {
    use aes_gcm::aead::Generate;
    Generate::generate()
}
