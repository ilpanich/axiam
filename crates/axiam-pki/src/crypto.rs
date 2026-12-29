//! Shared cryptographic helpers for CA/certificate key generation, fingerprinting,
//! and AES-256-GCM secret encryption — consolidated from the byte-identical
//! implementations previously triplicated across `ca.rs`, `cert.rs`, and `pgp.rs`
//! (QUAL-05/D-08).
//!
//! `pgp.rs` intentionally does NOT use [`generate_keypair`] here: its keypair
//! generation produces a distinct `PgpKeyAlgorithm` + `user_id` -> `SignedSecretKey`
//! type that is not X.509/rcgen-based and must not be merged into this module.

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, Generate};
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::certificate::KeyAlgorithm;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rcgen::{KeyPair, PKCS_RSA_SHA256};
use rsa::PrivateKey;
use rsa::pkcs8::der::Encode as _;
use rsa::pkcs8::{EncodePrivateKey, PrivateKeyInfoRef};
use sha2::{Digest, Sha256};

/// Modulus size, in bits, of the RSA keys AXIAM issues.
///
/// Named rather than inlined because it also documents the lower bound *ring*
/// will accept when it later loads the key back for signing: ring refuses a
/// PKCS#8 RSA key below 2048 bits outright, so a future "RSA-2048 for
/// constrained devices" option is a change to this constant plus a new
/// [`KeyAlgorithm`] variant, not a change to the mechanism below.
const RSA_MODULUS_BITS: usize = 4096;

/// Generate an X.509 key pair for the given algorithm.
///
/// # Why RSA takes the long way round
///
/// rcgen delegated its crypto to *ring* when this was written, and ring
/// deliberately implements no RSA key **generation** — only signing and
/// verification. `KeyPair::generate_for`
/// therefore answered every RSA-4096 request with
/// `"There is no support for generating keys for the given algorithm"`, which
/// reached the operator as a 500 on an algorithm the API advertises. Ring *can*
/// sign with an RSA key it is handed (see rcgen's `PKCS_RSA_SHA256` arm of
/// `from_pkcs8_der_and_sign_algo`), so the missing half is generation alone.
///
/// The `rsa` crate supplies exactly that half: generate the key, serialize it as
/// PKCS#8 DER, and hand it to rcgen with the signature algorithm named
/// explicitly. The resulting [`KeyPair`] is indistinguishable from one rcgen
/// generated itself — same type, same `serialize_pem`, same signing path — so no
/// caller needs to know which algorithm it asked for.
///
/// rcgen now runs on its `aws_lc_rs` backend (the only one with a P-521
/// signer, for [`KeyAlgorithm::EcdsaP521`]), which could generate RSA keys
/// itself. The `rsa` crate path is kept: it is tested, it is what every stored
/// RSA key was made by, and moving it would be a change with no gain.
///
/// # Cost
///
/// RSA-4096 generation is seconds of CPU, not milliseconds, and it is a
/// rejection-sampling loop whose duration varies run to run. Every call site in
/// this crate already runs inside `tokio::task::spawn_blocking`, which is what
/// keeps that off the async runtime's worker threads; a new call site must do
/// the same.
///
/// # Examples
///
/// ```ignore
/// // Inside a blocking context — never directly on an async worker.
/// let key_pair = tokio::task::spawn_blocking(move || {
///     generate_keypair(&KeyAlgorithm::Rsa4096)
/// })
/// .await??;
/// assert!(key_pair.serialize_pem().contains("PRIVATE KEY"));
/// ```
pub(crate) fn generate_keypair(algorithm: &KeyAlgorithm) -> AxiamResult<KeyPair> {
    match algorithm {
        KeyAlgorithm::Ed25519 => KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .map_err(|e| AxiamError::Certificate(format!("Ed25519 keygen failed: {e}"))),
        KeyAlgorithm::Rsa4096 => generate_rsa_keypair(),
        // SHA-384 with P-384 and SHA-512 with P-521: the hash matched to the
        // curve's strength, as RFC 5480 §4 recommends and as the Chrome and
        // Mozilla root programs expect of a P-384 CA. P-521 needs rcgen's
        // aws-lc backend; ring has no P-521 signer.
        KeyAlgorithm::EcdsaP384 => KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)
            .map_err(|e| AxiamError::Certificate(format!("ECDSA P-384 keygen failed: {e}"))),
        KeyAlgorithm::EcdsaP521 => KeyPair::generate_for(&rcgen::PKCS_ECDSA_P521_SHA512)
            .map_err(|e| AxiamError::Certificate(format!("ECDSA P-521 keygen failed: {e}"))),
    }
}

/// The operating system's generator, for long-lived keys, certificate serials
/// and OpenPGP messages: directly, not through `rand::rng()`. `SysRng` is
/// fallible in rand_core 0.10; `UnwrapErr` panics on an OS RNG failure, which is
/// what rand_core 0.6's `OsRng` did.
pub(crate) fn os_rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

/// Generate an RSA-4096 key pair and load it into rcgen for signing.
fn generate_rsa_keypair() -> AxiamResult<KeyPair> {
    let private_key = PrivateKey::new(&mut os_rng(), RSA_MODULUS_BITS)
        .map_err(|e| AxiamError::Certificate(format!("RSA-4096 keygen failed: {e}")))?;

    // PKCS#8 PEM rather than DER purely to keep the hand-off inside rcgen's own
    // public API: `from_pkcs8_der_and_sign_algo` takes a `PrivatePkcs8KeyDer`,
    // a rustls-pki-types type rcgen does not re-export, so reaching it would
    // mean depending on rustls-pki-types directly and pinning its version
    // against rcgen's. `pkcs8::LineEnding` is already in the tree via `rsa`.
    //
    // `to_pkcs8_pem` returns a `Zeroizing<String>`, so the intermediate copy of
    // the private key is wiped when this scope ends. rcgen keeps its own copy
    // inside the returned `KeyPair` for as long as it needs to sign.
    let pkcs8_pem = private_key
        .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
        .map_err(|e| {
            AxiamError::Certificate(format!("RSA-4096 key could not be encoded as PKCS#8: {e}"))
        })?;

    KeyPair::from_pkcs8_pem_and_sign_algo(&pkcs8_pem, &PKCS_RSA_SHA256).map_err(|e| {
        AxiamError::Certificate(format!("RSA-4096 key was rejected by the signer: {e}"))
    })
}

/// The PEM an operator receives for a key AXIAM generated, and the PEM AXIAM
/// stores for it.
///
/// RSA keys are what rcgen serialises. An Ed25519 key is not: *ring* emits the
/// RFC 8410 `OneAsymmetricKey` that RFC 5958 calls **v2** (`version` INTEGER 1,
/// the 32-byte seed followed by a `[1] publicKey` attribute), and OpenSSL 3.0 —
/// the library behind Ubuntu 24.04's `wpa_supplicant`, and so behind
/// `eapol_test` and many IoT supplicants — does not decode it
/// ("DECODER routines::unsupported"). It reads only **v1** (`version` INTEGER 0,
/// the seed alone, no public-key attribute), so that is what is returned (#651).
/// The public key is derivable from the seed, so dropping it loses nothing, and
/// every reader that takes the longer form (ring, rcgen, OpenSSL 3.2+,
/// `jsonwebtoken`) also takes the shorter one.
///
/// The structure is built with the `pkcs8` crate's `PrivateKeyInfoRef::new`, which
/// encodes `version` 0 and no attribute; nothing is assembled by hand.
pub(crate) fn private_key_pem(key_pair: &KeyPair) -> AxiamResult<String> {
    let der = zeroize::Zeroizing::new(key_pair.serialize_der());
    if !key_pair.is_compatible(&rcgen::PKCS_ED25519) {
        return Ok(key_pair.serialize_pem());
    }
    let info = PrivateKeyInfoRef::try_from(der.as_slice())
        .map_err(|e| AxiamError::Certificate(format!("Ed25519 key is not PKCS#8: {e}")))?;
    // `new` builds a version-0 structure: no `[1] publicKey` attribute.
    let v1 = PrivateKeyInfoRef::new(info.algorithm, info.private_key);
    let v1_der =
        zeroize::Zeroizing::new(v1.to_der().map_err(|e| {
            AxiamError::Certificate(format!("Ed25519 key re-encoding failed: {e}"))
        })?);
    let mut pem = pem::encode_config(
        &pem::Pem::new("PRIVATE KEY", v1_der.to_vec()),
        pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
    );
    // rcgen's own PEM ends in a newline; keep that, so a file written from
    // either form is a well-formed text file.
    if !pem.ends_with('\n') {
        pem.push('\n');
    }
    Ok(pem)
}

/// Compute SHA-256 fingerprint from DER-encoded certificate bytes.
pub(crate) fn compute_fingerprint(der: &[u8]) -> String {
    let hash = Sha256::digest(der);
    hex::encode(hash)
}

/// Encrypt data with AES-256-GCM. The 12-byte nonce is prepended to the
/// ciphertext so the caller doesn't need to store it separately.
pub(crate) fn encrypt_secret(plaintext: &[u8], key_bytes: &[u8; 32]) -> AxiamResult<Vec<u8>> {
    let key = Key::<Aes256Gcm>::from(*key_bytes);
    let cipher = Aes256Gcm::new(&key);
    let nonce_bytes: [u8; 12] = Generate::generate();
    let nonce = Nonce::<U12>::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|e| AxiamError::Crypto(format!("AES-256-GCM encryption failed: {e}")))?;

    let mut result = Vec::with_capacity(nonce.len() + ciphertext.len());
    result.extend_from_slice(&nonce);
    result.extend_from_slice(&ciphertext);
    Ok(result)
}

/// Decrypt AES-256-GCM encrypted data (12-byte nonce prepended to ciphertext).
pub(crate) fn decrypt_secret(data: &[u8], key_bytes: &[u8; 32]) -> AxiamResult<Vec<u8>> {
    if data.len() < 12 {
        return Err(AxiamError::Crypto(
            "encrypted data too short (missing nonce)".into(),
        ));
    }
    let (nonce_bytes, ciphertext) = data.split_at(12);
    let key = Key::<Aes256Gcm>::from(*key_bytes);
    let cipher = Aes256Gcm::new(&key);
    let nonce = Nonce::<U12>::try_from(nonce_bytes)
        .map_err(|_| AxiamError::Crypto("invalid nonce length".into()))?;
    cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|e| AxiamError::Crypto(format!("AES-256-GCM decryption failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_keypair_ed25519_produces_usable_pem() {
        let kp = generate_keypair(&KeyAlgorithm::Ed25519).expect("ed25519 keygen must succeed");
        let pem = kp.serialize_pem();
        assert!(pem.contains("PRIVATE KEY"));
    }

    /// The DER of a PEM's single block.
    fn der_of(pem_text: &str) -> Vec<u8> {
        pem::parse(pem_text).expect("a PEM block").into_contents()
    }

    #[test]
    fn ed25519_private_key_is_returned_as_pkcs8_v1_without_a_public_key() {
        // #651: OpenSSL 3.0 refuses RFC 5958's v2 (ring's `version` INTEGER 1 plus
        // a `[1] publicKey`). The returned key must be the seed-only v1.
        let kp = generate_keypair(&KeyAlgorithm::Ed25519).expect("keygen");
        let pem_text = private_key_pem(&kp).expect("encode");
        assert!(pem_text.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert!(pem_text.ends_with("-----END PRIVATE KEY-----\n"));

        let der = der_of(&pem_text);
        // SEQUENCE(46) { INTEGER 0, SEQUENCE { OID 1.3.101.112 },
        //                OCTET STRING { OCTET STRING (32-byte seed) } }
        assert_eq!(der.len(), 48, "v1 is 48 octets; ring's v2 is 83");
        assert_eq!(
            &der[..16],
            &[
                0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
                0x04, 0x20
            ],
            "version INTEGER 0, Ed25519 OID, then the seed"
        );
        // And the same fact through a DER parser rather than a byte prefix.
        let info = PrivateKeyInfoRef::try_from(der.as_slice()).expect("parses as PKCS#8");
        assert!(info.public_key.is_none(), "no [1] publicKey attribute");
        assert_eq!(
            info.private_key.as_bytes().len(),
            34,
            "OCTET STRING wrapping 32 octets"
        );

        // ring's own serialisation is the v2 this replaces: same seed, longer.
        let ring_der = kp.serialize_der();
        assert_eq!(ring_der.len(), 83);
        assert_eq!(ring_der[4], 0x01, "ring emits version INTEGER 1 (v2)");
        assert_eq!(der[16..48], ring_der[16..48], "the seed is unchanged");
    }

    #[test]
    fn ed25519_pkcs8_v1_round_trips_to_the_same_signing_key() {
        let kp = generate_keypair(&KeyAlgorithm::Ed25519).expect("keygen");
        let pem_text = private_key_pem(&kp).expect("encode");
        let back = KeyPair::from_pem(&pem_text).expect("rcgen/ring must read the v1 form");
        assert_eq!(
            back.public_key_raw(),
            kp.public_key_raw(),
            "same seed, same public key"
        );
        // Loading is not signing: the stored form is what later signs a CRL.
        let mut params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("empty SAN list is valid");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "v1-roundtrip");
        let cert = params.self_signed(&back).expect("a v1-loaded key signs");
        assert!(cert.pem().contains("BEGIN CERTIFICATE"));
    }

    #[test]
    fn rsa_private_key_is_left_as_rcgen_serialises_it() {
        let kp = generate_keypair(&KeyAlgorithm::Rsa4096).expect("keygen");
        assert_eq!(private_key_pem(&kp).expect("encode"), kp.serialize_pem());
    }

    #[test]
    fn generate_keypair_rsa4096_produces_a_usable_signing_key() {
        // The regression this pins: rcgen's `ring` backend cannot *generate*
        // RSA keys, so this arm used to fail with "There is no support for
        // generating keys for the given algorithm" and surface as a 500 on an
        // algorithm the certificate API advertises. Generating with the `rsa`
        // crate and handing ring the PKCS#8 gets a key ring will sign with.
        let kp = generate_keypair(&KeyAlgorithm::Rsa4096).expect("RSA-4096 keygen must succeed");
        let pem = kp.serialize_pem();
        assert!(
            pem.contains("PRIVATE KEY"),
            "expected a PKCS#8 PEM, got: {pem}"
        );
        assert!(
            KeyPair::from_pem(&pem).is_ok(),
            "the serialized key must round-trip back through rcgen"
        );
    }

    #[test]
    fn generate_keypair_rsa4096_signs_a_self_signed_certificate() {
        // Loading the key is not the same fact as ring accepting it for
        // signature generation: `from_pkcs8_der_and_sign_algo` only parses.
        // Actually signing something is what proves the whole path works.
        let kp = generate_keypair(&KeyAlgorithm::Rsa4096).expect("RSA-4096 keygen must succeed");
        let mut params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("empty SAN list is valid");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "rsa-keygen-test");
        let cert = params
            .self_signed(&kp)
            .expect("an RSA-4096 key must be able to self-sign");
        assert!(cert.pem().contains("BEGIN CERTIFICATE"));
    }

    #[test]
    fn generate_keypair_rsa4096_is_not_deterministic() {
        // A generator that returned the same key twice would be catastrophic
        // and is exactly the shape a stubbed-out implementation takes.
        let a = generate_keypair(&KeyAlgorithm::Rsa4096)
            .unwrap()
            .serialize_pem();
        let b = generate_keypair(&KeyAlgorithm::Rsa4096)
            .unwrap()
            .serialize_pem();
        assert_ne!(a, b, "two RSA keygens must not produce the same key");
    }

    #[test]
    fn compute_fingerprint_is_deterministic_sha256_hex() {
        let der = b"some-fake-der-bytes";
        let fp1 = compute_fingerprint(der);
        let fp2 = compute_fingerprint(der);
        assert_eq!(fp1, fp2);
        assert_eq!(fp1.len(), 64, "SHA-256 hex digest must be 64 chars");
        assert!(fp1.chars().all(|c| c.is_ascii_hexdigit()));

        let expected = hex::encode(Sha256::digest(der));
        assert_eq!(fp1, expected);
    }

    #[test]
    fn compute_fingerprint_differs_for_different_input() {
        let fp_a = compute_fingerprint(b"input-a");
        let fp_b = compute_fingerprint(b"input-b");
        assert_ne!(fp_a, fp_b);
    }

    #[test]
    fn encrypt_decrypt_secret_round_trip() {
        let key = [7u8; 32];
        let plaintext = b"top secret pem data".to_vec();
        let ciphertext = encrypt_secret(&plaintext, &key).expect("encryption must succeed");
        // Nonce (12 bytes) is prepended, so ciphertext must be longer than plaintext.
        assert!(ciphertext.len() > plaintext.len());
        let decrypted = decrypt_secret(&ciphertext, &key).expect("decryption must succeed");
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn encrypt_produces_distinct_ciphertext_each_call() {
        let key = [1u8; 32];
        let plaintext = b"same plaintext".to_vec();
        let c1 = encrypt_secret(&plaintext, &key).unwrap();
        let c2 = encrypt_secret(&plaintext, &key).unwrap();
        assert_ne!(c1, c2, "random nonce must make ciphertexts differ");
    }

    #[test]
    fn decrypt_secret_rejects_too_short_data() {
        let key = [2u8; 32];
        let err = decrypt_secret(&[0u8; 5], &key).unwrap_err();
        let msg = format!("{err:?}");
        assert!(msg.contains("missing nonce"), "got: {msg}");
    }

    #[test]
    fn decrypt_secret_rejects_wrong_key() {
        let key_a = [3u8; 32];
        let key_b = [4u8; 32];
        let ciphertext = encrypt_secret(b"data", &key_a).unwrap();
        let err = decrypt_secret(&ciphertext, &key_b).unwrap_err();
        let msg = format!("{err:?}");
        assert!(msg.contains("decryption failed"), "got: {msg}");
    }

    #[test]
    fn decrypt_secret_rejects_tampered_ciphertext() {
        let key = [5u8; 32];
        let mut ciphertext = encrypt_secret(b"authentic data", &key).unwrap();
        // Flip a bit in the ciphertext body (after the 12-byte nonce) to break the
        // AES-GCM authentication tag.
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0xFF;
        let err = decrypt_secret(&ciphertext, &key).unwrap_err();
        let msg = format!("{err:?}");
        assert!(msg.contains("decryption failed"), "got: {msg}");
    }

    #[test]
    fn decrypt_secret_exact_12_bytes_no_nonce_error_but_ciphertext_empty_fails_auth() {
        // Exactly 12 bytes means an empty ciphertext body — this is not the
        // "too short" branch (data.len() == 12, not < 12) but auth still fails
        // because there is no valid tag.
        let key = [6u8; 32];
        let err = decrypt_secret(&[0u8; 12], &key).unwrap_err();
        let msg = format!("{err:?}");
        assert!(!msg.contains("missing nonce"), "got: {msg}");
        assert!(msg.contains("decryption failed"), "got: {msg}");
    }
}
