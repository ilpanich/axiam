//! The rustls [`CryptoProvider`] every AXIAM TLS endpoint is built with
//! (feature `tls`).
//!
//! One constructor, so the REST listener, the gRPC listener, the AMQP, LDAP,
//! SMTP and HTTP clients and the process default cannot drift apart. It sits in
//! layer 0 because its callers span layers 3 (`axiam-directory`) to 8
//! (`axiam-server`) and `scripts/check-crate-layering.py` only lets them meet
//! here; the feature keeps rustls out of every crate that does not ask for it.
//!
//! # What it is
//!
//! rustls' `aws-lc-rs` provider, with:
//!
//! * **Key exchange** pinned to `X25519MLKEM768`, `X25519`, `secp256r1`,
//!   `secp384r1`, in that order. As a **client** AXIAM offers the hybrid group
//!   first; a server without ML-KEM selects a classical group from the same
//!   list (at worst one `HelloRetryRequest` round trip), so nothing requires
//!   it. As a **server**, rustls 0.23 picks the first group *in the client's
//!   preference order* that it supports (`server/hs.rs`,
//!   `choose_suite_and_kx_group`): the listeners make the hybrid group
//!   available, and a client that prefers it gets it, while a client that
//!   prefers X25519 gets X25519 exactly as before. Which is why the SDK
//!   contract (§6.2) has the clients offer it first. The list is written out
//!   rather than inherited from
//!   `aws_lc_rs::default_provider()` so a change to rustls'
//!   `prefer-post-quantum` feature cannot reorder it unnoticed.
//! * **Signature verification** pinned to the `aws-lc-rs` set **minus
//!   ML-DSA** ([`SIGNATURE_VERIFICATION`]): RSA, Ed25519 and ECDSA on P-256,
//!   P-384 and P-521. P-521 is accepted because AXIAM's PKI issues
//!   `EcdsaP521` CAs and leaves; ML-DSA-44/65/87 is not, until AXIAM can issue
//!   it (see the constant's documentation).
//! * Everything else — cipher suites, key loading, randomness, HMAC — is the
//!   `aws-lc-rs` default.
//!
//! What stays classical: certificates and their signatures, the
//! `CertificateVerify` signature in every handshake, Ed25519 JWTs and the PKI.
//! Only the ephemeral key agreement — what a recorded session would need to be
//! decrypted later — becomes hybrid post-quantum.
//!
//! `ring` stays linked for non-TLS crypto (the Sign in with Apple ES256 signer
//! in `axiam-federation`, rcgen in `axiam-pki`, `axiam-auth`'s test
//! authenticator) and as reqwest 0.12's fallback when no process default is installed;
//! [`install_process_default`] is what keeps that fallback from being used.

use std::sync::Arc;

use rustls::crypto::aws_lc_rs;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::server::ProducesTickets;
use rustls::{NamedGroup, SignatureScheme};
use webpki::aws_lc_rs as algs;

/// The key-exchange group AXIAM offers first as a client and supports on
/// every listener.
pub const POST_QUANTUM_KX_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

/// Signature algorithms accepted from a TLS peer: the `aws-lc-rs` provider's
/// set **without ML-DSA**.
///
/// Mirrors `rustls::crypto::aws_lc_rs`'s `SUPPORTED_SIG_ALGS` (rustls 0.23.46)
/// entry for entry and in the same order, minus `ML_DSA_44/65/87` and their
/// three `SignatureScheme` mappings. Against the `ring` set this module first
/// pinned, it adds ECDSA P-521 (with SHA-256/384/512) and SHA-512 over P-256
/// and P-384 — what a chain under an `EcdsaP521` CA, or a peer with a P-521
/// key, needs to verify — and nothing else. The unit tests compare it with
/// both providers.
///
/// ML-DSA is held back until its TLS code points and certificate profile are
/// final and AXIAM's PKI can issue it: accepting a signature algorithm AXIAM
/// cannot itself produce widens the pre-authentication parser surface for no
/// key AXIAM manages, and ML-DSA signatures protect nothing against
/// harvest-now-decrypt-later (key exchange does that).
pub static SIGNATURE_VERIFICATION: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        algs::ECDSA_P256_SHA256,
        algs::ECDSA_P256_SHA384,
        algs::ECDSA_P256_SHA512,
        algs::ECDSA_P384_SHA256,
        algs::ECDSA_P384_SHA384,
        algs::ECDSA_P384_SHA512,
        algs::ECDSA_P521_SHA256,
        algs::ECDSA_P521_SHA384,
        algs::ECDSA_P521_SHA512,
        algs::ED25519,
        algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        algs::RSA_PKCS1_2048_8192_SHA256,
        algs::RSA_PKCS1_2048_8192_SHA384,
        algs::RSA_PKCS1_2048_8192_SHA512,
        algs::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        algs::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        algs::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    ],
    mapping: &[
        // For TLS 1.2 the curve is not fixed by the SignatureScheme; for
        // TLS 1.3 it is.
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[
                algs::ECDSA_P384_SHA384,
                algs::ECDSA_P256_SHA384,
                algs::ECDSA_P521_SHA384,
            ],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[
                algs::ECDSA_P256_SHA256,
                algs::ECDSA_P384_SHA256,
                algs::ECDSA_P521_SHA256,
            ],
        ),
        (
            SignatureScheme::ECDSA_NISTP521_SHA512,
            &[
                algs::ECDSA_P521_SHA512,
                algs::ECDSA_P384_SHA512,
                algs::ECDSA_P256_SHA512,
            ],
        ),
        (SignatureScheme::ED25519, &[algs::ED25519]),
        (
            SignatureScheme::RSA_PSS_SHA512,
            &[algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA384,
            &[algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA256,
            &[algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA512,
            &[algs::RSA_PKCS1_2048_8192_SHA512],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA384,
            &[algs::RSA_PKCS1_2048_8192_SHA384],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA256,
            &[algs::RSA_PKCS1_2048_8192_SHA256],
        ),
    ],
};

/// The provider described in the module documentation.
///
/// Cheap to build (a handful of `&'static` references and two small `Vec`s);
/// callers that need an `Arc` wrap it themselves, as rustls' own builders do.
pub fn crypto_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ],
        signature_verification_algorithms: SIGNATURE_VERIFICATION,
        ..aws_lc_rs::default_provider()
    }
}

/// Install [`crypto_provider`] as the process-level rustls default.
///
/// The workspace links both `ring` and `aws-lc-rs` into rustls, so rustls will
/// not choose a default on its own, and any code that asks for one (tonic,
/// lapin's connector, `ClientConfig::builder()`) panics without this. reqwest
/// 0.12 and lettre take the installed default when there is one, which is how
/// the outbound HTTP and SMTP clients get the hybrid group too.
///
/// Returns `true` if this call installed it, `false` if a default was already
/// installed (by an earlier call, or by an embedder). Idempotent.
pub fn install_process_default() -> bool {
    crypto_provider().install_default().is_ok()
}

/// Whether the installed process-default provider offers
/// [`POST_QUANTUM_KX_GROUP`] first — `false` when none is installed, or when
/// an embedder installed a different one before AXIAM could.
pub fn process_default_prefers_post_quantum() -> bool {
    CryptoProvider::get_default().is_some_and(|p| offers_post_quantum_first(p))
}

/// Whether `provider` offers [`POST_QUANTUM_KX_GROUP`] as its first group.
pub fn offers_post_quantum_first(provider: &CryptoProvider) -> bool {
    provider
        .kx_groups
        .first()
        .is_some_and(|g| g.name() == POST_QUANTUM_KX_GROUP)
}

/// A TLS 1.3 session-ticket encrypter from the same provider.
///
/// Replaces `rustls::crypto::ring::Ticketer` on the REST listener.
pub fn ticketer() -> Result<Arc<dyn ProducesTickets>, rustls::Error> {
    aws_lc_rs::Ticketer::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(p: &CryptoProvider) -> Vec<NamedGroup> {
        p.kx_groups.iter().map(|g| g.name()).collect()
    }

    #[test]
    fn hybrid_group_first_then_classical_fallbacks() {
        assert_eq!(
            names(&crypto_provider()),
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
        );
        assert!(offers_post_quantum_first(&crypto_provider()));
    }

    #[test]
    fn same_groups_as_aws_lc_default_pin_keeps_x25519_ahead_of_p384() {
        // The pin is now doing work: rustls 0.23.48 moved secp384r1 ahead of
        // X25519 in the aws-lc-rs default. AXIAM keeps X25519 as the first
        // classical fallback (module docs, CONTRACT §6.2), so the order
        // differs on purpose while the set of groups must not.
        let ours = names(&crypto_provider());
        let theirs = names(&aws_lc_rs::default_provider());
        assert_eq!(
            theirs,
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::secp384r1,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
            ],
            "rustls changed its default key-exchange order again; re-check the pin"
        );
        let mut sorted_ours: Vec<u16> = ours.iter().map(|&g| u16::from(g)).collect();
        let mut sorted_theirs: Vec<u16> = theirs.iter().map(|&g| u16::from(g)).collect();
        sorted_ours.sort_unstable();
        sorted_theirs.sort_unstable();
        assert_eq!(sorted_ours, sorted_theirs, "same groups, different order");
        assert_eq!(ours[0], theirs[0], "both offer the hybrid group first");
    }

    fn alg_ids(
        a: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm],
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        a.iter()
            .map(|a| {
                (
                    a.public_key_alg_id().as_ref().to_vec(),
                    a.signature_alg_id().as_ref().to_vec(),
                )
            })
            .collect()
    }

    #[test]
    fn signature_verification_set_is_aws_lc_without_ml_dsa() {
        let ml_dsa = [
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ];
        let aws = aws_lc_rs::default_provider().signature_verification_algorithms;
        let ours = crypto_provider().signature_verification_algorithms;

        let expected_schemes: Vec<_> = aws
            .supported_schemes()
            .into_iter()
            .filter(|s| !ml_dsa.contains(s))
            .collect();
        assert_eq!(ours.supported_schemes(), expected_schemes);
        // aws-lc's list ends with the three ML-DSA entries; everything before
        // them is ours, in the same order.
        assert_eq!(alg_ids(ours.all), alg_ids(&aws.all[..aws.all.len() - 3]));
        for ((sa, la), (sb, lb)) in ours.mapping.iter().zip(aws.mapping) {
            assert_eq!(sa, sb);
            assert_eq!(alg_ids(la), alg_ids(lb));
        }
        for s in ml_dsa {
            assert!(
                !ours.supported_schemes().contains(&s),
                "{s:?}: ML-DSA waits until AXIAM's PKI can issue it"
            );
        }
    }

    #[test]
    // ring is the baseline these tests compare against, not a provider AXIAM
    // uses; rustls 0.23.48 deprecated it for lacking post-quantum KEX.
    #[allow(deprecated)]
    fn signature_verification_is_rings_plus_p521_and_sha512() {
        let ring = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        let ours = crypto_provider().signature_verification_algorithms;
        let ours_ids = alg_ids(ours.all);
        for id in alg_ids(ring.all) {
            assert!(ours_ids.contains(&id), "nothing ring accepted is dropped");
        }
        assert_eq!(ours.all.len(), ring.all.len() + 5);
        assert!(
            ours.supported_schemes()
                .contains(&SignatureScheme::ECDSA_NISTP521_SHA512)
        );
        assert!(
            !ring
                .supported_schemes()
                .contains(&SignatureScheme::ECDSA_NISTP521_SHA512)
        );
    }

    #[test]
    // ring is the baseline these tests compare against, not a provider AXIAM
    // uses; rustls 0.23.48 deprecated it for lacking post-quantum KEX.
    #[allow(deprecated)]
    fn cipher_suites_are_tls13_and_tls12_defaults() {
        let ours: Vec<_> = crypto_provider()
            .cipher_suites
            .iter()
            .map(|s| s.suite())
            .collect();
        let ring: Vec<_> = rustls::crypto::ring::default_provider()
            .cipher_suites
            .iter()
            .map(|s| s.suite())
            .collect();
        assert_eq!(ours, ring, "only key exchange is meant to change");
    }

    #[test]
    fn ticketer_builds() {
        assert!(ticketer().expect("aws-lc ticketer").enabled());
    }
}
