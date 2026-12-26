//! The fingerprint a CA record carries, for the test binaries that store CAs.

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

/// What AXIAM records of a certificate: the SHA-256 of its DER.
pub fn fingerprint(pem: &str) -> String {
    use sha2::{Digest, Sha256};
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
    hex::encode(Sha256::digest(der.as_ref()))
}
