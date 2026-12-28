//! The one certificate a CA record is about.
//!
//! A CA's `public_cert_pem` is text an administrator supplied. What AXIAM
//! records and shows of the CA (subject, validity, fingerprint) is read from
//! one certificate, so that one is also the only one AXIAM may use or trust:
//! an import accepts exactly one, and from a row stored before that rule only
//! the certificate its fingerprint names is taken (S4-AB1).

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::certificate::CaCertificate;

use crate::crypto::compute_fingerprint;

const BEGIN: &str = "-----BEGIN";
const LABEL: &str = "CERTIFICATE";

/// The certificate a stored CA is recorded as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedCertificate {
    /// Its DER.
    pub der: Vec<u8>,
    /// Its PEM, encoded anew: this certificate and nothing else.
    pub pem: String,
}

/// The certificate in `ca`'s stored text whose SHA-256 is the recorded
/// fingerprint, whatever else the text holds.
///
/// # Errors
///
/// No certificate in the text has that fingerprint.
pub fn recorded_certificate(ca: &CaCertificate) -> AxiamResult<RecordedCertificate> {
    let text = ca.public_cert_pem.as_str();
    text.match_indices(BEGIN)
        // Each block on its own, so that a broken one hides no other. The
        // parser is the one the fingerprint was recorded with.
        .filter_map(|(at, _)| x509_parser::pem::parse_x509_pem(&text.as_bytes()[at..]).ok())
        .map(|(_, block)| block.contents)
        .find(|der| compute_fingerprint(der).eq_ignore_ascii_case(&ca.fingerprint))
        .map(|der| RecordedCertificate {
            pem: certificate_pem(&der),
            der,
        })
        .ok_or_else(|| {
            AxiamError::Certificate(format!(
                "the stored text of CA {} holds no certificate with its recorded fingerprint",
                ca.id
            ))
        })
}

/// The DER of the one certificate in `text`, which an import supplied.
///
/// Text before and after it is accepted (`openssl x509 -text` prints some). A
/// second PEM block of any kind is not, whether or not it parses: AXIAM would
/// show the first one only.
pub(crate) fn only_certificate(text: &str) -> AxiamResult<Vec<u8>> {
    let refused = |message: String| AxiamError::Validation { message };
    let blocks = text.matches(BEGIN).count();
    if blocks > 1 {
        return Err(refused(format!(
            "the supplied text must hold exactly one CA certificate, and it holds {blocks} PEM \
             blocks: import each CA on its own"
        )));
    }
    let (_, block) = x509_parser::pem::parse_x509_pem(text.as_bytes()).map_err(|e| {
        refused(format!(
            "the supplied CA certificate is not a PEM-encoded X.509 certificate: {e}"
        ))
    })?;
    if block.label != LABEL {
        return Err(refused(format!(
            "the supplied PEM block is a {}, not a {LABEL}",
            block.label
        )));
    }
    Ok(block.contents)
}

/// Whether the TLS stack accepts `der` as a client trust anchor. If it does
/// not, says why.
pub fn check_trust_anchor(der: &[u8]) -> Result<(), String> {
    webpki::anchor_from_trusted_cert(&der.into())
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// `der` as one PEM block with LF line ends.
pub(crate) fn certificate_pem(der: &[u8]) -> String {
    pem::encode_config(
        &pem::Pem::new(LABEL, der),
        pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axiam_core::ca_keys::CaKeyCustody;
    use axiam_core::models::certificate::{CertificateStatus, KeyAlgorithm};
    use chrono::Utc;
    use uuid::Uuid;

    fn certificate(name: &str) -> (Vec<u8>, String) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let cert = params.self_signed(&key).unwrap();
        (cert.der().to_vec(), certificate_pem(cert.der()))
    }

    fn ca(text: String, der: &[u8]) -> CaCertificate {
        CaCertificate {
            id: Uuid::new_v4(),
            organization_id: Uuid::new_v4(),
            tenant_id: None,
            parent_ca_id: None,
            subject: "CN=CA".into(),
            public_cert_pem: text,
            chain_pem: None,
            fingerprint: compute_fingerprint(der),
            key_algorithm: KeyAlgorithm::Ed25519,
            not_before: Utc::now(),
            not_after: Utc::now(),
            status: CertificateStatus::Active,
            encrypted_private_key: None,
            key_custody: CaKeyCustody::External,
            key_locator: None,
            mtls_trust_anchor: true,
            created_at: Utc::now(),
        }
    }

    /// Whatever the stored text ends lines with or surrounds it by, and
    /// whichever place it has there.
    #[test]
    fn the_recorded_certificate_is_found_by_its_fingerprint() {
        let ((der, pem), (_, other)) = (certificate("recorded"), certificate("other"));
        for (i, text) in [
            pem.clone(),
            pem.replace('\n', "\r\n"),
            format!("{other}{pem}"),
            format!("{pem}{other}"),
            format!("-----BEGIN CERTIFICATE-----\n%%\n-----END CERTIFICATE-----\n{pem}"),
            // Labels an import used to accept.
            pem.replace(" CERTIFICATE-----", " X509 CERTIFICATE-----"),
        ]
        .into_iter()
        .enumerate()
        {
            let found = recorded_certificate(&ca(text.clone(), &der)).expect("found");
            assert_eq!(
                (found.der, found.pem),
                (der.clone(), pem.clone()),
                "spelling #{i}"
            );
        }
        assert!(recorded_certificate(&ca(other, &der)).is_err());
        assert!(recorded_certificate(&ca(String::new(), &der)).is_err());
    }
}
