//! Client certificate chains of which one CA certificate soon expires, while
//! the leaf lives on (R-04).

use std::time::{Duration, SystemTime};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ED25519,
};

/// How long the short-lived CA certificates live; the tests sleep past it.
pub const LIFETIME: Duration = Duration::from_secs(15);
const LONG: Duration = Duration::from_secs(86_400);

/// A client and what becomes of it once the short-lived certificate expired.
pub struct Case {
    pub name: &'static str,
    /// The PEM of the leaf and the intermediates it sends, and of its key.
    pub identity: (String, String),
    /// Another valid path is left to the leaf, so it is still accepted.
    pub still_valid: bool,
}

/// The anchors every case is verified against, as one bundle, and the cases.
pub fn cases() -> (String, Vec<Case>) {
    let root = Ca::new("Root");
    let other = Ca::new("Other Root");
    let (sub, short, crossed, renewed) = (
        Ca::new("Short Sub CA"),
        Ca::new("Short Anchor"),
        Ca::new("Cross-signed Sub CA"),
        Ca::new("Renewed Anchor"),
    );
    // The expiring certificate comes first, so that it is the one in use.
    let bundle = [
        root.issued_by(&root, LONG),
        other.issued_by(&other, LONG),
        short.issued_by(&short, LIFETIME),
        renewed.issued_by(&renewed, LIFETIME),
        renewed.issued_by(&renewed, LONG),
    ];
    let cases = vec![
        Case {
            name: "an expired intermediate",
            identity: sub.leaf(&[sub.issued_by(&root, LIFETIME)]),
            still_valid: false,
        },
        Case {
            name: "an expired anchor",
            identity: short.leaf(&[]),
            still_valid: false,
        },
        Case {
            name: "an expired intermediate with a cross-signed twin",
            identity: crossed.leaf(&[
                crossed.issued_by(&root, LIFETIME),
                crossed.issued_by(&other, LONG),
            ]),
            still_valid: true,
        },
        Case {
            name: "an expired anchor renewed with the same key",
            identity: renewed.leaf(&[]),
            still_valid: true,
        },
    ];
    (bundle.iter().map(Certificate::pem).collect(), cases)
}

struct Ca {
    params: CertificateParams,
    key: KeyPair,
}

impl Ca {
    fn new(name: &str) -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        Self { params, key }
    }

    /// A certificate for this CA, signed by `issuer`.
    fn issued_by(&self, issuer: &Ca, lifetime: Duration) -> Certificate {
        valid_for(self.params.clone(), lifetime)
            .signed_by(&self.key, &Issuer::from_params(&issuer.params, &issuer.key))
            .unwrap()
    }

    /// A long-lived leaf, sent with `intermediates`.
    fn leaf(&self, intermediates: &[Certificate]) -> (String, String) {
        let params = CertificateParams::new(vec!["device-01.example".to_owned()]).unwrap();
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut chain = valid_for(params, LONG)
            .signed_by(&key, &Issuer::from_params(&self.params, &self.key))
            .unwrap()
            .pem();
        chain.extend(intermediates.iter().map(Certificate::pem));
        (chain, key.serialize_pem())
    }
}

fn valid_for(mut params: CertificateParams, lifetime: Duration) -> CertificateParams {
    params.not_before = (SystemTime::now() - Duration::from_secs(60)).into();
    params.not_after = (SystemTime::now() + lifetime).into();
    params
}
