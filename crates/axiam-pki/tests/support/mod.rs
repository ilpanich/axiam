//! Shared fixtures for the `axiam-pki` integration tests.

/// The AES-256-GCM key a test deployment wraps CA keys with: random per
/// process, stable within one, so no key-shaped literal appears in the source.
#[allow(dead_code)]
pub fn test_key() -> [u8; 32] {
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    *KEY.get_or_init(|| {
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        key[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        key
    })
}

/// A CSR over a fresh RSA key of `bits`. rcgen cannot generate RSA keys, so the
/// key is made the way production makes one.
#[allow(dead_code)] // not every test binary that includes this module signs a CSR
pub fn rsa_csr(bits: usize, common_name: &str) -> String {
    use rsa::pkcs8::EncodePrivateKey as _;

    let mut rng = rand::rng();
    let private_key = rsa::PrivateKey::new(&mut rng, bits).expect("RSA keygen");
    let pkcs8 = private_key
        .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
        .expect("PKCS#8");
    let key = rcgen::KeyPair::from_pkcs8_pem_and_sign_algo(&pkcs8, &rcgen::PKCS_RSA_SHA256)
        .expect("rcgen accepts the RSA key");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    params
        .serialize_request(&key)
        .expect("csr")
        .pem()
        .expect("pem")
}

/// A CSR over a fresh Ed25519 key whose subject is `attributes`, in order.
#[allow(dead_code)]
pub fn csr_with_names(attributes: &[(rcgen::DnType, &str)]) -> String {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("key");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    for (kind, value) in attributes {
        params.distinguished_name.push(kind.clone(), *value);
    }
    params
        .serialize_request(&key)
        .expect("csr")
        .pem()
        .expect("pem")
}

/// The subject of a PEM certificate as `(attribute OID, value)` pairs, in order.
#[allow(dead_code)]
pub fn subject_of(pem: &str) -> Vec<(String, String)> {
    let (_, block) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).expect("PEM");
    let cert = block.parse_x509().expect("DER");
    cert.subject()
        .iter_attributes()
        .map(|a| {
            (
                a.attr_type().to_id_string(),
                a.as_str().expect("text").to_owned(),
            )
        })
        .collect()
}

/// `subject_of`'s form of an expected subject.
#[allow(dead_code)]
pub fn attributes(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    expected
        .iter()
        .map(|(oid, value)| ((*oid).to_owned(), (*value).to_owned()))
        .collect()
}

#[allow(dead_code)]
pub const C: &str = "2.5.4.6";
#[allow(dead_code)]
pub const O: &str = "2.5.4.10";
#[allow(dead_code)]
pub const OU: &str = "2.5.4.11";
#[allow(dead_code)]
pub const CN: &str = "2.5.4.3";

/// A `MockServer` that is dropped on a thread of its own.
///
/// wiremock verifies its expectations in `Drop`, blocking the thread on a tokio
/// lock. A task that has spent its cooperative budget is not given that lock
/// before it yields, which it cannot do while it blocks: the test hangs. How
/// much of the budget is left depends on what the test did last. No budget
/// applies on another thread, and a failed expectation still fails the test.
#[allow(dead_code)] // not every test binary that includes this module has a Vault
pub struct VaultServer(Option<wiremock::MockServer>);

#[allow(dead_code)]
impl VaultServer {
    pub async fn start() -> Self {
        Self(Some(wiremock::MockServer::start().await))
    }
}

impl std::ops::Deref for VaultServer {
    type Target = wiremock::MockServer;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("present until dropped")
    }
}

impl Drop for VaultServer {
    fn drop(&mut self) {
        let server = self.0.take();
        let verified = std::thread::spawn(move || drop(server)).join();
        if let Err(unmet) = verified
            && !std::thread::panicking()
        {
            std::panic::resume_unwind(unmet);
        }
    }
}
