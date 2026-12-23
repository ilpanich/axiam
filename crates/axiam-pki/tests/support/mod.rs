//! Shared fixtures for the `axiam-pki` integration tests.

/// The AES-256-GCM key a test deployment wraps CA keys with: random per
/// process, stable within one, so no key-shaped literal appears in the source.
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
