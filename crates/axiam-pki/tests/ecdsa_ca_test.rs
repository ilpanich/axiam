//! ECDSA P-384 and P-521 — CAs that sign, leaves they issue, CSRs and imports.
//!
//! What is asserted, per curve:
//!
//! * a generated CA is self-signed with the hash matched to its curve
//!   (`ecdsa-with-SHA384` on P-384, `ecdsa-with-SHA512` on P-521), and its key
//!   is returned;
//! * a leaf of every [`KeyAlgorithm`] is issued under it, `digitalSignature`
//!   only for an EC leaf, and the chain verifies with the rustls provider every
//!   AXIAM TLS endpoint uses ([`axiam_core::tls::crypto_provider`]) — while
//!   ring's default provider refuses a P-521 one, which is what accepting
//!   P-521 changed;
//! * a P-384 intermediate under a P-521 root issues a leaf that verifies;
//! * an EC CSR is signed whatever SHA-2 hash signed it, with the key algorithm
//!   read off the request; a tampered one and a P-256 one are refused;
//! * a P-384 or P-521 CA imported with its key issues; a P-256 one is refused.

mod support;

use std::sync::Arc;

use axiam_core::error::AxiamError;
use axiam_core::models::certificate::{
    CertificateType, CreateCaCertificate, CreateCertificate, CreateIntermediateCa,
    ImportCaCertificate, KeyAlgorithm, SignCertificateCsr,
};
use axiam_db::repository::{SurrealCaCertificateRepository, SurrealCertificateRepository};
use axiam_pki::IssuingScope;
use axiam_pki::ca::{CaService, PkiConfig};
use axiam_pki::cert::CertService;
use rustls::RootCertStore;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

type TestDb = surrealdb::engine::local::Db;
type Cas = CaService<SurrealCaCertificateRepository<TestDb>>;
type Certs =
    CertService<SurrealCaCertificateRepository<TestDb>, SurrealCertificateRepository<TestDb>>;

const ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
const ECDSA_WITH_SHA512: &str = "1.2.840.10045.4.3.4";

struct Fixture {
    cas: Cas,
    certs: Certs,
    org_id: Uuid,
    tenant_id: Uuid,
}

async fn fixture() -> Fixture {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let ca_repo = SurrealCaCertificateRepository::new(db.clone());
    let cert_repo = SurrealCertificateRepository::new(db);
    let sem = Arc::new(tokio::sync::Semaphore::new(4));
    let custodians =
        Arc::new(axiam_pki::custodians_from_env(Some(support::test_key())).expect("custodians"));
    let config = || PkiConfig {
        encryption_key: Some(support::test_key()),
        ..Default::default()
    };
    Fixture {
        cas: CaService::new(ca_repo.clone(), config(), sem.clone(), custodians.clone()),
        certs: CertService::new(ca_repo, cert_repo, config(), sem, custodians),
        org_id: Uuid::new_v4(),
        tenant_id: Uuid::new_v4(),
    }
}

impl Fixture {
    async fn root(&self, key_algorithm: KeyAlgorithm) -> (Uuid, String, Option<String>) {
        let ca = self
            .cas
            .generate(CreateCaCertificate {
                organization_id: self.org_id,
                subject: format!("{} Root", key_algorithm.as_str()),
                key_algorithm,
                validity_days: 3650,
                intermediate_subject: None,
                intermediate_validity_days: None,
                issue_from_root: false,
            })
            .await
            .expect("CA generation");
        (
            ca.certificate.id,
            ca.certificate.public_cert_pem.clone(),
            ca.private_key_pem.clone(),
        )
    }

    async fn leaf(&self, ca_id: Uuid, key_algorithm: KeyAlgorithm) -> (String, KeyAlgorithm) {
        let generated = self
            .certs
            .generate(
                self.org_id,
                IssuingScope::Organization,
                CreateCertificate {
                    tenant_id: self.tenant_id,
                    issuer_ca_id: ca_id,
                    subject: format!("device-{}", key_algorithm.as_str()),
                    cert_type: CertificateType::Device,
                    key_algorithm,
                    validity_days: 30,
                    metadata: None,
                    subject_alt_names: vec![],
                    user_id: None,
                },
                None,
                &[],
            )
            .await
            .expect("leaf generation");
        rcgen::KeyPair::from_pem(&generated.private_key_pem)
            .expect("the returned private key loads back");
        (
            generated.certificate.public_cert_pem,
            generated.certificate.key_algorithm,
        )
    }

    /// Sign `csr_pem`; on success also assert the issued certificate carries
    /// the request's SubjectPublicKeyInfo byte for byte.
    async fn sign_csr(&self, ca_id: Uuid, csr_pem: String) -> Result<KeyAlgorithm, AxiamError> {
        let block = pem::parse(&csr_pem).ok();
        let requested_spki = block.as_ref().and_then(|b| {
            x509_parser::certification_request::X509CertificationRequest::from_der(b.contents())
                .ok()
                .map(|(_, csr)| csr.certification_request_info.subject_pki.raw.to_vec())
        });
        let issued = self
            .certs
            .sign_csr(
                self.org_id,
                IssuingScope::Organization,
                SignCertificateCsr {
                    tenant_id: self.tenant_id,
                    issuer_ca_id: ca_id,
                    csr_pem,
                    cert_type: CertificateType::Service,
                    validity_days: 30,
                    metadata: None,
                    subject_alt_names: vec![],
                    user_id: None,
                },
                None,
                &[],
                &Default::default(),
            )
            .await?;
        let d = der(&issued.public_cert_pem);
        let (_, cert) = X509Certificate::from_der(d.as_ref()).unwrap();
        assert_eq!(
            Some(cert.public_key().raw.to_vec()),
            requested_spki,
            "the certificate is for exactly the key the request carried"
        );
        Ok(issued.key_algorithm)
    }
}

fn der(pem: &str) -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(pem.as_bytes()).expect("one certificate")
}

fn signature_oid(pem: &str) -> String {
    let d = der(pem);
    let (_, cert) = X509Certificate::from_der(d.as_ref()).unwrap();
    cert.signature_algorithm.algorithm.to_id_string()
}

fn key_usage(pem: &str) -> (bool, bool) {
    let d = der(pem);
    let (_, cert) = X509Certificate::from_der(d.as_ref()).unwrap();
    let ku = cert.key_usage().unwrap().expect("keyUsage").value;
    (ku.digital_signature(), ku.key_encipherment())
}

/// Verify `leaf` (then `intermediates`) to `root` as a client certificate,
/// as the REST and gRPC listeners do.
fn verify(
    provider: CryptoProvider,
    root: &str,
    intermediates: &[&str],
    leaf: &str,
) -> Result<(), rustls::Error> {
    let mut roots = RootCertStore::empty();
    roots.add(der(root)).unwrap();
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::new(provider))
        .build()
        .expect("verifier");
    let chain: Vec<_> = intermediates.iter().map(|p| der(p)).collect();
    verifier
        .verify_client_cert(&der(leaf), &chain, UnixTime::now())
        .map(|_| ())
}

fn ec_csr(alg: &'static rcgen::SignatureAlgorithm, common_name: &str) -> String {
    let key = rcgen::KeyPair::generate_for(alg).expect("key");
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

#[tokio::test]
async fn a_p384_and_a_p521_ca_issue_every_leaf_algorithm_and_the_chain_verifies() {
    let f = fixture().await;
    for (ca_alg, ca_sig) in [
        (KeyAlgorithm::EcdsaP384, ECDSA_WITH_SHA384),
        (KeyAlgorithm::EcdsaP521, ECDSA_WITH_SHA512),
    ] {
        let (ca_id, ca_pem, ca_key) = f.root(ca_alg.clone()).await;
        assert_eq!(signature_oid(&ca_pem), ca_sig, "{ca_alg:?} self-signature");
        let ca_key = ca_key.expect("a database-custody CA returns its key once");
        let loaded = rcgen::KeyPair::from_pem(&ca_key).expect("CA key loads back");
        let expected_rcgen = match ca_alg {
            KeyAlgorithm::EcdsaP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
            _ => &rcgen::PKCS_ECDSA_P521_SHA512,
        };
        assert!(loaded.is_compatible(expected_rcgen));

        for leaf_alg in KeyAlgorithm::ALL {
            let (leaf_pem, recorded) = f.leaf(ca_id, leaf_alg.clone()).await;
            assert_eq!(recorded, leaf_alg);
            assert_eq!(
                signature_oid(&leaf_pem),
                ca_sig,
                "{leaf_alg:?} leaf is signed with the CA's hash"
            );
            let (digital_signature, key_encipherment) = key_usage(&leaf_pem);
            assert!(digital_signature);
            assert_eq!(
                key_encipherment,
                leaf_alg == KeyAlgorithm::Rsa4096,
                "keyEncipherment is for RSA only"
            );
            verify(axiam_core::tls::crypto_provider(), &ca_pem, &[], &leaf_pem).unwrap_or_else(
                |e| {
                    panic!(
                        "{ca_alg:?} CA / {leaf_alg:?} leaf must verify with AXIAM's provider: {e}"
                    )
                },
            );
        }

        // What accepting P-521 changed: ring's provider (the TLS default
        // before) refuses any chain with a P-521 signature in it.
        if ca_alg == KeyAlgorithm::EcdsaP521 {
            let (leaf_pem, _) = f.leaf(ca_id, KeyAlgorithm::EcdsaP384).await;
            // ring is the baseline being contrasted; rustls 0.23.48
            // deprecated it for lacking post-quantum KEX.
            #[allow(deprecated)]
            let ring = rustls::crypto::ring::default_provider();
            assert!(
                verify(ring, &ca_pem, &[], &leaf_pem).is_err(),
                "ring's verifier has no P-521"
            );
        }
    }
}

#[tokio::test]
async fn a_p384_intermediate_under_a_p521_root_issues_leaves_that_verify() {
    let f = fixture().await;
    let (root_id, root_pem, _) = f.root(KeyAlgorithm::EcdsaP521).await;
    let intermediate = f
        .cas
        .generate_intermediate(CreateIntermediateCa {
            organization_id: f.org_id,
            tenant_id: f.tenant_id,
            parent_ca_id: root_id,
            subject: "P-384 Tenant CA".into(),
            key_algorithm: KeyAlgorithm::EcdsaP384,
            validity_days: 365,
        })
        .await
        .expect("intermediate");
    let int_pem = intermediate.certificate.public_cert_pem.clone();
    assert_eq!(
        intermediate.certificate.key_algorithm,
        KeyAlgorithm::EcdsaP384
    );
    assert_eq!(
        signature_oid(&int_pem),
        ECDSA_WITH_SHA512,
        "signed by the P-521 root"
    );

    let (leaf_pem, _) = f
        .leaf(intermediate.certificate.id, KeyAlgorithm::EcdsaP384)
        .await;
    assert_eq!(
        signature_oid(&leaf_pem),
        ECDSA_WITH_SHA384,
        "signed by the P-384 intermediate"
    );
    verify(
        axiam_core::tls::crypto_provider(),
        &root_pem,
        &[&int_pem],
        &leaf_pem,
    )
    .expect("leaf → P-384 intermediate → P-521 root verifies");
}

#[tokio::test]
async fn ec_csrs_are_signed_whatever_sha2_hash_signed_them() {
    let f = fixture().await;
    let (ca_id, _, _) = f.root(KeyAlgorithm::EcdsaP384).await;
    for (alg, expected) in [
        (&rcgen::PKCS_ECDSA_P384_SHA384, KeyAlgorithm::EcdsaP384),
        (&rcgen::PKCS_ECDSA_P521_SHA256, KeyAlgorithm::EcdsaP521),
        (&rcgen::PKCS_ECDSA_P521_SHA384, KeyAlgorithm::EcdsaP521),
        (&rcgen::PKCS_ECDSA_P521_SHA512, KeyAlgorithm::EcdsaP521),
    ] {
        let csr = ec_csr(alg, "ec-csr");
        assert_eq!(
            f.sign_csr(ca_id, csr).await.expect("signed"),
            expected,
            "{alg:?}"
        );
    }
    // `openssl req` signs with SHA-256 by default whatever the curve. Before
    // `csr_public_key`, rcgen named the key after that signature OID — a
    // P-521 key signed with SHA-256 would have been issued as P-256 — which
    // the SubjectPublicKeyInfo equality in `sign_csr` rules out.
}

#[tokio::test]
async fn a_tampered_ec_csr_and_a_p256_csr_are_refused() {
    let f = fixture().await;
    let (ca_id, _, _) = f.root(KeyAlgorithm::EcdsaP521).await;

    // Flip one bit inside the signature value (the last bytes of the DER).
    let csr = ec_csr(&rcgen::PKCS_ECDSA_P521_SHA512, "tampered");
    let block = pem::parse(&csr).unwrap();
    let mut bytes = block.contents().to_vec();
    let n = bytes.len();
    bytes[n - 3] ^= 0x01;
    let tampered = pem::encode(&pem::Pem::new("CERTIFICATE REQUEST", bytes));
    match f.sign_csr(ca_id, tampered).await {
        Err(AxiamError::Validation { message }) => {
            assert!(message.contains("does not verify"), "{message}")
        }
        other => panic!("a tampered P-521 CSR must be a 400, got {other:?}"),
    }

    let p256 = ec_csr(&rcgen::PKCS_ECDSA_P256_SHA256, "p256");
    match f.sign_csr(ca_id, p256).await {
        Err(AxiamError::Validation { message }) => {
            assert!(
                message.contains("P-256") && message.contains("P-384"),
                "{message}"
            )
        }
        other => panic!("a P-256 CSR must be a 400, got {other:?}"),
    }
}

fn external_ca(alg: &'static rcgen::SignatureAlgorithm) -> (String, String) {
    let key = rcgen::KeyPair::generate_for(alg).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "External EC Root");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let cert = params.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

#[tokio::test]
async fn p384_and_p521_cas_import_with_their_keys_and_issue_and_p256_is_refused() {
    let f = fixture().await;
    for (alg, expected) in [
        (&rcgen::PKCS_ECDSA_P384_SHA384, KeyAlgorithm::EcdsaP384),
        (&rcgen::PKCS_ECDSA_P521_SHA512, KeyAlgorithm::EcdsaP521),
    ] {
        let (cert_pem, key_pem) = external_ca(alg);
        let imported = f
            .cas
            .import(ImportCaCertificate {
                organization_id: f.org_id,
                public_cert_pem: cert_pem.clone(),
                private_key_pem: Some(key_pem),
            })
            .await
            .expect("import");
        assert_eq!(imported.key_algorithm, expected);
        let (leaf_pem, _) = f.leaf(imported.id, KeyAlgorithm::Ed25519).await;
        verify(
            axiam_core::tls::crypto_provider(),
            &cert_pem,
            &[],
            &leaf_pem,
        )
        .expect("a leaf from an imported EC CA verifies");
    }

    let (cert_pem, key_pem) = external_ca(&rcgen::PKCS_ECDSA_P256_SHA256);
    match f
        .cas
        .import(ImportCaCertificate {
            organization_id: f.org_id,
            public_cert_pem: cert_pem,
            private_key_pem: Some(key_pem),
        })
        .await
    {
        Err(AxiamError::Validation { message }) => {
            assert!(message.contains("P-256"), "{message}")
        }
        other => panic!("a P-256 CA import must be a 400, got {other:?}"),
    }
}
