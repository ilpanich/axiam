//! `CertService::sign_csr` — an end-entity certificate for a key AXIAM never
//! sees (C-1, T-268).
//!
//! One test per rule the endpoint states. The rules are the feature: a CSR path
//! that signed what it was asked for rather than what AXIAM decided would be a
//! way to mint a CA, a certificate for a name you do not hold, or one over a
//! 2048-bit key recorded as 4096.

mod support;

use axiam_core::error::AxiamError;
use axiam_core::models::certificate::{
    CertificateStatus, CertificateType, CreateCaCertificate, CreateCertificate,
    CreateIntermediateCa, KeyAlgorithm, SignCertificateCsr, StoreCaCertificate, SubjectAltName,
};
use axiam_core::repository::CaCertificateRepository;
use axiam_db::repository::{SurrealCaCertificateRepository, SurrealCertificateRepository};
use axiam_pki::IssuingScope;
use axiam_pki::ca::{CaService, PkiConfig};
use axiam_pki::cert::CertService;
use chrono::{Duration, Utc};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

type TestDb = surrealdb::engine::local::Db;

fn custodians() -> std::sync::Arc<axiam_pki::CaKeyCustodians> {
    std::sync::Arc::new(
        axiam_pki::custodians_from_env(Some(support::test_key())).expect("test CA key custodians"),
    )
}

fn pki_config() -> PkiConfig {
    PkiConfig {
        encryption_key: Some(support::test_key()),
        ..Default::default()
    }
}

struct Fixture {
    certs:
        CertService<SurrealCaCertificateRepository<TestDb>, SurrealCertificateRepository<TestDb>>,
    ca_repo: SurrealCaCertificateRepository<TestDb>,
    org_id: Uuid,
    tenant_id: Uuid,
    ca_id: Uuid,
}

async fn fixture() -> Fixture {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let ca_repo = SurrealCaCertificateRepository::new(db.clone());
    let cert_repo = SurrealCertificateRepository::new(db.clone());
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    let org_id = Uuid::new_v4();

    let ca = CaService::new(ca_repo.clone(), pki_config(), sem.clone(), custodians())
        .generate(CreateCaCertificate {
            organization_id: org_id,
            subject: "Test Signing CA".into(),
            key_algorithm: KeyAlgorithm::Ed25519,
            validity_days: 3650,
            intermediate_subject: None,
            intermediate_validity_days: None,
            issue_from_root: false,
        })
        .await
        .expect("CA generation");

    Fixture {
        certs: CertService::new(ca_repo.clone(), cert_repo, pki_config(), sem, custodians()),
        ca_repo,
        org_id,
        tenant_id: Uuid::new_v4(),
        ca_id: ca.certificate.id,
    }
}

impl Fixture {
    fn request(&self, csr_pem: String) -> SignCertificateCsr {
        SignCertificateCsr {
            tenant_id: self.tenant_id,
            issuer_ca_id: self.ca_id,
            csr_pem,
            cert_type: CertificateType::Service,
            validity_days: 30,
            metadata: None,
            subject_alt_names: vec![],
            user_id: None,
        }
    }
}

/// An Ed25519 CSR with nothing but a common name — the ordinary case.
fn plain_csr(common_name: &str) -> String {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("key");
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

fn with_cert<T>(pem: &str, f: impl FnOnce(&X509Certificate<'_>) -> T) -> T {
    let (_, block) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).expect("PEM");
    let (_, cert) = X509Certificate::from_der(&block.contents).expect("DER");
    f(&cert)
}

fn validation_message(err: &AxiamError) -> String {
    match err {
        AxiamError::Validation { message } => message.clone(),
        other => panic!("expected a Validation error (a 400), got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Happy path, and what the certificate says
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_csr_becomes_a_leaf_certificate_and_no_key_is_produced() {
    let f = fixture().await;

    let cert = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(plain_csr("device-001")),
            None,
            &[],
            &Default::default(),
        )
        .await
        .expect("a well-formed CSR must be signed");

    // The subject is the CSR's, so the row and the certificate agree (T-194).
    assert_eq!(cert.subject, "device-001");
    assert_eq!(cert.tenant_id, f.tenant_id);
    assert_eq!(cert.issuer_ca_id, f.ca_id);
    assert_eq!(cert.status, CertificateStatus::Active);
    // Read off the CSR's public key, not asserted by the caller.
    assert_eq!(cert.key_algorithm, KeyAlgorithm::Ed25519);
    assert!(cert.public_cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(
        !cert.public_cert_pem.contains("PRIVATE KEY"),
        "no key exists on this path, so none can appear anywhere in the answer"
    );
    assert_eq!(cert.fingerprint.len(), 64, "SHA-256 hex over the DER");

    with_cert(&cert.public_cert_pem, |c| {
        assert!(
            !c.basic_constraints()
                .expect("readable")
                .map(|bc| bc.value.ca)
                .unwrap_or(false),
            "a leaf, not a CA"
        );
    });
}

#[tokio::test]
async fn a_csr_signed_leaf_is_the_same_shape_as_a_generated_one() {
    // D-5, parity. Two ways of asking for the same certificate must not produce
    // two different certificates: adding a usage profile to one path only would
    // be a worse outcome than neither having one.
    let f = fixture().await;

    let from_csr = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(plain_csr("parity-check")),
            None,
            &[],
            &Default::default(),
        )
        .await
        .expect("signed");
    let generated = f
        .certs
        .generate(
            f.org_id,
            IssuingScope::Organization,
            CreateCertificate {
                tenant_id: f.tenant_id,
                issuer_ca_id: f.ca_id,
                subject: "parity-check".into(),
                cert_type: CertificateType::Service,
                key_algorithm: KeyAlgorithm::Ed25519,
                validity_days: 30,
                metadata: None,
                subject_alt_names: vec![],
                user_id: None,
            },
            None,
            &[],
        )
        .await
        .expect("generated");

    let extensions = |pem: &str| -> Vec<String> {
        with_cert(pem, |c| {
            let mut oids: Vec<String> = c
                .extensions()
                .iter()
                .map(|e| e.oid.to_id_string())
                .collect();
            oids.sort();
            oids
        })
    };
    assert_eq!(
        extensions(&from_csr.public_cert_pem),
        extensions(&generated.certificate.public_cert_pem),
        "the two leaf paths must carry the same extension set — neither has a \
         subjectAltName, a key usage or an extended key usage, and both say CA:FALSE"
    );
}

// ---------------------------------------------------------------------------
// Rule 1 — proof of possession
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_malformed_csr_is_a_validation_error_not_an_internal_one() {
    // The distinction matters at the HTTP boundary: `Validation` is a 400 whose
    // message reaches the operator who pasted the request; anything else is a
    // 500 that says "an internal error occurred".
    let f = fixture().await;

    for (what, csr) in [
        ("not PEM at all", "hello"),
        (
            "PEM that is not base64",
            "-----BEGIN CERTIFICATE REQUEST-----\nnot base64\n\
             -----END CERTIFICATE REQUEST-----",
        ),
    ] {
        let err = f
            .certs
            .sign_csr(
                f.org_id,
                IssuingScope::Organization,
                f.request(csr.into()),
                None,
                &[],
                &Default::default(),
            )
            .await
            .unwrap_err();
        let message = validation_message(&err);
        assert!(
            message.contains("certificate signing request"),
            "the message must name the request ({what}): {message}"
        );
    }
}

#[tokio::test]
async fn a_csr_whose_signature_does_not_verify_is_refused() {
    // The whole point of the endpoint. Without this check a caller could have a
    // certificate minted over somebody else's public key.
    let f = fixture().await;

    let mut csr = plain_csr("impostor");
    // Corrupt the signature by flipping a character deep inside the base64
    // body, which leaves the PEM framing and the DER structure intact.
    let body_start = csr.find('\n').expect("a PEM has line breaks") + 40;
    let victim = csr.as_bytes()[body_start];
    let replacement = if victim == b'A' { b'B' } else { b'A' };
    unsafe { csr.as_bytes_mut()[body_start] = replacement };

    let err = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(csr),
            None,
            &[],
            &Default::default(),
        )
        .await
        .unwrap_err();
    let message = validation_message(&err);
    assert!(
        message.contains("could not be parsed") || message.contains("does not verify"),
        "a request that does not prove possession must be refused: {message}"
    );
}

#[tokio::test]
async fn the_subject_is_the_csr_s_and_comes_from_nowhere_else() {
    // There is no `subject` field on the request type, so this is the only
    // place a name can come from — which is what keeps the row and the
    // certificate from disagreeing (T-194).
    //
    // A CSR carrying *no* common name is refused by `ca::inspect_csr`, and that
    // branch is not exercised here: rcgen substitutes the placeholder
    // "rcgen self signed cert" when asked to serialize a request with an empty
    // distinguished name, so a CN-less CSR cannot be built with the tools this
    // test has. An openssl-built one can be, and is refused; the check is one
    // line and reads its own condition.
    let f = fixture().await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("key");
    let params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    let csr = params
        .serialize_request(&key)
        .expect("csr")
        .pem()
        .expect("pem");

    let cert = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(csr),
            None,
            &[],
            &Default::default(),
        )
        .await
        .expect("rcgen's placeholder name is still a name");
    assert_eq!(
        cert.subject, "rcgen self signed cert",
        "whatever the CSR says is what the certificate and the row say"
    );
}

/// An Ed25519 CSR whose subject is exactly `attributes`, in order. A repeated
/// common name is spelt as a custom DN type (OID 2.5.4.3): rcgen keys a
/// distinguished name by type and would replace the first.
fn csr_with_subject(attributes: &[(rcgen::DnType, &str)]) -> String {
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

#[tokio::test]
async fn a_csr_with_two_common_names_is_refused_on_the_local_path_too() {
    // R110W1-02. The local path would sign only the first name, but the rule is
    // the same on every custodian: a CSR is not accepted here and refused where
    // a remote signer would have copied its whole subject.
    let f = fixture().await;
    let csr = csr_with_subject(&[
        (rcgen::DnType::CommonName, "device-001"),
        (rcgen::DnType::CustomDnType(vec![2, 5, 4, 3]), "second-name"),
    ]);
    let err = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(csr),
            None,
            &[],
            &Default::default(),
        )
        .await
        .expect_err("two common names are refused");
    assert!(validation_message(&err).contains("more than one common name"));
}

#[tokio::test]
async fn a_csr_attribute_that_is_not_printable_is_refused_on_the_local_path_too() {
    // R110W1-02: the value rules run on every attribute, not only the name.
    let f = fixture().await;
    for (what, value) in [
        ("a bidi override", "evil \u{202E}gnp.exe"),
        ("a newline", "line\nbreak"),
        ("an over-long value", &"x".repeat(65)),
    ] {
        let csr = csr_with_subject(&[
            (rcgen::DnType::CommonName, "device-001"),
            (rcgen::DnType::OrganizationalUnitName, value),
        ]);
        let err = f
            .certs
            .sign_csr(
                f.org_id,
                IssuingScope::Organization,
                f.request(csr),
                None,
                &[],
                &Default::default(),
            )
            .await
            .expect_err(what);
        let message = validation_message(&err);
        assert!(message.contains("subject attribute"), "{what}: {message}");
        assert!(
            !message.contains(value),
            "{what}: the value is not repeated"
        );
    }
}

#[tokio::test]
async fn an_ordinary_organisation_attribute_is_still_signed() {
    // The other side of the rule: `openssl req -subj /C=../O=../CN=..` is how
    // most CSRs are made, so an attribute that passes the value rules is not
    // refused. The local path keeps the country and the common name; an `O` that
    // is not the organization's is dropped (H-056).
    let f = fixture().await;
    let csr = csr_with_subject(&[
        (rcgen::DnType::CountryName, "GB"),
        (rcgen::DnType::OrganizationName, "Acme Corp"),
        (rcgen::DnType::CommonName, "device-001"),
    ]);
    let cert = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(csr),
            None,
            &[],
            &Default::default(),
        )
        .await
        .expect("a printable O and C are no reason to refuse a CSR");
    assert_eq!(cert.subject, "device-001");
    assert_eq!(
        support::subject_of(&cert.public_cert_pem),
        support::attributes(&[(support::C, "GB"), (support::CN, "device-001")])
    );
}

// ---------------------------------------------------------------------------
// Rule 2 — key policy (D-4, T-96)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_rsa_2048_csr_is_refused_rather_than_recorded_as_rsa_4096() {
    // T-96, and the reason the modulus check has to be explicit:
    // `parse_ca_certificate` maps *any* RSA OID onto `KeyAlgorithm::Rsa4096`,
    // deliberately, so an imported root of another size stays usable. Reusing
    // that mapping here would sign a 2048-bit key and write "Rsa4096" on the
    // row — a certificate weaker than every reader of that row believes.
    let f = fixture().await;

    let err = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(support::rsa_csr(2048, "too-small")),
            None,
            &[],
            &Default::default(),
        )
        .await
        .unwrap_err();
    let message = validation_message(&err);
    assert!(
        message.contains("2048") && message.contains("4096"),
        "the refusal must name both the modulus found and the floor: {message}"
    );
}

#[tokio::test]
async fn an_rsa_4096_csr_is_signed_and_recorded_as_rsa_4096() {
    let f = fixture().await;

    let cert = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(support::rsa_csr(4096, "big-enough")),
            None,
            &[],
            &Default::default(),
        )
        .await
        .expect("an RSA-4096 CSR is within policy");
    assert_eq!(cert.key_algorithm, KeyAlgorithm::Rsa4096);
    assert_eq!(cert.subject, "big-enough");
}

#[tokio::test]
async fn an_ecdsa_csr_is_refused_by_name() {
    // P-256 is a perfectly good key and AXIAM does not sign over it. The
    // refusal names what is accepted, so the operator's next attempt works.
    let f = fixture().await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "p256-device");
    let csr = params
        .serialize_request(&key)
        .expect("csr")
        .pem()
        .expect("pem");

    let err = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(csr),
            None,
            &[],
            &Default::default(),
        )
        .await
        .unwrap_err();
    let message = validation_message(&err);
    assert!(
        message.contains("Ed25519") && message.contains("RSA"),
        "the refusal must say what AXIAM does sign: {message}"
    );
}

// ---------------------------------------------------------------------------
// Rule 3 — extensions (D-3, D-5)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_csr_that_asked_to_be_a_ca_does_not_get_to_be_one() {
    // The leaf twin of `a_csr_that_asked_to_be_an_unconstrained_ca_does_not_get_to_be_one`.
    // Basic constraints are overwritten rather than refused: the in-process
    // path replaces the whole parameter set, and Vault ignores a CSR's basic
    // constraints outright, so there is no custodian on which asking could work.
    let f = fixture().await;

    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("key");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "ambitious-leaf");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let csr = params
        .serialize_request(&key)
        .expect("csr")
        .pem()
        .expect("pem");

    let cert = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(csr),
            None,
            &[],
            &Default::default(),
        )
        .await
        .expect("signed as a leaf");

    with_cert(&cert.public_cert_pem, |c| {
        assert!(
            !c.basic_constraints()
                .expect("readable")
                .map(|bc| bc.value.ca)
                .unwrap_or(false),
            "the request's own extensions must not decide its powers"
        );
        // S-7 changed what this asserted: before, "no key usage extension on
        // either path"; now, AXIAM's per-type profile and nothing the request
        // chose — a Service leaf over Ed25519 is digitalSignature + clientAuth.
        let ku = c.key_usage().expect("readable").expect("profile KU").value;
        assert!(ku.digital_signature() && !ku.key_cert_sign() && !ku.key_encipherment());
        let eku = c
            .extended_key_usage()
            .expect("readable")
            .expect("profile EKU")
            .value;
        assert!(eku.client_auth && !eku.server_auth);
    });
}

#[tokio::test]
async fn a_csr_requesting_a_subject_alt_name_is_refused_and_told_why() {
    // D-3. Silent stripping is what the intermediate path does for its
    // extensions, but a CA has no SANs and a caller cannot have meant them
    // there. A caller who put SANs in a *leaf* CSR meant them, and a
    // certificate issued without them and with nothing said fails where it is
    // deployed.
    let f = fixture().await;

    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("key");
    let mut params =
        rcgen::CertificateParams::new(vec!["service.example.com".to_string()]).expect("params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "service.example.com");
    let csr = params
        .serialize_request(&key)
        .expect("csr")
        .pem()
        .expect("pem");

    let err = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(csr),
            None,
            &[],
            &Default::default(),
        )
        .await
        .unwrap_err();
    let message = validation_message(&err);
    assert!(
        message.contains("subjectAltName"),
        "the refusal must name the extension: {message}"
    );
    assert!(
        message.contains("Remove the extension request"),
        "and say what to do about it: {message}"
    );
}

#[tokio::test]
async fn a_csr_requesting_key_usage_is_refused_because_vault_would_honour_it() {
    // The rule exists for a custodian this test does not run against, which is
    // exactly why it is enforced here rather than in the Vault branch: Vault's
    // `sign-verbatim` discards the `key_usage` request parameter when the CSR
    // carries the extension and issues what the CSR asked for. Refusing in the
    // shared inspection is what keeps one CSR from being accepted on a
    // database-custody deployment and refused on a Vault one, or worse, signed
    // differently by each.
    let f = fixture().await;

    for (label, usages) in [
        (
            "keyUsage",
            vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::CrlSign,
            ],
        ),
        (
            "digitalSignature",
            vec![rcgen::KeyUsagePurpose::DigitalSignature],
        ),
    ] {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("key");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "usage-requester");
        params.key_usages = usages;
        let csr = params
            .serialize_request(&key)
            .expect("csr")
            .pem()
            .expect("pem");

        let err = f
            .certs
            .sign_csr(
                f.org_id,
                IssuingScope::Organization,
                f.request(csr),
                None,
                &[],
                &Default::default(),
            )
            .await
            .unwrap_err();
        let message = validation_message(&err);
        assert!(
            message.contains("keyUsage"),
            "the refusal must name the extension ({label}): {message}"
        );
    }
}

#[tokio::test]
async fn a_csr_requesting_an_extended_key_usage_is_refused() {
    let f = fixture().await;

    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("key");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "eku-requester");
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let csr = params
        .serialize_request(&key)
        .expect("csr")
        .pem()
        .expect("pem");

    let err = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(csr),
            None,
            &[],
            &Default::default(),
        )
        .await
        .unwrap_err();
    assert!(validation_message(&err).contains("extendedKeyUsage"));
}

/// A CSR whose only extension request is `extension`, an arbitrary one.
fn csr_with_custom_extension(oid: &[u64], content: Vec<u8>) -> String {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("key");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "byok-device");
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(oid, content));
    params
        .serialize_request(&key)
        .expect("csr")
        .pem()
        .expect("pem")
}

#[tokio::test]
async fn a_csr_carrying_any_extension_outside_the_allow_list_is_refused() {
    // SB-21 / N7. `inspect_csr` used to refuse three named extensions and let
    // every other one through; under `vault_pki` custody `sign-verbatim` then
    // copies the CSR's extensions into the leaf, so a tenant admin could assert
    // their own CRL distribution point, OCSP/AIA URL or an identity-bearing
    // private OID. The local signer discards them, so the two custodians
    // disagreed about the same CSR. The rule is now an allow-list.
    let f = fixture().await;

    // DER of `SEQUENCE { SEQUENCE { OID 1.3.6.1.5.5.7.48.1, [6] "http://attacker.invalid/ocsp" } }`
    let uri = b"http://attacker.invalid/ocsp";
    let mut access_description = vec![0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];
    access_description.push(0x86);
    access_description.push(uri.len() as u8);
    access_description.extend_from_slice(uri);
    let mut inner = vec![0x30, access_description.len() as u8];
    inner.extend(access_description);
    let mut aia = vec![0x30, inner.len() as u8];
    aia.extend(inner);

    // `CRLDistributionPoints ::= SEQUENCE { DistributionPoint { [0] { [0] { [6] uri } } } }`
    // (rcgen refuses to put one in a CSR itself, so it is built by hand).
    let crl_uri = b"http://attacker.invalid/none.crl";
    let wrap = |tag: u8, body: Vec<u8>| -> Vec<u8> {
        let mut out = vec![tag, body.len() as u8];
        out.extend(body);
        out
    };
    let mut general_name = vec![0x86, crl_uri.len() as u8];
    general_name.extend_from_slice(crl_uri);
    let crldp = wrap(0x30, wrap(0x30, wrap(0xa0, wrap(0xa0, general_name))));

    let cases: Vec<(&str, String)> = vec![
        (
            "authorityInfoAccess (1.3.6.1.5.5.7.1.1)",
            csr_with_custom_extension(&[1, 3, 6, 1, 5, 5, 7, 1, 1], aia),
        ),
        (
            "AD SID private extension (1.3.6.1.4.1.311.25.2)",
            csr_with_custom_extension(&[1, 3, 6, 1, 4, 1, 311, 25, 2], vec![0x04, 0x01, 0x00]),
        ),
        (
            "unknown private OID",
            csr_with_custom_extension(&[1, 3, 6, 1, 4, 1, 99999, 1], vec![0x05, 0x00]),
        ),
        (
            "cRLDistributionPoints (2.5.29.31)",
            csr_with_custom_extension(&[2, 5, 29, 31], crldp),
        ),
    ];

    for (label, csr) in cases {
        let result = f
            .certs
            .sign_csr(
                f.org_id,
                IssuingScope::Organization,
                f.request(csr),
                None,
                &[],
                &Default::default(),
            )
            .await;
        let err = match result {
            Ok(cert) => panic!("{label}: a CSR carrying it was signed: {}", cert.id),
            Err(err) => err,
        };
        let message = validation_message(&err);
        assert!(
            message.contains("Remove the extension request"),
            "{label}: the refusal must say what to do: {message}"
        );
    }
}

/// A CSR for a fresh Ed25519 key whose only extension request is a
/// subjectKeyIdentifier, its value computed from the key's raw public key
/// bytes by `identifier`.
fn csr_with_subject_key_identifier(identifier: impl FnOnce(&[u8]) -> Vec<u8>) -> String {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("key");
    let id = identifier(key.public_key_raw());
    let mut content = vec![0x04, id.len() as u8];
    content.extend(id);
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "byok-device");
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[2, 5, 29, 14],
            content,
        ));
    params
        .serialize_request(&key)
        .expect("csr")
        .pem()
        .expect("pem")
}

/// Wave-5 review F3(a), maintainer decision: OpenSSL, Windows `certreq` and
/// most BYOK tools add a subjectKeyIdentifier to a CSR by default. It is
/// accepted when its value is the key's own identifier (RFC 5280 §4.2.1.2
/// method 1, SHA-1, or RFC 7093 method 1, SHA-256 truncated to 160 bits) — the
/// value either signer would compute, so a leaf never carries an identifier
/// the caller chose.
#[tokio::test]
async fn a_csr_carrying_the_keys_own_subject_key_identifier_is_signed() {
    let f = fixture().await;
    let sha1 = |raw: &[u8]| {
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, raw)
            .as_ref()
            .to_vec()
    };
    let sha256_160 = |raw: &[u8]| {
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, raw).as_ref()[..20].to_vec()
    };
    for (label, csr) in [
        ("SHA-1", csr_with_subject_key_identifier(sha1)),
        ("SHA-256/160", csr_with_subject_key_identifier(sha256_160)),
    ] {
        let signed = f
            .certs
            .sign_csr(
                f.org_id,
                IssuingScope::Organization,
                f.request(csr),
                None,
                &[],
                &Default::default(),
            )
            .await;
        assert!(
            signed.is_ok(),
            "{label}: a CSR carrying the key's own SKI must be signed: {signed:?}"
        );
    }
}

/// An SKI whose value is not the key's identifier is the caller choosing an
/// identifier for a certificate AXIAM signs; it is refused like any other
/// extension. So are the Microsoft certificate template extensions
/// `certreq` adds, which only an AD CS issuer interprets.
#[tokio::test]
async fn a_foreign_subject_key_identifier_and_template_extensions_are_refused() {
    let f = fixture().await;
    let cases: Vec<(&str, String)> = vec![
        (
            "an SKI that is not the key's",
            csr_with_subject_key_identifier(|_| vec![0x42; 20]),
        ),
        (
            "certificateTemplate (1.3.6.1.4.1.311.21.7)",
            csr_with_custom_extension(
                &[1, 3, 6, 1, 4, 1, 311, 21, 7],
                vec![0x30, 0x03, 0x02, 0x01, 0x64],
            ),
        ),
        (
            "enrollCerttypeExtension (1.3.6.1.4.1.311.20.2)",
            csr_with_custom_extension(
                &[1, 3, 6, 1, 4, 1, 311, 20, 2],
                vec![0x1e, 0x08, 0x00, 0x55, 0x00, 0x73, 0x00, 0x65, 0x00, 0x72],
            ),
        ),
    ];
    for (label, csr) in cases {
        let result = f
            .certs
            .sign_csr(
                f.org_id,
                IssuingScope::Organization,
                f.request(csr),
                None,
                &[],
                &Default::default(),
            )
            .await;
        let err = match result {
            Ok(cert) => panic!("{label}: a CSR carrying it was signed: {}", cert.id),
            Err(err) => err,
        };
        assert!(
            validation_message(&err).contains("Remove the extension request"),
            "{label}: {err:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Rule 4 — tenant and issuer scope (T-98)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_ca_in_another_organization_is_not_found() {
    let f = fixture().await;

    let err = f
        .certs
        .sign_csr(
            Uuid::new_v4(),
            IssuingScope::Organization,
            f.request(plain_csr("cross-org")),
            None,
            &[],
            &Default::default(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, AxiamError::NotFound { .. }),
        "a CA belonging to another organization must be invisible, not merely \
         refused — got {err:?}"
    );
}

#[tokio::test]
async fn a_revoked_ca_cannot_sign() {
    let f = fixture().await;
    f.ca_repo.revoke(f.org_id, f.ca_id).await.expect("revoked");

    let err = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(plain_csr("after-revocation")),
            None,
            &[],
            &Default::default(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&err, AxiamError::Certificate(m) if m.contains("not active")),
        "got {err:?}"
    );
}

#[tokio::test]
async fn an_expired_ca_cannot_sign() {
    let f = fixture().await;
    // A CA row whose window has already closed. Stored directly: the generation
    // path will not produce one, which is the point.
    let expired_id = Uuid::new_v4();
    let expired = f
        .ca_repo
        .create(StoreCaCertificate {
            id: expired_id,
            organization_id: f.org_id,
            tenant_id: None,
            parent_ca_id: None,
            subject: "Expired CA".into(),
            public_cert_pem: "-----BEGIN CERTIFICATE-----\nplaceholder\n-----END CERTIFICATE-----"
                .into(),
            chain_pem: None,
            fingerprint: "0".repeat(64),
            key_algorithm: KeyAlgorithm::Ed25519,
            not_before: Utc::now() - Duration::days(400),
            not_after: Utc::now() - Duration::days(1),
            encrypted_private_key: None,
            key_custody: axiam_core::ca_keys::CaKeyCustody::Database,
            key_locator: None,
        })
        .await
        .expect("stored");

    let mut request = f.request(plain_csr("after-expiry"));
    request.issuer_ca_id = expired.id;
    let err = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            request,
            None,
            &[],
            &Default::default(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&err, AxiamError::Certificate(m) if m.contains("expired or not yet valid")),
        "got {err:?}"
    );
}

#[tokio::test]
async fn an_imported_ca_with_no_key_cannot_sign() {
    // `External` custody: AXIAM holds the certificate as a trust anchor and has
    // no key to issue with. `store_for` gives this refusal for free, which is
    // why the CSR path gets it without stating it.
    let f = fixture().await;
    let external_id = Uuid::new_v4();
    let external = f
        .ca_repo
        .create(StoreCaCertificate {
            id: external_id,
            organization_id: f.org_id,
            tenant_id: None,
            parent_ca_id: None,
            subject: "Imported Anchor".into(),
            public_cert_pem: "-----BEGIN CERTIFICATE-----\nplaceholder\n-----END CERTIFICATE-----"
                .into(),
            chain_pem: None,
            fingerprint: "1".repeat(64),
            key_algorithm: KeyAlgorithm::Ed25519,
            not_before: Utc::now() - Duration::days(1),
            not_after: Utc::now() + Duration::days(365),
            encrypted_private_key: None,
            key_custody: axiam_core::ca_keys::CaKeyCustody::External,
            key_locator: None,
        })
        .await
        .expect("stored");

    let mut request = f.request(plain_csr("no-key-to-sign-with"));
    request.issuer_ca_id = external.id;
    assert!(
        f.certs
            .sign_csr(
                f.org_id,
                IssuingScope::Organization,
                request,
                None,
                &[],
                &Default::default()
            )
            .await
            .is_err()
    );
}

// ---------------------------------------------------------------------------
// Rule 5 — validity
// ---------------------------------------------------------------------------

#[tokio::test]
async fn validity_is_capped_the_same_way_generation_is() {
    let f = fixture().await;

    for (days, tenant_cap, what) in [
        (0u32, None, "zero days"),
        (900, None, "beyond the 825-day hard cap"),
        (60, Some(30u32), "beyond the tenant's own cap"),
    ] {
        let mut request = f.request(plain_csr("validity-check"));
        request.validity_days = days;
        let err = f
            .certs
            .sign_csr(
                f.org_id,
                IssuingScope::Organization,
                request,
                tenant_cap,
                &[],
                &Default::default(),
            )
            .await
            .unwrap_err();
        let message = validation_message(&err);
        assert!(
            message.contains("validity_days"),
            "{what} must be refused by name: {message}"
        );
    }
}

#[tokio::test]
async fn a_certificate_may_not_outlive_its_issuer_and_is_told_what_it_can_have() {
    let f = fixture().await;
    // A CA with a fortnight left. The refusal quotes the real number rather
    // than silently truncating, so a renewal calendar is not built on a date
    // the certificate does not carry.
    let short_id = Uuid::new_v4();
    let short = f
        .ca_repo
        .create(StoreCaCertificate {
            id: short_id,
            organization_id: f.org_id,
            tenant_id: None,
            parent_ca_id: None,
            subject: "Nearly Expired CA".into(),
            public_cert_pem: "-----BEGIN CERTIFICATE-----\nplaceholder\n-----END CERTIFICATE-----"
                .into(),
            chain_pem: None,
            fingerprint: "2".repeat(64),
            key_algorithm: KeyAlgorithm::Ed25519,
            not_before: Utc::now() - Duration::days(1),
            not_after: Utc::now() + Duration::days(14),
            encrypted_private_key: None,
            key_custody: axiam_core::ca_keys::CaKeyCustody::Database,
            key_locator: None,
        })
        .await
        .expect("stored");

    let mut request = f.request(plain_csr("too-long"));
    request.issuer_ca_id = short.id;
    request.validity_days = 90;
    let err = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            request,
            None,
            &[],
            &Default::default(),
        )
        .await
        .unwrap_err();
    let message = validation_message(&err);
    assert!(
        message.contains("cannot outlive its issuer") && message.contains("13 day"),
        "the refusal must name the number the CA can actually grant: {message}"
    );
}

// ---------------------------------------------------------------------------
// Rule 7 — the row says what the certificate says
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_row_and_the_certificate_agree_and_the_certificate_is_retrievable() {
    let f = fixture().await;

    let cert = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(plain_csr("round-trip")),
            None,
            &[],
            &Default::default(),
        )
        .await
        .expect("signed");

    let fetched = f
        .certs
        .get(f.tenant_id, cert.id)
        .await
        .expect("the certificate is readable afterwards");
    assert_eq!(fetched.fingerprint, cert.fingerprint);
    assert_eq!(fetched.subject, "round-trip");

    // The fingerprint is over the DER of the certificate that was produced, so
    // a lookup by fingerprint — which is how mTLS finds a certificate — hits.
    let by_fingerprint = f
        .certs
        .get_by_fingerprint(f.tenant_id, &cert.fingerprint)
        .await
        .expect("findable by fingerprint");
    assert_eq!(by_fingerprint.id, cert.id);

    with_cert(&cert.public_cert_pem, |c| {
        let cn = c
            .subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .expect("a common name");
        assert_eq!(cn, fetched.subject, "T-194: the row cannot disagree");
    });
}

#[tokio::test]
async fn metadata_is_stored_as_given_and_defaults_to_an_empty_object() {
    let f = fixture().await;

    let mut request = f.request(plain_csr("with-metadata"));
    request.metadata = Some(serde_json::json!({ "device_serial": "SN-42" }));
    let cert = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            request,
            None,
            &[],
            &Default::default(),
        )
        .await
        .expect("signed");
    assert_eq!(cert.metadata["device_serial"], "SN-42");

    let bare = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(plain_csr("no-metadata")),
            None,
            &[],
            &Default::default(),
        )
        .await
        .expect("signed");
    assert_eq!(bare.metadata, serde_json::json!({}));
}

// ---------------------------------------------------------------------------
// Rule 4b — the issuing CA belongs to the tenant being acted on (DF-017/DF-025)
// ---------------------------------------------------------------------------

/// A tenant signing CA beneath the fixture's organization CA, for `tenant`.
async fn tenant_signing_ca(f: &Fixture, tenant: Uuid) -> Uuid {
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    CaService::new(f.ca_repo.clone(), pki_config(), sem, custodians())
        .generate_intermediate(CreateIntermediateCa {
            organization_id: f.org_id,
            tenant_id: tenant,
            parent_ca_id: f.ca_id,
            subject: "Tenant Signing CA".into(),
            key_algorithm: KeyAlgorithm::Ed25519,
            validity_days: 365,
        })
        .await
        .expect("tenant signing CA")
        .certificate
        .id
}

#[tokio::test]
async fn a_tenant_signing_ca_of_another_tenant_is_not_found() {
    let f = fixture().await;
    let theirs = tenant_signing_ca(&f, Uuid::new_v4()).await;

    let mut request = f.request(plain_csr("poaching"));
    request.issuer_ca_id = theirs;

    let err = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Tenant,
            request,
            None,
            &[],
            &Default::default(),
        )
        .await
        .unwrap_err();

    assert!(
        matches!(err, AxiamError::NotFound { .. }),
        "another tenant's signing CA must be invisible — not refused with a \
         reason that says it exists, is revoked or has expired — got {err:?}"
    );
}

#[tokio::test]
async fn a_tenant_may_sign_under_its_own_signing_ca() {
    let f = fixture().await;
    let mine = tenant_signing_ca(&f, f.tenant_id).await;

    let mut request = f.request(plain_csr("my-own-ca"));
    request.issuer_ca_id = mine;

    let cert = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Tenant,
            request,
            None,
            &[],
            &Default::default(),
        )
        .await
        .expect("a tenant signs under the CA that signs for it");

    assert_eq!(cert.tenant_id, f.tenant_id);
    assert_eq!(cert.issuer_ca_id, mine);
}

#[tokio::test]
async fn an_organization_ca_is_not_usable_by_a_tenant_principal() {
    let f = fixture().await;

    // The fixture's CA is organization-level: `tenant_id` is `None`, which is
    // the trust anchor the tenant tier exists to keep leaves away from.
    let err = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Tenant,
            f.request(plain_csr("under-the-anchor")),
            None,
            &[],
            &Default::default(),
        )
        .await
        .unwrap_err();

    assert!(matches!(err, AxiamError::NotFound { .. }), "got {err:?}");
}

/// The I4 twin: the call that was always meant to work still does, byte for
/// byte — every other test in this file is the same assertion made in passing.
#[tokio::test]
async fn an_organization_level_principal_may_still_issue_under_the_org_ca() {
    let f = fixture().await;

    let cert = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(plain_csr("organization-issued")),
            None,
            &[],
            &Default::default(),
        )
        .await
        .expect("an organization principal issues under the organization CA");

    assert_eq!(cert.issuer_ca_id, f.ca_id);
}

/// The refusal is made before the CA's own state is read, so a caller outside
/// the tenant cannot learn that a CA is revoked by watching the answer change.
#[tokio::test]
async fn a_foreign_ca_is_not_found_even_when_it_is_revoked() {
    let f = fixture().await;
    let theirs = tenant_signing_ca(&f, Uuid::new_v4()).await;
    f.ca_repo.revoke(f.org_id, theirs).await.expect("revoked");

    let mut request = f.request(plain_csr("state-probe"));
    request.issuer_ca_id = theirs;

    let err = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Tenant,
            request,
            None,
            &[],
            &Default::default(),
        )
        .await
        .unwrap_err();

    assert!(
        matches!(err, AxiamError::NotFound { .. }),
        "the scope refusal must come first, so that 'not active' never leaks \
         to a caller who may not see the CA at all — got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// S-7 (DF-001) — the sign-csr twins of cert_test.rs's Server tests
// ---------------------------------------------------------------------------

fn lakeside() -> Vec<String> {
    vec![".lakeside.internal".into(), "10.0.0.0/8".into()]
}

impl Fixture {
    fn server_request(
        &self,
        ca: Uuid,
        csr_pem: String,
        sans: Vec<SubjectAltName>,
    ) -> SignCertificateCsr {
        SignCertificateCsr {
            issuer_ca_id: ca,
            cert_type: CertificateType::Server,
            subject_alt_names: sans,
            ..self.request(csr_pem)
        }
    }
}

#[tokio::test]
async fn a_server_leaf_carries_the_requested_sans() {
    let f = fixture().await;
    let ca = tenant_signing_ca(&f, f.tenant_id).await;
    let cert = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Tenant,
            f.server_request(
                ca,
                support::rsa_csr(4096, "api.lakeside.internal"),
                vec![
                    SubjectAltName::Dns("api.lakeside.internal".into()),
                    SubjectAltName::Ip("10.0.0.5".into()),
                ],
            ),
            None,
            &lakeside(),
            &Default::default(),
        )
        .await
        .expect("an allow-listed Server CSR is signed");
    assert_eq!(cert.cert_type, CertificateType::Server);

    with_cert(&cert.public_cert_pem, |c| {
        let san = c.subject_alternative_name().unwrap().expect("SAN").value;
        let rendered: Vec<String> = san.general_names.iter().map(|n| format!("{n}")).collect();
        assert_eq!(rendered.len(), 2, "{rendered:?}");
        assert!(
            rendered[0].contains("api.lakeside.internal"),
            "{rendered:?}"
        );
        let eku = c.extended_key_usage().unwrap().expect("EKU").value;
        assert!(eku.server_auth && !eku.client_auth);
        // RSA: keyEncipherment joins digitalSignature (e).
        let ku = c.key_usage().unwrap().expect("KU").value;
        assert!(ku.digital_signature() && ku.key_encipherment());
    });
}

#[tokio::test]
async fn a_san_outside_the_allow_list_is_refused() {
    let f = fixture().await;
    let ca = tenant_signing_ca(&f, f.tenant_id).await;
    for (cn, san) in [
        (
            "api.lakeside.internal",
            SubjectAltName::Dns("login.example.com".into()),
        ),
        (
            "api.lakeside.internal",
            SubjectAltName::Dns("API.LAKESIDE.INTERNAL.".into()),
        ),
        (
            "api.lakeside.internal",
            SubjectAltName::Ip("11.0.0.1".into()),
        ),
        // The CSR's own common name is fenced too.
        (
            "login.example.com",
            SubjectAltName::Dns("api.lakeside.internal".into()),
        ),
    ] {
        let err = f
            .certs
            .sign_csr(
                f.org_id,
                IssuingScope::Tenant,
                f.server_request(ca, plain_csr(cn), vec![san.clone()]),
                None,
                &lakeside(),
                &Default::default(),
            )
            .await
            .expect_err("off the list");
        let _ = validation_message(&err);
    }
}

/// The I1 on this path, with its I4 twin.
#[tokio::test]
async fn a_server_leaf_is_refused_while_the_allow_list_is_empty() {
    let f = fixture().await;
    let ca = tenant_signing_ca(&f, f.tenant_id).await;
    let err = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Tenant,
            f.server_request(
                ca,
                plain_csr("api.lakeside.internal"),
                vec![SubjectAltName::Dns("api.lakeside.internal".into())],
            ),
            None,
            &[],
            &Default::default(),
        )
        .await
        .unwrap_err();
    assert!(validation_message(&err).contains("server_cert_allowed_names"));

    let mut service = f.request(plain_csr("svc-7"));
    service.issuer_ca_id = ca;
    let cert = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Tenant,
            service,
            None,
            &[],
            &Default::default(),
        )
        .await
        .expect("I1: a pre-S-7 request is unchanged");
    with_cert(&cert.public_cert_pem, |c| {
        assert!(c.subject_alternative_name().unwrap().is_none());
        assert!(c.extended_key_usage().unwrap().unwrap().value.client_auth);
    });
}

/// (d): the CSR's own subjectAltName stays refused, even when it asks for
/// exactly the names the request states and the list admits. Only the
/// explicit field reaches the leaf.
#[tokio::test]
async fn a_csr_carrying_a_san_stays_refused_for_a_server_request() {
    let f = fixture().await;
    let ca = tenant_signing_ca(&f, f.tenant_id).await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params =
        rcgen::CertificateParams::new(vec!["api.lakeside.internal".to_string()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "api.lakeside.internal");
    let csr = params.serialize_request(&key).unwrap().pem().unwrap();

    let err = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Tenant,
            f.server_request(
                ca,
                csr,
                vec![SubjectAltName::Dns("api.lakeside.internal".into())],
            ),
            None,
            &lakeside(),
            &Default::default(),
        )
        .await
        .unwrap_err();
    assert!(validation_message(&err).contains("subjectAltName"));
}

// ---------------------------------------------------------------------------
// H-056: which subject attributes of a CSR reach the certificate
// ---------------------------------------------------------------------------

#[tokio::test]
async fn h056_local_signing_keeps_the_country_and_drops_a_foreign_o_and_ou() {
    let f = fixture().await;
    let csr = support::csr_with_names(&[
        (rcgen::DnType::CountryName, "IT"),
        (rcgen::DnType::OrganizationName, "system:masters"),
        (rcgen::DnType::OrganizationalUnitName, "admins"),
        (rcgen::DnType::LocalityName, "Rome"),
        (rcgen::DnType::CommonName, "device-001"),
    ]);

    let cert = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(csr),
            None,
            &[],
            &Default::default(),
        )
        .await
        .expect("signed");

    assert_eq!(
        support::subject_of(&cert.public_cert_pem),
        support::attributes(&[(support::C, "IT"), (support::CN, "device-001")])
    );
}

fn acme_names() -> axiam_pki::SubjectNames {
    axiam_pki::SubjectNames {
        organization: Some("Acme Corp".into()),
        tenant: Some("Factory".into()),
    }
}

#[tokio::test]
async fn h056_the_organizations_o_and_the_tenants_ou_are_kept() {
    let f = fixture().await;
    let csr = support::csr_with_names(&[
        (rcgen::DnType::CommonName, "device-001"),
        (rcgen::DnType::OrganizationalUnitName, "Factory"),
        (rcgen::DnType::OrganizationName, "Acme Corp"),
        (rcgen::DnType::CountryName, "IT"),
    ]);

    let cert = f
        .certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(csr),
            None,
            &[],
            &acme_names(),
        )
        .await
        .expect("signed");

    assert_eq!(
        support::subject_of(&cert.public_cert_pem),
        support::attributes(&[
            (support::C, "IT"),
            (support::O, "Acme Corp"),
            (support::OU, "Factory"),
            (support::CN, "device-001"),
        ])
    );
    assert_eq!(cert.subject, "device-001");
}

/// Exact comparison, and every value of a repeated attribute must match.
#[tokio::test]
async fn h056_a_near_match_or_a_second_value_drops_the_attribute() {
    let f = fixture().await;
    // rcgen keys a name by type, so a second `O` is spelt by its OID.
    let second_o = rcgen::DnType::CustomDnType(vec![2, 5, 4, 10]);
    for names in [
        vec![(rcgen::DnType::OrganizationName, "acme corp")],
        vec![(rcgen::DnType::OrganizationName, "Acme Corp ")],
        vec![(rcgen::DnType::OrganizationName, "Factory")],
        vec![
            (rcgen::DnType::OrganizationName, "Acme Corp"),
            (second_o.clone(), "system:masters"),
        ],
    ] {
        let mut subject = names.clone();
        subject.push((rcgen::DnType::CommonName, "device-001"));
        let cert = f
            .certs
            .sign_csr(
                f.org_id,
                IssuingScope::Organization,
                f.request(support::csr_with_names(&subject)),
                None,
                &[],
                &acme_names(),
            )
            .await;
        // Some spellings are refused outright by the value rules.
        let Ok(cert) = cert else {
            assert_eq!(subject[0].1, "Acme Corp ", "{names:?}");
            continue;
        };
        assert_eq!(
            support::subject_of(&cert.public_cert_pem),
            support::attributes(&[(support::CN, "device-001")]),
            "{names:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// S1 gate B F1 / F2: a CSR's subject cannot be read as another one
// ---------------------------------------------------------------------------

async fn sign_locally(
    subject: &[(rcgen::DnType, &str)],
    names: &axiam_pki::SubjectNames,
) -> axiam_core::error::AxiamResult<axiam_core::models::certificate::Certificate> {
    let f = fixture().await;
    f.certs
        .sign_csr(
            f.org_id,
            IssuingScope::Organization,
            f.request(support::csr_with_names(subject)),
            None,
            &[],
            names,
        )
        .await
}

/// `gw,O=Partner,C=IT` as one common name renders like three attributes. The
/// rule is the one the API's own `subject` field has.
#[tokio::test]
async fn a_csr_common_name_that_reads_as_a_distinguished_name_is_refused() {
    for cn in ["gw,O=Partner,C=IT", "gw + O=Partner", "O=Partner", "CN=gw"] {
        let err = sign_locally(&[(rcgen::DnType::CommonName, cn)], &Default::default())
            .await
            .expect_err(cn);
        assert!(validation_message(&err).contains("common name"), "{cn}");
    }
    // A comma alone separates nothing.
    let cert = sign_locally(
        &[(rcgen::DnType::CommonName, "Acme, Inc gateway")],
        &Default::default(),
    )
    .await
    .expect("signed");
    assert_eq!(cert.subject, "Acme, Inc gateway");
}

/// Signed by AXIAM, a `C` that is not one two-letter code is dropped, like a
/// foreign `O`.
#[tokio::test]
async fn a_csr_country_that_is_not_two_capital_letters_is_dropped_locally() {
    let second_c = rcgen::DnType::CustomDnType(vec![2, 5, 4, 6]);
    for countries in [
        vec![(rcgen::DnType::CountryName, "IT, O=Partner")],
        vec![(rcgen::DnType::CountryName, "it")],
        vec![(rcgen::DnType::CountryName, "ITA")],
        vec![(rcgen::DnType::CountryName, "IT"), (second_c, "GB")],
    ] {
        let mut subject = countries.clone();
        subject.push((rcgen::DnType::CommonName, "gw"));
        let cert = sign_locally(&subject, &Default::default())
            .await
            .expect("signed");
        assert_eq!(
            support::subject_of(&cert.public_cert_pem),
            support::attributes(&[(support::CN, "gw")]),
            "{countries:?}"
        );
    }
}

/// `system:` names are never certified, not even when the organization or the
/// tenant is called that.
#[tokio::test]
async fn a_system_name_is_never_certified_locally() {
    for name in ["system:masters", "System:Masters", "SYSTEM:"] {
        let cert = sign_locally(
            &[
                (rcgen::DnType::OrganizationName, name),
                (rcgen::DnType::OrganizationalUnitName, name),
                (rcgen::DnType::CommonName, "device-001"),
            ],
            &axiam_pki::SubjectNames {
                organization: Some(name.into()),
                tenant: Some(name.into()),
            },
        )
        .await
        .expect("signed");
        assert_eq!(
            support::subject_of(&cert.public_cert_pem),
            support::attributes(&[(support::CN, "device-001")]),
            "{name}"
        );
    }
}

/// AXIAM drops, when it signs itself, what it refuses under Vault.
#[tokio::test]
async fn an_unverifiable_identity_attribute_is_still_dropped_locally() {
    let cert = sign_locally(
        &[
            (
                rcgen::DnType::CustomDnType(vec![2, 5, 4, 5]),
                "SN-of-somebody-else",
            ),
            (rcgen::DnType::LocalityName, "a=b"),
            (rcgen::DnType::CommonName, "device-001"),
        ],
        &Default::default(),
    )
    .await
    .expect("signed");
    assert_eq!(
        support::subject_of(&cert.public_cert_pem),
        support::attributes(&[(support::CN, "device-001")])
    );
}

/// S2 review A, Q6: a name with `=` in it reads as several attributes. An
/// organization or a tenant may be called that; the name is not certified.
#[tokio::test]
async fn an_organization_or_tenant_name_with_an_equals_sign_is_not_certified() {
    let name = "Acme,O=Partner";
    let cert = sign_locally(
        &[
            (rcgen::DnType::OrganizationName, name),
            (rcgen::DnType::OrganizationalUnitName, name),
            (rcgen::DnType::CommonName, "device-001"),
        ],
        &axiam_pki::SubjectNames {
            organization: Some(name.into()),
            tenant: Some(name.into()),
        },
    )
    .await
    .expect("signed");
    assert_eq!(
        support::subject_of(&cert.public_cert_pem),
        support::attributes(&[(support::CN, "device-001")])
    );
}

/// S2-R4: Kubernetes takes a certificate's common name for the user name and
/// gives names that start with `system:` rights of their own.
#[tokio::test]
async fn a_system_common_name_is_refused_by_default() {
    for cn in ["system:kube-controller-manager", "System:admin", "SYSTEM:"] {
        let err = sign_locally(&[(rcgen::DnType::CommonName, cn)], &Default::default())
            .await
            .expect_err(cn);
        assert!(
            validation_message(&err).contains("system:"),
            "{cn}: {err:?}"
        );
    }
    // Only the prefix is reserved.
    for cn in ["system-7", "eco-system:7"] {
        sign_locally(&[(rcgen::DnType::CommonName, cn)], &Default::default())
            .await
            .expect(cn);
    }
}
