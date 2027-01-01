//! CA generation, import, issuance and revocation against Vault's PKI engine,
//! and a revoked leaf's revocation forwarded to Vault (T-470).
//!
//! Every test here drives the real [`CaService`] and [`CertService`] against a
//! real SurrealDB and an HTTP server standing in for Vault, because the thing
//! worth proving is the sequence rather than any one call: a root is generated,
//! an intermediate is generated and signed by it, the signed certificate goes
//! back to the mount holding its key, and only then does a CA row exist. A unit
//! test of any single step passes while the sequence is wrong.

#[allow(dead_code)] // only the CSR builder is used here
mod support;

use axiam_core::ca_keys::{CaKeyCustody, CaKeyRef, CaKeyStore, KeyPurpose};
use axiam_core::error::AxiamError;
use axiam_core::models::certificate::{
    CertificateStatus, CertificateType, CreateCaCertificate, CreateCertificate,
    ImportCaCertificate, KeyAlgorithm, SubjectAltName,
};
use axiam_core::repository::CertificateRepository;
use axiam_db::repository::{SurrealCaCertificateRepository, SurrealCertificateRepository};
use axiam_pki::ca::{CaService, PkiConfig};
use axiam_pki::cert::CUSTODIAN_REVOKE_ATTEMPTS;
use axiam_pki::vault_forward;
use axiam_pki::{
    CaKeyCustodians, CertService, CustodianRevocation, IssuingScope, VaultPkiCaKeyStore,
    VaultPkiConfig, VaultPkiLocator,
};
use axiam_test_support::MockServer;
use chrono::{Duration, Utc};
use rcgen::{CertificateParams, DnType, IsCa, Issuer, KeyPair};
use serde_json::json;
use std::sync::Arc;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, Request, Respond, ResponseTemplate};

const TOKEN: &str = "hvs.test-only-not-a-real-token"; // gitleaks:allow

// ---------------------------------------------------------------------------
// fixtures
// ---------------------------------------------------------------------------

type TestDb = surrealdb::engine::local::Db;

async fn setup_db() -> Surreal<TestDb> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

/// A CA certificate, self-signed or signed by `issuer`. Stands in for what
/// Vault's PKI engine would have produced.
fn ca_pair(cn: &str, issuer: Option<&(String, String)>) -> (String, String) {
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, cn);
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(3650);

    let cert = match issuer {
        None => params.self_signed(&key).unwrap(),
        Some((issuer_key_pem, issuer_cert_pem)) => {
            let signer = Issuer::from_ca_cert_pem(
                issuer_cert_pem,
                KeyPair::from_pem(issuer_key_pem).unwrap(),
            )
            .unwrap();
            params.signed_by(&key, &signer).unwrap()
        }
    };
    (key.serialize_pem(), cert.pem())
}

fn custodians(server: &MockServer) -> Arc<CaKeyCustodians> {
    let store = VaultPkiCaKeyStore::new(VaultPkiConfig {
        address: server.uri(),
        token: TOKEN.into(),
        root_mount: "pki".into(),
        int_mount: "pki_int".into(),
        ca_cert_path: None,
    })
    .expect("no trust anchor configured, so the client builds");
    Arc::new(
        CaKeyCustodians::new(None, None, Some(store), Some(CaKeyCustody::VaultPki))
            .expect("vault_pki is configured, so it may be the default"),
    )
}

fn ca_service(
    db: Surreal<TestDb>,
    server: &MockServer,
) -> CaService<SurrealCaCertificateRepository<TestDb>> {
    CaService::new(
        SurrealCaCertificateRepository::new(db),
        PkiConfig::default(),
        Arc::new(tokio::sync::Semaphore::new(4)),
        custodians(server),
    )
}

/// The four calls a generation makes, wired to return `root` and `int`.
async fn mock_generation(server: &MockServer, root: &(String, String), int: &(String, String)) {
    Mock::given(method("POST"))
        .and(path("/v1/pki/root/generate/internal"))
        .and(header("X-Vault-Token", TOKEN))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "certificate": root.1,
                "issuer_id": "root-issuer-id",
                "key_id": "root-key-id",
            }
        })))
        .expect(1)
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/pki_int/intermediate/generate/internal"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "csr": "-----BEGIN CERTIFICATE REQUEST-----\nfake\n-----END CERTIFICATE REQUEST-----\n", "key_id": "int-key-id" }
        })))
        .expect(1)
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/pki/issuer/root-issuer-id/sign-intermediate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "certificate": int.1, "ca_chain": [root.1] }
        })))
        .expect(1)
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/pki_int/intermediate/set-signed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "imported_issuers": ["int-issuer-id"], "imported_keys": [] }
        })))
        .expect(1)
        .mount(server)
        .await;
}

fn create_ca(subject: &str, org: Uuid) -> CreateCaCertificate {
    CreateCaCertificate {
        organization_id: org,
        subject: subject.into(),
        key_algorithm: KeyAlgorithm::Ed25519,
        validity_days: 3650,
        intermediate_subject: None,
        intermediate_validity_days: None,
        issue_from_root: false,
    }
}

// ---------------------------------------------------------------------------
// generation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn generating_a_ca_walks_the_root_then_intermediate_sequence() {
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    mock_generation(&server, &root, &int).await;

    let org = Uuid::new_v4();
    let generated = ca_service(setup_db().await, &server)
        .generate(create_ca("Acme Root", org))
        .await
        .expect("generation must succeed");

    // Every mock above is `.expect(1)`, so reaching here having skipped a step
    // — or repeated one — fails when the server drops.
    assert_eq!(
        generated.certificate.key_custody,
        CaKeyCustody::VaultPki,
        "the row must record where the key actually is"
    );
    assert!(
        generated.private_key_pem.is_none(),
        "there is no key to return: it was generated inside Vault"
    );

    // The CA that signs is the *intermediate*, not the root above it.
    assert_eq!(generated.certificate.subject, "Acme Intermediate");
    assert_eq!(generated.certificate.public_cert_pem.trim(), int.1.trim());

    // And the root's certificate is kept, because `root/generate/internal`
    // returns it exactly once and nothing outside Vault sees it again.
    let chain = generated
        .certificate
        .chain_pem
        .as_deref()
        .expect("a chain, or nothing can validate a leaf");
    assert_eq!(chain.trim(), root.1.trim());
}

/// #666 — the default intermediate subject (the subject plus " Intermediate
/// Authority") is the one name AXIAM composes itself; a subject that passes the
/// 64-character bound alone but not with the suffix is refused as a `400`
/// before the custodian is asked for anything.
#[tokio::test]
async fn a_subject_too_long_for_the_default_intermediate_name_never_reaches_vault() {
    let server = MockServer::start().await;
    // A mock that fails the test if it is ever called, whatever the path.
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let subject = "A".repeat(57);
    assert!(
        subject.chars().count() <= 64,
        "the subject alone is in bounds"
    );
    let err = ca_service(setup_db().await, &server)
        .generate(create_ca(&subject, Uuid::new_v4()))
        .await
        .expect_err("the derived intermediate name would be 80 characters");

    let AxiamError::Validation { message } = &err else {
        panic!("expected a validation refusal, got another error");
    };
    assert!(message.contains("intermediate_subject"), "{message}");
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "no request may reach Vault"
    );
}

#[tokio::test]
async fn the_locator_addresses_both_tiers_by_the_ids_vault_minted() {
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    mock_generation(&server, &root, &int).await;

    let generated = ca_service(setup_db().await, &server)
        .generate(create_ca("Acme Root", Uuid::new_v4()))
        .await
        .unwrap();

    let locator = VaultPkiLocator::parse(
        generated
            .certificate
            .key_locator
            .as_deref()
            .expect("a referenced key has a locator"),
    )
    .expect("the locator must be one this custodian can read back");

    assert_eq!(locator.issuing.mount, "pki_int");
    assert_eq!(locator.issuing.issuer, "int-issuer-id");
    // The key id comes from `intermediate/generate/internal`, not from
    // `set-signed`, which imports no key and would report none.
    assert_eq!(locator.issuing.key, "int-key-id");

    let root_ref = locator
        .root
        .expect("the root must be recorded to be revocable");
    assert_eq!(root_ref.mount, "pki");
    assert_eq!(root_ref.issuer, "root-issuer-id");
}

#[tokio::test]
async fn issue_from_root_skips_the_intermediate_entirely() {
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);

    Mock::given(method("POST"))
        .and(path("/v1/pki/root/generate/internal"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "certificate": root.1, "issuer_id": "root-issuer-id", "key_id": "root-key-id" }
        })))
        .expect(1)
        .mount(&server)
        .await;
    // No intermediate mocks at all: an unmatched request fails the test rather
    // than being answered, which is what makes "skips" mean something.

    let mut input = create_ca("Acme Root", Uuid::new_v4());
    input.issue_from_root = true;
    let generated = ca_service(setup_db().await, &server)
        .generate(input)
        .await
        .unwrap();

    assert_eq!(generated.certificate.subject, "Acme Root");
    assert!(
        generated.certificate.chain_pem.is_none(),
        "a root is its own chain"
    );
    let locator =
        VaultPkiLocator::parse(generated.certificate.key_locator.as_deref().unwrap()).unwrap();
    assert_eq!(locator.issuing.mount, "pki");
    assert!(locator.root.is_none(), "there is no tier above the root");
}

#[tokio::test]
async fn a_refused_call_names_what_vault_said_rather_than_the_status_alone() {
    // The failure an operator actually meets: a token whose policy does not
    // cover the mount. "500 internal error" sends them to the wrong system.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/pki/root/generate/internal"))
        .respond_with(
            ResponseTemplate::new(403).set_body_json(json!({ "errors": ["permission denied"] })),
        )
        .mount(&server)
        .await;

    let err = ca_service(setup_db().await, &server)
        .generate(create_ca("Acme Root", Uuid::new_v4()))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("permission denied"),
        "unexpected text (withheld)"
    );
}

/// T-476: a Vault that answers `307` to a second host must not get the token
/// carried there. reqwest strips only the standard credential headers on a
/// cross-host hop, so `X-Vault-Token` would have followed.
#[tokio::test]
async fn a_redirect_from_vault_is_an_error_and_the_other_host_sees_nothing() {
    let vault = MockServer::start().await;
    let elsewhere = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(307).insert_header(
            "location",
            format!("{}/v1/pki/root/generate/internal", elsewhere.uri()).as_str(),
        ))
        .mount(&vault)
        .await;
    // Any request at all, with or without the token, is the failure.
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "data": {} })))
        .expect(0)
        .mount(&elsewhere)
        .await;

    let err = ca_service(setup_db().await, &vault)
        .generate(create_ca("Acme Root", Uuid::new_v4()))
        .await
        .unwrap_err()
        .to_string();

    let host = reqwest::Url::parse(&vault.uri()).unwrap();
    assert!(
        err.contains("redirect") && err.contains(host.host_str().unwrap()),
        "the refusal names the host that redirected (text withheld)"
    );
    assert!(!err.contains(TOKEN), "unexpected text (withheld)");
    assert_eq!(vault.received_requests().await.unwrap().len(), 1);
    assert!(
        elsewhere.received_requests().await.unwrap().is_empty(),
        "the second host must see no request, and so no X-Vault-Token"
    );
}

// ---------------------------------------------------------------------------
// custody
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_key_cannot_be_loaded_and_the_refusal_says_why() {
    // Not an error condition — the property this custodian exists for. The
    // message has to reach the caller, so it is a `Validation` rather than the
    // `Certificate` variant that renders as an opaque 500.
    let server = MockServer::start().await;
    let store = VaultPkiCaKeyStore::new(VaultPkiConfig {
        address: server.uri(),
        token: TOKEN.into(),
        root_mount: "pki".into(),
        int_mount: "pki_int".into(),
        ca_cert_path: None,
    })
    .unwrap();

    let key_ref = CaKeyRef {
        organization_id: Uuid::nil(),
        ca_id: Uuid::nil(),
        purpose: KeyPurpose::Ca,
        custody: CaKeyCustody::VaultPki,
        locator: String::new(),
    };
    let err = store.load(&key_ref, None).await.unwrap_err();
    assert!(
        err.to_string().contains("cannot be exported"),
        "unexpected text (withheld)"
    );
    assert!(
        err.to_string().contains("signs through Vault"),
        "unexpected text (withheld)"
    );
}

#[tokio::test]
async fn revoking_removes_the_issuer_before_the_key_it_uses() {
    // Vault refuses to delete a key an issuer still references, so the order is
    // load-bearing rather than tidy.
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    mock_generation(&server, &root, &int).await;

    for (mount, id) in [("pki_int", "int-issuer-id"), ("pki", "root-issuer-id")] {
        Mock::given(method("DELETE"))
            .and(path(format!("/v1/{mount}/issuer/{id}")))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
    }
    for (mount, id) in [("pki_int", "int-key-id"), ("pki", "root-key-id")] {
        Mock::given(method("DELETE"))
            .and(path(format!("/v1/{mount}/key/{id}")))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
    }

    let org = Uuid::new_v4();
    let svc = ca_service(setup_db().await, &server);
    let generated = svc.generate(create_ca("Acme Root", org)).await.unwrap();
    let outcome = svc
        .revoke(org, generated.certificate.id)
        .await
        .expect("revocation must succeed");
    // An organization CA has no parent whose list could name it (#612): no
    // `revoke` call is mounted, and none is made.
    assert_eq!(outcome, CustodianRevocation::NotNeeded);
    // Both tiers go: a root whose only intermediate is revoked signs nothing
    // anyone should accept. The `.expect(1)` on all four deletes is the
    // assertion.
}

// ---------------------------------------------------------------------------
// BYOK
// ---------------------------------------------------------------------------

#[tokio::test]
async fn importing_a_ca_hands_vault_the_key_and_certificate_together() {
    let server = MockServer::start().await;
    let (key_pem, cert_pem) = ca_pair("Acme Offline Root", None);
    let expected_key = key_pem.clone();
    let expected_cert = cert_pem.clone();

    Mock::given(method("POST"))
        .and(path("/v1/pki_int/issuers/import/bundle"))
        .and(header("X-Vault-Token", TOKEN))
        .respond_with(move |req: &Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let bundle = body["pem_bundle"].as_str().unwrap_or_default();
            // The engine has nowhere to put a key without its certificate, so
            // both halves have to be in the one bundle.
            assert!(bundle.contains(expected_key.trim()), "the key must be sent");
            assert!(
                bundle.contains(expected_cert.trim()),
                "the certificate must be sent with it"
            );
            ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "imported_issuers": ["imported-issuer-id"],
                    "imported_keys": ["imported-key-id"],
                    "mapping": { "imported-issuer-id": "imported-key-id" },
                }
            }))
        })
        .expect(1)
        .mount(&server)
        .await;

    let org = Uuid::new_v4();
    let certificate = ca_service(setup_db().await, &server)
        .import(ImportCaCertificate {
            organization_id: org,
            public_cert_pem: cert_pem,
            private_key_pem: Some(key_pem),
        })
        .await
        .expect("import must succeed");

    assert_eq!(certificate.key_custody, CaKeyCustody::VaultPki);
    assert!(
        certificate.encrypted_private_key.is_none(),
        "AXIAM must keep no copy of a key it handed to Vault"
    );
    let locator = VaultPkiLocator::parse(certificate.key_locator.as_deref().unwrap()).unwrap();
    assert_eq!(locator.issuing.issuer, "imported-issuer-id");
    assert_eq!(locator.issuing.key, "imported-key-id");
    assert!(
        locator.root.is_none(),
        "an imported CA has no root that AXIAM created"
    );
}

#[tokio::test]
async fn importing_a_certificate_vault_holds_no_key_for_is_refused() {
    // The failure this prevents: a CA that lists as issuable and dies at the
    // first signature, with a message about key material that names nothing the
    // operator did.
    let server = MockServer::start().await;
    let (key_pem, cert_pem) = ca_pair("Acme Offline Root", None);

    Mock::given(method("POST"))
        .and(path("/v1/pki_int/issuers/import/bundle"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "imported_issuers": ["imported-issuer-id"],
                "imported_keys": [],
                "mapping": { "imported-issuer-id": "" },
            }
        })))
        .mount(&server)
        .await;

    let err = ca_service(setup_db().await, &server)
        .import(ImportCaCertificate {
            organization_id: Uuid::new_v4(),
            public_cert_pem: cert_pem,
            private_key_pem: Some(key_pem),
        })
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("no private key"),
        "unexpected text (withheld)"
    );
}

// ---------------------------------------------------------------------------
// issuance
// ---------------------------------------------------------------------------

/// What `sign-verbatim` answers to `body`, as measured
/// (`claude_dev/vault-sign-verbatim-measurement-2026-12-28.md`): the CSR's
/// names and key under the TTL and the usages stated beside it. `change` then
/// alters it, for a signer that does something else.
fn signed_as_vault_does(
    body: &serde_json::Value,
    issuer_key_pem: &str,
    issuer_cert_pem: &str,
    change: impl FnOnce(&mut rcgen::CertificateSigningRequestParams),
) -> String {
    let stated = |name: &str| -> Vec<String> {
        body[name]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    };
    let mut csr = rcgen::CertificateSigningRequestParams::from_pem(
        body["csr"].as_str().expect("a CSR must be sent"),
    )
    .expect("AXIAM must send a CSR Vault could parse");
    let ttl: i64 = body["ttl"]
        .as_str()
        .and_then(|ttl| ttl.trim_end_matches('s').parse().ok())
        .expect("a TTL in seconds");
    let now = time::OffsetDateTime::now_utc();
    csr.params.not_before = now - time::Duration::seconds(30);
    csr.params.not_after = now + time::Duration::seconds(ttl);
    csr.params.key_usages = stated("key_usage")
        .iter()
        .map(|usage| match usage.as_str() {
            "DigitalSignature" => rcgen::KeyUsagePurpose::DigitalSignature,
            "KeyEncipherment" => rcgen::KeyUsagePurpose::KeyEncipherment,
            other => panic!("no AXIAM leaf has the usage {other}"),
        })
        .collect();
    csr.params.extended_key_usages = stated("ext_key_usage")
        .iter()
        .map(|usage| match usage.as_str() {
            "ClientAuth" => rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            "ServerAuth" => rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            other => panic!("no AXIAM leaf has the purpose {other}"),
        })
        .collect();
    change(&mut csr);
    let issuer =
        Issuer::from_ca_cert_pem(issuer_cert_pem, KeyPair::from_pem(issuer_key_pem).unwrap())
            .unwrap();
    csr.signed_by(&issuer).unwrap().pem()
}

/// Signs whatever CSR arrives, the way `sign-verbatim` does.
struct SignVerbatim {
    issuer_key_pem: String,
    issuer_cert_pem: String,
}

impl Respond for SignVerbatim {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        let csr_pem = body["csr"].as_str().expect("a CSR must be sent");
        assert!(
            body["ttl"].as_str().is_some(),
            "a PKCS#10 request cannot carry a validity window, so the TTL must \
             be sent out of band"
        );
        assert!(
            !csr_pem.contains("PRIVATE KEY"),
            "the subscriber's key must never leave AXIAM"
        );

        let signed =
            signed_as_vault_does(&body, &self.issuer_key_pem, &self.issuer_cert_pem, |_| {});

        ResponseTemplate::new(200).set_body_json(json!({
            "data": { "certificate": signed, "ca_chain": [self.issuer_cert_pem] }
        }))
    }
}

#[tokio::test]
async fn issuing_a_leaf_sends_a_csr_and_records_the_certificate_that_came_back() {
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    mock_generation(&server, &root, &int).await;

    Mock::given(method("POST"))
        .and(path("/v1/pki_int/issuer/int-issuer-id/sign-verbatim"))
        .and(header("X-Vault-Token", TOKEN))
        .respond_with(SignVerbatim {
            issuer_key_pem: int.0.clone(),
            issuer_cert_pem: int.1.clone(),
        })
        .expect(1)
        .mount(&server)
        .await;

    let db = setup_db().await;
    let org = Uuid::new_v4();
    let ca = ca_service(db.clone(), &server)
        .generate(create_ca("Acme Root", org))
        .await
        .unwrap();

    let cert_service = CertService::new(
        SurrealCaCertificateRepository::new(db.clone()),
        SurrealCertificateRepository::new(db),
        PkiConfig::default(),
        Arc::new(tokio::sync::Semaphore::new(4)),
        custodians(&server),
    );

    let tenant = Uuid::new_v4();
    let issued = cert_service
        .generate(
            org,
            IssuingScope::Organization,
            CreateCertificate {
                tenant_id: tenant,
                issuer_ca_id: ca.certificate.id,
                subject: "device-001".into(),
                cert_type: CertificateType::Device,
                key_algorithm: KeyAlgorithm::Ed25519,
                validity_days: 30,
                metadata: None,
                subject_alt_names: vec![],
                user_id: None,
            },
            Some(90),
            &[],
        )
        .await
        .expect("issuance must go through Vault");

    // The subscriber still gets a key: what moved to Vault is the signature.
    assert!(
        issued.private_key_pem.contains("PRIVATE KEY"),
        "the end-entity key is generated here and returned once"
    );
    assert!(issued.certificate.public_cert_pem.contains("CERTIFICATE"));
    // The chain the signer returned, which is the only way a relying party
    // learns what this leaf chains to.
    assert_eq!(
        issued.chain_pem.as_deref().map(str::trim),
        Some(int.1.trim())
    );

    // The row describes the certificate rather than the request: a remote
    // signer caps a TTL without failing the call, and a fingerprint of bytes
    // AXIAM never saw would make every lookup by fingerprint miss.
    let fetched = cert_service
        .get_by_fingerprint(tenant, &issued.certificate.fingerprint)
        .await
        .expect("the stored fingerprint must be of the real certificate");
    assert_eq!(fetched.id, issued.certificate.id);
}

// ---------------------------------------------------------------------------
// tenant signing CAs
// ---------------------------------------------------------------------------
//
// The property these protect is not obvious from the endpoint names. The
// organization CA's *issuing* certificate is created with `max_path_length: 0`
// — it may sign leaves and nothing else — so a tenant signing CA hung beneath
// it would be signed happily by Vault and rejected by every relying party that
// walked the chain. It has to be signed by the root above it, and nothing in
// the response distinguishes the two.

/// Mount the four calls that create the organization CA, leaving the shared
/// `pki_int` mounts free for a second intermediate to follow.
///
/// Each mock is pinned to exactly one call and wiremock serves the earliest
/// still-hungry match, so a test that needs a second signature registers its
/// own mock afterwards and gets a distinct certificate back — which real Vault
/// would also return, and which the unique `(organization, fingerprint)` index
/// requires.
async fn mount_org_ca(server: &MockServer, root: &(String, String), int: &(String, String)) {
    Mock::given(method("POST"))
        .and(path("/v1/pki/root/generate/internal"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "certificate": root.1,
                "issuer_id": "root-issuer-id",
                "key_id": "root-key-id",
            }
        })))
        // `expect` only verifies a count; without this the mock keeps matching
        // and a second signature is served the first certificate — which the
        // unique (organization, fingerprint) index then rejects.
        .up_to_n_times(1)
        .expect(1)
        .mount(server)
        .await;

    mount_intermediate_generate(server, "int-key-id").await;

    Mock::given(method("POST"))
        .and(path("/v1/pki/issuer/root-issuer-id/sign-intermediate"))
        .and(wiremock::matchers::body_partial_json(json!({
            // Stated on every CA AXIAM mints, and asserted here because the
            // absence of it is invisible until a relying party refuses a
            // certificate months later.
            "max_path_length": 0,
            "use_csr_values": false,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "certificate": int.1, "issuing_ca": root.1, "ca_chain": [root.1] }
        })))
        // `expect` only verifies a count; without this the mock keeps matching
        // and a second signature is served the first certificate — which the
        // unique (organization, fingerprint) index then rejects.
        .up_to_n_times(1)
        .expect(1)
        .mount(server)
        .await;

    mount_intermediate_set_signed(server, "int-issuer-id").await;

    // Never asked: the organization's issuing intermediate has a path length of
    // zero and cannot sign a CA. Mounted so that reaching for it is a failed
    // assertion rather than a 404 the custodian reports as a Vault outage.
    Mock::given(method("POST"))
        .and(path("/v1/pki_int/issuer/int-issuer-id/sign-intermediate"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(server)
        .await;
}

async fn mount_intermediate_generate(server: &MockServer, key_id: &str) {
    Mock::given(method("POST"))
        .and(path("/v1/pki_int/intermediate/generate/internal"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "csr": "-----BEGIN CERTIFICATE REQUEST-----\nfake\n-----END CERTIFICATE REQUEST-----\n",
                "key_id": key_id,
            }
        })))
        // `expect` only verifies a count; without this the mock keeps matching
        // and a second signature is served the first certificate — which the
        // unique (organization, fingerprint) index then rejects.
        .up_to_n_times(1)
        .expect(1)
        .mount(server)
        .await;
}

async fn mount_intermediate_set_signed(server: &MockServer, issuer_id: &str) {
    Mock::given(method("POST"))
        .and(path("/v1/pki_int/intermediate/set-signed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "imported_issuers": [issuer_id], "imported_keys": [] }
        })))
        // `expect` only verifies a count; without this the mock keeps matching
        // and a second signature is served the first certificate — which the
        // unique (organization, fingerprint) index then rejects.
        .up_to_n_times(1)
        .expect(1)
        .mount(server)
        .await;
}

/// Mount the root signature that mints a tenant signing CA.
async fn mount_tenant_signature(
    server: &MockServer,
    common_name: &str,
    root: &(String, String),
    tenant_ca: &(String, String),
) {
    Mock::given(method("POST"))
        .and(path("/v1/pki/issuer/root-issuer-id/sign-intermediate"))
        .and(wiremock::matchers::body_partial_json(json!({
            "common_name": common_name,
            "max_path_length": 0,
            "use_csr_values": false,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "certificate": tenant_ca.1, "issuing_ca": root.1 }
        })))
        // `expect` only verifies a count; without this the mock keeps matching
        // and a second signature is served the first certificate — which the
        // unique (organization, fingerprint) index then rejects.
        .up_to_n_times(1)
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn a_tenant_signing_ca_is_signed_by_the_root_not_the_leaf_issuer() {
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    let tenant_int = ca_pair("Acme R&D Signing CA", Some(&root));
    mount_org_ca(&server, &root, &int).await;

    let svc = ca_service(setup_db().await, &server);
    let org = Uuid::new_v4();
    let tenant = Uuid::new_v4();
    let parent = svc
        .generate(create_ca("Acme Root", org))
        .await
        .unwrap()
        .certificate;

    mount_intermediate_generate(&server, "tenant-key-id").await;
    mount_tenant_signature(&server, "Acme R&D Signing CA", &root, &tenant_int).await;
    mount_intermediate_set_signed(&server, "tenant-issuer-id").await;

    let generated = svc
        .generate_intermediate(axiam_core::models::certificate::CreateIntermediateCa {
            organization_id: org,
            tenant_id: tenant,
            parent_ca_id: parent.id,
            subject: "Acme R&D Signing CA".into(),
            key_algorithm: KeyAlgorithm::Ed25519,
            validity_days: 365,
        })
        .await
        .expect("tenant signing CA");

    assert_eq!(generated.certificate.tenant_id, Some(tenant));
    assert_eq!(generated.certificate.parent_ca_id, Some(parent.id));
    // Born inside Vault, so there is nothing to return once — the whole reason
    // this custodian is worth the extra moving parts.
    assert_eq!(generated.certificate.key_custody, CaKeyCustody::VaultPki);
    assert!(generated.private_key_pem.is_none());

    let locator = VaultPkiLocator::parse(
        generated
            .certificate
            .key_locator
            .as_deref()
            .expect("the key is in Vault, so the row records where"),
    )
    .expect("readable locator");
    assert_eq!(locator.issuing.mount, "pki_int");
    assert_eq!(locator.issuing.issuer, "tenant-issuer-id");
    assert_eq!(locator.issuing.key, "tenant-key-id");
    // No root recorded: the root above this CA belongs to the organization and
    // must outlive it, so revoking a tenant signing CA must not delete it.
    assert!(locator.root.is_none());

    // The chain is the issuing CA Vault named. Without it nothing outside Vault
    // can validate a leaf this tenant CA signs.
    assert!(
        generated
            .certificate
            .chain_pem
            .as_deref()
            .is_some_and(|c| c.contains("BEGIN CERTIFICATE"))
    );
}

#[tokio::test]
async fn signing_a_tenant_csr_uses_sign_intermediate_not_sign_verbatim() {
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    let tenant_ca = ca_pair("Offline Tenant CA", Some(&root));
    mount_org_ca(&server, &root, &int).await;

    let svc = ca_service(setup_db().await, &server);
    let org = Uuid::new_v4();
    let parent = svc
        .generate(create_ca("Acme Root", org))
        .await
        .unwrap()
        .certificate;

    // The tenant's own CSR, over a key AXIAM never sees. No
    // `intermediate/generate/internal` follows: there is nothing for Vault to
    // create, only something for it to sign.
    let tenant_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut csr_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    csr_params
        .distinguished_name
        .push(DnType::CommonName, "Offline Tenant CA");
    let csr_pem = csr_params
        .serialize_request(&tenant_key)
        .unwrap()
        .pem()
        .unwrap();

    mount_tenant_signature(&server, "Offline Tenant CA", &root, &tenant_ca).await;

    let signed = svc
        .sign_intermediate_csr(
            axiam_core::models::certificate::SignIntermediateCsr {
                organization_id: org,
                tenant_id: Uuid::new_v4(),
                parent_ca_id: parent.id,
                csr_pem,
                validity_days: 365,
            },
            &Default::default(),
        )
        .await
        .expect("signed tenant CSR");

    // AXIAM signed it and holds nothing: the key is wherever the CSR was made.
    assert_eq!(signed.key_custody, CaKeyCustody::External);
    assert!(signed.key_locator.is_none());
    assert!(signed.encrypted_private_key.is_none());
    assert_eq!(signed.subject, "Offline Tenant CA");
}

// ---------------------------------------------------------------------------
// Signing a caller's CSR under `vault_pki` custody (C-1 rule 6, T-268)
// ---------------------------------------------------------------------------

/// Like [`SignVerbatim`], but records the request body so a test can assert
/// what AXIAM actually sent — which is the only half of the Vault contract a
/// test here can prove. What Vault then *does* with it is Vault's, and is
/// documented rather than mocked.
struct RecordingSignVerbatim {
    issuer_key_pem: String,
    issuer_cert_pem: String,
    seen: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
}

impl Respond for RecordingSignVerbatim {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        self.seen.lock().unwrap().push(body.clone());

        let csr_pem = body["csr"].as_str().expect("a CSR must be sent");
        assert!(
            !csr_pem.contains("PRIVATE KEY"),
            "the subscriber's key must never leave the subscriber"
        );
        let signed =
            signed_as_vault_does(&body, &self.issuer_key_pem, &self.issuer_cert_pem, |_| {});

        ResponseTemplate::new(200).set_body_json(json!({
            "data": { "certificate": signed, "ca_chain": [self.issuer_cert_pem] }
        }))
    }
}

/// A caller's CSR, carrying nothing but a common name.
fn caller_csr(common_name: &str) -> String {
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.serialize_request(&key).unwrap().pem().unwrap()
}

#[tokio::test]
async fn signing_a_caller_csr_sends_the_csr_verbatim_and_states_the_usages() {
    // The Vault half of C-1's rule 6, and what it can and cannot establish.
    //
    // `sign-verbatim` honours the CSR's subject, ignores its basic constraints,
    // and — the part that decided the design — **discards** the `key_usage` and
    // `ext_key_usage` request parameters whenever the CSR carries those
    // extensions, issuing what the CSR asked for instead. So the guarantee that
    // no requester-chosen extension reaches the certificate cannot be made here
    // by stating parameters; it is made in `CertService::sign_csr`, which
    // refuses such a CSR on every custodian before anything reaches Vault.
    //
    // What this test proves is the other half: that AXIAM sends the caller's
    // bytes unaltered, and states the AXIAM-decided fields explicitly rather
    // than inheriting whichever defaults the Vault version in front of it
    // happens to have (`DigitalSignature`, `KeyAgreement`, `KeyEncipherment`).
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    mock_generation(&server, &root, &int).await;

    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    Mock::given(method("POST"))
        .and(path("/v1/pki_int/issuer/int-issuer-id/sign-verbatim"))
        .and(header("X-Vault-Token", TOKEN))
        .respond_with(RecordingSignVerbatim {
            issuer_key_pem: int.0.clone(),
            issuer_cert_pem: int.1.clone(),
            seen: Arc::clone(&seen),
        })
        .expect(1)
        .mount(&server)
        .await;

    let db = setup_db().await;
    let org = Uuid::new_v4();
    let ca = ca_service(db.clone(), &server)
        .generate(create_ca("Acme Root", org))
        .await
        .unwrap();

    let cert_service = CertService::new(
        SurrealCaCertificateRepository::new(db.clone()),
        SurrealCertificateRepository::new(db),
        PkiConfig::default(),
        Arc::new(tokio::sync::Semaphore::new(4)),
        custodians(&server),
    );

    let tenant = Uuid::new_v4();
    let csr_pem = caller_csr("byok-device");
    let issued = cert_service
        .sign_csr(
            org,
            IssuingScope::Organization,
            axiam_core::models::certificate::SignCertificateCsr {
                tenant_id: tenant,
                issuer_ca_id: ca.certificate.id,
                csr_pem: csr_pem.clone(),
                cert_type: CertificateType::Device,
                validity_days: 30,
                metadata: None,
                subject_alt_names: vec![],
                user_id: None,
            },
            Some(90),
            &[],
            &Default::default(),
        )
        .await
        .expect("a caller's CSR is signed through Vault");

    let body = seen.lock().unwrap()[0].clone();
    assert_eq!(
        body["csr"].as_str(),
        Some(csr_pem.as_str()),
        "the caller's request goes to Vault byte for byte — AXIAM does not \
         rewrite a document it did not author"
    );
    // S-7: the profile, where this used to state `[]`. Still explicit, still
    // AXIAM's decision rather than a Vault default — now the same decision the
    // in-process path makes for the same request.
    assert_eq!(
        body["key_usage"],
        json!(["DigitalSignature"]),
        "stated explicitly so the shape is AXIAM's decision and not a Vault default"
    );
    assert_eq!(body["ext_key_usage"], json!(["ClientAuth"]));
    assert_eq!(body["exclude_cn_from_sans"], json!(true));
    assert!(
        body["ttl"].as_str().is_some(),
        "a PKCS#10 request cannot carry a validity window, so the TTL is sent \
         out of band"
    );

    assert_eq!(issued.subject, "byok-device");
    assert!(issued.public_cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(
        !issued.public_cert_pem.contains("PRIVATE KEY"),
        "no key was made, so none can be returned"
    );

    // The row describes what came back rather than what was asked for: a remote
    // signer caps a TTL without failing the call.
    let fetched = cert_service.get(tenant, issued.id).await.unwrap();
    assert_eq!(fetched.fingerprint, issued.fingerprint);
}

#[tokio::test]
async fn a_generated_leaf_states_the_same_profile_as_a_caller_csr() {
    // Before S-7 this was `a_generated_leaf_still_sends_no_usage_parameters`:
    // the generation path sent no usages and so got Vault's defaults
    // (DigitalSignature, KeyAgreement, KeyEncipherment, no EKU) while the
    // caller-CSR path stated `[]` — two shapes for one request, on one
    // custodian. The profile ends that: both paths, both custodians, one
    // function. Leaves issued before it keep the shape they have.
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    mock_generation(&server, &root, &int).await;

    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    Mock::given(method("POST"))
        .and(path("/v1/pki_int/issuer/int-issuer-id/sign-verbatim"))
        .and(header("X-Vault-Token", TOKEN))
        .respond_with(RecordingSignVerbatim {
            issuer_key_pem: int.0.clone(),
            issuer_cert_pem: int.1.clone(),
            seen: Arc::clone(&seen),
        })
        .expect(1)
        .mount(&server)
        .await;

    let db = setup_db().await;
    let org = Uuid::new_v4();
    let ca = ca_service(db.clone(), &server)
        .generate(create_ca("Acme Root", org))
        .await
        .unwrap();

    CertService::new(
        SurrealCaCertificateRepository::new(db.clone()),
        SurrealCertificateRepository::new(db),
        PkiConfig::default(),
        Arc::new(tokio::sync::Semaphore::new(4)),
        custodians(&server),
    )
    .generate(
        org,
        IssuingScope::Organization,
        CreateCertificate {
            tenant_id: Uuid::new_v4(),
            issuer_ca_id: ca.certificate.id,
            subject: "axiam-made".into(),
            cert_type: CertificateType::Device,
            key_algorithm: KeyAlgorithm::Ed25519,
            validity_days: 30,
            metadata: None,
            subject_alt_names: vec![],
            user_id: None,
        },
        Some(90),
        &[],
    )
    .await
    .expect("issued");

    let body = seen.lock().unwrap()[0].clone();
    assert_eq!(
        body["key_usage"],
        json!(["DigitalSignature"]),
        "unexpected text (withheld)"
    );
    assert_eq!(
        body["ext_key_usage"],
        json!(["ClientAuth"]),
        "unexpected text (withheld)"
    );
    assert_eq!(
        body["exclude_cn_from_sans"],
        json!(true),
        "unexpected text (withheld)"
    );
    let csr =
        rcgen::CertificateSigningRequestParams::from_pem(body["csr"].as_str().unwrap()).unwrap();
    assert!(
        csr.params.subject_alt_names.is_empty(),
        "a Device leaf's CSR names no host"
    );
}

#[tokio::test]
async fn a_caller_csr_asking_for_a_key_usage_never_reaches_vault() {
    // The refusal is upstream of the custodian on purpose. If it were in the
    // Vault branch, the same CSR would be accepted on a database-custody
    // deployment and refused on a Vault one — and Vault would have issued
    // whatever the CSR asked for in the meantime, because `sign-verbatim`
    // discards the parameters that would have said otherwise.
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    mock_generation(&server, &root, &int).await;

    // No `sign-verbatim` mock at all: reaching Vault is itself the failure.
    let db = setup_db().await;
    let org = Uuid::new_v4();
    let ca = ca_service(db.clone(), &server)
        .generate(create_ca("Acme Root", org))
        .await
        .unwrap();

    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, "ambitious-byok");
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let csr_pem = params.serialize_request(&key).unwrap().pem().unwrap();

    let err = CertService::new(
        SurrealCaCertificateRepository::new(db.clone()),
        SurrealCertificateRepository::new(db),
        PkiConfig::default(),
        Arc::new(tokio::sync::Semaphore::new(4)),
        custodians(&server),
    )
    .sign_csr(
        org,
        IssuingScope::Organization,
        axiam_core::models::certificate::SignCertificateCsr {
            tenant_id: Uuid::new_v4(),
            issuer_ca_id: ca.certificate.id,
            csr_pem,
            cert_type: CertificateType::Device,
            validity_days: 30,
            metadata: None,
            subject_alt_names: vec![],
            user_id: None,
        },
        Some(90),
        &[],
        &Default::default(),
    )
    .await
    .expect_err("a CSR requesting a key usage is refused before any signing");

    assert!(
        matches!(&err, axiam_core::error::AxiamError::Validation { message } if message.contains("keyUsage")),
        "refused as a validation error naming keyUsage"
    );
}

/// A CSR whose subject is exactly `attributes`, in order. A repeated common
/// name needs the second one spelt as a custom DN type (OID 2.5.4.3), because
/// rcgen keys a distinguished name by type and would replace the first.
fn csr_with_subject(attributes: &[(DnType, &str)]) -> String {
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    for (kind, value) in attributes {
        params.distinguished_name.push(kind.clone(), *value);
    }
    params.serialize_request(&key).unwrap().pem().unwrap()
}

/// Sign `csr_pem` under a `vault_pki` CA whose `sign-verbatim` endpoint is
/// mounted to expect **no** request, and return the refusal.
async fn a_csr_vault_must_never_see(csr_pem: String) -> axiam_core::error::AxiamError {
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    mock_generation(&server, &root, &int).await;

    // Verified when the server drops: a single request to it fails the test.
    Mock::given(method("POST"))
        .and(path("/v1/pki_int/issuer/int-issuer-id/sign-verbatim"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let db = setup_db().await;
    let org = Uuid::new_v4();
    let ca = ca_service(db.clone(), &server)
        .generate(create_ca("Acme Root", org))
        .await
        .unwrap();

    CertService::new(
        SurrealCaCertificateRepository::new(db.clone()),
        SurrealCertificateRepository::new(db),
        PkiConfig::default(),
        Arc::new(tokio::sync::Semaphore::new(4)),
        custodians(&server),
    )
    .sign_csr(
        org,
        IssuingScope::Organization,
        axiam_core::models::certificate::SignCertificateCsr {
            tenant_id: Uuid::new_v4(),
            issuer_ca_id: ca.certificate.id,
            csr_pem,
            cert_type: CertificateType::Device,
            validity_days: 30,
            metadata: None,
            subject_alt_names: vec![],
            user_id: None,
        },
        Some(90),
        &[],
        &Default::default(),
    )
    .await
    .expect_err("the CSR is refused before Vault is asked")
}

#[tokio::test]
async fn a_csr_with_two_common_names_never_reaches_vault() {
    // R110W1-02. `sign-verbatim` copies the CSR's whole subject, and a relying
    // party that reads the last common name sees a name the row (which records
    // the first) does not show. The first name is clean here, so only a rule
    // about the count can refuse it.
    let csr = csr_with_subject(&[
        (DnType::CommonName, "byok-device"),
        (DnType::CustomDnType(vec![2, 5, 4, 3]), "second-name"),
    ]);
    let err = a_csr_vault_must_never_see(csr).await;
    assert!(
        matches!(&err, axiam_core::error::AxiamError::Validation { message }
            if message.contains("more than one common name")),
        "a validation error (a 400) naming the second common name (text withheld)"
    );
}

#[tokio::test]
async fn a_csr_attribute_holding_a_bidi_override_never_reaches_vault() {
    // R110W1-02. The common name is clean and single; the hazard is in an
    // `OU`, which the common-name rules used to ignore and `sign-verbatim`
    // writes into the issued subject as given.
    let csr = csr_with_subject(&[
        (DnType::CommonName, "byok-device"),
        (DnType::OrganizationalUnitName, "evil \u{202E}gnp.exe"),
    ]);
    let err = a_csr_vault_must_never_see(csr).await;
    assert!(
        matches!(&err, axiam_core::error::AxiamError::Validation { message }
            if message.contains("subject attribute") && message.contains("printable")),
        "a validation error (a 400) naming the attribute, not repeating its value (text withheld)"
    );
    if let axiam_core::error::AxiamError::Validation { message } = &err {
        assert!(
            !message.contains('\u{202E}'),
            "the refusal does not repeat the value"
        );
    }
}

// ---------------------------------------------------------------------------
// S-7 — Server certificates and the name fence under `vault_pki` custody
// ---------------------------------------------------------------------------

const LAKESIDE: &[&str] = &[".lakeside.internal", "10.0.0.0/8"];

fn lakeside() -> Vec<String> {
    LAKESIDE.iter().map(|s| s.to_string()).collect()
}

/// A Vault-custody CA and a cert service over it. `sign_verbatim` says how many
/// `sign-verbatim` calls the test expects: zero means reaching Vault is itself
/// the failure.
async fn vault_fixture(
    sign_verbatim: u64,
) -> (
    CertService<SurrealCaCertificateRepository<TestDb>, SurrealCertificateRepository<TestDb>>,
    Uuid,
    Uuid,
    Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    MockServer,
) {
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    mock_generation(&server, &root, &int).await;

    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    Mock::given(method("POST"))
        .and(path("/v1/pki_int/issuer/int-issuer-id/sign-verbatim"))
        .and(header("X-Vault-Token", TOKEN))
        .respond_with(RecordingSignVerbatim {
            issuer_key_pem: int.0.clone(),
            issuer_cert_pem: int.1.clone(),
            seen: Arc::clone(&seen),
        })
        .expect(sign_verbatim)
        .mount(&server)
        .await;

    let db = setup_db().await;
    let org = Uuid::new_v4();
    let ca = ca_service(db.clone(), &server)
        .generate(create_ca("Acme Root", org))
        .await
        .unwrap();
    let certs = CertService::new(
        SurrealCaCertificateRepository::new(db.clone()),
        SurrealCertificateRepository::new(db),
        PkiConfig::default(),
        Arc::new(tokio::sync::Semaphore::new(4)),
        custodians(&server),
    );
    (certs, org, ca.certificate.id, seen, server)
}

fn server_request(ca_id: Uuid, subject: &str, sans: Vec<SubjectAltName>) -> CreateCertificate {
    CreateCertificate {
        tenant_id: Uuid::new_v4(),
        issuer_ca_id: ca_id,
        subject: subject.into(),
        cert_type: CertificateType::Server,
        key_algorithm: KeyAlgorithm::Ed25519,
        validity_days: 30,
        metadata: None,
        subject_alt_names: sans,
        user_id: None,
    }
}

/// The Vault twin of `a_server_leaf_carries_the_requested_sans`: the names go
/// inside the CSR AXIAM builds, because `sign-verbatim` reads them from nowhere
/// else, and the profile goes as parameters.
#[tokio::test]
async fn a_server_leaf_through_vault_carries_the_sans_in_axiams_own_csr() {
    let (certs, org, ca_id, seen, _server) = vault_fixture(1).await;
    let issued = certs
        .generate(
            org,
            IssuingScope::Organization,
            server_request(
                ca_id,
                "api.lakeside.internal",
                vec![
                    SubjectAltName::Dns("api.lakeside.internal".into()),
                    SubjectAltName::Ip("10.0.0.5".into()),
                ],
            ),
            Some(90),
            &lakeside(),
        )
        .await
        .expect("an allow-listed Server leaf is issued through Vault");

    let body = seen.lock().unwrap()[0].clone();
    assert_eq!(body["ext_key_usage"], json!(["ServerAuth"]));
    assert_eq!(body["key_usage"], json!(["DigitalSignature"]));
    assert_eq!(body["exclude_cn_from_sans"], json!(true));
    assert!(
        body.get("alt_names").is_none() && body.get("ip_sans").is_none(),
        "sign-verbatim ignores both; sending them would be a promise it does not keep"
    );
    let csr =
        rcgen::CertificateSigningRequestParams::from_pem(body["csr"].as_str().unwrap()).unwrap();
    assert_eq!(
        csr.params.subject_alt_names,
        vec![
            rcgen::SanType::DnsName("api.lakeside.internal".try_into().unwrap()),
            rcgen::SanType::IpAddress("10.0.0.5".parse().unwrap()),
        ]
    );
    assert_eq!(issued.certificate.cert_type, CertificateType::Server);
}

/// (a) on the Vault custodian, generate path: the fence refuses before any call
/// to Vault — a SAN off the list, and a common name off the list.
#[tokio::test]
async fn a_san_outside_the_allow_list_is_refused_under_vault_before_vault_is_asked() {
    let (certs, org, ca_id, _seen, _server) = vault_fixture(0).await;
    for request in [
        server_request(
            ca_id,
            "api.lakeside.internal",
            vec![SubjectAltName::Dns("login.example.com".into())],
        ),
        server_request(
            ca_id,
            "login.example.com",
            vec![SubjectAltName::Dns("api.lakeside.internal".into())],
        ),
    ] {
        let err = certs
            .generate(
                org,
                IssuingScope::Organization,
                request,
                Some(90),
                &lakeside(),
            )
            .await
            .expect_err("an off-list name must be refused");
        assert!(
            matches!(&err, AxiamError::Validation { message } if message.contains("server_cert_allowed_names")),
            "refused as a validation error naming server_cert_allowed_names"
        );
    }
}

/// (a) on the Vault custodian, sign-csr path, and (d): a caller-CSR `Server`
/// certificate has no channel to Vault for its names, so it is refused — after
/// the fence, which answers first for an off-list name — and Vault is never
/// asked.
#[tokio::test]
async fn a_server_csr_is_refused_under_vault_and_the_fence_answers_first() {
    let (certs, org, ca_id, _seen, _server) = vault_fixture(0).await;
    let sign = |sans: Vec<SubjectAltName>| axiam_core::models::certificate::SignCertificateCsr {
        tenant_id: Uuid::new_v4(),
        issuer_ca_id: ca_id,
        csr_pem: caller_csr("api.lakeside.internal"),
        cert_type: CertificateType::Server,
        validity_days: 30,
        metadata: None,
        subject_alt_names: sans,
        user_id: None,
    };

    let off_list = certs
        .sign_csr(
            org,
            IssuingScope::Organization,
            sign(vec![SubjectAltName::Dns("login.example.com".into())]),
            Some(90),
            &lakeside(),
            &Default::default(),
        )
        .await
        .expect_err("off the list");
    assert!(
        matches!(&off_list, AxiamError::Validation { message } if message.contains("server_cert_allowed_names")),
        "got {off_list:?}"
    );

    let on_list = certs
        .sign_csr(
            org,
            IssuingScope::Organization,
            sign(vec![SubjectAltName::Dns("api.lakeside.internal".into())]),
            Some(90),
            &lakeside(),
            &Default::default(),
        )
        .await
        .expect_err("no channel for the names under a verbatim signer");
    assert!(
        matches!(&on_list, AxiamError::Validation { message } if message.contains("remote signer")),
        "got {on_list:?}"
    );
}

/// I1 under Vault: with the allow-list empty no Server leaf is issued, and a
/// Device request made exactly as before S-7 still is.
#[tokio::test]
async fn under_vault_an_empty_allow_list_refuses_server_and_nothing_else() {
    let (certs, org, ca_id, _seen, _server) = vault_fixture(1).await;
    let err = certs
        .generate(
            org,
            IssuingScope::Organization,
            server_request(
                ca_id,
                "api.lakeside.internal",
                vec![SubjectAltName::Dns("api.lakeside.internal".into())],
            ),
            Some(90),
            &[],
        )
        .await
        .expect_err("I1");
    assert!(
        matches!(err, AxiamError::Validation { .. }),
        "refused as a validation error"
    );

    let mut device = server_request(ca_id, "device-7", vec![]);
    device.cert_type = CertificateType::Device;
    certs
        .generate(org, IssuingScope::Organization, device, Some(90), &[])
        .await
        .expect("a pre-S-7 Device request is unchanged");
}

// ---------------------------------------------------------------------------
// revocation reaches Vault (T-470)
// ---------------------------------------------------------------------------
//
// Vault, not AXIAM, signs a `vault_pki` CA's revocation list, so a revocation
// made in AXIAM is on no list a relying party reads until Vault is told. These
// pin that it is told, by serial, through the same token issuance uses; that a
// Vault which will not listen leaves AXIAM's revocation standing and the row
// pending; and that the cleanup sweep forwards what is pending.

/// A `vault_pki` CA with one leaf issued under it, and the means to revoke it.
/// A pending leaf brought to "refused `attempts` times and due now", as the
/// sweep writes it (#603): claimed on the date the due list reads, then the
/// refusal recorded on that claim's lease (R101W1-09 (d)), with a next attempt
/// that has already passed.
async fn refused_and_due(
    repo: &SurrealCertificateRepository<TestDb>,
    tenant: Uuid,
    id: Uuid,
    attempts: u32,
    reason: &str,
) {
    let seen = repo
        .list_due_vault_forwards(Utc::now() + Duration::days(1), 100)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.certificate.id == id)
        .expect("a pending forward")
        .next_attempt_at;
    let lease = Utc::now() + vault_forward::CLAIM_LEASE;
    assert!(
        repo.claim_vault_forward(tenant, id, seen, lease)
            .await
            .unwrap()
    );
    assert!(
        repo.record_vault_forward_failure(
            tenant,
            id,
            lease,
            attempts,
            Utc::now() - Duration::seconds(1),
            reason,
        )
        .await
        .unwrap()
    );
}

/// [`refused_and_due`] for a revoked CA's forward (#612).
async fn ca_refused_and_due(
    repo: &SurrealCaCertificateRepository<TestDb>,
    org: Uuid,
    id: Uuid,
    attempts: u32,
    reason: &str,
) {
    use axiam_core::repository::CaCertificateRepository;
    let seen = repo
        .list_due_vault_forwards(Utc::now() + Duration::days(1), 100)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.ca.id == id)
        .expect("a pending CA forward")
        .next_attempt_at;
    let lease = Utc::now() + vault_forward::CLAIM_LEASE;
    assert!(
        repo.claim_vault_forward(org, id, seen, lease)
            .await
            .unwrap()
    );
    assert!(
        repo.record_vault_forward_failure(
            org,
            id,
            lease,
            attempts,
            Utc::now() - Duration::seconds(1),
            reason,
        )
        .await
        .unwrap()
    );
}

struct RevocationFixture {
    certs:
        CertService<SurrealCaCertificateRepository<TestDb>, SurrealCertificateRepository<TestDb>>,
    cert_repo: SurrealCertificateRepository<TestDb>,
    tenant: Uuid,
    leaf: Uuid,
    /// The leaf's serial as Vault spells it.
    serial: String,
    /// Every leaf issued, in issuing order, with its serial; the first is
    /// [`Self::leaf`].
    leaves: Vec<(Uuid, String)>,
    /// A second service over the same store and Vault: another replica.
    other_replica:
        CertService<SurrealCaCertificateRepository<TestDb>, SurrealCertificateRepository<TestDb>>,
    server: MockServer,
}

async fn revocation_fixture() -> RevocationFixture {
    revocation_fixture_with(1).await
}

/// A leaf's serial as Vault spells it: colon-separated lowercase hex bytes.
fn vault_serial(public_cert_pem: &str) -> String {
    let (_, block) = x509_parser::pem::parse_x509_pem(public_cert_pem.as_bytes()).unwrap();
    let (_, x509) = <x509_parser::certificate::X509Certificate as x509_parser::prelude::FromDer<
        _,
    >>::from_der(&block.contents)
    .unwrap();
    x509.serial
        .to_bytes_be()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

async fn revocation_fixture_with(leaf_count: u64) -> RevocationFixture {
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    mock_generation(&server, &root, &int).await;
    Mock::given(method("POST"))
        .and(path("/v1/pki_int/issuer/int-issuer-id/sign-verbatim"))
        .respond_with(SignVerbatim {
            issuer_key_pem: int.0.clone(),
            issuer_cert_pem: int.1.clone(),
        })
        .expect(leaf_count)
        .mount(&server)
        .await;

    let db = setup_db().await;
    let org = Uuid::new_v4();
    let ca = ca_service(db.clone(), &server)
        .generate(create_ca("Acme Root", org))
        .await
        .unwrap();
    let cert_repo = SurrealCertificateRepository::new(db.clone());
    let service = |db: Surreal<TestDb>| {
        CertService::new(
            SurrealCaCertificateRepository::new(db),
            cert_repo.clone(),
            PkiConfig::default(),
            Arc::new(tokio::sync::Semaphore::new(4)),
            custodians(&server),
        )
    };
    let certs = service(db.clone());
    let other_replica = service(db);
    let tenant = Uuid::new_v4();
    let mut leaves = Vec::new();
    for n in 0..leaf_count {
        let issued = certs
            .generate(
                org,
                IssuingScope::Organization,
                CreateCertificate {
                    tenant_id: tenant,
                    issuer_ca_id: ca.certificate.id,
                    subject: format!("device-revoked-{n}"),
                    cert_type: CertificateType::Device,
                    key_algorithm: KeyAlgorithm::Ed25519,
                    validity_days: 30,
                    metadata: None,
                    subject_alt_names: vec![],
                    user_id: None,
                },
                Some(90),
                &[],
            )
            .await
            .unwrap();
        leaves.push((
            issued.certificate.id,
            vault_serial(&issued.certificate.public_cert_pem),
        ));
    }

    RevocationFixture {
        certs,
        cert_repo,
        tenant,
        leaf: leaves[0].0,
        serial: leaves[0].1.clone(),
        leaves,
        other_replica,
        server,
    }
}

/// Vault's `revoke` on the issuing mount, answering `status` and recording the
/// serial each call named. `expect` is how many calls the test allows.
async fn mount_revoke(
    server: &MockServer,
    status: u16,
    expect: impl Into<wiremock::Times>,
) -> Arc<std::sync::Mutex<Vec<String>>> {
    mount_revoke_on(server, "pki_int", status, expect).await
}

/// [`mount_revoke`] on any mount: `pki` is where a tenant signing CA's
/// revocation goes (#612), since the organization's root signed it.
async fn mount_revoke_on(
    server: &MockServer,
    mount: &str,
    status: u16,
    expect: impl Into<wiremock::Times>,
) -> Arc<std::sync::Mutex<Vec<String>>> {
    struct Revoke {
        status: u16,
        seen: Arc<std::sync::Mutex<Vec<String>>>,
    }
    impl Respond for Revoke {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            self.seen.lock().unwrap().push(
                body["serial_number"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            );
            if self.status == 200 {
                ResponseTemplate::new(200).set_body_json(json!({
                    "data": { "revocation_time": 1_700_000_000, "state": "revoked" }
                }))
            } else {
                ResponseTemplate::new(self.status)
                    .set_body_json(json!({ "errors": ["storage unavailable"] }))
            }
        }
    }
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    Mock::given(method("POST"))
        .and(path(format!("/v1/{mount}/revoke")))
        .and(header("X-Vault-Token", TOKEN))
        .respond_with(Revoke {
            status,
            seen: Arc::clone(&seen),
        })
        .expect(expect)
        .mount(server)
        .await;
    seen
}

#[tokio::test]
async fn revoking_a_leaf_revokes_it_in_vault_by_serial() {
    let f = revocation_fixture().await;
    let seen = mount_revoke(&f.server, 200, 1).await;

    let outcome = f.certs.revoke(f.tenant, f.leaf).await.unwrap();

    assert_eq!(outcome, CustodianRevocation::Forwarded);
    assert_eq!(
        *seen.lock().unwrap(),
        std::slice::from_ref(&f.serial),
        "Vault must be told the serial of the certificate AXIAM revoked"
    );
    assert!(
        f.cert_repo
            .list_unforwarded_revocations(10)
            .await
            .unwrap()
            .is_empty(),
        "a forwarded revocation is not pending"
    );
    // Nothing left for the sweep: the `.expect(1)` above fails on a second call.
    assert_eq!(f.certs.forward_pending_revocations().await.unwrap(), 0);
}

#[tokio::test]
async fn a_vault_that_refuses_leaves_the_leaf_revoked_and_the_sweep_forwards_it_later() {
    let f = revocation_fixture().await;
    // The request's attempts, then one sweep while Vault still refuses.
    mount_revoke(&f.server, 503, u64::from(CUSTODIAN_REVOKE_ATTEMPTS) + 1).await;

    let outcome = f
        .certs
        .revoke(f.tenant, f.leaf)
        .await
        .expect("Vault's refusal must not fail the revocation");
    assert!(
        matches!(&outcome, CustodianRevocation::Pending { reason } if reason.contains("storage unavailable")),
        "a refused forward is pending, naming Vault's reason"
    );
    assert_eq!(
        f.certs.get(f.tenant, f.leaf).await.unwrap().status,
        CertificateStatus::Revoked,
        "AXIAM's revocation stands whatever Vault answered"
    );
    let pending = f.cert_repo.list_unforwarded_revocations(10).await.unwrap();
    assert_eq!(pending.iter().map(|c| c.id).collect::<Vec<_>>(), [f.leaf]);

    // A sweep while Vault still refuses reports it, and keeps the row pending.
    assert!(f.certs.forward_pending_revocations().await.is_err());
    // The refusal backs the row off: the next tick does not ask Vault again
    // (the mock allows exactly the three calls made so far).
    assert_eq!(f.certs.forward_pending_revocations().await.unwrap(), 0);
    f.server.verify().await;
    f.server.reset().await;

    // The backoff runs out.
    refused_and_due(&f.cert_repo, f.tenant, f.leaf, 1, "").await;
    let seen = mount_revoke(&f.server, 200, 1).await;
    assert_eq!(f.certs.forward_pending_revocations().await.unwrap(), 1);
    assert_eq!(*seen.lock().unwrap(), std::slice::from_ref(&f.serial));
    assert!(
        f.cert_repo
            .list_unforwarded_revocations(10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(f.certs.forward_pending_revocations().await.unwrap(), 0);
}

#[tokio::test]
async fn the_sweep_forwards_a_revocation_no_request_forwarded() {
    let f = revocation_fixture().await;
    let seen = mount_revoke(&f.server, 200, 1).await;

    // The repository's write alone, as a bulk path (a directory
    // deprovisioning) revokes: nothing has told Vault.
    f.cert_repo.revoke(f.tenant, f.leaf).await.unwrap();
    assert!(seen.lock().unwrap().is_empty());

    assert_eq!(f.certs.forward_pending_revocations().await.unwrap(), 1);
    assert_eq!(*seen.lock().unwrap(), std::slice::from_ref(&f.serial));
    assert_eq!(f.certs.forward_pending_revocations().await.unwrap(), 0);
}

/// Vault's `revoke`, refusing `refused` for good (a serial a `no_store` role
/// never recorded) and accepting every other serial. Returns the serials asked
/// for, in order.
async fn mount_revoke_refusing(
    server: &MockServer,
    refused: &str,
) -> Arc<std::sync::Mutex<Vec<String>>> {
    struct Revoke {
        refused: String,
        seen: Arc<std::sync::Mutex<Vec<String>>>,
    }
    impl Respond for Revoke {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            let serial = body["serial_number"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            self.seen.lock().unwrap().push(serial.clone());
            if serial == self.refused {
                // A hostile or careless Vault echoing a credential, at length.
                ResponseTemplate::new(400).set_body_json(json!({
                    "errors": [format!(
                        "certificate not found; token {TOKEN} hvs.CAESIAbcdefghijklmnop0123 {}",
                        "padding ".repeat(500)
                    )]
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "data": { "revocation_time": 1_700_000_000, "state": "revoked" }
                }))
            }
        }
    }
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    Mock::given(method("POST"))
        .and(path("/v1/pki_int/revoke"))
        .and(header("X-Vault-Token", TOKEN))
        .respond_with(Revoke {
            refused: refused.to_owned(),
            seen: Arc::clone(&seen),
        })
        .mount(server)
        .await;
    seen
}

/// #603: a serial Vault refuses for good is backed off, so the next tick does
/// not ask for it again and a later revocation is forwarded; the reason it keeps
/// is bounded and carries no token; and past the threshold the pass goes green
/// while the row is reported on its own.
#[tokio::test]
async fn a_permanently_refused_serial_does_not_block_a_later_one() {
    let f = revocation_fixture_with(2).await;
    let (refused_id, refused_serial) = f.leaves[0].clone();
    let (later_id, later_serial) = f.leaves[1].clone();
    let seen = mount_revoke_refusing(&f.server, &refused_serial).await;
    // The bulk path: only the repository's write, so no request attempted.
    f.cert_repo.revoke(f.tenant, refused_id).await.unwrap();
    f.cert_repo.revoke(f.tenant, later_id).await.unwrap();

    // Tick 1: the refused serial is tried first and fails; the later one is
    // still forwarded in the same pass.
    assert!(f.certs.forward_pending_revocations().await.is_err());
    assert_eq!(
        *seen.lock().unwrap(),
        [refused_serial.clone(), later_serial.clone()]
    );
    let pending = f.cert_repo.list_unforwarded_revocations(10).await.unwrap();
    assert_eq!(
        pending.iter().map(|c| c.id).collect::<Vec<_>>(),
        [refused_id]
    );

    // Tick 2: nothing is due. Vault is not asked for the refused serial again.
    assert_eq!(f.certs.forward_pending_revocations().await.unwrap(), 0);
    assert_eq!(seen.lock().unwrap().len(), 2, "no call while backed off");

    // What the row kept: one attempt, a bounded reason without the token.
    let later = Utc::now() + Duration::days(1);
    let row = f
        .cert_repo
        .list_due_vault_forwards(later, 10)
        .await
        .unwrap()
        .pop()
        .expect("the refused row is due once its backoff has run out");
    assert_eq!(row.certificate.id, refused_id);
    assert_eq!(row.attempts, 1);
    let reason = row.last_error.expect("the reason is kept");
    assert!(
        reason.chars().count() <= vault_forward::MAX_REASON_CHARS,
        "{reason}"
    );
    assert!(reason.contains("certificate not found"), "{reason}");
    assert!(
        !reason.contains(TOKEN) && !reason.contains("hvs."),
        "{reason}"
    );
    assert!(!reason.contains('\n'));
    let wait = row.next_attempt_at.unwrap() - Utc::now();
    assert!(
        wait > Duration::seconds(30) && wait <= Duration::minutes(1),
        "the first refusal backs off a minute: {wait}"
    );

    // Not yet past the threshold: nothing is reported as failing.
    assert_eq!(f.certs.failing_revocations().await.unwrap(), 0);

    // Brought to one refusal short of the threshold and due, the next failed
    // attempt crosses it: the pass no longer fails for the row, which is
    // reported on its own instead.
    refused_and_due(
        &f.cert_repo,
        f.tenant,
        refused_id,
        vault_forward::FAILING_AFTER_ATTEMPTS - 1,
        "refused",
    )
    .await;
    assert_eq!(f.certs.forward_pending_revocations().await.unwrap(), 0);
    assert_eq!(
        seen.lock().unwrap().len(),
        3,
        "one more attempt, as it was due"
    );
    assert_eq!(f.certs.failing_revocations().await.unwrap(), 1);
    // The wait is now the cap: 6 hours.
    let capped = f
        .cert_repo
        .list_due_vault_forwards(Utc::now() + Duration::days(1), 10)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(capped.attempts, vault_forward::FAILING_AFTER_ATTEMPTS);
    let wait = capped.next_attempt_at.unwrap() - Utc::now();
    assert!(
        wait > Duration::hours(5) && wait <= Duration::hours(6),
        "the wait is capped at six hours: {wait}"
    );
}

/// #603: two replicas sweeping at once attempt a row once between them.
#[tokio::test]
async fn two_replicas_never_attempt_the_same_row() {
    let f = revocation_fixture().await;
    let seen = mount_revoke(&f.server, 200, 1).await;
    f.cert_repo.revoke(f.tenant, f.leaf).await.unwrap();

    let (a, b) = tokio::join!(
        f.certs.forward_pending_revocations(),
        f.other_replica.forward_pending_revocations()
    );
    assert_eq!(a.unwrap() + b.unwrap(), 1, "one replica forwarded it");
    assert_eq!(*seen.lock().unwrap(), std::slice::from_ref(&f.serial));
    f.server.verify().await;
}

// ---------------------------------------------------------------------------
// a revoked tenant signing CA, on its parent's list in Vault (#612)
// ---------------------------------------------------------------------------

/// A `vault_pki` organization CA (root in `pki`, issuing intermediate in
/// `pki_int`) with one tenant signing CA the root signed, and the services
/// that revoke it and sweep.
struct TenantCaFixture {
    cas: CaService<SurrealCaCertificateRepository<TestDb>>,
    certs:
        CertService<SurrealCaCertificateRepository<TestDb>, SurrealCertificateRepository<TestDb>>,
    ca_repo: SurrealCaCertificateRepository<TestDb>,
    org: Uuid,
    tenant: Uuid,
    tenant_ca: Uuid,
    /// The tenant CA's serial as Vault spells it.
    serial: String,
    server: MockServer,
}

async fn tenant_ca_fixture() -> TenantCaFixture {
    tenant_ca_fixture_with(true).await
}

/// [`tenant_ca_fixture`]; `release_mocks` mounts the two `DELETE`s that release
/// the tenant CA's issuer and key, expected once each. A test that scripts the
/// release itself passes `false`.
async fn tenant_ca_fixture_with(release_mocks: bool) -> TenantCaFixture {
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    let tenant_int = ca_pair("Acme R&D Signing CA", Some(&root));
    mount_org_ca(&server, &root, &int).await;

    let db = setup_db().await;
    let cas = ca_service(db.clone(), &server);
    let org = Uuid::new_v4();
    let tenant = Uuid::new_v4();
    let parent = cas
        .generate(create_ca("Acme Root", org))
        .await
        .unwrap()
        .certificate;

    mount_intermediate_generate(&server, "tenant-key-id").await;
    mount_tenant_signature(&server, "Acme R&D Signing CA", &root, &tenant_int).await;
    mount_intermediate_set_signed(&server, "tenant-issuer-id").await;
    let tenant_ca = cas
        .generate_intermediate(axiam_core::models::certificate::CreateIntermediateCa {
            organization_id: org,
            tenant_id: tenant,
            parent_ca_id: parent.id,
            subject: "Acme R&D Signing CA".into(),
            key_algorithm: KeyAlgorithm::Ed25519,
            validity_days: 365,
        })
        .await
        .expect("tenant signing CA")
        .certificate;

    // Revoking the tenant CA releases its issuer and key from `pki_int`; the
    // organization's root and intermediate are not touched.
    for (kind, id) in [("issuer", "tenant-issuer-id"), ("key", "tenant-key-id")] {
        if !release_mocks {
            break;
        }
        Mock::given(method("DELETE"))
            .and(path(format!("/v1/pki_int/{kind}/{id}")))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
    }

    let ca_repo = SurrealCaCertificateRepository::new(db.clone());
    let certs = CertService::new(
        ca_repo.clone(),
        SurrealCertificateRepository::new(db),
        PkiConfig::default(),
        Arc::new(tokio::sync::Semaphore::new(4)),
        custodians(&server),
    );
    TenantCaFixture {
        cas,
        certs,
        ca_repo,
        org,
        tenant,
        serial: vault_serial(&tenant_ca.public_cert_pem),
        tenant_ca: tenant_ca.id,
        server,
    }
}

/// The CA rows the sweep still has to forward, whether due or backed off.
async fn pending_ca_forwards(f: &TenantCaFixture) -> Vec<Uuid> {
    use axiam_core::repository::CaCertificateRepository;
    f.ca_repo
        .list_due_vault_forwards(Utc::now() + Duration::days(2), 10)
        .await
        .unwrap()
        .into_iter()
        .map(|candidate| candidate.ca.id)
        .collect()
}

/// #612: revoking a tenant signing CA POSTs its serial to the `revoke` of the
/// mount its parent signed it from — the organization's root in `pki`, not the
/// leaf-issuing `pki_int` — after its own issuer is released, and leaves
/// nothing for the sweep.
#[tokio::test]
async fn revoking_a_tenant_ca_revokes_it_on_its_parents_mount_by_serial() {
    let f = tenant_ca_fixture().await;
    let seen = mount_revoke_on(&f.server, "pki", 200, 1).await;
    // The leaf-issuing mount holds the tenant CA's issuer, not its record.
    mount_revoke_on(&f.server, "pki_int", 200, 0).await;

    let outcome = f.cas.revoke(f.org, f.tenant_ca).await.unwrap();

    assert_eq!(outcome, CustodianRevocation::Forwarded);
    assert_eq!(
        *seen.lock().unwrap(),
        std::slice::from_ref(&f.serial),
        "the parent's mount must be told the serial of the CA AXIAM revoked"
    );
    // Released first, forwarded second: Vault refuses to put a serial that is
    // still an issuer of the same mount on that mount's list.
    let requests = f.server.received_requests().await.unwrap();
    let position = |m: &str, p: &str| {
        requests
            .iter()
            .position(|r| r.method.as_str() == m && r.url.path() == p)
            .unwrap_or_else(|| panic!("{m} {p} was not requested"))
    };
    assert!(
        position("DELETE", "/v1/pki_int/issuer/tenant-issuer-id")
            < position("POST", "/v1/pki/revoke")
    );
    assert_eq!(
        f.cas.get(f.org, f.tenant_ca).await.unwrap().status,
        CertificateStatus::Revoked
    );
    assert!(pending_ca_forwards(&f).await.is_empty(), "nothing pending");
    // Nothing for the sweep: the `.expect(1)` above fails on a second call.
    assert_eq!(f.certs.forward_pending_revocations().await.unwrap(), 0);
    f.server.verify().await;
}

/// #612: a forward Vault refuses leaves the CA revoked and pending; the sweep
/// retries it from the row alone — the CA's key and issuer are gone by then —
/// backs it off on a refusal like a leaf, and forwards it once Vault accepts.
#[tokio::test]
async fn a_refused_ca_forward_is_retried_by_the_sweep() {
    let f = tenant_ca_fixture().await;
    // The request's attempts, then one sweep while Vault still refuses.
    let refused = mount_revoke_on(
        &f.server,
        "pki",
        503,
        u64::from(CUSTODIAN_REVOKE_ATTEMPTS) + 1,
    )
    .await;

    let outcome = f
        .cas
        .revoke(f.org, f.tenant_ca)
        .await
        .expect("Vault's refusal must not fail the revocation");
    assert!(
        matches!(&outcome, CustodianRevocation::Pending { reason } if reason.contains("storage unavailable")),
        "a refused forward is pending, naming Vault's reason: {outcome:?}"
    );
    assert_eq!(
        f.cas.get(f.org, f.tenant_ca).await.unwrap().status,
        CertificateStatus::Revoked,
        "AXIAM's revocation stands whatever Vault answered"
    );
    assert_eq!(pending_ca_forwards(&f).await, [f.tenant_ca]);

    // A sweep while Vault still refuses reports it and backs the row off; the
    // next tick does not ask Vault again.
    assert!(f.certs.forward_pending_revocations().await.is_err());
    assert_eq!(f.certs.forward_pending_revocations().await.unwrap(), 0);
    assert_eq!(refused.lock().unwrap().len(), 3);
    assert_eq!(f.certs.failing_revocations().await.unwrap(), 0);
    f.server.verify().await;
    // Vault forgets every mock, the issuer and key deletions included: the
    // retry has nothing but the row to go on.
    f.server.reset().await;

    // The backoff runs out, and Vault accepts.
    ca_refused_and_due(&f.ca_repo, f.org, f.tenant_ca, 1, "").await;
    let seen = mount_revoke_on(&f.server, "pki", 200, 1).await;
    assert_eq!(f.certs.forward_pending_revocations().await.unwrap(), 1);
    assert_eq!(*seen.lock().unwrap(), std::slice::from_ref(&f.serial));
    assert!(pending_ca_forwards(&f).await.is_empty());
    assert_eq!(f.certs.forward_pending_revocations().await.unwrap(), 0);
    f.server.verify().await;
}

/// Vault in the single-mount layout, as far as R101W1-04 goes: the tenant CA's
/// issuer is still in the mount its serial is revoked in, so `revoke` answers
/// 400 with Vault's own text until the issuer is deleted, and 200 after.
///
/// The first `release_failures` deletions of the issuer answer 500; later ones
/// 204 and release it. `released` says whether the issuer is gone.
struct SingleMountVault {
    deletions: Arc<std::sync::atomic::AtomicUsize>,
    released: Arc<std::sync::atomic::AtomicBool>,
}

async fn mount_single_mount_vault(
    server: &MockServer,
    release_failures: usize,
) -> SingleMountVault {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    struct DeleteIssuer {
        failures: usize,
        deletions: Arc<AtomicUsize>,
        released: Arc<AtomicBool>,
    }
    impl Respond for DeleteIssuer {
        fn respond(&self, _: &Request) -> ResponseTemplate {
            if self.deletions.fetch_add(1, Ordering::SeqCst) < self.failures {
                return ResponseTemplate::new(500)
                    .set_body_json(json!({ "errors": ["storage unavailable"] }));
            }
            self.released.store(true, Ordering::SeqCst);
            ResponseTemplate::new(204)
        }
    }
    struct Revoke(Arc<AtomicBool>);
    impl Respond for Revoke {
        fn respond(&self, _: &Request) -> ResponseTemplate {
            if self.0.load(Ordering::SeqCst) {
                ResponseTemplate::new(200).set_body_json(json!({
                    "data": { "revocation_time": 1_700_000_000, "state": "revoked" }
                }))
            } else {
                ResponseTemplate::new(400).set_body_json(json!({
                    "errors": ["adding issuer (id: tenant-issuer-id) to its own CRL is not allowed"]
                }))
            }
        }
    }
    let deletions = Arc::new(AtomicUsize::new(0));
    let released = Arc::new(AtomicBool::new(false));
    Mock::given(method("DELETE"))
        .and(path("/v1/pki_int/issuer/tenant-issuer-id"))
        .respond_with(DeleteIssuer {
            failures: release_failures,
            deletions: Arc::clone(&deletions),
            released: Arc::clone(&released),
        })
        .mount(server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/v1/pki_int/key/tenant-key-id"))
        .respond_with(ResponseTemplate::new(204))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/pki/revoke"))
        .respond_with(Revoke(Arc::clone(&released)))
        .mount(server)
        .await;
    SingleMountVault {
        deletions,
        released,
    }
}

/// The method and path of every request the mock Vault has seen since the
/// `from`th, in order.
async fn requests_since(server: &MockServer, from: usize) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .skip(from)
        .map(|r| format!("{} {}", r.method, r.url.path()))
        .collect()
}

/// R101W1-04: a revocation whose issuer release failed leaves the CA an issuer
/// in its parent's mount, and Vault refuses to forward it. The request that
/// revoked it recorded nothing on the row, so the sweep's first attempt finds
/// the refusal in the answer, deletes the CA's own issuer and key again, and
/// forwards once more — inside the one claim — to a Vault that now accepts.
#[tokio::test]
async fn the_sweep_releases_a_revoked_ca_vault_refuses_as_still_an_issuer_and_then_forwards_it() {
    let f = tenant_ca_fixture_with(false).await;
    let vault = mount_single_mount_vault(&f.server, 1).await;

    let outcome = f.cas.revoke(f.org, f.tenant_ca).await.unwrap();
    assert!(
        matches!(&outcome, CustodianRevocation::Pending { reason } if reason.contains("to its own CRL is not allowed")),
        "Vault's refusal is the pending reason"
    );
    assert!(!vault.released.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(pending_ca_forwards(&f).await, [f.tenant_ca]);
    let before = f.server.received_requests().await.unwrap().len();

    assert_eq!(f.certs.forward_pending_revocations().await.unwrap(), 1);

    assert_eq!(
        requests_since(&f.server, before).await,
        [
            "POST /v1/pki/revoke",
            "DELETE /v1/pki_int/issuer/tenant-issuer-id",
            "DELETE /v1/pki_int/key/tenant-key-id",
            "POST /v1/pki/revoke",
        ],
        "refused, released, forwarded: the child's own issuer and key and nothing else"
    );
    assert!(pending_ca_forwards(&f).await.is_empty());
    // Forwarded: the next pass asks Vault nothing.
    let after = f.server.received_requests().await.unwrap().len();
    assert_eq!(f.certs.forward_pending_revocations().await.unwrap(), 0);
    assert!(requests_since(&f.server, after).await.is_empty());
}

/// R101W1-04: a row that already recorded Vault's refusal is released **before**
/// the sweep's next forward, so that forward is the first request to the
/// parent's mount. A release that finds the issuer already gone (`404`) is a
/// success, which is what makes the retry safe to repeat.
#[tokio::test]
async fn a_row_that_recorded_the_issuer_refusal_is_released_before_the_next_forward() {
    let f = tenant_ca_fixture_with(false).await;
    // The release fails in the request; every later one finds nothing to delete
    // for the key and succeeds for the issuer.
    let vault = mount_single_mount_vault(&f.server, 1).await;
    assert!(matches!(
        f.cas.revoke(f.org, f.tenant_ca).await.unwrap(),
        CustodianRevocation::Pending { .. }
    ));
    ca_refused_and_due(
        &f.ca_repo,
        f.org,
        f.tenant_ca,
        1,
        "vault pki: https://vault/v1/pki/revoke answered 400 Bad Request: adding issuer \
         (id: tenant-issuer-id) to its own CRL is not allowed",
    )
    .await;
    let before = f.server.received_requests().await.unwrap().len();

    assert_eq!(f.certs.forward_pending_revocations().await.unwrap(), 1);

    assert_eq!(
        requests_since(&f.server, before).await,
        [
            "DELETE /v1/pki_int/issuer/tenant-issuer-id",
            "DELETE /v1/pki_int/key/tenant-key-id",
            "POST /v1/pki/revoke",
        ],
        "the release comes first, the one forward second"
    );
    assert_eq!(vault.deletions.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(pending_ca_forwards(&f).await.is_empty());
}

/// R101W1-04: a release that fails again does not turn the sweep's attempt into
/// anything but a refused forward: the row backs off as before, nothing but the
/// child's own issuer was asked for, and once Vault lets the release through
/// the row is forwarded.
#[tokio::test]
async fn a_release_that_fails_again_leaves_the_forward_pending_and_backed_off() {
    let f = tenant_ca_fixture_with(false).await;
    // The request's release and the sweep's first both fail.
    let vault = mount_single_mount_vault(&f.server, 2).await;
    assert!(matches!(
        f.cas.revoke(f.org, f.tenant_ca).await.unwrap(),
        CustodianRevocation::Pending { .. }
    ));
    let before = f.server.received_requests().await.unwrap().len();

    assert!(
        f.certs.forward_pending_revocations().await.is_err(),
        "a forward Vault still refuses fails the pass"
    );
    assert_eq!(
        requests_since(&f.server, before).await,
        [
            "POST /v1/pki/revoke",
            "DELETE /v1/pki_int/issuer/tenant-issuer-id",
        ],
        "refused, release attempted and failed: no second forward, no key delete"
    );
    // Backed off: the next tick asks Vault nothing.
    let after = f.server.received_requests().await.unwrap().len();
    assert_eq!(f.certs.forward_pending_revocations().await.unwrap(), 0);
    assert!(requests_since(&f.server, after).await.is_empty());
    assert_eq!(pending_ca_forwards(&f).await, [f.tenant_ca]);

    // The backoff runs out; this time the release goes through.
    ca_refused_and_due(
        &f.ca_repo,
        f.org,
        f.tenant_ca,
        1,
        "vault pki: adding issuer (id: tenant-issuer-id) to its own CRL is not allowed",
    )
    .await;
    assert_eq!(f.certs.forward_pending_revocations().await.unwrap(), 1);
    assert!(vault.released.load(std::sync::atomic::Ordering::SeqCst));
    assert!(pending_ca_forwards(&f).await.is_empty());
}

/// R101W1-04: a refusal that is not the issuer's own does not release anything:
/// the sweep's `DELETE`s are for Vault's one named refusal only. (The 503 case
/// of `a_refused_ca_forward_is_retried_by_the_sweep` pins it through the
/// `.expect(1)` on the deletions; this pins the same for a 400 with other text.)
#[tokio::test]
async fn another_400_from_vault_releases_nothing() {
    let f = tenant_ca_fixture().await;
    let refused = mount_revoke_on(
        &f.server,
        "pki",
        400,
        u64::from(CUSTODIAN_REVOKE_ATTEMPTS) + 1,
    )
    .await;
    assert!(matches!(
        f.cas.revoke(f.org, f.tenant_ca).await.unwrap(),
        CustodianRevocation::Pending { .. }
    ));
    assert!(f.certs.forward_pending_revocations().await.is_err());
    assert_eq!(refused.lock().unwrap().len(), 3);
    // `.expect(1)` on each release mock: the request's deletions only.
    f.server.verify().await;
}

/// #612: deleting a tenant forwards its signing CA's revocation with one
/// attempt and counts one Vault did not take; a CA forward refused past the
/// threshold stops failing the pass and is counted with the failing leaves.
#[tokio::test]
async fn a_tenant_deletion_counts_a_pending_ca_forward_and_a_stuck_one_is_failing() {
    let f = tenant_ca_fixture().await;
    let refused = mount_revoke_on(&f.server, "pki", 503, 2).await;

    let revoked = f.cas.revoke_tenant_cas(f.org, f.tenant).await.unwrap();
    assert_eq!(revoked.revoked, 1);
    assert_eq!(revoked.vault_pending, 1, "one attempt, refused, pending");
    assert_eq!(refused.lock().unwrap().len(), 1, "one attempt per CA");

    // One refusal short of the threshold, and due: the next refusal crosses it.
    ca_refused_and_due(
        &f.ca_repo,
        f.org,
        f.tenant_ca,
        vault_forward::FAILING_AFTER_ATTEMPTS - 1,
        "refused",
    )
    .await;
    assert_eq!(f.certs.failing_revocations().await.unwrap(), 0);
    assert_eq!(
        f.certs.forward_pending_revocations().await.unwrap(),
        0,
        "a row past the threshold does not fail the pass"
    );
    assert_eq!(refused.lock().unwrap().len(), 2);
    assert_eq!(f.certs.failing_revocations().await.unwrap(), 1);
    assert_eq!(pending_ca_forwards(&f).await, [f.tenant_ca]);
    f.server.verify().await;
}

// ---------------------------------------------------------------------------
// Wave-5 review F3(c): a leaf refused by the profile check is revoked in Vault
// ---------------------------------------------------------------------------

/// What a [`FaultySigner`] does to a leaf before it signs it.
type Fault = fn(&mut rcgen::CertificateSigningRequestParams);

/// Signs like [`SignVerbatim`], but something AXIAM did not ask for, and
/// records what it signed.
struct FaultySigner {
    issuer_key_pem: String,
    issuer_cert_pem: String,
    fault: Fault,
    signed: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Respond for FaultySigner {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        let pem = signed_as_vault_does(
            &body,
            &self.issuer_key_pem,
            &self.issuer_cert_pem,
            self.fault,
        );
        self.signed.lock().unwrap().push(pem.clone());
        ResponseTemplate::new(200).set_body_json(json!({
            "data": { "certificate": pem, "ca_chain": [self.issuer_cert_pem] }
        }))
    }
}

/// How AXIAM asks for the leaf a [`FaultySigner`] signs.
#[derive(Clone, Copy, Debug)]
enum Ask {
    Generate,
    CallerCsr,
}

/// A leaf from a Vault with `fault`, or, with `other_key`, from one that signs
/// with a key other than the CA's: whether AXIAM issued it, and whether it
/// revoked in Vault what Vault had signed.
async fn through_a_faulty_vault(fault: Fault, other_key: bool, how: Ask) -> (bool, bool) {
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    mock_generation(&server, &root, &int).await;
    let signer = if other_key {
        ca_pair("Acme Intermediate", None)
    } else {
        int
    };
    let signed = Arc::new(std::sync::Mutex::new(Vec::new()));
    Mock::given(method("POST"))
        .and(path("/v1/pki_int/issuer/int-issuer-id/sign-verbatim"))
        .respond_with(FaultySigner {
            issuer_key_pem: signer.0,
            issuer_cert_pem: signer.1,
            fault,
            signed: Arc::clone(&signed),
        })
        .expect(1)
        .mount(&server)
        .await;
    let revoked = mount_revoke(&server, 200, 0..=1).await;

    let db = setup_db().await;
    let org = Uuid::new_v4();
    let ca = ca_service(db.clone(), &server)
        .generate(create_ca("Acme Root", org))
        .await
        .unwrap();
    let certs = CertService::new(
        SurrealCaCertificateRepository::new(db.clone()),
        SurrealCertificateRepository::new(db),
        PkiConfig::default(),
        Arc::new(tokio::sync::Semaphore::new(4)),
        custodians(&server),
    );
    let (tenant_id, issuer_ca_id) = (Uuid::new_v4(), ca.certificate.id);
    let issued = match how {
        Ask::Generate => certs
            .generate(
                org,
                IssuingScope::Organization,
                CreateCertificate {
                    tenant_id,
                    issuer_ca_id,
                    subject: "device-001".into(),
                    cert_type: CertificateType::Device,
                    key_algorithm: KeyAlgorithm::Ed25519,
                    validity_days: 30,
                    metadata: None,
                    subject_alt_names: vec![],
                    user_id: None,
                },
                Some(90),
                &[],
            )
            .await
            .is_ok(),
        Ask::CallerCsr => certs
            .sign_csr(
                org,
                IssuingScope::Organization,
                axiam_core::models::certificate::SignCertificateCsr {
                    tenant_id,
                    issuer_ca_id,
                    csr_pem: caller_csr("device-001"),
                    cert_type: CertificateType::Device,
                    validity_days: 30,
                    metadata: None,
                    subject_alt_names: vec![],
                    user_id: None,
                },
                Some(90),
                &[],
                &Default::default(),
            )
            .await
            .is_ok(),
    };

    let serials: Vec<_> = signed
        .lock()
        .unwrap()
        .iter()
        .map(|pem| vault_serial(pem))
        .collect();
    assert_eq!(serials.len(), 1, "Vault signed exactly one leaf");
    let revoked = revoked.lock().unwrap().clone();
    (issued, revoked == serials)
}

/// The check of the signed leaf refuses it, so AXIAM stores nothing — but Vault
/// keeps what `sign-verbatim` issues, and a certificate nobody may use must not
/// stay valid there. It is revoked in Vault by serial.
#[tokio::test]
async fn a_leaf_the_profile_check_refuses_is_revoked_in_vault() {
    // The AD SID, an identity-bearing private extension.
    let fault: Fault = |csr| {
        csr.params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 311, 25, 2],
                vec![0x04, 0x01, 0x00],
            ));
    };
    assert_eq!(
        through_a_faulty_vault(fault, false, Ask::Generate).await,
        (false, true),
        "(issued, revoked in Vault)"
    );
}

/// #957: what comes back is compared with what was asked for, on both ways to
/// ask. Each leaf here passes the list of extensions.
#[tokio::test]
async fn a_leaf_other_than_the_one_asked_for_is_refused_and_revoked_in_vault() {
    use rcgen::{ExtendedKeyUsagePurpose, KeyUsagePurpose, SanType};

    let faults: [(&str, Fault); 9] = [
        ("another subject", |csr| {
            csr.params.distinguished_name = rcgen::DistinguishedName::new();
            csr.params
                .distinguished_name
                .push(DnType::CommonName, "device-002");
        }),
        ("one more attribute in the subject", |csr| {
            csr.params
                .distinguished_name
                .push(DnType::OrganizationName, "Somebody Else");
        }),
        ("another key", |csr| {
            let other = caller_csr("device-001");
            csr.public_key = rcgen::CertificateSigningRequestParams::from_pem(&other)
                .unwrap()
                .public_key;
        }),
        ("a longer validity", |csr| {
            csr.params.not_after += time::Duration::days(30);
        }),
        ("a validity that is over", |csr| {
            csr.params.not_before -= time::Duration::days(60);
            csr.params.not_after -= time::Duration::days(60);
        }),
        ("a name nobody asked for", |csr| {
            csr.params.subject_alt_names =
                vec![SanType::DnsName("login.example.com".try_into().unwrap())];
        }),
        ("another purpose", |csr| {
            csr.params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::ServerAuth);
        }),
        ("no stated purpose", |csr| {
            csr.params.extended_key_usages.clear();
        }),
        ("another usage", |csr| {
            csr.params.key_usages.push(KeyUsagePurpose::KeyCertSign);
        }),
    ];
    let mut wrong = Vec::new();
    for how in [Ask::Generate, Ask::CallerCsr] {
        for (what, fault) in faults {
            if through_a_faulty_vault(fault, false, how).await != (false, true) {
                wrong.push(format!("{how:?}: {what}"));
            }
        }
        if through_a_faulty_vault(|_| {}, true, how).await != (false, true) {
            wrong.push(format!("{how:?}: a signature of another key"));
        }
        // The harness itself: an honest signer's leaf is issued and kept, and a
        // shorter validity is the signer's to give.
        for fault in [(|_| {}) as Fault, |csr| {
            csr.params.not_after -= time::Duration::days(20);
        }] {
            assert_eq!(
                through_a_faulty_vault(fault, false, how).await,
                (true, false)
            );
        }
    }
    assert!(wrong.is_empty(), "issued or not revoked: {wrong:#?}");
}

/// H-109 — the same floor where Vault does the signing.
#[tokio::test]
async fn an_rsa_2048_tenant_csr_never_reaches_sign_intermediate() {
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    mount_org_ca(&server, &root, &int).await;

    let svc = ca_service(setup_db().await, &server);
    let org = Uuid::new_v4();
    let parent = svc
        .generate(create_ca("Acme Root", org))
        .await
        .unwrap()
        .certificate;
    let before = server.received_requests().await.unwrap().len();

    let err = svc
        .sign_intermediate_csr(
            axiam_core::models::certificate::SignIntermediateCsr {
                organization_id: org,
                tenant_id: Uuid::new_v4(),
                parent_ca_id: parent.id,
                csr_pem: support::rsa_csr(2048, "Weak Tenant CA"),
                validity_days: 365,
            },
            &Default::default(),
        )
        .await
        .expect_err("a 2048-bit key must not be signed as a CA");
    assert!(
        matches!(err, axiam_core::error::AxiamError::Validation { .. }),
        "got {err:?}"
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        before,
        "Vault must not be asked"
    );
}

/// H-056 — `sign-verbatim` copies the subject, so an `O` or `OU` that is not
/// the organization's or the tenant's never gets there.
#[tokio::test]
async fn h056_a_foreign_o_or_ou_never_reaches_sign_verbatim() {
    for kind in [DnType::OrganizationName, DnType::OrganizationalUnitName] {
        let err = a_csr_vault_must_never_see(csr_with_subject(&[
            (kind, "system:masters"),
            (DnType::CommonName, "device-001"),
        ]))
        .await;
        assert!(matches!(err, AxiamError::Validation { .. }), "got {err:?}");
    }
}

/// H-056 — and on a tenant signing CA.
#[tokio::test]
async fn h056_a_foreign_o_never_reaches_sign_intermediate() {
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    mount_org_ca(&server, &root, &int).await;

    let svc = ca_service(setup_db().await, &server);
    let org = Uuid::new_v4();
    let parent = svc
        .generate(create_ca("Acme Root", org))
        .await
        .unwrap()
        .certificate;
    let before = server.received_requests().await.unwrap().len();

    let err = svc
        .sign_intermediate_csr(
            axiam_core::models::certificate::SignIntermediateCsr {
                organization_id: org,
                tenant_id: Uuid::new_v4(),
                parent_ca_id: parent.id,
                csr_pem: csr_with_subject(&[
                    (DnType::OrganizationName, "Somebody Else"),
                    (DnType::CommonName, "Tenant CA"),
                ]),
                validity_days: 365,
            },
            &Default::default(),
        )
        .await
        .expect_err("refused before Vault is asked");
    assert!(matches!(err, AxiamError::Validation { .. }), "got {err:?}");
    assert_eq!(server.received_requests().await.unwrap().len(), before);
}

/// H-056 — `sign-intermediate` takes nothing from the CSR's subject, so the
/// kept attributes are stated to it, as lists.
#[tokio::test]
async fn h056_the_kept_subject_is_stated_to_sign_intermediate() {
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    let tenant_ca = ca_pair("Tenant CA", Some(&root));
    mount_org_ca(&server, &root, &int).await;

    let svc = ca_service(setup_db().await, &server);
    let org = Uuid::new_v4();
    let parent = svc
        .generate(create_ca("Acme Root", org))
        .await
        .unwrap()
        .certificate;
    mount_tenant_signature(&server, "Tenant CA", &root, &tenant_ca).await;

    svc.sign_intermediate_csr(
        axiam_core::models::certificate::SignIntermediateCsr {
            organization_id: org,
            tenant_id: Uuid::new_v4(),
            parent_ca_id: parent.id,
            csr_pem: csr_with_subject(&[
                (DnType::CountryName, "IT"),
                (DnType::OrganizationName, "Acme, Inc"),
                (DnType::OrganizationalUnitName, "Factory"),
                (DnType::CommonName, "Tenant CA"),
            ]),
            validity_days: 365,
        },
        &axiam_pki::SubjectNames {
            organization: Some("Acme, Inc".into()),
            tenant: Some("Factory".into()),
        },
    )
    .await
    .expect("signed");

    let request = server.received_requests().await.unwrap().pop().unwrap();
    assert!(request.url.path().ends_with("/sign-intermediate"));
    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(body["country"], json!(["IT"]));
    assert_eq!(body["organization"], json!(["Acme, Inc"]));
    assert_eq!(body["ou"], json!(["Factory"]));
    assert_eq!(body["use_csr_values"], json!(false));
}

// ---------------------------------------------------------------------------
// S1 gate B F1 / F2: `sign-verbatim` copies the subject, so what AXIAM cannot
// vouch for is refused
// ---------------------------------------------------------------------------

/// `sign_csr` under a `vault_pki` CA whose `sign-verbatim` must be asked
/// `calls` times.
async fn sign_through_vault(
    subject: &[(DnType, &str)],
    names: &axiam_pki::SubjectNames,
    calls: u64,
) -> axiam_core::error::AxiamResult<axiam_core::models::certificate::Certificate> {
    let (certs, org, ca_id, _seen, _server) = vault_fixture(calls).await;
    certs
        .sign_csr(
            org,
            IssuingScope::Organization,
            axiam_core::models::certificate::SignCertificateCsr {
                tenant_id: Uuid::new_v4(),
                issuer_ca_id: ca_id,
                csr_pem: support::csr_with_names(subject),
                cert_type: CertificateType::Device,
                validity_days: 30,
                metadata: None,
                subject_alt_names: vec![],
                user_id: None,
            },
            Some(90),
            &[],
            names,
        )
        .await
}

#[tokio::test]
async fn an_attribute_axiam_cannot_verify_never_reaches_sign_verbatim() {
    let custom = |oid: &[u64]| DnType::CustomDnType(oid.to_vec());
    for (kind, named) in [
        (custom(&[2, 5, 4, 5]), "serialNumber"),
        (custom(&[0, 9, 2342, 19_200_300, 100, 1, 1]), "UID"),
        (custom(&[1, 2, 840, 113_549, 1, 9, 1]), "emailAddress"),
        (custom(&[0, 9, 2342, 19_200_300, 100, 1, 25]), "DC"),
        (custom(&[2, 5, 4, 12]), "2.5.4.12"),
        (custom(&[2, 5, 4, 97]), "2.5.4.97"),
    ] {
        let err = sign_through_vault(
            &[(kind, "somebody-else"), (DnType::CommonName, "device-001")],
            &Default::default(),
            0,
        )
        .await
        .expect_err(named);
        assert!(
            matches!(&err, AxiamError::Validation { message } if message.contains(named)),
            "{named}: a 400 naming the attribute (text withheld)"
        );
    }
}

#[tokio::test]
async fn an_attribute_that_reads_as_two_never_reaches_sign_verbatim() {
    for (kind, value) in [
        (DnType::CountryName, "IT, O=Partner"),
        (DnType::CountryName, "it"),
        (DnType::LocalityName, "Rome, O=Partner"),
        (DnType::StateOrProvinceName, "RM, O=Partner"),
        (
            DnType::CustomDnType(vec![2, 5, 4, 9]),
            "Via Appia 1, O=Partner",
        ),
    ] {
        let err = sign_through_vault(
            &[(kind.clone(), value), (DnType::CommonName, "gw")],
            &Default::default(),
            0,
        )
        .await
        .expect_err(value);
        assert!(
            matches!(err, AxiamError::Validation { .. }),
            "{kind:?} {value}: {err:?}"
        );
    }
}

#[tokio::test]
async fn an_address_and_the_known_names_still_reach_sign_verbatim() {
    let issued = sign_through_vault(
        &[
            (DnType::CountryName, "IT"),
            (DnType::StateOrProvinceName, "Roma"),
            (DnType::LocalityName, "Rome, EUR"),
            (DnType::CustomDnType(vec![2, 5, 4, 9]), "Via Appia 1"),
            (DnType::OrganizationName, "Acme Corp"),
            (DnType::OrganizationalUnitName, "Factory"),
            (DnType::CommonName, "device-001"),
        ],
        &axiam_pki::SubjectNames {
            organization: Some("Acme Corp".into()),
            tenant: Some("Factory".into()),
        },
        1,
    )
    .await
    .expect("signed");
    assert_eq!(issued.subject, "device-001");
}

#[tokio::test]
async fn a_system_name_never_reaches_vault_even_when_it_is_the_organizations() {
    for name in ["system:masters", "SYSTEM:masters"] {
        for kind in [DnType::OrganizationName, DnType::OrganizationalUnitName] {
            let err = sign_through_vault(
                &[(kind, name), (DnType::CommonName, "device-001")],
                &axiam_pki::SubjectNames {
                    organization: Some(name.into()),
                    tenant: Some(name.into()),
                },
                0,
            )
            .await
            .expect_err(name);
            assert!(matches!(err, AxiamError::Validation { .. }), "{err:?}");
        }
    }
}

/// The CSR paths of a tenant signing CA: the same `O` and `C` rules, before
/// Vault is asked.
#[tokio::test]
async fn a_system_name_or_a_forged_country_never_reaches_sign_intermediate() {
    let server = MockServer::start().await;
    let root = ca_pair("Acme Root", None);
    let int = ca_pair("Acme Intermediate", Some(&root));
    mount_org_ca(&server, &root, &int).await;
    let svc = ca_service(setup_db().await, &server);
    let org = Uuid::new_v4();
    let parent = svc
        .generate(create_ca("Acme Root", org))
        .await
        .unwrap()
        .certificate;
    let before = server.received_requests().await.unwrap().len();

    for (kind, value) in [
        (DnType::OrganizationName, "system:masters"),
        (DnType::CountryName, "IT, O=Partner"),
    ] {
        let err = svc
            .sign_intermediate_csr(
                axiam_core::models::certificate::SignIntermediateCsr {
                    organization_id: org,
                    tenant_id: Uuid::new_v4(),
                    parent_ca_id: parent.id,
                    csr_pem: csr_with_subject(&[(kind, value), (DnType::CommonName, "Tenant CA")]),
                    validity_days: 365,
                },
                &axiam_pki::SubjectNames {
                    organization: Some("system:masters".into()),
                    tenant: None,
                },
            )
            .await
            .expect_err(value);
        assert!(matches!(err, AxiamError::Validation { .. }), "{err:?}");
    }
    assert_eq!(server.received_requests().await.unwrap().len(), before);
}

/// S2 review A, Q6: nor does a name that reads as several attributes.
#[tokio::test]
async fn a_name_with_an_equals_sign_never_reaches_vault_even_when_it_is_the_organizations() {
    let name = "Acme,O=Partner";
    for kind in [DnType::OrganizationName, DnType::OrganizationalUnitName] {
        let err = sign_through_vault(
            &[(kind, name), (DnType::CommonName, "device-001")],
            &axiam_pki::SubjectNames {
                organization: Some(name.into()),
                tenant: Some(name.into()),
            },
            0,
        )
        .await
        .expect_err(name);
        assert!(matches!(err, AxiamError::Validation { .. }), "{err:?}");
    }
}

/// Dropping the fake Vault must not depend on how much a test did before: a
/// task that has spent its tokio budget still gets to the end.
#[test]
fn the_fake_vault_is_dropped_by_a_task_that_has_spent_its_budget() {
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let server = MockServer::start().await;
                let spare = tokio::sync::Semaphore::new(1);
                while tokio::task::coop::has_budget_remaining() {
                    drop(spare.acquire().await.unwrap());
                }
                drop(server);
            });
        done.send(()).unwrap();
    });
    finished
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("the test hangs in the server's drop");
}

/// The server is dropped on another thread, and an expectation that was not met
/// still fails the test there.
#[tokio::test]
#[should_panic(expected = "Verifications failed")]
async fn an_unmet_expectation_of_the_fake_vault_still_fails_the_test() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
}
