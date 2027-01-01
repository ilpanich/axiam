//! An attestation certificate signed with RSA and SHA-1 vouches for nothing,
//! while a root that signed *itself* with SHA-1 stays a root: a trust anchor's
//! own signature is no evidence, and sixteen roots of the FIDO Metadata
//! Service are signed that way (TA-33).
//!
//! The ceremony is `WebauthnService`'s, with a software authenticator whose
//! `packed` attestation this file signs under a CA of its own.

use std::collections::BTreeMap;

use axiam_auth::config::AuthConfig;
use axiam_auth::webauthn::WebauthnService;
use axiam_core::error::AxiamResult;
use axiam_core::models::mds::MdsEntry;
use axiam_core::models::webauthn_policy::{
    AttestationMode, UnknownAaguidAction, WebauthnAttestationPolicy,
};
use axiam_core::repository::{AttestationMetadataSource, AttestationRootMaterial};
use axiam_db::SurrealWebauthnCredentialRepository;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyUsagePurpose};
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use rsa::pkcs8::EncodePrivateKey;
use sha2::{Digest, Sha256};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;
use webauthn_rs::prelude::{AttestationCaList, AttestationCaListBuilder};

const PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n-----END PRIVATE KEY-----"; // nosemgrep: generic.secrets.security.detected-private-key
const PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n-----END PUBLIC KEY-----";
const ORIGIN: &str = "http://localhost:8090";
const AAGUID: Uuid = Uuid::from_u128(0x0a11_ce00_0000_4000_8000_0000_0000_0001);

/// `shaNNNWithRSAEncryption`, whose last byte names the hash.
const SHA256_WITH_RSA: [u8; 11] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
];

/// The DER header of a `SEQUENCE` and its contents' length: `(header, content)`.
fn sequence(der: &[u8]) -> (usize, usize) {
    assert_eq!(der[0], 0x30);
    match der[1] {
        short @ 0..0x80 => (2, short.into()),
        long => {
            let octets = usize::from(long & 0x7f);
            let length = der[2..2 + octets]
                .iter()
                .fold(0, |sum, byte| (sum << 8) | usize::from(*byte));
            (2 + octets, length)
        }
    }
}

/// An RSA CA that can sign with SHA-1.
struct VendorCa {
    key: rsa::PrivateKey,
    issuer: Issuer<'static, rcgen::KeyPair>,
    root: Vec<u8>,
}

impl VendorCa {
    fn new() -> Self {
        let key = rsa::PrivateKey::new(&mut rand::rng(), 2048).unwrap();
        let pem = key.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF).unwrap();
        let pair =
            rcgen::KeyPair::from_pkcs8_pem_and_sign_algo(&pem, &rcgen::PKCS_RSA_SHA256).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "Vendor Root");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let root = params.self_signed(&pair).unwrap().der().to_vec();
        Self {
            key,
            issuer: Issuer::new(params, pair),
            root,
        }
    }

    /// `certificate`, which this CA signed with SHA-256, signed with SHA-1.
    fn with_sha1(&self, certificate: &[u8]) -> Vec<u8> {
        let mut der = certificate.to_vec();
        for at in 0..der.len() - SHA256_WITH_RSA.len() {
            if der[at..].starts_with(&SHA256_WITH_RSA) {
                der[at + SHA256_WITH_RSA.len() - 1] = 0x05;
            }
        }
        let (outer, _) = sequence(&der);
        let (header, length) = sequence(&der[outer..]);
        let signed = &der[outer..outer + header + length];
        // DigestInfo for SHA-1, RFC 8017 §9.2.
        let mut info = vec![
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
            0x14,
        ];
        info.extend_from_slice(
            ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, signed).as_ref(),
        );
        let signature = self
            .key
            .sign(rsa::Pkcs1v15Sign::new_unprefixed(), &info)
            .unwrap();
        let start = der.len() - signature.len();
        der[start..].copy_from_slice(&signature);
        der
    }
}

/// CBOR, by hand: the head of a text, a byte string or an array.
fn head(major: u8, len: usize) -> Vec<u8> {
    match len {
        0..24 => vec![major | len as u8],
        24..256 => vec![major | 24, len as u8],
        _ => [vec![major | 25], (len as u16).to_be_bytes().to_vec()].concat(),
    }
}

fn text(t: &str) -> Vec<u8> {
    [head(0x60, t.len()), t.as_bytes().to_vec()].concat()
}

fn bytes(b: &[u8]) -> Vec<u8> {
    [head(0x40, b.len()), b.to_vec()].concat()
}

struct NoMetadata;

impl AttestationMetadataSource for NoMetadata {
    async fn blob_no(&self) -> AxiamResult<Option<i64>> {
        Ok(None)
    }
    async fn get_entry(&self, _aaguid: Uuid) -> AxiamResult<Option<MdsEntry>> {
        Ok(None)
    }
    async fn attestation_roots(
        &self,
        _allowed_aaguids: Option<&[Uuid]>,
    ) -> AxiamResult<Vec<AttestationRootMaterial>> {
        Ok(vec![])
    }
}

/// Register with an authenticator whose attestation certificate is
/// `certificate` of `attestation_key`, `root` being the one trusted root.
async fn register(
    service: &WebauthnService<SurrealWebauthnCredentialRepository<Db>>,
    root: &[u8],
    certificate: &[u8],
    attestation_key: &rcgen::KeyPair,
) -> Result<(), String> {
    let roots = || -> AttestationCaList {
        let mut builder = AttestationCaListBuilder::new();
        builder
            .insert_device_der(root, AAGUID, "Test key".into(), BTreeMap::new())
            .unwrap();
        builder.build()
    };
    let (tenant, user) = (Uuid::new_v4(), Uuid::new_v4());
    let (options, token) = service
        .start_attested_registration(tenant, Uuid::new_v4(), user, "alice", roots())
        .await
        .unwrap();
    let options = serde_json::to_value(options).unwrap();
    let client_data = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.create",
        "challenge": options["publicKey"]["challenge"],
        "origin": ORIGIN,
        "crossOrigin": false,
    }))
    .unwrap();

    let rng = ring::rand::SystemRandom::new();
    let signer = |pkcs8: &[u8]| {
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng).unwrap()
    };
    let credential = signer(
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .unwrap()
            .as_ref(),
    );
    let point = credential.public_key().as_ref();
    let credential_id = Uuid::new_v4();
    let mut auth_data = Sha256::digest(b"localhost").to_vec();
    auth_data.push(0x45); // user present, user verified, attested credential
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(AAGUID.as_bytes());
    auth_data.extend_from_slice(&16u16.to_be_bytes());
    auth_data.extend_from_slice(credential_id.as_bytes());
    // COSE_Key {1: EC2, 3: ES256, -1: P-256, -2: x, -3: y}
    auth_data.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21]);
    auth_data.extend(bytes(&point[1..33]));
    auth_data.push(0x22);
    auth_data.extend(bytes(&point[33..65]));

    let signed = [&auth_data[..], Sha256::digest(&client_data).as_slice()].concat();
    let signature = signer(&attestation_key.serialize_der())
        .sign(&rng, &signed)
        .unwrap();
    let attestation = [
        vec![0xa3],
        text("fmt"),
        text("packed"),
        text("attStmt"),
        vec![0xa3],
        text("alg"),
        vec![0x26], // -7, ES256
        text("sig"),
        bytes(signature.as_ref()),
        text("x5c"),
        vec![0x81],
        bytes(certificate),
        text("authData"),
        bytes(&auth_data),
    ]
    .concat();
    let id = URL_SAFE_NO_PAD.encode(credential_id.as_bytes());
    let response = serde_json::from_value(serde_json::json!({
        "id": id,
        "rawId": id,
        "response": {
            "attestationObject": URL_SAFE_NO_PAD.encode(&attestation),
            "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data),
        },
        "extensions": {},
        "type": "public-key",
    }))
    .unwrap();
    let policy = WebauthnAttestationPolicy {
        mode: AttestationMode::DirectRequired,
        unknown_aaguid: Some(UnknownAaguidAction::Allow),
        ..WebauthnAttestationPolicy::default()
    };
    service
        .finish_attested_registration(
            tenant,
            user,
            &token,
            "my key",
            &response,
            &policy,
            &NoMetadata,
            &roots(),
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[tokio::test]
async fn sha1_is_refused_in_an_attestation_chain_and_not_in_its_anchor() {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let config = AuthConfig {
        jwt_private_key_pem: PRIV_PEM.into(),
        jwt_public_key_pem: PUB_PEM.into(),
        webauthn_rp_id: "localhost".into(),
        webauthn_rp_origin: ORIGIN.into(),
        webauthn_rp_name: "AXIAM-Test".into(),
        mfa_encryption_key: Some(*Sha256::digest(Uuid::new_v4().as_bytes()).as_ref()),
        ..AuthConfig::default()
    };
    let service =
        WebauthnService::new(SurrealWebauthnCredentialRepository::new(db), config).unwrap();

    let vendor = VendorCa::new();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    // WebAuthn §8.2.1: what a packed attestation certificate must state.
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    for (attribute, value) in [
        (DnType::CountryName, "IT"),
        (DnType::OrganizationName, "Vendor"),
        (DnType::OrganizationalUnitName, "Authenticator Attestation"),
        (DnType::CommonName, "Test key"),
    ] {
        params.distinguished_name.push(attribute, value);
    }
    params.is_ca = IsCa::ExplicitNoCa;
    let certificate = params.signed_by(&key, &vendor.issuer).unwrap();
    let certificate = certificate.der().to_vec();

    let sha256_root = register(&service, &vendor.root, &certificate, &key).await;
    assert_eq!(sha256_root, Ok(()), "SHA-256 throughout");
    let sha1_root = vendor.with_sha1(&vendor.root);
    assert_eq!(
        register(&service, &sha1_root, &certificate, &key).await,
        Ok(()),
        "the root signed itself with SHA-1"
    );
    let refused = register(
        &service,
        &vendor.root,
        &vendor.with_sha1(&certificate),
        &key,
    )
    .await;
    assert!(refused.is_err(), "the chain is signed with SHA-1");
}
