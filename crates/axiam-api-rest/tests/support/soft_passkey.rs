//! A software passkey: answers a registration and an assertion challenge the
//! way an authenticator without attestation and without a counter does.

#![allow(dead_code)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rcgen::SigningKey as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// The relying party of the test configuration.
pub const RP_ID: &str = "localhost";
pub const RP_ORIGIN: &str = "http://localhost:8090";

pub struct SoftPasskey {
    key: rcgen::KeyPair,
    id: Vec<u8>,
}

impl SoftPasskey {
    pub fn new() -> Self {
        Self {
            key: rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap(),
            id: Uuid::new_v4().as_bytes().to_vec(),
        }
    }

    /// The `challenge` of a `start` answer.
    fn challenge(started: &Value) -> &str {
        started["challenge"]["publicKey"]["challenge"]
            .as_str()
            .unwrap_or_else(|| panic!("no challenge: {started}"))
    }

    fn client_data(kind: &str, challenge: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": kind,
            "challenge": challenge,
            "origin": RP_ORIGIN,
            "crossOrigin": false,
        }))
        .unwrap()
    }

    /// The `response` of `register/finish`.
    pub fn register(&self, started: &Value) -> Value {
        let point = self.key.public_key_raw();
        let mut cose = vec![0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        cose.extend_from_slice(&point[1..33]);
        cose.extend_from_slice(&[0x22, 0x58, 0x20]);
        cose.extend_from_slice(&point[33..65]);
        let mut auth_data = Sha256::digest(RP_ID.as_bytes()).to_vec();
        auth_data.push(0x45); // UP | UV | AT
        auth_data.extend_from_slice(&[0u8; 20]); // counter, AAGUID
        auth_data.extend_from_slice(&u16::try_from(self.id.len()).unwrap().to_be_bytes());
        auth_data.extend_from_slice(&self.id);
        auth_data.extend_from_slice(&cose);
        let mut attestation = b"\xA3\x63fmt\x64none\x67attStmt\xA0\x68authData\x58".to_vec();
        attestation.push(u8::try_from(auth_data.len()).unwrap());
        attestation.extend_from_slice(&auth_data);
        let client_data = Self::client_data("webauthn.create", Self::challenge(started));
        json!({
            "id": URL_SAFE_NO_PAD.encode(&self.id),
            "rawId": URL_SAFE_NO_PAD.encode(&self.id),
            "type": "public-key",
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(&attestation),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data),
            },
            "extensions": {},
        })
    }

    /// The `response` of an authentication `start` answer.
    pub fn assert(&self, started: &Value, user_id: Uuid) -> Value {
        let mut auth_data = Sha256::digest(RP_ID.as_bytes()).to_vec();
        auth_data.push(0x05); // UP | UV
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        let client_data = Self::client_data("webauthn.get", Self::challenge(started));
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data));
        json!({
            "id": URL_SAFE_NO_PAD.encode(&self.id),
            "rawId": URL_SAFE_NO_PAD.encode(&self.id),
            "type": "public-key",
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data),
                "signature": URL_SAFE_NO_PAD.encode(self.key.sign(&signed).unwrap()),
                "userHandle": URL_SAFE_NO_PAD.encode(user_id.as_bytes()),
            },
            "extensions": {},
        })
    }
}
