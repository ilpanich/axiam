//! The registry of every cryptographic algorithm AXIAM uses (CA-05, #1107).
//!
//! One [`CryptoUse`] for each purpose: what is accepted, what is used now, what
//! is only still accepted, which secret keys it, and which files may touch the
//! library behind it. This is the place to look when an algorithm has to go.
//!
//! **Data, not a switch.** Nothing in a server path reads this module, and
//! changing a value here changes no behaviour. It stays true because two things
//! check it:
//!
//! - in each crate, a test compares the real constant or a real output with the
//!   entry, so neither can change alone;
//! - `scripts/check-crypto-primitives.py` fails when a file uses a primitive
//!   library that no entry gives it, and when an entry names a file or a library
//!   without a use left. It reads [`REGISTRY`] as text: keep every entry a plain
//!   literal in it.
//!
//! Not in here: random numbers (the operating system's generator seeds them all),
//! UUIDv5 record ids (SHA-1 by definition, never a security decision), the TLS
//! that a library sets up for itself, and what the admin UI, the SDKs and the
//! database do. `claude_dev/crypto-policy.md` explains how to change an entry.

use serde::{Serialize, Serializer};

use crate::secrets;

macro_rules! algorithms {
    ($($variant:ident = $name:literal,)*) => {
        /// An algorithm, a cipher suite, a key-exchange group or a protocol version.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[allow(missing_docs)] // each one is documented by its name
        pub enum Alg {
            $($variant,)*
        }

        impl Alg {
            /// All of them.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// The name in the standard that defines it.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                }
            }
        }
    };
}

algorithms! {
    // Digests, MACs and key derivation.
    Sha1 = "SHA-1",
    Sha256 = "SHA-256",
    HmacSha1 = "HMAC-SHA-1",
    HmacSha256 = "HMAC-SHA-256",
    HmacSha512 = "HMAC-SHA-512",
    HkdfSha256 = "HKDF-SHA-256",
    Argon2id = "Argon2id",
    Scrypt = "scrypt",
    // Encryption.
    Aes256Gcm = "AES-256-GCM",
    Aes256Cfb = "AES-256-CFB",
    Aes256CbcHmacSha256 = "AES-256-CBC with HMAC-SHA-256",
    RsaesPkcs1 = "RSAES-PKCS1-v1_5",
    // Signatures. An ECDSA entry without a curve takes the curve of the key.
    Ed25519 = "Ed25519",
    RsaPkcs1Sha1 = "RSASSA-PKCS1-v1_5 with SHA-1",
    RsaPkcs1Sha256 = "RSASSA-PKCS1-v1_5 with SHA-256",
    RsaPkcs1Sha384 = "RSASSA-PKCS1-v1_5 with SHA-384",
    RsaPkcs1Sha512 = "RSASSA-PKCS1-v1_5 with SHA-512",
    RsaPssSha256 = "RSASSA-PSS with SHA-256",
    RsaPssSha384 = "RSASSA-PSS with SHA-384",
    RsaPssSha512 = "RSASSA-PSS with SHA-512",
    EcdsaSha1 = "ECDSA with SHA-1",
    EcdsaSha256 = "ECDSA with SHA-256",
    EcdsaSha384 = "ECDSA with SHA-384",
    EcdsaSha512 = "ECDSA with SHA-512",
    EcdsaP256Sha256 = "ECDSA P-256 with SHA-256",
    EcdsaP256Sha384 = "ECDSA P-256 with SHA-384",
    EcdsaP256Sha512 = "ECDSA P-256 with SHA-512",
    EcdsaP384Sha256 = "ECDSA P-384 with SHA-256",
    EcdsaP384Sha384 = "ECDSA P-384 with SHA-384",
    EcdsaP384Sha512 = "ECDSA P-384 with SHA-512",
    EcdsaP521Sha256 = "ECDSA P-521 with SHA-256",
    EcdsaP521Sha384 = "ECDSA P-521 with SHA-384",
    EcdsaP521Sha512 = "ECDSA P-521 with SHA-512",
    // Password-authenticated key exchange (RFC 9807).
    Opaque3dhRistretto255Sha512 = "OPAQUE-3DH, ristretto255, SHA-512",
    // TLS: versions, key-exchange groups, cipher suites.
    Tls13 = "TLS 1.3",
    Tls12 = "TLS 1.2",
    X25519MlKem768 = "X25519MLKEM768",
    SecP256r1MlKem768 = "SecP256r1MLKEM768",
    SecP384r1MlKem1024 = "SecP384r1MLKEM1024",
    X25519 = "x25519",
    Secp256r1 = "secp256r1",
    Secp384r1 = "secp384r1",
    TlsAes256GcmSha384 = "TLS_AES_256_GCM_SHA384",
    TlsAes128GcmSha256 = "TLS_AES_128_GCM_SHA256",
    TlsChacha20Poly1305Sha256 = "TLS_CHACHA20_POLY1305_SHA256",
    TlsEcdheEcdsaAes256GcmSha384 = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    TlsEcdheEcdsaAes128GcmSha256 = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    TlsEcdheEcdsaChacha20Poly1305Sha256 = "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    TlsEcdheRsaAes256GcmSha384 = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    TlsEcdheRsaAes128GcmSha256 = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    TlsEcdheRsaChacha20Poly1305Sha256 = "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
}

impl Alg {
    /// The `alg` value of a JWS signed with it (RFC 7518, RFC 8037), if it has one.
    #[must_use]
    pub const fn jose_name(self) -> Option<&'static str> {
        Some(match self {
            Self::Ed25519 => "EdDSA",
            Self::RsaPkcs1Sha256 => "RS256",
            Self::RsaPkcs1Sha384 => "RS384",
            Self::RsaPkcs1Sha512 => "RS512",
            Self::RsaPssSha256 => "PS256",
            Self::RsaPssSha384 => "PS384",
            Self::RsaPssSha512 => "PS512",
            Self::EcdsaP256Sha256 => "ES256",
            Self::EcdsaP384Sha384 => "ES384",
            _ => return None,
        })
    }
}

impl Serialize for Alg {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

/// An algorithm that is still accepted and should not be used for anything new.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Deprecated {
    /// The algorithm. It is one of [`CryptoUse::allowed`].
    pub alg: Alg,
    /// When it is accepted, and what keeps it there.
    pub reason: &'static str,
}

/// One purpose that cryptography serves in AXIAM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CryptoUse {
    /// A stable name.
    pub id: &'static str,
    /// What it protects, or whom it convinces.
    pub purpose: &'static str,
    /// Every algorithm the code can accept or produce, the deprecated ones included.
    pub allowed: &'static [Alg],
    /// The one AXIAM uses now. Where the other side or an administrator chooses: the
    /// default or, without one, what AXIAM offers first or recommends.
    pub current: Alg,
    /// The members of [`Self::allowed`] on their way out.
    pub deprecated: &'static [Deprecated],
    /// Lengths and costs that are part of the choice.
    pub parameters: &'static [(&'static str, u32)],
    /// The deployment secrets that key it, by their names in [`crate::secrets`]. Empty
    /// for a digest, for somebody else's key, and for keys kept in the database.
    pub keys: &'static [&'static str],
    /// The crates that implement it, by Cargo package name.
    pub libraries: &'static [&'static str],
    /// The files that may use those libraries for it.
    pub owner: &'static [&'static str],
}

impl CryptoUse {
    /// The value of one of [`Self::parameters`].
    #[must_use]
    pub fn parameter(&self, name: &str) -> Option<u32> {
        self.parameters
            .iter()
            .find_map(|(n, value)| (*n == name).then_some(*value))
    }
}

/// The entry named `id`.
#[must_use]
pub fn find(id: &str) -> Option<&'static CryptoUse> {
    REGISTRY.iter().find(|entry| entry.id == id)
}

/// Every use of cryptography in AXIAM's server crates.
pub const REGISTRY: &[CryptoUse] = &[
    // ----- Tokens AXIAM signs -----------------------------------------------
    CryptoUse {
        id: "jwt-signing",
        purpose: "Access, ID, logout and internal purpose tokens, and their verification; the \
                  configured key decides the algorithm",
        allowed: &[Alg::Ed25519, Alg::EcdsaP384Sha384],
        current: Alg::Ed25519,
        deprecated: &[],
        parameters: &[],
        keys: &[
            secrets::JWT_PRIVATE_KEY_PEM,
            secrets::JWT_PUBLIC_KEY_PEM,
            secrets::JWT_SECOND_PRIVATE_KEY_PEM,
            secrets::JWT_SECOND_PUBLIC_KEY_PEM,
            secrets::JWT_NEXT_PUBLIC_KEYS_PEM,
            secrets::JWT_PREVIOUS_PUBLIC_KEYS_PEM,
        ],
        libraries: &["jsonwebtoken"],
        owner: &[
            "crates/axiam-auth/src/keyring.rs",
            "crates/axiam-auth/src/token.rs",
            "crates/axiam-oauth2/src/ciba.rs",
            "crates/axiam-oauth2/src/logout.rs",
        ],
    },
    CryptoUse {
        id: "jwt-key-id",
        purpose: "The `kid` of a JWT key: a truncated digest of the public key",
        allowed: &[Alg::Sha256],
        current: Alg::Sha256,
        deprecated: &[],
        parameters: &[("output_bytes", 8)],
        keys: &[],
        libraries: &["sha2"],
        owner: &["crates/axiam-auth/src/keyring.rs"],
    },
    // ----- The audit log's evidence -----------------------------------------
    CryptoUse {
        id: "audit-batch-signature",
        purpose: "The signature over each batch of audit rows, by a key of its own",
        allowed: &[Alg::EcdsaP384Sha384],
        current: Alg::EcdsaP384Sha384,
        deprecated: &[],
        parameters: &[],
        keys: &[
            secrets::AUDIT_SIGNING_KEY_PEM,
            secrets::AUDIT_PREVIOUS_PUBLIC_KEYS_PEM,
        ],
        libraries: &["jsonwebtoken"],
        owner: &["crates/axiam-auth/src/audit_keys.rs"],
    },
    CryptoUse {
        id: "audit-key-id",
        purpose: "The name of an audit signing key: the digest of the public key",
        allowed: &[Alg::Sha256],
        current: Alg::Sha256,
        deprecated: &[],
        parameters: &[("output_bytes", 32)],
        keys: &[],
        libraries: &["sha2"],
        owner: &["crates/axiam-auth/src/audit_keys.rs"],
    },
    CryptoUse {
        id: "audit-evidence-digest",
        purpose: "The digest of an audit row, and of a batch in its successor",
        allowed: &[Alg::Sha256],
        current: Alg::Sha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["sha2"],
        owner: &["crates/axiam-core/src/audit_evidence.rs"],
    },
    // ----- Tokens others sign -----------------------------------------------
    CryptoUse {
        id: "client-jws",
        purpose: "Client assertions (private_key_jwt), DPoP proofs and signed CIBA requests",
        allowed: &[
            Alg::RsaPssSha256,
            Alg::EcdsaP256Sha256,
            Alg::Ed25519,
            Alg::EcdsaP384Sha384,
        ],
        current: Alg::RsaPssSha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["jsonwebtoken"],
        owner: &[
            "crates/axiam-oauth2/src/ciba.rs",
            "crates/axiam-oauth2/src/ciba_signed_request.rs",
            "crates/axiam-oauth2/src/dpop.rs",
            "crates/axiam-oauth2/src/fapi.rs",
            "crates/axiam-oauth2/src/jose.rs",
            "crates/axiam-oauth2/src/private_key_jwt.rs",
        ],
    },
    CryptoUse {
        id: "federation-id-token",
        purpose: "ID tokens and exchanged tokens of a federated OpenID provider; each \
                  provider's configuration narrows the list",
        allowed: &[
            Alg::RsaPkcs1Sha256,
            Alg::RsaPkcs1Sha384,
            Alg::RsaPkcs1Sha512,
            Alg::EcdsaP256Sha256,
            Alg::EcdsaP384Sha384,
            Alg::Ed25519,
            Alg::RsaPssSha256,
            Alg::RsaPssSha384,
            Alg::RsaPssSha512,
        ],
        current: Alg::RsaPkcs1Sha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["jsonwebtoken"],
        owner: &[
            "crates/axiam-federation/src/jwks_cache.rs",
            "crates/axiam-federation/src/native_login.rs",
            "crates/axiam-federation/src/oidc.rs",
            "crates/axiam-federation/src/token_exchange.rs",
        ],
    },
    CryptoUse {
        id: "native-login-nonce",
        purpose: "The nonce form in a native app's ID token, and the replay key of that token",
        allowed: &[Alg::Sha256],
        current: Alg::Sha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["sha2"],
        owner: &["crates/axiam-federation/src/native_login.rs"],
    },
    CryptoUse {
        id: "apple-client-secret",
        purpose: "The client secret JWT that Sign in with Apple asks for",
        allowed: &[Alg::EcdsaP256Sha256],
        current: Alg::EcdsaP256Sha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["jsonwebtoken", "ring"],
        owner: &["crates/axiam-federation/src/apple.rs"],
    },
    CryptoUse {
        id: "fido-metadata",
        purpose: "The signature of the FIDO Metadata Service's blob",
        allowed: &[Alg::RsaPkcs1Sha256],
        current: Alg::RsaPkcs1Sha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["jsonwebtoken"],
        owner: &["crates/axiam-pki/src/mds/blob.rs"],
    },
    CryptoUse {
        id: "webauthn",
        purpose: "Passkeys and security keys: the algorithms offered at registration",
        allowed: &[
            Alg::EcdsaP384Sha384,
            Alg::RsaPkcs1Sha256,
            Alg::EcdsaP256Sha256,
        ],
        current: Alg::EcdsaP384Sha384,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["webauthn-rs"],
        owner: &[
            "crates/axiam-auth/src/attestation.rs",
            "crates/axiam-auth/src/service.rs",
            "crates/axiam-auth/src/webauthn.rs",
        ],
    },
    // ----- OAuth 2.0 --------------------------------------------------------
    CryptoUse {
        id: "pkce",
        purpose: "The `S256` code challenge, verified for clients and sent to providers",
        allowed: &[Alg::Sha256],
        current: Alg::Sha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["sha2"],
        owner: &[
            "crates/axiam-federation/src/pkce.rs",
            "crates/axiam-oauth2/src/pkce.rs",
        ],
    },
    CryptoUse {
        id: "jwk-thumbprint",
        purpose: "The key a token is bound to (`jkt`, RFC 7638)",
        allowed: &[Alg::Sha256],
        current: Alg::Sha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["jsonwebtoken"],
        owner: &["crates/axiam-oauth2/src/jose.rs"],
    },
    CryptoUse {
        id: "dpop-access-token-hash",
        purpose: "The access token a DPoP proof belongs to (`ath`, RFC 9449)",
        allowed: &[Alg::Sha256],
        current: Alg::Sha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["sha2"],
        owner: &["crates/axiam-oauth2/src/jose.rs"],
    },
    CryptoUse {
        id: "ciba-hint-cap",
        purpose: "The rate-limit bucket of a CIBA user hint, under a key derived from the \
                  signing key",
        allowed: &[Alg::HmacSha256],
        current: Alg::HmacSha256,
        deprecated: &[],
        parameters: &[],
        keys: &[secrets::JWT_PRIVATE_KEY_PEM],
        libraries: &["hmac", "sha2"],
        owner: &["crates/axiam-oauth2/src/ciba.rs"],
    },
    // ----- SAML -------------------------------------------------------------
    CryptoUse {
        id: "saml-signature-in",
        purpose: "Signatures of SAML responses, requests, logout messages and metadata from \
                  others; the Redirect binding takes the RSA ones only",
        allowed: &[
            Alg::RsaPkcs1Sha256,
            Alg::RsaPkcs1Sha384,
            Alg::RsaPkcs1Sha512,
            Alg::EcdsaSha256,
            Alg::EcdsaSha384,
            Alg::EcdsaSha512,
            Alg::RsaPkcs1Sha1,
            Alg::EcdsaSha1,
        ],
        current: Alg::RsaPkcs1Sha256,
        deprecated: &[
            Deprecated {
                alg: Alg::RsaPkcs1Sha1,
                reason: "Only in responses of a provider whose configuration sets \
                         allow_sha1_signatures, off by default.",
            },
            Deprecated {
                alg: Alg::EcdsaSha1,
                reason: "As RSA with SHA-1.",
            },
        ],
        parameters: &[],
        keys: &[],
        libraries: &["samael", "openssl"],
        owner: &[
            "crates/axiam-federation/src/saml.rs",
            "crates/axiam-federation/src/saml_idp/request.rs",
            "crates/axiam-federation/src/saml_idp/sp_metadata.rs",
            "crates/axiam-federation/src/saml_metadata.rs",
        ],
    },
    CryptoUse {
        id: "saml-signature-out",
        purpose: "Assertions, responses and logout messages of the SAML identity provider, \
                  signed with the tenant's key",
        allowed: &[Alg::RsaPkcs1Sha256],
        current: Alg::RsaPkcs1Sha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["samael", "openssl"],
        owner: &["crates/axiam-federation/src/saml_idp/sign.rs"],
    },
    CryptoUse {
        id: "saml-test-support",
        purpose: "`saml_idp::test_support`: the service provider of other crates' tests. \
                  Compiled into the server, called by none of its paths",
        allowed: &[Alg::RsaPkcs1Sha256, Alg::RsaPkcs1Sha1],
        current: Alg::RsaPkcs1Sha256,
        deprecated: &[Deprecated {
            alg: Alg::RsaPkcs1Sha1,
            reason: "Signs what a test expects AXIAM to refuse.",
        }],
        parameters: &[],
        keys: &[],
        libraries: &["samael", "openssl"],
        owner: &["crates/axiam-federation/src/saml_idp/mod.rs"],
    },
    CryptoUse {
        id: "saml-pairwise-id",
        purpose: "The persistent pairwise NameID. A change gives every user a new account at \
                  every service provider",
        allowed: &[Alg::HmacSha256],
        current: Alg::HmacSha256,
        deprecated: &[],
        parameters: &[],
        keys: &[secrets::SAML_PAIRWISE_KEY],
        libraries: &["hmac", "sha2"],
        owner: &["crates/axiam-federation/src/saml_idp/pairwise.rs"],
    },
    // ----- Encryption at rest -----------------------------------------------
    CryptoUse {
        id: "at-rest-legacy",
        purpose: "Secrets in the database in the form of 1.8, which names no key and is bound \
                  to no row; written unless AXIAM__AUTH__AT_REST_FORMAT asks for the envelope",
        allowed: &[Alg::Aes256Gcm],
        current: Alg::Aes256Gcm,
        deprecated: &[],
        parameters: &[("nonce_bytes", 12), ("tag_bytes", 16)],
        keys: &[
            secrets::MFA_ENCRYPTION_KEY,
            secrets::FEDERATION_ENCRYPTION_KEY,
            secrets::EMAIL_ENCRYPTION_KEY,
            secrets::DIRECTORY_ENCRYPTION_KEY,
            secrets::PKI_ENCRYPTION_KEY,
            secrets::OPAQUE_SETUP_KEY,
            secrets::MFA_ENCRYPTION_KEY_PREVIOUS,
            secrets::FEDERATION_ENCRYPTION_KEY_PREVIOUS,
            secrets::EMAIL_ENCRYPTION_KEY_PREVIOUS,
            secrets::DIRECTORY_ENCRYPTION_KEY_PREVIOUS,
            secrets::PKI_ENCRYPTION_KEY_PREVIOUS,
            secrets::OPAQUE_SETUP_KEY_PREVIOUS,
        ],
        libraries: &["aes-gcm"],
        owner: &["crates/axiam-core/src/at_rest.rs"],
    },
    CryptoUse {
        id: "at-rest-envelope",
        purpose: "The same secrets as `axe1:<kid>:A256GCM:..`, bound to table, field and row",
        allowed: &[Alg::Aes256Gcm],
        current: Alg::Aes256Gcm,
        deprecated: &[],
        parameters: &[("nonce_bytes", 12), ("tag_bytes", 16)],
        keys: &[
            secrets::MFA_ENCRYPTION_KEY,
            secrets::FEDERATION_ENCRYPTION_KEY,
            secrets::EMAIL_ENCRYPTION_KEY,
            secrets::DIRECTORY_ENCRYPTION_KEY,
            secrets::PKI_ENCRYPTION_KEY,
            secrets::OPAQUE_SETUP_KEY,
            secrets::MFA_ENCRYPTION_KEY_PREVIOUS,
            secrets::FEDERATION_ENCRYPTION_KEY_PREVIOUS,
            secrets::EMAIL_ENCRYPTION_KEY_PREVIOUS,
            secrets::DIRECTORY_ENCRYPTION_KEY_PREVIOUS,
            secrets::PKI_ENCRYPTION_KEY_PREVIOUS,
            secrets::OPAQUE_SETUP_KEY_PREVIOUS,
        ],
        libraries: &["aes-gcm"],
        owner: &["crates/axiam-core/src/at_rest.rs"],
    },
    CryptoUse {
        id: "at-rest-key-id",
        purpose: "The `kid` of an at-rest key: a truncated MAC of a fixed label under it",
        allowed: &[Alg::HmacSha256],
        current: Alg::HmacSha256,
        deprecated: &[],
        parameters: &[("output_bytes", 8)],
        keys: &[],
        libraries: &["hmac", "sha2"],
        owner: &["crates/axiam-core/src/at_rest.rs"],
    },
    CryptoUse {
        id: "opaque-exchange-state",
        purpose: "The state of an OPAQUE exchange, which the client carries between two calls",
        allowed: &[Alg::Aes256Gcm],
        current: Alg::Aes256Gcm,
        deprecated: &[],
        parameters: &[("nonce_bytes", 12), ("tag_bytes", 16)],
        keys: &[
            secrets::OPAQUE_SESSION_KEY,
            secrets::OPAQUE_SESSION_KEY_PREVIOUS,
        ],
        libraries: &["aes-gcm"],
        owner: &["crates/axiam-core/src/at_rest.rs"],
    },
    // ----- Passwords, second factors and client secrets ---------------------
    CryptoUse {
        id: "password-hash",
        purpose: "Stored passwords, with the pepper as Argon2's secret input",
        allowed: &[Alg::Argon2id],
        current: Alg::Argon2id,
        deprecated: &[],
        parameters: &[
            ("memory_kib", 19456),
            ("iterations", 2),
            ("parallelism", 1),
            ("output_bytes", 32),
        ],
        keys: &[secrets::AUTH_PEPPER, secrets::AUTH_PEPPER_PREVIOUS],
        libraries: &["argon2"],
        owner: &["crates/axiam-auth/src/password.rs"],
    },
    CryptoUse {
        id: "password-pepper-version",
        purpose: "The version of the pepper stored beside a password hash, at twice its cost",
        allowed: &[Alg::Argon2id],
        current: Alg::Argon2id,
        deprecated: &[],
        parameters: &[
            ("memory_kib", 19456),
            ("iterations", 4),
            ("parallelism", 1),
            ("output_bytes", 4),
        ],
        keys: &[secrets::AUTH_PEPPER, secrets::AUTH_PEPPER_PREVIOUS],
        libraries: &["argon2"],
        owner: &["crates/axiam-auth/src/password.rs"],
    },
    CryptoUse {
        id: "breached-password-lookup",
        purpose: "The range query to Have I Been Pwned, whose API defines the digest; five hex \
                  characters of it leave AXIAM",
        allowed: &[Alg::Sha1],
        current: Alg::Sha1,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["sha1"],
        owner: &["crates/axiam-auth/src/policy.rs"],
    },
    CryptoUse {
        id: "totp",
        purpose: "Codes of an authenticator app (RFC 6238); many apps know this MAC only",
        allowed: &[Alg::HmacSha1],
        current: Alg::HmacSha1,
        deprecated: &[],
        parameters: &[("digits", 6), ("step_seconds", 30), ("skew_steps", 1)],
        keys: &[],
        libraries: &["totp-rs"],
        owner: &[
            "crates/axiam-auth/src/service.rs",
            "crates/axiam-auth/src/totp.rs",
        ],
    },
    CryptoUse {
        id: "client-secret-hash",
        purpose: "Stored secrets of OAuth2 clients and service accounts, which are random; the \
                  MAC key is derived from the pepper with the same MAC",
        allowed: &[Alg::HmacSha256, Alg::Sha256],
        current: Alg::HmacSha256,
        deprecated: &[Deprecated {
            alg: Alg::Sha256,
            reason: "Rows from before the v2 form. Verified, never written.",
        }],
        parameters: &[],
        keys: &[secrets::AUTH_PEPPER, secrets::AUTH_PEPPER_PREVIOUS],
        libraries: &["hmac", "sha2"],
        owner: &["crates/axiam-auth/src/client_secret.rs"],
    },
    // ----- OPAQUE (RFC 9807) ------------------------------------------------
    CryptoUse {
        id: "opaque-suite",
        purpose: "Password sign-in in which the password never leaves the client",
        allowed: &[Alg::Opaque3dhRistretto255Sha512],
        current: Alg::Opaque3dhRistretto255Sha512,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["opaque-ke", "sha2"],
        owner: &[
            "crates/axiam-auth/src/opaque.rs",
            "crates/axiam-opaque/src/lib.rs",
        ],
    },
    CryptoUse {
        id: "opaque-key-stretching",
        purpose: "What the client applies to the password in OPAQUE; the parameters are the \
                  defaults of Argon2id, which a tenant can raise",
        allowed: &[Alg::Argon2id, Alg::Scrypt],
        current: Alg::Argon2id,
        deprecated: &[],
        parameters: &[("memory_kib", 19456), ("iterations", 2), ("parallelism", 1)],
        keys: &[],
        libraries: &["argon2", "scrypt"],
        owner: &["crates/axiam-opaque/src/lib.rs"],
    },
    CryptoUse {
        id: "opaque-decoy",
        purpose: "The stable answer for an account that does not exist, under a key per tenant",
        allowed: &[Alg::HmacSha256],
        current: Alg::HmacSha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["hmac", "sha2"],
        owner: &["crates/axiam-auth/src/opaque.rs"],
    },
    // ----- Stored bearer values and other digests ---------------------------
    CryptoUse {
        id: "stored-token-digest",
        purpose: "Refresh tokens, authorization codes, device codes, one-time links and other \
                  random bearer values: the database holds the digest only",
        allowed: &[Alg::Sha256],
        current: Alg::Sha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["sha2"],
        owner: &[
            "crates/axiam-api-rest/src/browser_handle.rs",
            "crates/axiam-api-rest/src/handlers/bootstrap.rs",
            "crates/axiam-api-rest/src/handlers/federation_login.rs",
            "crates/axiam-api-rest/src/handlers/gdpr.rs",
            "crates/axiam-api-rest/src/handlers/saml_idp_slo.rs",
            "crates/axiam-auth/src/token.rs",
            "crates/axiam-db/src/seeder.rs",
            "crates/axiam-oauth2/src/authorize.rs",
            "crates/axiam-oauth2/src/device.rs",
            "crates/axiam-oauth2/src/par.rs",
            "crates/axiam-server/src/cleanup.rs",
        ],
    },
    CryptoUse {
        id: "revocation-feed",
        purpose: "The entries of the session revocation feed, which SDKs compute from `sid`",
        allowed: &[Alg::Sha256],
        current: Alg::Sha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["sha2"],
        owner: &["crates/axiam-core/src/revocation_feed.rs"],
    },
    CryptoUse {
        id: "content-digest",
        purpose: "ETags, change detection, the audit export's manifest and the request a \
                  sign-in returns to",
        allowed: &[Alg::Sha256],
        current: Alg::Sha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["sha2"],
        owner: &[
            "crates/axiam-api-rest/src/handlers/oauth2.rs",
            "crates/axiam-api-rest/src/handlers/tenants.rs",
            "crates/axiam-api-rest/src/openapi.rs",
            "crates/axiam-db/src/seeder.rs",
            "crates/axiam-federation/src/saml_idp/idp_metadata.rs",
            "crates/axiam-oauth2/src/jwks_cache.rs",
            "crates/axiam-oauth2/src/login_hop.rs",
            "crates/axiam-pki/src/crl.rs",
            "crates/axiam-scim/src/outbound/wire.rs",
            "crates/axiam-server/src/mtls_anchors.rs",
        ],
    },
    CryptoUse {
        id: "audit-pseudonym",
        purpose: "The name of an erased user in the audit log",
        allowed: &[Alg::HmacSha256],
        current: Alg::HmacSha256,
        deprecated: &[],
        parameters: &[("output_bytes", 8)],
        keys: &[secrets::GDPR_PSEUDONYM_PEPPER],
        libraries: &["hmac", "sha2"],
        owner: &["crates/axiam-auth/src/crypto.rs"],
    },
    CryptoUse {
        id: "erased-email-placeholder",
        purpose: "The unique value in place of an erased user's address, from the record ids",
        allowed: &[Alg::Sha256],
        current: Alg::Sha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["sha2"],
        owner: &["crates/axiam-server/src/cleanup.rs"],
    },
    // ----- Messages ---------------------------------------------------------
    CryptoUse {
        id: "webhook-signature-v1",
        purpose: "`v1` of X-Axiam-Signature: time and body; sent beside `v2`",
        allowed: &[Alg::HmacSha256],
        current: Alg::HmacSha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["hmac", "sha2"],
        owner: &["crates/axiam-api-rest/src/webhook.rs"],
    },
    CryptoUse {
        id: "webhook-signature-v2",
        purpose: "`v2` of X-Axiam-Signature: time, delivery id, event type and body",
        allowed: &[Alg::HmacSha512],
        current: Alg::HmacSha512,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["hmac", "sha2"],
        owner: &["crates/axiam-api-rest/src/webhook.rs"],
    },
    CryptoUse {
        id: "amqp-signature",
        purpose: "Every message on the broker",
        allowed: &[Alg::HmacSha256],
        current: Alg::HmacSha256,
        deprecated: &[],
        parameters: &[],
        keys: &[secrets::AMQP_SIGNING_KEY],
        libraries: &["hmac", "sha2"],
        owner: &["crates/axiam-amqp/src/messages.rs"],
    },
    CryptoUse {
        id: "amqp-key-derivation",
        purpose: "The signing key of each tenant, of each internal queue and of the cache invalidations",
        allowed: &[Alg::HkdfSha256],
        current: Alg::HkdfSha256,
        deprecated: &[],
        parameters: &[("output_bytes", 32)],
        keys: &[secrets::AMQP_SIGNING_KEY],
        libraries: &["hkdf", "sha2"],
        owner: &[
            "crates/axiam-amqp/src/internal_envelope.rs",
            "crates/axiam-amqp/src/messages.rs",
        ],
    },
    // ----- TLS --------------------------------------------------------------
    CryptoUse {
        id: "tls-version",
        purpose: "The TLS that AXIAM configures itself: REST and gRPC listeners, and directories",
        allowed: &[Alg::Tls13, Alg::Tls12],
        current: Alg::Tls13,
        deprecated: &[Deprecated {
            alg: Alg::Tls12,
            reason: "Only towards a directory that offers nothing newer. The listeners refuse it.",
        }],
        parameters: &[],
        keys: &[],
        libraries: &["rustls", "tokio-rustls"],
        owner: &[
            "crates/axiam-api-grpc/src/server.rs",
            "crates/axiam-api-grpc/src/tls_incoming.rs",
            "crates/axiam-core/src/tls.rs",
            "crates/axiam-directory/src/authenticator.rs",
            "crates/axiam-directory/src/client.rs",
            "crates/axiam-directory/src/tls.rs",
            "crates/axiam-server/src/mtls_anchors.rs",
            "crates/axiam-server/src/tls.rs",
        ],
    },
    CryptoUse {
        id: "tls-key-exchange",
        purpose: "Key-exchange groups, in the order the listeners prefer them",
        allowed: &[
            Alg::X25519MlKem768,
            Alg::SecP256r1MlKem768,
            Alg::SecP384r1MlKem1024,
            Alg::X25519,
            Alg::Secp256r1,
            Alg::Secp384r1,
        ],
        current: Alg::X25519MlKem768,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["rustls"],
        owner: &["crates/axiam-core/src/tls.rs"],
    },
    CryptoUse {
        id: "tls-cipher-suites",
        purpose: "Cipher suites, in order of preference; those of TLS 1.2 serve outgoing \
                  connections only",
        allowed: &[
            Alg::TlsAes256GcmSha384,
            Alg::TlsAes128GcmSha256,
            Alg::TlsChacha20Poly1305Sha256,
            Alg::TlsEcdheEcdsaAes256GcmSha384,
            Alg::TlsEcdheEcdsaAes128GcmSha256,
            Alg::TlsEcdheEcdsaChacha20Poly1305Sha256,
            Alg::TlsEcdheRsaAes256GcmSha384,
            Alg::TlsEcdheRsaAes128GcmSha256,
            Alg::TlsEcdheRsaChacha20Poly1305Sha256,
        ],
        current: Alg::TlsAes256GcmSha384,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["rustls"],
        owner: &["crates/axiam-core/src/tls.rs"],
    },
    CryptoUse {
        id: "tls-peer-signature",
        purpose: "Certificates and handshakes of a TLS peer, client certificates included",
        allowed: &[
            Alg::EcdsaP256Sha256,
            Alg::EcdsaP256Sha384,
            Alg::EcdsaP256Sha512,
            Alg::EcdsaP384Sha256,
            Alg::EcdsaP384Sha384,
            Alg::EcdsaP384Sha512,
            Alg::EcdsaP521Sha256,
            Alg::EcdsaP521Sha384,
            Alg::EcdsaP521Sha512,
            Alg::Ed25519,
            Alg::RsaPssSha256,
            Alg::RsaPssSha384,
            Alg::RsaPssSha512,
            Alg::RsaPkcs1Sha256,
            Alg::RsaPkcs1Sha384,
            Alg::RsaPkcs1Sha512,
        ],
        current: Alg::EcdsaP384Sha384,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["rustls", "rustls-webpki"],
        owner: &[
            "crates/axiam-core/src/tls.rs",
            "crates/axiam-pki/src/ca_text.rs",
            "crates/axiam-server/src/tls.rs",
        ],
    },
    CryptoUse {
        id: "tls-session-ticket",
        purpose: "TLS session tickets of the REST listener, under keys of the process (RFC 5077, \
                  section 4)",
        allowed: &[Alg::Aes256CbcHmacSha256],
        current: Alg::Aes256CbcHmacSha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["rustls"],
        owner: &["crates/axiam-core/src/tls.rs"],
    },
    // ----- X.509 ------------------------------------------------------------
    CryptoUse {
        id: "x509-issuance",
        purpose: "Certificates and revocation lists AXIAM signs, and the keys it generates; the \
                  caller chooses",
        allowed: &[
            Alg::RsaPkcs1Sha256,
            Alg::Ed25519,
            Alg::EcdsaP384Sha384,
            Alg::EcdsaP521Sha512,
        ],
        current: Alg::EcdsaP384Sha384,
        deprecated: &[],
        parameters: &[("rsa_modulus_bits", 4096)],
        keys: &[],
        libraries: &["rcgen", "rsa"],
        owner: &[
            "crates/axiam-pki/src/ca.rs",
            "crates/axiam-pki/src/cert.rs",
            "crates/axiam-pki/src/crl.rs",
            "crates/axiam-pki/src/crypto.rs",
            "crates/axiam-pki/src/serial.rs",
            "crates/axiam-pki/src/subject.rs",
        ],
    },
    CryptoUse {
        id: "x509-ec-signature",
        purpose: "Proof of possession in a certificate signing request with an EC key, and a \
                  device certificate whose EC CA signed it as x509-parser cannot verify",
        allowed: &[
            Alg::EcdsaP384Sha256,
            Alg::EcdsaP384Sha384,
            Alg::EcdsaP384Sha512,
            Alg::EcdsaP521Sha256,
            Alg::EcdsaP521Sha384,
            Alg::EcdsaP521Sha512,
        ],
        current: Alg::EcdsaP384Sha384,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["aws-lc-rs"],
        owner: &["crates/axiam-pki/src/ca.rs"],
    },
    CryptoUse {
        id: "x509-chain-signature",
        purpose: "A device certificate against its CA, the FIDO metadata signer's chain, and \
                  proof of possession in a request without an EC key: what x509-parser verifies",
        allowed: &[
            Alg::RsaPkcs1Sha256,
            Alg::RsaPkcs1Sha384,
            Alg::RsaPkcs1Sha512,
            Alg::RsaPssSha256,
            Alg::RsaPssSha384,
            Alg::RsaPssSha512,
            Alg::EcdsaP256Sha256,
            Alg::EcdsaP256Sha384,
            Alg::EcdsaP384Sha256,
            Alg::EcdsaP384Sha384,
            Alg::Ed25519,
            Alg::RsaPkcs1Sha1,
        ],
        current: Alg::RsaPkcs1Sha256,
        deprecated: &[Deprecated {
            alg: Alg::RsaPkcs1Sha1,
            reason: "x509-parser accepts it, from 1024-bit keys on, and has no switch. AXIAM \
                     never signs with it.",
        }],
        parameters: &[],
        keys: &[],
        libraries: &["x509-parser"],
        owner: &[
            "crates/axiam-pki/src/ca.rs",
            "crates/axiam-pki/src/mds/blob.rs",
        ],
    },
    CryptoUse {
        id: "x509-key-identifier",
        purpose: "The subject key identifier a signing request may carry; a name, not a proof",
        allowed: &[Alg::Sha256, Alg::Sha1],
        current: Alg::Sha256,
        deprecated: &[Deprecated {
            alg: Alg::Sha1,
            reason: "RFC 5280 method 1, which OpenSSL, Windows and Vault write.",
        }],
        parameters: &[("output_bytes", 20)],
        keys: &[],
        libraries: &["aws-lc-rs"],
        owner: &["crates/axiam-pki/src/ca.rs"],
    },
    CryptoUse {
        id: "certificate-fingerprint",
        purpose: "The name of a certificate or its key in the inventory, in `x5t#S256` and in an \
                  evidence record, and the check of the pinned FIDO root",
        allowed: &[Alg::Sha256],
        current: Alg::Sha256,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["sha2"],
        owner: &[
            "crates/axiam-api-grpc/src/middleware/auth.rs",
            "crates/axiam-api-rest/src/extractors/cert_auth.rs",
            "crates/axiam-api-rest/src/handlers/network_decide.rs",
            "crates/axiam-api-rest/src/handlers/saml_admin.rs",
            "crates/axiam-federation/src/saml_idp/sp_metadata.rs",
            "crates/axiam-oauth2/src/mtls.rs",
            "crates/axiam-pki/src/crypto.rs",
            "crates/axiam-pki/src/mds/mod.rs",
            "crates/axiam-pki/src/mtls.rs",
            "crates/axiam-server/src/mtls_anchors.rs",
            "crates/axiam-server/src/tls.rs",
        ],
    },
    // ----- OpenPGP ----------------------------------------------------------
    CryptoUse {
        id: "pgp-signature",
        purpose: "Signed batches of the audit log, under a key of the tenant; the caller chooses \
                  the key type",
        allowed: &[Alg::RsaPkcs1Sha256, Alg::Ed25519],
        current: Alg::RsaPkcs1Sha256,
        deprecated: &[],
        parameters: &[("rsa_modulus_bits", 4096)],
        keys: &[],
        libraries: &["pgp"],
        owner: &["crates/axiam-pki/src/pgp.rs"],
    },
    CryptoUse {
        id: "pgp-encryption",
        purpose: "The content of an encrypted export: an OpenPGP SEIPD version 1 packet, whose \
                  integrity check is SHA-1 by definition",
        allowed: &[Alg::Aes256Cfb],
        current: Alg::Aes256Cfb,
        deprecated: &[],
        parameters: &[],
        keys: &[],
        libraries: &["pgp"],
        owner: &["crates/axiam-pki/src/pgp.rs"],
    },
    CryptoUse {
        id: "pgp-session-key",
        purpose: "The session key of an encrypted export, for an RSA key of the tenant",
        allowed: &[Alg::RsaesPkcs1],
        current: Alg::RsaesPkcs1,
        deprecated: &[],
        parameters: &[("rsa_modulus_bits", 4096)],
        keys: &[],
        libraries: &["pgp"],
        owner: &["crates/axiam-pki/src/pgp.rs"],
    },
];

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::path::Path;

    use super::*;

    /// What is wrong with a registry, one line for each thing.
    fn problems(registry: &[CryptoUse]) -> Vec<String> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut found = Vec::new();
        let mut ids = HashSet::new();
        for entry in registry {
            let mut wrong = |what: String| found.push(format!("{}: {what}", entry.id));
            if !ids.insert(entry.id) {
                wrong("the id is taken".into());
            }
            if !entry.allowed.contains(&entry.current) {
                wrong("the current algorithm is not allowed".into());
            }
            for (i, alg) in entry.allowed.iter().enumerate() {
                if entry.allowed[..i].contains(alg) {
                    wrong(format!("{} is allowed twice", alg.name()));
                }
            }
            for Deprecated { alg, reason } in entry.deprecated {
                if *alg == entry.current {
                    wrong("the current algorithm is deprecated".into());
                }
                if !entry.allowed.contains(alg) {
                    wrong(format!("{} is deprecated but not allowed", alg.name()));
                }
                if reason.is_empty() {
                    wrong(format!("{} is deprecated without a reason", alg.name()));
                }
            }
            for key in entry.keys {
                if !secrets::ALL_KEYS.contains(key) && !secrets::ALL_SECRETS.contains(key) {
                    wrong(format!("{key} is not a secret of AXIAM"));
                }
            }
            if entry.libraries.is_empty() || entry.owner.is_empty() {
                wrong("it names no library or no owner".into());
            }
            for file in entry.owner {
                if !root.join(file).is_file() {
                    wrong(format!("{file} does not exist"));
                }
            }
        }
        found
    }

    #[test]
    fn the_registry_is_consistent() {
        assert_eq!(problems(REGISTRY), Vec::<String>::new());
    }

    #[test]
    fn each_inconsistency_is_noticed() {
        const FINE: CryptoUse = CryptoUse {
            id: "fine",
            purpose: "",
            allowed: &[Alg::Sha256, Alg::Sha1],
            current: Alg::Sha256,
            deprecated: &[Deprecated {
                alg: Alg::Sha1,
                reason: "old",
            }],
            parameters: &[],
            keys: &[secrets::AUTH_PEPPER, secrets::AMQP_SIGNING_KEY],
            libraries: &["sha2"],
            owner: &["crates/axiam-core/src/crypto_policy.rs"],
        };
        assert_eq!(problems(&[FINE]), Vec::<String>::new());

        let broken = [
            CryptoUse {
                current: Alg::Aes256Gcm,
                ..FINE
            },
            CryptoUse {
                current: Alg::Sha1,
                ..FINE
            },
            CryptoUse {
                allowed: &[Alg::Sha256],
                ..FINE
            },
            CryptoUse {
                allowed: &[Alg::Sha256, Alg::Sha1, Alg::Sha1],
                ..FINE
            },
            CryptoUse {
                keys: &["no_such_key"],
                ..FINE
            },
            CryptoUse {
                libraries: &[],
                ..FINE
            },
            CryptoUse {
                owner: &["crates/axiam-core/src/no_such_file.rs"],
                ..FINE
            },
        ];
        for entry in broken {
            assert_eq!(problems(&[entry]).len(), 1, "{entry:?}");
        }
        assert_eq!(problems(&[FINE, FINE]), ["fine: the id is taken"]);
    }

    #[test]
    fn every_algorithm_is_used_and_has_its_own_name() {
        let names: HashSet<_> = Alg::ALL.iter().map(|alg| alg.name()).collect();
        assert_eq!(names.len(), Alg::ALL.len());
        for alg in Alg::ALL {
            assert!(
                REGISTRY.iter().any(|entry| entry.allowed.contains(alg)),
                "{alg:?} is in no entry"
            );
        }
    }

    #[test]
    fn every_symmetric_key_is_in_an_entry() {
        for key in secrets::ALL_KEYS {
            assert!(
                REGISTRY.iter().any(|entry| entry.keys.contains(key)),
                "{key} is in no entry"
            );
        }
    }

    #[test]
    fn an_entry_serialises_with_the_names_of_the_standards() {
        let json = serde_json::to_value(find("client-secret-hash").unwrap()).unwrap();
        assert_eq!(json["current"], "HMAC-SHA-256");
        assert_eq!(
            json["allowed"],
            serde_json::json!(["HMAC-SHA-256", "SHA-256"])
        );
        assert_eq!(json["deprecated"][0]["alg"], "SHA-256");
        assert_eq!(json["keys"][0], secrets::AUTH_PEPPER);
    }
}
