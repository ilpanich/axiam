//! Certificate domain models.
//!
//! AXIAM provides a hierarchical PKI: organization-level CA certificates
//! sign tenant-level certificates for users, services, and IoT devices.

use chrono::{DateTime, Utc};

use crate::ca_keys::CaKeyCustody;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Status of a certificate in its lifecycle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub enum CertificateStatus {
    Active,
    Revoked,
    Expired,
}

/// The type of key algorithm used for a certificate.
///
/// Which one to choose depends on who validates the chain:
///
/// | Variant | AXIAM and the SDKs | Browsers (Chrome tested) | Signed with |
/// |---|---|---|---|
/// | `Rsa4096` | yes | yes | SHA-256 |
/// | `Ed25519` | yes | **no**, as a leaf or a CA | Ed25519 |
/// | `EcdsaP384` | yes | yes, as a leaf or a CA | SHA-384 |
/// | `EcdsaP521` | yes | as a CA today; **no** as a TLS leaf | SHA-512 |
///
/// For a `Server` certificate a browser will see, issue `EcdsaP384` (or RSA)
/// under an `EcdsaP384` (or RSA) CA. P-521 is outside the Chrome and Mozilla
/// root-program policies, so a P-521 root works in Chrome only as a locally
/// installed anchor and only for as long as Chrome keeps accepting it there.
/// P-256 is deliberately absent: the Chrome Root Program refuses P-256 CA keys
/// from Chrome 164 (2027-03-15).
///
/// **An open set.** A client that decodes this from a response must tolerate a
/// value it does not know (SDK contract §34.15).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub enum KeyAlgorithm {
    Rsa4096,
    Ed25519,
    /// ECDSA on NIST P-384 (secp384r1), signing with SHA-384.
    EcdsaP384,
    /// ECDSA on NIST P-521 (secp521r1), signing with SHA-512.
    EcdsaP521,
}

impl KeyAlgorithm {
    /// The wire and storage name — what serde writes, and what the datastore's
    /// `key_algorithm` assertion lists.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Rsa4096 => "Rsa4096",
            Self::Ed25519 => "Ed25519",
            Self::EcdsaP384 => "EcdsaP384",
            Self::EcdsaP521 => "EcdsaP521",
        }
    }

    /// The inverse of [`Self::as_str`].
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "Rsa4096" => Self::Rsa4096,
            "Ed25519" => Self::Ed25519,
            "EcdsaP384" => Self::EcdsaP384,
            "EcdsaP521" => Self::EcdsaP521,
            _ => return None,
        })
    }

    /// Every variant, in declaration order.
    pub const ALL: [Self; 4] = [
        Self::Rsa4096,
        Self::Ed25519,
        Self::EcdsaP384,
        Self::EcdsaP521,
    ];
}

/// The purpose for which a certificate was issued.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub enum CertificateType {
    /// Certificate for authenticating a user.
    User,
    /// Certificate for authenticating a service or application.
    Service,
    /// Certificate for authenticating an IoT device.
    Device,
    /// Certificate a TLS **server** presents (S-7, DF-001).
    ///
    /// The only type that may carry `subjectAltName` entries, and the only one
    /// whose leaf gets `extendedKeyUsage: serverAuth`. Every name it carries
    /// must be admitted by the tenant's effective `server_cert_allowed_names`,
    /// which is empty — and so refuses every `Server` request — until an
    /// organization administrator lists names.
    ///
    /// It authenticates nobody: the bind endpoint refuses it, device login
    /// refuses it, and its `serverAuth`-only usage fails the `clientAuth` check
    /// every chain-validating client-certificate verifier makes.
    Server,
    /// The leaf of a tenant's SAML identity provider signing credential
    /// (G-2, T23.2.1, D-21).
    ///
    /// **Internal only, and not on the wire.** It is issued by
    /// `axiam_pki::saml_signing` and kept in the tenant's
    /// `saml_idp_credential` row, never in the `certificate` inventory (the
    /// schema's `cert_type` assertion refuses it), and `#[serde(skip)]` keeps it
    /// out of every request, response and OpenAPI schema: nothing can ask for
    /// one, and no certificate list or get can return one.
    ///
    /// `keyUsage: digitalSignature` only, `extendedKeyUsage:
    /// id-kp-documentSigning` (RFC 9336) and no `subjectAltName` — see
    /// [`LeafProfile::for_leaf`].
    ///
    /// It authenticates nobody: the bind endpoint refuses it, device login
    /// refuses it, and every client-certificate check refuses it by type, as
    /// they refuse `Server`.
    #[serde(skip)]
    SamlSigning,
}

/// A name to put in a `Server` certificate's `subjectAltName`.
///
/// Stated explicitly in the request, never read from a CSR: a CSR asking for a
/// `subjectAltName` extension is still refused. URI and e-mail names are not
/// offered — nothing in AXIAM consumes them yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SubjectAltName {
    /// A DNS name, e.g. `api.lakeside.internal` or `*.lakeside.internal`.
    Dns(String),
    /// An IPv4 or IPv6 address, e.g. `10.0.0.5`.
    Ip(String),
}

/// A `keyUsage` bit AXIAM sets on a leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafKeyUsage {
    DigitalSignature,
    /// RSA only: an Ed25519 or ECDSA key cannot encipher anything (TLS uses
    /// ECDSA keys for signatures alone; key agreement is ephemeral).
    KeyEncipherment,
}

/// An `extendedKeyUsage` purpose AXIAM sets on a leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafExtendedKeyUsage {
    /// `id-kp-clientAuth`.
    ClientAuth,
    /// `id-kp-serverAuth`.
    ServerAuth,
    /// `id-kp-documentSigning` (RFC 9336, `1.3.6.1.5.5.7.3.36`): the key signs
    /// documents. The SAML assertion signer's purpose.
    DocumentSigning,
}

impl LeafExtendedKeyUsage {
    /// The purpose's object identifier, as the arcs of its dotted form.
    #[must_use]
    pub const fn oid_arcs(self) -> &'static [u64] {
        match self {
            Self::ClientAuth => &[1, 3, 6, 1, 5, 5, 7, 3, 2],
            Self::ServerAuth => &[1, 3, 6, 1, 5, 5, 7, 3, 1],
            Self::DocumentSigning => &[1, 3, 6, 1, 5, 5, 7, 3, 36],
        }
    }

    /// The dotted form of [`Self::oid_arcs`].
    #[must_use]
    pub fn oid_dotted(self) -> String {
        self.oid_arcs()
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(".")
    }
}

/// The usages every AXIAM leaf of a given type and key is issued with.
///
/// One function, read by both leaf paths and both custodians, so a generated
/// leaf and a CSR-signed one — local or Vault-signed — cannot differ:
///
/// | Type | Key | keyUsage | extendedKeyUsage |
/// |---|---|---|---|
/// | `User`, `Service`, `Device` | Ed25519, ECDSA | digitalSignature | clientAuth |
/// | `User`, `Service`, `Device` | RSA | digitalSignature, keyEncipherment | clientAuth |
/// | `Server` | Ed25519, ECDSA | digitalSignature | serverAuth |
/// | `Server` | RSA | digitalSignature, keyEncipherment | serverAuth |
/// | `SamlSigning` | any | digitalSignature | documentSigning |
///
/// **`SamlSigning`'s purpose is `id-kp-documentSigning`** (RFC 9336, D-21).
/// Omitting the extension would be RFC 5280's "any purpose", which a
/// chain-validating TLS verifier reads as acceptable for client authentication;
/// naming `clientAuth` or `serverAuth` would be wrong. Naming document signing
/// means a verifier that checks the purpose accepts neither a TLS use nor a
/// client-certificate use. The refusal does not rest on the extension alone:
/// every door that turns a certificate into an identity (the bind endpoint,
/// `MtlsService::authenticate_der` behind device login and native mTLS) also
/// refuses the type by an exhaustive match. Key usage is `digitalSignature` only
/// whatever the key: a signing key never enciphers, so `keyEncipherment` on an
/// RSA key would only widen it.
///
/// Before S-7 a leaf carried neither extension, which RFC 5280 reads as "any
/// usage". The profile only ever narrows that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafProfile {
    pub key_usage: Vec<LeafKeyUsage>,
    pub extended_key_usage: Vec<LeafExtendedKeyUsage>,
}

impl LeafProfile {
    /// The profile for a leaf of `cert_type` over a key of `key_algorithm`.
    pub fn for_leaf(cert_type: &CertificateType, key_algorithm: &KeyAlgorithm) -> Self {
        let mut key_usage = vec![LeafKeyUsage::DigitalSignature];
        if *key_algorithm == KeyAlgorithm::Rsa4096 && *cert_type != CertificateType::SamlSigning {
            key_usage.push(LeafKeyUsage::KeyEncipherment);
        }
        let extended_key_usage = match cert_type {
            CertificateType::Server => vec![LeafExtendedKeyUsage::ServerAuth],
            CertificateType::User | CertificateType::Service | CertificateType::Device => {
                vec![LeafExtendedKeyUsage::ClientAuth]
            }
            CertificateType::SamlSigning => vec![LeafExtendedKeyUsage::DocumentSigning],
        };
        Self {
            key_usage,
            extended_key_usage,
        }
    }
}

/// How many of an organization's CAs may be flagged as mTLS trust anchors at a
/// time (N-056).
///
/// The listener tries each anchor whose name is the issuer's, and webpki bounds
/// the signature checks of a handshake. Without a bound here one organization
/// could flag enough CAs under another's CA name to use those up.
pub const MAX_MTLS_TRUST_ANCHORS_PER_ORGANIZATION: usize = 32;

/// A CA (Certificate Authority) certificate at the organization level.
///
/// CA certificates are the root of trust for all tenant certificates
/// within the organization. Private keys for signing CAs are encrypted
/// with AES-256-GCM and stored separately; non-signing CAs only store
/// the public certificate.
#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CaCertificate {
    pub id: Uuid,
    /// The organization this CA belongs to.
    pub organization_id: Uuid,
    /// The tenant this CA signs for, when it is a tenant signing CA.
    ///
    /// `None` for an organization-level CA — the trust anchor, and the only
    /// kind that existed before tenant signing CAs. `Some` for an intermediate
    /// created under one, which exists so a tenant's user, service and device
    /// certificates chain through a CA that can be revoked and replaced
    /// without touching the anchor the rest of the estate trusts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<Uuid>,
    /// The CA in this organization that signed this one.
    ///
    /// `None` for an organization-level CA, which is either self-signed or
    /// imported and has no parent inside AXIAM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_ca_id: Option<Uuid>,
    /// The CA's common name, e.g. `ACME Corp Root CA`.
    ///
    /// The normalised value: a `CN=` prefix in the request is understood and
    /// stripped, so this always says what the certificate's subject DN says
    /// (DF-023).
    pub subject: String,
    /// PEM-encoded public certificate.
    ///
    /// The certificate that *signs*, which under `vault_pki` custody is the
    /// intermediate rather than the root beneath which it was created.
    pub public_cert_pem: String,
    /// The issuers above [`Self::public_cert_pem`], concatenated PEM, nearest
    /// issuer first and the root last.
    ///
    /// `None` for a CA that is its own root, which is every CA AXIAM generated
    /// before Vault's PKI engine was an option. Present for a `vault_pki` CA,
    /// where it is the only copy of the root certificate anything outside Vault
    /// will ever see — a relying party cannot validate an AXIAM-issued leaf
    /// without it, and `root/generate/internal` returns it exactly once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_pem: Option<String>,
    /// SHA-256 fingerprint of the certificate.
    pub fingerprint: String,
    pub key_algorithm: KeyAlgorithm,
    /// Validity start.
    pub not_before: DateTime<Utc>,
    /// Validity end.
    pub not_after: DateTime<Utc>,
    pub status: CertificateStatus,
    /// AES-256-GCM encrypted private key — only for CAs under
    /// [`CaKeyCustody::Database`]. `None` under every other custodian, and for
    /// an imported CA whose key AXIAM never held.
    #[serde(skip_serializing)]
    #[schema(read_only)]
    pub encrypted_private_key: Option<Vec<u8>>,
    /// Which custodian holds this CA's signing key.
    ///
    /// Recorded per CA rather than read from configuration, so adopting a new
    /// custodian does not strand the CAs that already exist. Not secret — an
    /// operator needs to see it, and it discloses only where a key is kept.
    #[serde(default = "default_key_custody")]
    #[schema(value_type = String, example = "database")]
    pub key_custody: CaKeyCustody,
    /// Where the custodian put the key. A Vault path under its mount; `None`
    /// for database custody, whose locator is the row itself.
    pub key_locator: Option<String>,
    /// Whether this CA is offered as a trust anchor for mutual TLS.
    ///
    /// When set, the server exports this CA's **public** certificate to the
    /// bundle named by `AXIAM__SERVER__TLS__CLIENT_CA_BUNDLE_PATH` at startup
    /// and turns client-certificate authentication on (`optional`) if the
    /// operator has not configured it explicitly. A client presenting a
    /// certificate that chains to this CA is then verified by the TLS layer
    /// itself, which is what `axiam_pki::mtls` needs to authenticate an IoT
    /// device or a service account by certificate rather than by secret.
    ///
    /// # What is and is not copied
    ///
    /// Only `public_cert_pem` — the certificate. The **private key stays where
    /// its custodian put it** (Vault, or sealed into the row) and is never
    /// written to the server volume. A trust anchor is public by construction:
    /// it is what the server hands every client during the TLS handshake, and
    /// every device that has to validate the chain already holds a copy.
    ///
    /// # Why a restart
    ///
    /// rustls builds its `RootCertStore` once, when the listener is
    /// constructed, and actix-web binds that config for the process's life.
    /// Toggling this changes what the *next* boot trusts, and the API says so
    /// in its response rather than pretending the change took effect.
    ///
    /// Defaults to `false`, so a deployment that never touches this keeps
    /// exactly the TLS posture it has today.
    #[serde(default)]
    pub mtls_trust_anchor: bool,
    pub created_at: DateTime<Utc>,
}

/// What a CA row with no recorded custodian means.
///
/// Every row written before custody was a concept holds its key sealed into
/// itself, so `Database` is the only reading that finds those keys. A row that
/// genuinely has no key is `External`, and the v45 migration distinguishes the
/// two by whether `encrypted_private_key` is present.
fn default_key_custody() -> CaKeyCustody {
    CaKeyCustody::Database
}

/// Manual `Debug` impl (SECHRD-09 / D-06): `#[serde(skip_serializing)]` only
/// affects `Serialize`, not `{:?}` — this closes that residual leak by
/// redacting `encrypted_private_key` while keeping other fields readable.
impl std::fmt::Debug for CaCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaCertificate")
            .field("id", &self.id)
            .field("organization_id", &self.organization_id)
            .field("tenant_id", &self.tenant_id)
            .field("parent_ca_id", &self.parent_ca_id)
            .field("subject", &self.subject)
            .field("public_cert_pem", &self.public_cert_pem)
            .field("chain_pem", &self.chain_pem)
            .field("fingerprint", &self.fingerprint)
            .field("key_algorithm", &self.key_algorithm)
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .field("status", &self.status)
            .field(
                "encrypted_private_key",
                &self.encrypted_private_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("key_custody", &self.key_custody)
            .field("key_locator", &self.key_locator)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Fields required to generate a new CA certificate (user-facing DTO).
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CreateCaCertificate {
    #[serde(default)]
    pub organization_id: Uuid,
    /// The CA's common name, e.g. `ACME Corp Root CA`.
    ///
    /// A **common name**, not a distinguished name. A single `CN=` prefix is
    /// accepted and stripped; anything else containing `=` — `O=Acme,
    /// CN=ACME Corp Root CA` — is refused with `400`, because the certificate
    /// has one CN and silently discarding the rest would be worse than saying
    /// so.
    pub subject: String,
    pub key_algorithm: KeyAlgorithm,
    /// Validity duration in days.
    pub validity_days: u32,
    /// Common name for the signing intermediate, under `vault_pki` custody.
    ///
    /// Ignored by every other custodian, which generates one self-signed CA and
    /// has no second certificate to name. Defaults to the root's subject with
    /// `Intermediate Authority` appended, which is what HashiCorp's own PKI
    /// walkthrough calls it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intermediate_subject: Option<String>,
    /// Validity of the signing intermediate, in days. Defaults to the root's.
    ///
    /// Vault caps it to the root's own expiry regardless, so asking for more
    /// than the root has is not an error — it is quietly shortened, and the
    /// stored record describes what came back rather than what was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intermediate_validity_days: Option<u32>,
    /// Issue directly from the generated root instead of creating an
    /// intermediate. `vault_pki` custody only.
    ///
    /// Off by default, and the default is the safer one: a root that signs only
    /// one intermediate can have that intermediate revoked and replaced without
    /// redistributing the trust anchor, while a root that signs leaves directly
    /// cannot be rotated without touching every relying party.
    #[serde(default)]
    pub issue_from_root: bool,
}

/// Where a CA's signing key went, for
/// [`crate::repository::CaCertificateRepository::update_key_custody`].
#[derive(Debug, Clone)]
pub struct CaKeyMove {
    /// The custodian the row must still name.
    pub from: CaKeyCustody,
    /// The custodian that holds the key now.
    pub to: CaKeyCustody,
    /// The holder of the CA's custody lease.
    pub lease: Uuid,
    /// Where the key is, for a referencing custodian.
    pub key_locator: Option<String>,
    /// The sealed key, for a custodian that keeps it in the row.
    pub encrypted_private_key: Option<Vec<u8>>,
}

/// All fields required to store a CA certificate in the database.
///
/// Produced by the PKI service after generating the keypair and cert.
#[derive(Debug, Clone)]
pub struct StoreCaCertificate {
    /// Chosen by the service, not the repository.
    ///
    /// A custodian outside the database addresses the key *by CA id*, so the id
    /// has to exist before the key is stored — and the key has to be stored
    /// before the row, or a failed write leaves a CA certificate whose key is
    /// nowhere. Letting the repository mint the id made that ordering
    /// impossible to express.
    pub id: Uuid,
    pub organization_id: Uuid,
    /// Set only for a tenant signing CA. See [`CaCertificate::tenant_id`].
    pub tenant_id: Option<Uuid>,
    /// Set only for a CA signed by another CA in this organization. See
    /// [`CaCertificate::parent_ca_id`].
    pub parent_ca_id: Option<Uuid>,
    pub subject: String,
    pub public_cert_pem: String,
    /// The issuers above `public_cert_pem`, concatenated PEM. See
    /// [`CaCertificate::chain_pem`].
    pub chain_pem: Option<String>,
    pub fingerprint: String,
    pub key_algorithm: KeyAlgorithm,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub encrypted_private_key: Option<Vec<u8>>,
    pub key_custody: CaKeyCustody,
    pub key_locator: Option<String>,
}

/// Import an externally-generated CA (BYOK).
///
/// The other way a CA comes to exist. Generation makes a key AXIAM chose;
/// this takes one an organization already has — from an offline root, an
/// existing internal PKI, or an HSM ceremony — and puts AXIAM in the chain
/// rather than at the top of it.
///
/// `private_key_pem` is optional, and the two cases are genuinely different
/// rather than one being a degraded form of the other:
///
/// * **With a key**, AXIAM takes custody of it (Vault, or sealed into the row)
///   and can issue certificates against this CA.
/// * **Without one**, the certificate is a trust anchor and nothing more.
///   `/api/v1/certificates` cannot sign against it, and says so rather than
///   failing at the point of use.
#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ImportCaCertificate {
    #[serde(default)]
    pub organization_id: Uuid,
    /// PEM-encoded CA certificate.
    pub public_cert_pem: String,
    /// PEM-encoded private key, if AXIAM is to hold it.
    ///
    /// Write-only: it goes to the configured custodian on the way in and is
    /// never returned by any endpoint.
    #[serde(default, skip_serializing)]
    pub private_key_pem: Option<String>,
}

/// Manual `Debug` (SECHRD-09 / D-06): `#[serde(skip_serializing)]` governs
/// `Serialize` only, and this struct reaches a `{:?}` in any handler-level
/// tracing span.
impl std::fmt::Debug for ImportCaCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportCaCertificate")
            .field("organization_id", &self.organization_id)
            .field("public_cert_pem", &self.public_cert_pem)
            .field(
                "private_key_pem",
                &self.private_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Create a tenant signing CA, with AXIAM generating the key.
///
/// The tenant counterpart to [`CreateCaCertificate`]. The organization CA named
/// by `parent_ca_id` signs it, and the resulting intermediate is what the
/// tenant's user, service and device certificates are issued from — so a
/// tenant's issuance can be revoked, rotated or handed to a different operator
/// without redistributing the anchor every relying party trusts.
///
/// `key_algorithm` is the *intermediate's* own key, not the parent's; the two
/// need not match, and an Ed25519 intermediate under an RSA root is a perfectly
/// ordinary shape.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CreateIntermediateCa {
    /// Taken from the path, not the body.
    #[serde(default)]
    pub organization_id: Uuid,
    /// Taken from the path, not the body.
    #[serde(default)]
    pub tenant_id: Uuid,
    /// The organization CA that signs it. Must be Active, in its validity
    /// window, and hold a key AXIAM can sign with.
    pub parent_ca_id: Uuid,
    /// The intermediate's common name, e.g. `ACME R&D Signing CA`.
    ///
    /// A **common name**, not a distinguished name; see
    /// [`CreateCaCertificate::subject`] for what is accepted.
    pub subject: String,
    pub key_algorithm: KeyAlgorithm,
    /// Validity duration in days. Capped to the parent's own expiry — an
    /// intermediate that outlives its issuer is a certificate nothing accepts.
    pub validity_days: u32,
}

/// Sign a certificate signing request the tenant produced elsewhere.
///
/// The BYOK counterpart to [`CreateIntermediateCa`]: the private key is
/// generated by whoever made the CSR — an offline ceremony, an HSM, a
/// tenant-side tool — and never reaches AXIAM at all. What comes back is a
/// certificate and its chain, and the response carries no `private_key_pem`
/// because there is none to carry.
///
/// The CSR's subject is what the certificate says. Its requested extensions are
/// not: AXIAM decides that this is a CA, and constrains it to sign leaves only.
#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SignIntermediateCsr {
    /// Taken from the path, not the body.
    #[serde(default)]
    pub organization_id: Uuid,
    /// Taken from the path, not the body.
    #[serde(default)]
    pub tenant_id: Uuid,
    /// The organization CA that signs it.
    pub parent_ca_id: Uuid,
    /// PEM-encoded PKCS#10 certificate signing request.
    pub csr_pem: String,
    /// Validity duration in days. Capped to the parent's own expiry.
    pub validity_days: u32,
}

/// A CSR is public by construction — it carries a public key and a signature
/// proving possession of the private one — but it is bulky and appears in
/// handler-level tracing spans, so it is elided rather than redacted.
impl std::fmt::Debug for SignIntermediateCsr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignIntermediateCsr")
            .field("organization_id", &self.organization_id)
            .field("tenant_id", &self.tenant_id)
            .field("parent_ca_id", &self.parent_ca_id)
            .field("csr_pem", &format_args!("[{} bytes]", self.csr_pem.len()))
            .field("validity_days", &self.validity_days)
            .finish()
    }
}

/// Response returned when a CA certificate is generated.
///
/// Includes the private key PEM, which is returned **once** and never
/// stored or retrievable again — when the custodian produced one at all. Under
/// `vault_pki` custody the key was born inside Vault and there is nothing to
/// return, which is the point of that custodian rather than a shortcoming of
/// this response.
#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct GeneratedCaCertificate {
    #[serde(flatten)]
    pub certificate: CaCertificate,
    /// PEM-encoded private key — returned only on generation, and only when
    /// there is one to return.
    ///
    /// An unencrypted PKCS#8 `PRIVATE KEY` block. An Ed25519 key is RFC 8410
    /// version 1 (`version` INTEGER 0, the 32-byte seed and no embedded public
    /// key), which OpenSSL 3.0 reads; an RSA-4096 key is the usual PKCS#8
    /// `RSAPrivateKey`.
    ///
    /// Absent under `vault_pki` custody, where the key was generated inside
    /// Vault and no API exports it. The field is omitted rather than sent as
    /// `null` so a client that has always read it keeps working unchanged for
    /// every custodian that does produce a key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_pem: Option<String>,
}

/// Manual `Debug` impl (SECHRD-09 / D-06): redacts `private_key_pem` (raw
/// key material returned only once on generation); delegates to
/// `CaCertificate`'s own redacting `Debug` for the nested `certificate` field.
impl std::fmt::Debug for GeneratedCaCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedCaCertificate")
            .field("certificate", &self.certificate)
            // `Option`-aware rather than an unconditional `[REDACTED]`: a
            // `vault_pki` CA has no key, and printing the redaction marker for
            // one would say a key was withheld when none exists.
            .field(
                "private_key_pem",
                &self.private_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// A tenant-level certificate for users, services, or IoT devices.
///
/// Certificates are signed by the organization's CA. The private key is
/// returned once on generation and never stored by AXIAM.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Certificate {
    pub id: Uuid,
    /// The tenant this certificate belongs to.
    pub tenant_id: Uuid,
    /// The CA certificate that signed this certificate.
    pub issuer_ca_id: Uuid,
    /// The certificate's common name, e.g. `device-001`.
    ///
    /// The normalised value: a `CN=` prefix in the request is understood and
    /// stripped, so this always says what the certificate's subject DN says
    /// (DF-023).
    pub subject: String,
    /// PEM-encoded public certificate.
    pub public_cert_pem: String,
    /// SHA-256 fingerprint of the certificate.
    pub fingerprint: String,
    pub cert_type: CertificateType,
    pub key_algorithm: KeyAlgorithm,
    /// Validity start.
    pub not_before: DateTime<Utc>,
    /// Validity end.
    pub not_after: DateTime<Utc>,
    pub status: CertificateStatus,
    /// Arbitrary key-value metadata (e.g., a device serial).
    ///
    /// Free-form and never authoritative: the account a `User` certificate was
    /// issued for is `user_id`. A `metadata.user_id` is still read, by
    /// the revocation of a user's certificates, for a row issued before the
    /// binding existed (schema v98, #533).
    pub metadata: serde_json::Value,
    /// The user account a `User` certificate was issued for, in this tenant
    /// (#533); `null` for every other type, for a `User` certificate issued
    /// without one, and for every certificate issued before schema v98.
    ///
    /// What revoking a user's certificates matches on — directory linking,
    /// administrator deletion and Art. 17 erasure. A row with `None` is matched
    /// by the older convention instead (`metadata.user_id`, or a subject common
    /// name equal to the account's username or email); a row naming another
    /// account never is. It does not make the certificate authenticate as the
    /// user: a certificate authenticates only as the service account it is
    /// bound to.
    #[serde(default)]
    pub user_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

/// A certificate an issuing CA has revoked, as a certificate revocation list
/// entry needs it (#565, T-102).
///
/// Read for leaves ([`crate::repository::CertificateRepository::list_revoked_by_issuer`])
/// and for subordinate CAs
/// ([`crate::repository::CaCertificateRepository::list_revoked_children`]) alike:
/// a CA's list names every certificate it signed and then disowned, whatever
/// that certificate is for. Only certificates whose `notAfter` is later than a
/// cut-off the caller names are returned: RFC 5280 §3.3 lets an entry leave the
/// list once it has appeared on one list issued after the certificate expired,
/// and the CRL service keeps it that long and no longer (#608).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedCertificate {
    /// The certificate as issued. The serial number a CRL entry carries is read
    /// from it rather than stored beside it, so the entry cannot name a serial
    /// the certificate does not carry.
    pub public_cert_pem: String,
    /// SHA-256 fingerprint of the certificate, hex — what identifies the entry
    /// when deciding whether a list has changed.
    pub fingerprint: String,
    /// When AXIAM recorded the revocation. `None` for a certificate revoked
    /// before the date was recorded (schema v90); the list then states the
    /// certificate's own `not_before`, the earliest moment anyone could have
    /// relied on it.
    pub revoked_at: Option<DateTime<Utc>>,
    /// The certificate's validity start.
    pub not_before: DateTime<Utc>,
}

/// What decides whether an issuing CA's revocation list has changed: one
/// revoked certificate's identity and the date its entry states, without the
/// certificate itself (#607, T-102).
///
/// The light half of [`RevokedCertificate`]. The revocation list route is
/// unauthenticated and reads the set on every request so that a revocation is
/// in the very next response; reading every revoked certificate's PEM to find
/// out that nothing changed made each anonymous request cost a read of the
/// whole list. The PEMs are read only when the list is signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationStamp {
    /// SHA-256 fingerprint of the certificate, hex.
    pub fingerprint: String,
    /// When AXIAM recorded the revocation; `None` before schema v90.
    pub revoked_at: Option<DateTime<Utc>>,
    /// The certificate's validity start, the date stated when `revoked_at` is
    /// `None`.
    pub not_before: DateTime<Utc>,
}

/// A revoked `vault_pki` leaf Vault has not been told of, with the bookkeeping
/// the cleanup sweep keeps about forwarding it (T-470, #603).
///
/// What the sweep reads, rather than a bare [`Certificate`], because the claim
/// on the row is conditional on the very `next_attempt_at` that was read.
#[derive(Debug, Clone)]
pub struct VaultForwardCandidate {
    /// The revoked certificate.
    pub certificate: Certificate,
    /// Failed forwarding attempts so far; `0` for a row never attempted
    /// (`vault_forward_attempts` absent).
    pub attempts: u32,
    /// When the row is next due; `None` for a row never attempted, which is due
    /// at once. Also the value a claim must still find.
    pub next_attempt_at: Option<DateTime<Utc>>,
    /// The sanitised reason the last attempt failed, if one did.
    pub last_error: Option<String>,
}

/// A revoked subordinate CA whose parent's list Vault keeps and has not been
/// told of, with the same bookkeeping as a [`VaultForwardCandidate`] (#612).
#[derive(Debug, Clone)]
pub struct CaVaultForwardCandidate {
    /// The revoked CA. Its row keeps the certificate (and so the serial) and
    /// `parent_ca_id`, which is all a forward needs, after its key is gone.
    pub ca: CaCertificate,
    /// Failed forwarding attempts so far; `0` for a row never attempted.
    pub attempts: u32,
    /// When the row is next due; `None` for a row never attempted. Also the
    /// value a claim must still find.
    pub next_attempt_at: Option<DateTime<Utc>>,
    /// The sanitised reason the last attempt failed, if one did.
    pub last_error: Option<String>,
}

/// Fields required to generate a new tenant certificate (user-facing DTO).
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CreateCertificate {
    #[serde(default)]
    pub tenant_id: Uuid,
    pub issuer_ca_id: Uuid,
    /// The certificate's common name, e.g. `device-001`.
    ///
    /// A **common name**, not a distinguished name. A single `CN=` prefix is
    /// accepted and stripped; anything else containing `=` is refused with
    /// `400`.
    pub subject: String,
    pub cert_type: CertificateType,
    pub key_algorithm: KeyAlgorithm,
    /// Validity duration in days.
    pub validity_days: u32,
    pub metadata: Option<serde_json::Value>,
    /// The names a `Server` certificate is issued for. Required, and only
    /// accepted, for `cert_type: Server`; every entry must be admitted by the
    /// tenant's effective `server_cert_allowed_names`.
    #[serde(default)]
    pub subject_alt_names: Vec<SubjectAltName>,
    /// The account a `User` certificate is issued for (#533), stored as the
    /// certificate's `user_id`. Only accepted for `cert_type: User`; it must
    /// name a user of this tenant (the REST handler checks), and a
    /// `metadata.user_id`, if the request carries one, must agree with it.
    #[serde(default)]
    pub user_id: Option<Uuid>,
}

/// Sign a certificate signing request for an **end-entity** certificate.
///
/// The leaf counterpart to [`SignIntermediateCsr`], and the BYOK counterpart to
/// [`CreateCertificate`]: the private key is generated by whoever made the CSR
/// — an offline ceremony, an HSM, a device's secure element, a tenant-side tool
/// — and never reaches AXIAM at all.
///
/// There is no `key_algorithm` field, because the key is the caller's and the
/// CSR already says what it is; AXIAM reads it from the request's public key
/// and refuses anything outside its policy rather than recording what it was
/// told. There is no `subject` field for the same reason: the CSR's common name
/// is what the certificate says, so the row and the certificate cannot
/// disagree.
///
/// The response is a plain [`Certificate`] and **not** [`GeneratedCertificate`]:
/// there is no key to return, and a type with a mandatory key field that is
/// always absent is a type that lies.
#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SignCertificateCsr {
    /// Taken from the authenticated context, never from the body.
    #[serde(default)]
    pub tenant_id: Uuid,
    /// The signing CA that issues it. Must be Active, in its validity window,
    /// and hold a key AXIAM can sign with.
    pub issuer_ca_id: Uuid,
    /// PEM-encoded PKCS#10 certificate signing request — a
    /// `BEGIN CERTIFICATE REQUEST` block. The legacy OpenSSL
    /// `BEGIN NEW CERTIFICATE REQUEST` header is not accepted.
    pub csr_pem: String,
    pub cert_type: CertificateType,
    /// Validity duration in days. Subject to the same tenant cap and the same
    /// CA/Browser Forum hard cap as [`CreateCertificate`], and capped to the
    /// issuer's own expiry.
    pub validity_days: u32,
    pub metadata: Option<serde_json::Value>,
    /// See [`CreateCertificate::subject_alt_names`]. Stated here, never in the
    /// CSR: a CSR requesting `subjectAltName` is refused.
    #[serde(default)]
    pub subject_alt_names: Vec<SubjectAltName>,
    /// See [`CreateCertificate::user_id`].
    #[serde(default)]
    pub user_id: Option<Uuid>,
}

/// Elided rather than redacted, for the reason [`SignIntermediateCsr`]'s own
/// `Debug` gives: a CSR is public by construction — it carries a public key and
/// a signature proving possession of the private one — but it is bulky and
/// appears in handler-level tracing spans.
impl std::fmt::Debug for SignCertificateCsr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignCertificateCsr")
            .field("tenant_id", &self.tenant_id)
            .field("issuer_ca_id", &self.issuer_ca_id)
            .field("csr_pem", &format_args!("[{} bytes]", self.csr_pem.len()))
            .field("cert_type", &self.cert_type)
            .field("validity_days", &self.validity_days)
            .field("metadata", &self.metadata)
            .field("subject_alt_names", &self.subject_alt_names)
            .field("user_id", &self.user_id)
            .finish()
    }
}

/// All fields required to store a tenant certificate in the database.
///
/// Produced by the PKI service after generating and signing the certificate.
#[derive(Debug, Clone)]
pub struct StoreCertificate {
    pub tenant_id: Uuid,
    pub issuer_ca_id: Uuid,
    pub subject: String,
    pub public_cert_pem: String,
    pub fingerprint: String,
    pub cert_type: CertificateType,
    pub key_algorithm: KeyAlgorithm,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub metadata: serde_json::Value,
    /// See [`Certificate::user_id`]. The service layer has already refused it
    /// on anything but a `User` certificate.
    pub user_id: Option<Uuid>,
}

/// Request to bind a certificate to a service account.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct BindCertificate {
    pub certificate_id: Uuid,
}

/// A certificate-to-service-account binding record.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CertificateBinding {
    pub certificate_id: Uuid,
    pub service_account_id: Uuid,
    pub created_at: DateTime<Utc>,
}

/// How much the TLS layer was able to say about a verified client certificate.
///
/// RFC 8705 defines **two** mutual-TLS client-authentication methods under one
/// transport, and they do not share a trust model:
///
/// | Method | § | Trust model | Identity is |
/// |---|---|---|---|
/// | `tls_client_auth` | 2.1 | PKI — the certificate must chain to a trusted CA | the subject DN or a SAN |
/// | `self_signed_tls_client_auth` | 2.2 | **no PKI at all** | the registered `x5t#S256` thumbprint |
///
/// A §2.2 certificate is self-signed *by design*: it chains to nothing, so no
/// chain-building verifier can accept it. The listener can be configured to
/// accept one anyway (`ClientAuth::OptionalSelfSigned` in `axiam-api-rest`'s
/// `TlsConfig`), and this enum is how the fact travels from the handshake to
/// the code that decides what the certificate is allowed to do.
///
/// # What an unchained certificate still proves
///
/// TLS 1.3's `CertificateVerify` message is a signature over the handshake
/// transcript made with the leaf's private key, and rustls checks it whether or
/// not a chain was built. So a self-asserted certificate still proves **the
/// peer holds the corresponding private key**. What is given up is "a CA
/// vouched for who this is" — which §2.2 replaces with "an administrator
/// registered this exact thumbprint", and nothing else.
///
/// # Why this is an enum and not a `bool`
///
/// Every consumer has to state its choice at the point of use. The two levels
/// are **not** interchangeable and exactly one AXIAM code path may accept the
/// weaker one; see [`Self::SelfAsserted`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CertTrust {
    /// rustls built and verified a chain from this leaf to a trust anchor in
    /// the configured client-CA bundle.
    ///
    /// This is what *every* certificate reaching AXIAM carried before
    /// `ClientAuth::OptionalSelfSigned` existed, and it is what `off`,
    /// `optional` and `required` still produce without exception.
    ChainedToAnchor,
    /// The peer proved possession of the certificate's private key, but the
    /// certificate chains to no configured trust anchor.
    ///
    /// **Usable by RFC 8705 §2.2 (`self_signed_tls_client_auth`) and by
    /// nothing else.** Two paths must refuse it outright:
    ///
    /// - Device/IoT certificate authentication, whose entire model is that the
    ///   certificate chains to a CA an administrator flagged as an mTLS trust
    ///   anchor. Accepting a self-asserted certificate there is the
    ///   native-listener twin of defect **B-06** (a certificate under a
    ///   never-flagged CA authenticating through the proxy header).
    /// - RFC 8705 §2.1 (`tls_client_auth`), whose registered subject DN or SAN
    ///   is an assertion *by the CA*. An attacker can put any DN they like in a
    ///   certificate they sign themselves.
    SelfAsserted,
}

impl CertTrust {
    /// Whether this certificate chained to a configured trust anchor.
    ///
    /// Spelled out rather than left to `== CertTrust::ChainedToAnchor` at each
    /// call site so the refusals read as a single named condition.
    pub fn is_chained_to_anchor(self) -> bool {
        matches!(self, Self::ChainedToAnchor)
    }
}

/// Identity resolved from a device certificate during mTLS authentication.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceIdentity {
    pub service_account_id: Uuid,
    pub tenant_id: Uuid,
    pub org_id: Uuid,
    pub certificate_id: Uuid,
}

/// Response returned when a device authenticates via certificate.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct DeviceAuthResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
}

/// Response returned when a tenant certificate is generated.
///
/// Includes the private key PEM, returned **once** and never stored.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct GeneratedCertificate {
    #[serde(flatten)]
    pub certificate: Certificate,
    /// The issuing chain, concatenated PEM, nearest issuer first.
    ///
    /// Present only when the signer returned one — which is the `vault_pki`
    /// case, where the root's certificate exists nowhere a client could fetch
    /// it from. For a CA AXIAM signed with itself the chain is the CA
    /// certificate, which `GET .../ca-certificates/{id}` already serves, so the
    /// field is omitted rather than restating it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_pem: Option<String>,
    /// PEM-encoded private key — returned only on generation.
    ///
    /// An unencrypted PKCS#8 `PRIVATE KEY` block. An Ed25519 key AXIAM
    /// generated is RFC 8410 version 1 (`version` INTEGER 0, the 32-byte seed
    /// and no embedded public key), which OpenSSL 3.0 reads; the longer
    /// RFC 5958 v2 form it does not. An RSA-4096 key is the usual PKCS#8
    /// `RSAPrivateKey`.
    pub private_key_pem: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stands in for key material. Deliberately not PEM-shaped: a realistic
    /// header would trip every secret scanner in CI for a string that is not a
    /// secret, and the assertions only need a token distinctive enough that its
    /// absence from the output means something.
    const SECRET: &str = "key-material-sentinel-9f3a2b";

    fn a_ca_certificate() -> CaCertificate {
        let now = Utc::now();
        CaCertificate {
            id: Uuid::new_v4(),
            organization_id: Uuid::new_v4(),
            tenant_id: None,
            parent_ca_id: None,
            subject: "CN=Test CA".to_string(),
            public_cert_pem: "-----BEGIN CERTIFICATE-----".to_string(),
            chain_pem: None,
            fingerprint: "ab:cd".to_string(),
            key_algorithm: KeyAlgorithm::Ed25519,
            not_before: now,
            not_after: now,
            status: CertificateStatus::Active,
            encrypted_private_key: None,
            key_custody: CaKeyCustody::Database,
            key_locator: None,
            mtls_trust_anchor: false,
            created_at: now,
        }
    }

    #[test]
    fn importing_a_ca_never_prints_the_key_it_was_handed() {
        // These structs reach a `{:?}` in handler-level tracing spans
        // (SECHRD-09 / D-06). `#[serde(skip_serializing)]` covers the response
        // body and nothing else, so the manual `Debug` is the only thing
        // standing between a BYOK import and a private key in the log file.
        let import = ImportCaCertificate {
            organization_id: Uuid::new_v4(),
            public_cert_pem: "-----BEGIN CERTIFICATE-----".to_string(),
            private_key_pem: Some(SECRET.to_string()),
        };

        let printed = format!("{import:?}");

        assert!(
            !printed.contains(SECRET),
            "the key reached the log: {printed}"
        );
        assert!(printed.contains("REDACTED"));
    }

    #[test]
    fn a_generated_ca_redacts_a_key_it_has_and_stays_silent_about_one_it_does_not() {
        // The `Option`-aware redaction is deliberate: a `vault_pki` CA has no
        // key at all, and printing `[REDACTED]` for it would claim a key was
        // withheld when none exists — which is the wrong thing to tell whoever
        // is reading the span to find out where the key lives.
        let with_key = GeneratedCaCertificate {
            certificate: a_ca_certificate(),
            private_key_pem: Some(SECRET.to_string()),
        };
        let printed = format!("{with_key:?}");
        assert!(
            !printed.contains(SECRET),
            "the key reached the log: {printed}"
        );
        assert!(printed.contains("REDACTED"));

        let without_key = GeneratedCaCertificate {
            certificate: a_ca_certificate(),
            private_key_pem: None,
        };
        let printed = format!("{without_key:?}");
        assert!(
            !printed.contains("REDACTED"),
            "a CA with no key must not claim one was withheld: {printed}"
        );
        assert!(printed.contains("None"));
    }

    #[test]
    fn a_csr_is_elided_by_length_rather_than_redacted() {
        // A CSR is public by construction, so hiding it would be theatre; it is
        // elided only because it is bulky. The byte count is the part worth
        // keeping — it is what tells a reader whether the request arrived
        // whole.
        let csr = "-----BEGIN CERTIFICATE REQUEST-----".repeat(40);
        let request = SignIntermediateCsr {
            organization_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            parent_ca_id: Uuid::new_v4(),
            csr_pem: csr.clone(),
            validity_days: 365,
        };

        let printed = format!("{request:?}");

        assert!(!printed.contains(&csr));
        assert!(printed.contains(&format!("[{} bytes]", csr.len())));
    }

    #[test]
    fn a_row_written_before_custody_existed_reads_back_as_database_custody() {
        // Every such row holds its key sealed into itself, so `Database` is the
        // only reading that finds those keys. Defaulting to `External` instead
        // would make the key unfindable on a row that has one.
        let without_custody = serde_json::json!({
            "id": Uuid::new_v4(),
            "organization_id": Uuid::new_v4(),
            "tenant_id": null,
            "parent_ca_id": null,
            "subject": "CN=Legacy CA",
            "public_cert_pem": "-----BEGIN CERTIFICATE-----",
            "chain_pem": null,
            "fingerprint": "ab:cd",
            "key_algorithm": "Ed25519",
            "not_before": Utc::now(),
            "not_after": Utc::now(),
            "status": "Active",
            "encrypted_private_key": null,
            "key_locator": null,
            "mtls_trust_anchor": false,
            "created_at": Utc::now(),
        });

        let ca: CaCertificate = serde_json::from_value(without_custody).expect("row deserialises");

        assert_eq!(ca.key_custody, CaKeyCustody::Database);
    }

    #[test]
    fn only_a_chained_certificate_is_chained_to_an_anchor() {
        assert!(CertTrust::ChainedToAnchor.is_chained_to_anchor());
        assert!(!CertTrust::SelfAsserted.is_chained_to_anchor());
    }

    /// G-2 — the `SamlSigning` row of the profile table: `digitalSignature`
    /// only whatever the key, and `id-kp-documentSigning` as the only purpose.
    /// The other types keep exactly the profile S-7 gave them.
    #[test]
    fn the_saml_signing_profile_is_digital_signature_and_document_signing_only() {
        for algorithm in [KeyAlgorithm::Ed25519, KeyAlgorithm::Rsa4096] {
            let p = LeafProfile::for_leaf(&CertificateType::SamlSigning, &algorithm);
            assert_eq!(p.key_usage, vec![LeafKeyUsage::DigitalSignature]);
            assert_eq!(
                p.extended_key_usage,
                vec![LeafExtendedKeyUsage::DocumentSigning]
            );
        }
        assert_eq!(
            LeafExtendedKeyUsage::DocumentSigning.oid_dotted(),
            "1.3.6.1.5.5.7.3.36"
        );
        assert_eq!(
            LeafExtendedKeyUsage::ServerAuth.oid_dotted(),
            "1.3.6.1.5.5.7.3.1"
        );
        assert_eq!(
            LeafExtendedKeyUsage::ClientAuth.oid_dotted(),
            "1.3.6.1.5.5.7.3.2"
        );
    }

    /// D-21 — the type is not on the wire: it can be neither requested nor
    /// returned, so no API response can carry it and no request can name it.
    #[test]
    fn the_saml_signing_type_is_not_on_the_wire() {
        assert!(serde_json::from_str::<CertificateType>("\"SamlSigning\"").is_err());
        assert!(serde_json::to_string(&CertificateType::SamlSigning).is_err());
        for wire in ["User", "Service", "Device", "Server"] {
            let parsed: CertificateType =
                serde_json::from_str(&format!("\"{wire}\"")).expect("an existing type");
            assert_eq!(
                serde_json::to_string(&parsed).unwrap(),
                format!("\"{wire}\"")
            );
        }
    }

    /// The other types keep the S-7 profile (I4).
    #[test]
    fn the_other_leaf_profiles_are_unchanged() {
        let server_rsa = LeafProfile::for_leaf(&CertificateType::Server, &KeyAlgorithm::Rsa4096);
        assert_eq!(
            server_rsa.key_usage,
            vec![
                LeafKeyUsage::DigitalSignature,
                LeafKeyUsage::KeyEncipherment
            ]
        );
        assert_eq!(
            server_rsa.extended_key_usage,
            vec![LeafExtendedKeyUsage::ServerAuth]
        );
        let device = LeafProfile::for_leaf(&CertificateType::Device, &KeyAlgorithm::Ed25519);
        assert_eq!(device.key_usage, vec![LeafKeyUsage::DigitalSignature]);
        assert_eq!(
            device.extended_key_usage,
            vec![LeafExtendedKeyUsage::ClientAuth]
        );
    }
}
