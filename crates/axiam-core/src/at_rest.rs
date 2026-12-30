//! Encryption of secrets stored in the database (#1105), the one implementation.
//!
//! A value is stored in one of two forms:
//!
//! - **legacy**, the only form up to 1.8: AES-256-GCM output, naming no key and
//!   bound to nothing;
//! - the **envelope**, `axe1:<kid>:A256GCM:<base64 of nonce, ciphertext and tag>`.
//!   It names its key, so that a key can be changed, and is bound to the table,
//!   the field and the row it belongs to ([`Location`]), so that a value copied
//!   elsewhere does not open.
//!
//! [`AtRestKeyring`] reads both and writes what [`AtRestFormat`] says. A value
//! with the envelope's prefix is never tried as a legacy one: whoever can write
//! to the database could otherwise strip the binding by damaging the header.
//!
//! Three storage shapes exist and stay: one text, a nonce and a ciphertext in two
//! columns, and bytes. The envelope is the same text in each of them; next to it
//! the nonce column is empty.

use std::fmt::{self, Display, Write as _};
use std::str::FromStr;
use std::sync::Arc;

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, Generate, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Deserializer};
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::AxiamError;
use crate::models::opaque::OpaqueSuite;

/// The configuration variable of [`AtRestFormat`].
pub const AT_REST_FORMAT_VAR: &str = "AXIAM__AUTH__AT_REST_FORMAT";

const ENVELOPE_V1: &str = "axe1:";
/// The one algorithm of the envelope: AES-256-GCM, 96-bit nonce, 128-bit tag.
const ALGORITHM: &str = "A256GCM";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// Which form stored values are written in, and whether the legacy one is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AtRestFormat {
    /// `compat_1_8`: write the legacy form, which 1.8 reads. Read both.
    #[default]
    Compat18,
    /// `envelope`: write the envelope, which 1.8 cannot read. Read both.
    Envelope,
    /// `envelope_only`: as [`Self::Envelope`], and refuse stored legacy values.
    /// Only then does the binding to the row protect every value.
    EnvelopeOnly,
}

impl FromStr for AtRestFormat {
    type Err = String;

    /// A blank value is the default, as an unset variable is.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim() {
            "" | "compat_1_8" => Ok(Self::Compat18),
            "envelope" => Ok(Self::Envelope),
            "envelope_only" => Ok(Self::EnvelopeOnly),
            _ => Err(format!(
                "{AT_REST_FORMAT_VAR} must be compat_1_8, envelope or envelope_only"
            )),
        }
    }
}

impl<'de> Deserialize<'de> for AtRestFormat {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

macro_rules! fields {
    ($($field:ident: $table:literal, $label:literal;)*) => {
        /// Every encrypted field. A [`Location`] can only be made from one of these,
        /// and `rekey` has to handle each of them to compile.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[allow(missing_docs)] // named after its table and label
        pub enum Field {
            $($field,)*
        }

        impl Field {
            /// All of them.
            pub const ALL: &'static [Self] = &[$(Self::$field,)*];

            /// The table and the label of the field.
            const fn names(self) -> (&'static str, &'static str) {
                match self {
                    $(Self::$field => ($table, $label),)*
                }
            }
        }
    };
}

fields! {
    MfaSecret: "user", "mfa_secret";
    Passkey: "webauthn_credential", "passkey";
    OpaqueSetup: "opaque_server_setup", "setup";
    OpaqueDecoyKey: "opaque_server_setup", "decoy_key";
    CaPrivateKey: "ca_certificate", "private_key";
    SamlIdpPrivateKey: "saml_idp_credential", "private_key";
    PgpPrivateKey: "pgp_key", "private_key";
    WebhookSecret: "webhook", "secret";
    FederationClientSecret: "federation_config", "client_secret";
    EmailSmtpPassword: "email_config", "smtp_password";
    EmailApiKey: "email_config", "api_key";
    DirectoryBindSecret: "directory_config", "bind_secret";
    ScimTargetCredential: "scim_target", "cred";
    SsfStreamAuthHeader: "ssf_stream", "auth_header";
    CibaPing: "ciba_request", "ping";
    ExportBlob: "export_job", "blob";
}

impl Field {
    /// The database table that holds the field.
    #[must_use]
    pub const fn table(self) -> &'static str {
        self.names().0
    }
}

/// Where a value belongs: what an envelope is bound to, and what an error names.
///
/// Columns between which the datastore itself copies a ciphertext (a user's
/// pending and confirmed MFA secret, a webhook's current and previous secret)
/// must share one location, or the copy would not open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    table: &'static str,
    label: &'static str,
    bindings: Vec<String>,
}

/// Every encrypted field, defined here and nowhere else, so that the code that
/// serves it and `rekey` cannot differ. Table, label, bindings and their order are
/// part of what is encrypted: changing one makes every stored envelope of that
/// field unreadable.
///
/// Take the bindings from what the caller asked for, not from the row it got.
impl Location {
    /// `user.mfa_secret` and `user.mfa_pending_secret`: confirming an enrolment
    /// copies the ciphertext from the second to the first.
    #[must_use]
    pub fn mfa_secret(tenant_id: Uuid, user_id: Uuid) -> Self {
        Self::new(Field::MfaSecret, &[&tenant_id, &user_id])
    }

    /// `webauthn_credential.passkey_json`. `credential_id` is the authenticator's
    /// own id as the row stores it, not the row's id.
    #[must_use]
    pub fn passkey(tenant_id: Uuid, user_id: Uuid, credential_id: &str) -> Self {
        Self::new(Field::Passkey, &[&tenant_id, &user_id, &credential_id])
    }

    /// `opaque_server_setup.sealed_setup`.
    #[must_use]
    pub fn opaque_setup(tenant_id: Uuid, suite: OpaqueSuite) -> Self {
        Self::new(Field::OpaqueSetup, &[&tenant_id, &suite])
    }

    /// `opaque_server_setup.sealed_decoy_key`.
    #[must_use]
    pub fn opaque_decoy_key(tenant_id: Uuid, suite: OpaqueSuite) -> Self {
        Self::new(Field::OpaqueDecoyKey, &[&tenant_id, &suite])
    }

    /// `ca_certificate.encrypted_private_key`.
    #[must_use]
    pub fn ca_private_key(organization_id: Uuid, ca_id: Uuid) -> Self {
        Self::new(Field::CaPrivateKey, &[&organization_id, &ca_id])
    }

    /// `saml_idp_credential.encrypted_private_key`. The row names its tenant;
    /// `organization_id` is that tenant's organization.
    #[must_use]
    pub fn saml_idp_private_key(organization_id: Uuid, credential_id: Uuid) -> Self {
        Self::new(
            Field::SamlIdpPrivateKey,
            &[&organization_id, &credential_id],
        )
    }

    /// `pgp_key.encrypted_private_key`.
    #[must_use]
    pub fn pgp_private_key(tenant_id: Uuid, fingerprint: &str) -> Self {
        Self::new(Field::PgpPrivateKey, &[&tenant_id, &fingerprint])
    }

    /// `webhook.secret` and `webhook.previous_secret`: a change of the secret
    /// copies the ciphertext from the first to the second.
    #[must_use]
    pub fn webhook_secret(tenant_id: Uuid, webhook_id: Uuid) -> Self {
        Self::new(Field::WebhookSecret, &[&tenant_id, &webhook_id])
    }

    /// `federation_config.client_secret_ciphertext`. `tenant_id` is the owner of
    /// the configuration, not a tenant that inherits it.
    #[must_use]
    pub fn federation_client_secret(tenant_id: Uuid, config_id: Uuid) -> Self {
        Self::new(Field::FederationClientSecret, &[&tenant_id, &config_id])
    }

    /// `email_config.smtp_password_ciphertext`. The scope is `org` or `tenant`,
    /// `scope_id` the id of that organization or tenant.
    #[must_use]
    pub fn email_smtp_password(scope: &str, scope_id: Uuid) -> Self {
        Self::new(Field::EmailSmtpPassword, &[&scope, &scope_id])
    }

    /// `email_config.api_key_ciphertext`, as [`Self::email_smtp_password`].
    #[must_use]
    pub fn email_api_key(scope: &str, scope_id: Uuid) -> Self {
        Self::new(Field::EmailApiKey, &[&scope, &scope_id])
    }

    /// `directory_config.bind_secret_ciphertext`.
    #[must_use]
    pub fn directory_bind_secret(tenant_id: Uuid, config_id: Uuid) -> Self {
        Self::new(Field::DirectoryBindSecret, &[&tenant_id, &config_id])
    }

    /// `scim_target.cred_ciphertext`.
    #[must_use]
    pub fn scim_target_credential(tenant_id: Uuid, target_id: Uuid) -> Self {
        Self::new(Field::ScimTargetCredential, &[&tenant_id, &target_id])
    }

    /// `ssf_stream.auth_header_ciphertext`.
    #[must_use]
    pub fn ssf_stream_auth_header(tenant_id: Uuid, stream_id: Uuid) -> Self {
        Self::new(Field::SsfStreamAuthHeader, &[&tenant_id, &stream_id])
    }

    /// `ciba_request.ping_ciphertext`.
    #[must_use]
    pub fn ciba_ping(tenant_id: Uuid, request_id: Uuid) -> Self {
        Self::new(Field::CibaPing, &[&tenant_id, &request_id])
    }

    /// `export_job.encrypted_blob`.
    #[must_use]
    pub fn export_blob(tenant_id: Uuid, job_id: Uuid) -> Self {
        Self::new(Field::ExportBlob, &[&tenant_id, &job_id])
    }

    fn new(field: Field, bindings: &[&dyn Display]) -> Self {
        let (table, label) = field.names();
        Self {
            table,
            label,
            bindings: bindings.iter().map(ToString::to_string).collect(),
        }
    }

    /// The associated data of an envelope: every part preceded by its length as
    /// a 32-bit big-endian number, so that no two locations give the same bytes.
    fn associated_data(&self, kid: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let fixed = ["axiam/at-rest/v1", kid, ALGORITHM, self.table, self.label];
        for part in fixed
            .into_iter()
            .chain(self.bindings.iter().map(String::as_str))
        {
            let length = u32::try_from(part.len()).expect("a name or an id is short");
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(part.as_bytes());
        }
        out
    }
}

impl Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{} [{}]",
            self.table,
            self.label,
            self.bindings.join(", ")
        )
    }
}

/// Why a value could not be sealed or opened. Names the place and the key id,
/// never a value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AtRestError {
    /// The envelope names a key that is neither the current nor the previous one.
    #[error("{at}: sealed with the key {kid}, which is not configured")]
    UnknownKey {
        /// Where the value was read.
        at: Location,
        /// The key the value names.
        kid: String,
    },
    /// The named key does not open the envelope.
    #[error("{at}: the key {kid} does not open this value: it was altered or belongs elsewhere")]
    Refused {
        /// Where the value was read.
        at: Location,
        /// The key the value names.
        kid: String,
    },
    /// No configured key opens the legacy value.
    #[error("{at}: decryption failed under every configured key ({kids})")]
    NoKeyOpens {
        /// Where the value was read.
        at: Location,
        /// The keys that were tried.
        kids: String,
    },
    /// A legacy value under [`AtRestFormat::EnvelopeOnly`].
    #[error("{at}: a value in the 1.8 form, refused by {AT_REST_FORMAT_VAR}=envelope_only")]
    LegacyRefused {
        /// Where the value was read.
        at: Location,
    },
    /// Neither a legacy value nor an envelope this version reads.
    #[error("{at}: {what}")]
    Unreadable {
        /// Where the value was read.
        at: Location,
        /// What is wrong with it.
        what: &'static str,
    },
    /// A value that travels with a request ([`AtRestKeyring::open_in_transit`]).
    #[error("a sealed request state does not open under any configured key")]
    InTransit,
    /// The cipher refused to encrypt.
    #[error("AES-256-GCM encryption failed")]
    Seal,
}

impl From<AtRestError> for AxiamError {
    fn from(error: AtRestError) -> Self {
        Self::Crypto(error.to_string())
    }
}

/// A stored value, in the shape its column or columns have.
#[derive(Clone, Copy)]
pub enum Stored<'a> {
    /// One text column.
    Text(&'a str),
    /// A nonce and a ciphertext column.
    Split {
        /// The nonce column; `None` or empty beside an envelope.
        nonce: Option<&'a str>,
        /// The ciphertext column. It alone tells the form.
        ciphertext: &'a str,
    },
    /// One bytes column.
    Bytes(&'a [u8]),
}

impl<'a> From<&'a str> for Stored<'a> {
    fn from(value: &'a str) -> Self {
        Self::Text(value)
    }
}

impl<'a> From<&'a [u8]> for Stored<'a> {
    fn from(value: &'a [u8]) -> Self {
        Self::Bytes(value)
    }
}

/// What [`AtRestKeyring::seal_split`] gives for the two columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedSplit {
    /// `None` when `ciphertext` is an envelope, which holds its nonce. A column
    /// that is not optional stores an empty text then.
    pub nonce: Option<String>,
    /// The ciphertext column.
    pub ciphertext: String,
}

/// What a stored value looks like. Nothing is decrypted to tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredState {
    /// An envelope under the current key.
    CurrentKey,
    /// An envelope under another key, configured or not.
    OtherKey,
    /// The legacy form, whatever its key.
    Legacy,
    /// The prefix of an envelope, and not one this version reads.
    Unreadable,
}

/// A 256-bit key, held only as the cipher that uses it. The cipher overwrites
/// its key schedule when it is dropped.
struct AtRestKey {
    kid: String,
    cipher: Aes256Gcm,
}

impl AtRestKey {
    fn new(key: &[u8; 32]) -> Self {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any length is a key");
        mac.update(b"axiam/at-rest/kid/v1");
        let mut kid = String::with_capacity(16);
        for byte in &mac.finalize().into_bytes()[..8] {
            write!(kid, "{byte:02x}").expect("writing to a String");
        }
        Self {
            kid,
            cipher: Aes256Gcm::new_from_slice(key).expect("32 bytes are an AES-256 key"),
        }
    }

    /// Nonce, ciphertext and tag, under a fresh random nonce.
    fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, AtRestError> {
        let nonce: [u8; NONCE_LEN] = Generate::generate();
        self.encrypt_with(nonce, plaintext, aad)
    }

    fn encrypt_with(
        &self,
        nonce: [u8; NONCE_LEN],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, AtRestError> {
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        let ciphertext = self
            .cipher
            .encrypt(&Nonce::<U12>::from(nonce), payload)
            .map_err(|_| AtRestError::Seal)?;
        let mut sealed = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&ciphertext);
        Ok(sealed)
    }

    /// `None` when this key, or this associated data, does not open `sealed`.
    fn decrypt(&self, sealed: &[u8], aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (nonce, ciphertext) = sealed.split_at_checked(NONCE_LEN)?;
        let nonce = Nonce::<U12>::try_from(nonce).ok()?;
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        self.cipher
            .decrypt(&nonce, payload)
            .ok()
            .map(Zeroizing::new)
    }
}

/// The current key of one purpose, the previous one while a key is being
/// changed, and the form to write. Cheap to clone.
///
/// Every process that reads values sealed under a new key must know it before
/// any process writes with it: the new key is added as the *previous* one first,
/// and the two are swapped afterwards.
#[derive(Clone)]
pub struct AtRestKeyring {
    /// The current key first, then the previous one. Never empty.
    keys: Arc<[AtRestKey]>,
    format: AtRestFormat,
}

/// Key ids and the form only.
impl fmt::Debug for AtRestKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtRestKeyring")
            .field(
                "kids",
                &self.keys.iter().map(|k| &k.kid).collect::<Vec<_>>(),
            )
            .field("format", &self.format)
            .finish()
    }
}

/// A ring of this one key that writes the form of 1.8: an installation that is
/// changing neither. A server builds its rings from its configuration instead.
impl From<[u8; 32]> for AtRestKeyring {
    fn from(key: [u8; 32]) -> Self {
        Self::new(&key, None, AtRestFormat::default())
    }
}

impl AtRestKeyring {
    /// A ring that writes with `current` and reads with both keys.
    #[must_use]
    pub fn new(current: &[u8; 32], previous: Option<&[u8; 32]>, format: AtRestFormat) -> Self {
        Self {
            keys: std::iter::once(current)
                .chain(previous)
                .map(AtRestKey::new)
                .collect(),
            format,
        }
    }

    /// [`Self::new`] for a key that may not be configured.
    #[must_use]
    pub fn configured(
        current: Option<&[u8; 32]>,
        previous: Option<&[u8; 32]>,
        format: AtRestFormat,
    ) -> Option<Self> {
        current.map(|current| Self::new(current, previous, format))
    }

    /// The same keys, writing another form. `rekey` goes back to the legacy form
    /// with it.
    #[must_use]
    pub fn with_format(&self, format: AtRestFormat) -> Self {
        Self {
            keys: Arc::clone(&self.keys),
            format,
        }
    }

    /// The form this ring writes.
    #[must_use]
    pub fn format(&self) -> AtRestFormat {
        self.format
    }

    /// The id of the key this ring writes with: the first 8 bytes of
    /// `HMAC-SHA256(key, "axiam/at-rest/kid/v1")` in lower-case hex.
    #[must_use]
    pub fn current_kid(&self) -> &str {
        &self.current().kid
    }

    fn current(&self) -> &AtRestKey {
        &self.keys[0]
    }

    fn envelope(&self, at: &Location, plaintext: &[u8]) -> Result<String, AtRestError> {
        let key = self.current();
        let sealed = key.encrypt(plaintext, &at.associated_data(&key.kid))?;
        Ok(format_envelope(&key.kid, &sealed))
    }

    /// Seal `plaintext` for a text column.
    ///
    /// # Errors
    ///
    /// [`AtRestError::Seal`], as for the other two shapes.
    pub fn seal_text(&self, at: &Location, plaintext: &[u8]) -> Result<String, AtRestError> {
        match self.format {
            AtRestFormat::Compat18 => Ok(STANDARD.encode(self.current().encrypt(plaintext, &[])?)),
            AtRestFormat::Envelope | AtRestFormat::EnvelopeOnly => self.envelope(at, plaintext),
        }
    }

    /// Seal `plaintext` for a nonce and a ciphertext column. Write both, also
    /// when the nonce is `None`.
    ///
    /// # Errors
    ///
    /// [`AtRestError::Seal`].
    pub fn seal_split(&self, at: &Location, plaintext: &[u8]) -> Result<SealedSplit, AtRestError> {
        match self.format {
            AtRestFormat::Compat18 => {
                let sealed = self.current().encrypt(plaintext, &[])?;
                let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
                Ok(SealedSplit {
                    nonce: Some(STANDARD.encode(nonce)),
                    ciphertext: STANDARD.encode(ciphertext),
                })
            }
            AtRestFormat::Envelope | AtRestFormat::EnvelopeOnly => Ok(SealedSplit {
                nonce: None,
                ciphertext: self.envelope(at, plaintext)?,
            }),
        }
    }

    /// Seal `plaintext` for a bytes column.
    ///
    /// # Errors
    ///
    /// [`AtRestError::Seal`].
    pub fn seal_bytes(&self, at: &Location, plaintext: &[u8]) -> Result<Vec<u8>, AtRestError> {
        match self.format {
            AtRestFormat::Compat18 => self.current().encrypt(plaintext, &[]),
            AtRestFormat::Envelope | AtRestFormat::EnvelopeOnly => {
                self.envelope(at, plaintext).map(String::into_bytes)
            }
        }
    }

    /// Open the value stored at `at`, in either form.
    ///
    /// # Errors
    ///
    /// Any [`AtRestError`] but the last two.
    pub fn open<'a>(
        &self,
        at: &Location,
        stored: impl Into<Stored<'a>>,
    ) -> Result<Zeroizing<Vec<u8>>, AtRestError> {
        let stored = stored.into();
        let unreadable = |what| AtRestError::Unreadable {
            at: at.clone(),
            what,
        };
        if let Some(envelope) = envelope_text(stored) {
            let (kid, sealed) = parse_envelope(envelope).map_err(unreadable)?;
            let key =
                self.keys
                    .iter()
                    .find(|k| k.kid == kid)
                    .ok_or_else(|| AtRestError::UnknownKey {
                        at: at.clone(),
                        kid: kid.into(),
                    })?;
            return key
                .decrypt(&sealed, &at.associated_data(kid))
                .ok_or_else(|| AtRestError::Refused {
                    at: at.clone(),
                    kid: kid.into(),
                });
        }

        if self.format == AtRestFormat::EnvelopeOnly {
            return Err(AtRestError::LegacyRefused { at: at.clone() });
        }
        let sealed = legacy_bytes(stored).map_err(unreadable)?;
        self.open_unnamed(&sealed)
            .ok_or_else(|| AtRestError::NoKeyOpens {
                at: at.clone(),
                kids: self
                    .keys
                    .iter()
                    .map(|k| k.kid.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
            })
    }

    /// The legacy form does not say which key sealed it: the tag tells.
    fn open_unnamed(&self, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        self.keys.iter().find_map(|key| key.decrypt(sealed, &[]))
    }

    /// The form and key of a stored value, by its header.
    #[must_use]
    pub fn state<'a>(&self, stored: impl Into<Stored<'a>>) -> StoredState {
        match envelope_text(stored.into()).map(parse_envelope) {
            None => StoredState::Legacy,
            Some(Err(_)) => StoredState::Unreadable,
            Some(Ok((kid, _))) if kid == self.current_kid() => StoredState::CurrentKey,
            Some(Ok(_)) => StoredState::OtherKey,
        }
    }

    /// Whether `stored` already is what this ring would write: the right form
    /// under the current key. For the legacy form that takes a decryption.
    #[must_use]
    pub fn is_current<'a>(&self, stored: impl Into<Stored<'a>>) -> bool {
        let stored = stored.into();
        match self.format {
            AtRestFormat::Compat18 => {
                self.state(stored) == StoredState::Legacy
                    && legacy_bytes(stored)
                        .is_ok_and(|sealed| self.current().decrypt(&sealed, &[]).is_some())
            }
            AtRestFormat::Envelope | AtRestFormat::EnvelopeOnly => {
                self.state(stored) == StoredState::CurrentKey
            }
        }
    }

    /// Seal state that travels with a request and is never stored: nonce,
    /// ciphertext and tag, in every [`AtRestFormat`].
    ///
    /// # Errors
    ///
    /// [`AtRestError::Seal`].
    pub fn seal_in_transit(&self, plaintext: &[u8]) -> Result<Vec<u8>, AtRestError> {
        self.current().encrypt(plaintext, &[])
    }

    /// Open what [`Self::seal_in_transit`] made, here or on another replica.
    ///
    /// # Errors
    ///
    /// [`AtRestError::InTransit`].
    pub fn open_in_transit(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, AtRestError> {
        self.open_unnamed(sealed).ok_or(AtRestError::InTransit)
    }
}

fn format_envelope(kid: &str, sealed: &[u8]) -> String {
    format!("{ENVELOPE_V1}{kid}:{ALGORITHM}:{}", STANDARD.encode(sealed))
}

/// The text of `stored` if it claims to be an envelope of any version: `axe`,
/// digits, a colon.
///
/// No legacy text can, for a colon is no base64 character. Legacy bytes could
/// only if the nonce, the ciphertext and the tag, 28 random bytes at least, were
/// all ASCII and began like this.
fn envelope_text(stored: Stored<'_>) -> Option<&str> {
    let text = match stored {
        Stored::Text(text) => text,
        Stored::Split { ciphertext, .. } => ciphertext,
        Stored::Bytes(bytes) if bytes.is_ascii() => std::str::from_utf8(bytes).ok()?,
        Stored::Bytes(_) => return None,
    };
    let (version, _) = text.strip_prefix("axe")?.split_once(':')?;
    (!version.is_empty() && version.bytes().all(|b| b.is_ascii_digit())).then_some(text)
}

/// The key id and the sealed bytes of an envelope, by its whole grammar.
fn parse_envelope(text: &str) -> Result<(&str, Vec<u8>), &'static str> {
    let rest = text
        .strip_prefix(ENVELOPE_V1)
        .ok_or("an envelope of a version this server does not know")?;
    let mut parts = rest.splitn(3, ':');
    let (Some(kid), Some(algorithm), Some(sealed)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err("a truncated envelope");
    };
    if kid.len() != 16 || !kid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("an envelope without a well-formed key id");
    }
    if algorithm != ALGORITHM {
        return Err("an envelope of an algorithm this server does not know");
    }
    let sealed = STANDARD
        .decode(sealed)
        .map_err(|_| "an envelope whose content is not base64")?;
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err("a truncated envelope");
    }
    Ok((kid, sealed))
}

/// Nonce, ciphertext and tag of a legacy value.
fn legacy_bytes(stored: Stored<'_>) -> Result<Vec<u8>, &'static str> {
    const NOT_BASE64: &str = "the stored value is not base64";
    let sealed = match stored {
        Stored::Text(text) => STANDARD.decode(text).map_err(|_| NOT_BASE64)?,
        Stored::Split { nonce, ciphertext } => {
            let mut sealed = STANDARD
                .decode(nonce.unwrap_or_default())
                .map_err(|_| NOT_BASE64)?;
            if sealed.len() != NONCE_LEN {
                return Err("the stored nonce is missing or not 12 bytes long");
            }
            sealed.extend(STANDARD.decode(ciphertext).map_err(|_| NOT_BASE64)?);
            sealed
        }
        Stored::Bytes(bytes) => bytes.to_vec(),
    };
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err("the stored value is too short (missing nonce or tag)");
    }
    Ok(sealed)
}

#[cfg(test)]
mod tests;
